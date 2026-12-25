# .capri one-command install (Windows PowerShell): fetch the single-file
# SDK, no dependencies. Mirrors install.sh semantics.
# Pinned to a release tag by default (never mutable main).
#   $env:CAPRI_SHA256=<hex>  REQUIRED: sha256 of capri_sdk.py at that ref,
#                             from the release page / a trusted source.
#                             No checksum, no install (fail closed). A
#                             checksum manifest being present does NOT
#                             waive this: it would come from the same
#                             untrusted download as the SDK.
#   $env:CAPRI_REF=<tag-or-commit>   override the pinned ref.
#   $env:CAPRI_HOME=<dir>            install dir (default
#                             %LOCALAPPDATA%\capri\bin).
# Atomic with rollback: download + checksum + selftest happen on temp
# files inside CAPRI_HOME; previous capri_sdk.py / capri.cmd are moved to
# backup names, the new files are renamed in, and the installed wrapper
# is selftested. If that post-rename selftest (or anything after the
# rename) fails, the backups are restored -- or the new files removed
# when there was no previous install -- so a failed install never leaves
# a broken capri behind.
# Requires curl.exe (bundled with Windows 10 1803+) for HTTPS-only
# downloads including redirects, and Python via the py launcher or python.
$ErrorActionPreference = 'Stop'

$Ref = if ($env:CAPRI_REF) { $env:CAPRI_REF } else { 'v0.1.2' }
if ($Ref -notmatch '^[A-Za-z0-9._/-]+$' -or $Ref.Contains('..') -or
    $Ref.Contains('//') -or $Ref.StartsWith('/') -or $Ref.EndsWith('/') -or
    $Ref.StartsWith('-')) {
    throw "bad CAPRI_REF: $Ref"
}

if ($env:CAPRI_HOME) {
    $Dest = $env:CAPRI_HOME
} elseif ($env:LOCALAPPDATA) {
    $Dest = Join-Path $env:LOCALAPPDATA 'capri\bin'
} else {
    throw 'CAPRI_HOME and LOCALAPPDATA are both unset; set CAPRI_HOME'
}
if ($Dest.Contains("`n") -or $Dest.Contains("`r")) { throw 'bad CAPRI_HOME' }

$Sha = $env:CAPRI_SHA256
if (-not $Sha -or $Sha -notmatch '^[0-9a-fA-F]{64}$') {
    throw 'CAPRI_SHA256 is required (64 hex chars, from the release page)'
}

# Python discovery: py launcher first (python3 is often a Store stub).
$PyExe = $null; $PyArgs = @()
if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 --version *> $null
    if ($LASTEXITCODE -eq 0) { $PyExe = 'py'; $PyArgs = @('-3') }
}
if (-not $PyExe -and (Get-Command python -ErrorAction SilentlyContinue)) {
    & python --version *> $null
    if ($LASTEXITCODE -eq 0) { $PyExe = 'python'; $PyArgs = @() }
}
if (-not $PyExe) { throw 'Python not found: install Python or the py launcher' }
if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
    throw 'curl.exe not found (bundled with Windows 10 1803+); refusing a download without HTTPS-only redirect control'
}

New-Item -ItemType Directory -Force -Path $Dest | Out-Null
$Dest = (Resolve-Path -LiteralPath $Dest).Path
if ($Dest.Contains("`n") -or $Dest.Contains("`r")) { throw 'bad CAPRI_HOME' }

foreach ($f in @('capri_sdk.py', 'capri.cmd')) {
    $p = Join-Path $Dest $f
    if ((Test-Path -LiteralPath $p) -and
        (Test-Path -LiteralPath $p -PathType Container)) {
        throw "refusing to replace non-regular file: $p"
    }
}

$stamp = [guid]::NewGuid().ToString('N')
$TmpSdk = Join-Path $Dest ".capri_sdk.py.tmp.$stamp"
$TmpWrap = Join-Path $Dest ".capri.cmd.tmp.$stamp"
$BackupSdk = $null
$BackupWrap = $null
$Installed = $false

try {
    # HTTPS only, including across redirects: a redirect must not be able
    # to downgrade the download to plain http (or another protocol).
    & curl.exe --proto '=https' --proto-redir '=https' -fsSL `
        "https://raw.githubusercontent.com/Hamudifr/capri-format/$Ref/capri_sdk.py" `
        -o $TmpSdk
    if ($LASTEXITCODE -ne 0) { throw "download failed (curl exit $LASTEXITCODE)" }

    $env:CAPRI_SHA256 = $Sha
    & $PyExe @PyArgs -c 'import hashlib,hmac,os,sys; want=os.environ["CAPRI_SHA256"].lower(); got=hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest(); sys.exit(0 if hmac.compare_digest(got,want) else "checksum mismatch: got "+got+", want "+want)' $TmpSdk
    if ($LASTEXITCODE -ne 0) { throw 'checksum check failed' }

    & $PyExe @PyArgs $TmpSdk selftest *> $null
    if ($LASTEXITCODE -ne 0) { throw 'downloaded SDK selftest failed' }

    # Wrapper resolves the SDK next to itself (%~dp0), so no install-dir
    # escaping is needed; the Python command found above is baked in.
    $pyCmd = (@($PyExe) + $PyArgs) -join ' '
    $wrap = "@echo off`r`n$pyCmd `"%~dp0capri_sdk.py`" %*`r`nexit /b %ERRORLEVEL%`r`n"
    [IO.File]::WriteAllText($TmpWrap, $wrap, [Text.Encoding]::ASCII)

    # Rename phase. From here the catch block is the rollback: any
    # failure (including the post-rename selftest) restores the
    # previous install.
    $Installed = $true
    if (Test-Path -LiteralPath (Join-Path $Dest 'capri_sdk.py')) {
        $BackupSdk = Join-Path $Dest ".capri_sdk.py.bak.$stamp"
        Move-Item -LiteralPath (Join-Path $Dest 'capri_sdk.py') -Destination $BackupSdk
    }
    if (Test-Path -LiteralPath (Join-Path $Dest 'capri.cmd')) {
        $BackupWrap = Join-Path $Dest ".capri.cmd.bak.$stamp"
        Move-Item -LiteralPath (Join-Path $Dest 'capri.cmd') -Destination $BackupWrap
    }
    Move-Item -LiteralPath $TmpSdk -Destination (Join-Path $Dest 'capri_sdk.py')
    Move-Item -LiteralPath $TmpWrap -Destination (Join-Path $Dest 'capri.cmd')

    & (Join-Path $Dest 'capri.cmd') selftest
    if ($LASTEXITCODE -ne 0) {
        throw 'post-install selftest failed; rolling back'
    }

    # Success: drop the backups and disarm the rollback.
    $Installed = $false
    if ($BackupSdk) { Remove-Item -LiteralPath $BackupSdk -Force }
    if ($BackupWrap) { Remove-Item -LiteralPath $BackupWrap -Force }
    Write-Host "installed: $Dest\capri.cmd from ref $Ref (add $Dest to PATH if needed)"
} catch {
    if ($Installed) {
        # rollback: remove the new files, restore any backups.
        Remove-Item -LiteralPath (Join-Path $Dest 'capri_sdk.py') -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $Dest 'capri.cmd') -Force -ErrorAction SilentlyContinue
        if ($BackupSdk -and (Test-Path -LiteralPath $BackupSdk)) {
            Move-Item -LiteralPath $BackupSdk -Destination (Join-Path $Dest 'capri_sdk.py') -Force
        }
        if ($BackupWrap -and (Test-Path -LiteralPath $BackupWrap)) {
            Move-Item -LiteralPath $BackupWrap -Destination (Join-Path $Dest 'capri.cmd') -Force
        }
    }
    throw
} finally {
    Remove-Item -LiteralPath $TmpSdk -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $TmpWrap -Force -ErrorAction SilentlyContinue
}
