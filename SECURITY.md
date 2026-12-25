# Security

## Reporting

Report vulnerabilities privately to the maintainer (GitHub security
advisory on this repo, or direct contact) — do not open a public
issue with exploit details, and never include a real credential in a
report. Expect an acknowledgement before any public disclosure;
there is no bounty.

## What .capri is not

- `ev=verified` is an author assertion, not authentication,
  authorisation, or input validation. Any writer can label anything.
  Never gate a security decision on `ev`/`conf`/`trust` alone.
- A `.capri` file is data. Records must never be executed, and
  converters/parsers must treat bodies as untrusted text (the core
  already refuses metadata spoofing from body text; keep it that way).
- Knowledge files get copied into agent context wholesale. A secret
  in a `.capri` file is a secret in every slice that surfaces it.

## Secrets

- Scan before commit: `python3 tooling/capri_lane_g.py scan-secrets
  FILE...` (exit 1 on findings, values redacted) or the pre-commit
  snippet in `examples/lane-g/pre-commit-secrets.yaml`.
- If a real credential lands in a file or history: rotate it first,
  then remove it. Deleting the line does not un-leak it.

## Releases and supply chain

- Install only from a pinned tag, never mutable `main`.
- `install.sh` requires `CAPRI_SHA256`; verify it against the
  release checksum from a trusted source before running. Release
  checksums are produced with
  `python3 tooling/capri_lane_g.py checksum FILE...` (sha256 lines).
- Signed releases (Sigstore/GPG) are **deferred, not claimed**: no
  signing identity is configured yet, and an unsigned checksum only
  proves integrity against the checksum source, not provenance.
  Do not describe current releases as signed.
- GitHub Actions are pinned to full commit SHAs where verifiable;
  Dependabot (`.github/dependabot.yml`) proposes updates weekly.
  Review pin bumps like code: a changed SHA is a changed dependency.
- CI runs with `permissions: contents: read`. Any workflow that
  comments on PRs needs `pull-requests: write` scoped to that job
  only, and must never check out and execute untrusted PR-head code
  with a write token (see `examples/lane-g/pr-comment.yml`).

## Supported versions

Only the latest release line gets security fixes. The Python SDK +
MCP server are the supported surface; other language ports are
frozen reference implementations (see `STATUS.capri`).
