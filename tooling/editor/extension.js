// Capri VS Code extension: starts the stdlib Python LSP server
// (../lsp/capri_lsp.py) over stdio for .capri/.capri3 files.
// Settings: capri.server.pythonPath, capri.server.path (see package.json).
const path = require("path");
const { workspace } = require("vscode");
const { LanguageClient, TransportKind } = require("vscode-languageclient/node");

let client;

function activate(context) {
  const cfg = workspace.getConfiguration("capri.server");
  const python = cfg.get("pythonPath") || "python3";
  const serverPath =
    cfg.get("path") ||
    context.asAbsolutePath(path.join("..", "lsp", "capri_lsp.py"));

  const serverOptions = {
    command: python,
    args: [serverPath],
    transport: TransportKind.stdio,
  };
  const clientOptions = {
    documentSelector: [{ scheme: "file", language: "capri" }],
  };

  client = new LanguageClient(
    "capri",
    "Capri Language Server",
    serverOptions,
    clientOptions
  );
  client.start();
}

function deactivate() {
  return client ? client.stop() : undefined;
}

module.exports = { activate, deactivate };
