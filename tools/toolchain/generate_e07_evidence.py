from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CLI = Path(sys.argv[1]).resolve()
LSP = Path(sys.argv[2]).resolve()
EVIDENCE = ROOT / "release" / "evidence" / "e07"
SOURCE = ROOT / "examples" / "v2" / "e07" / "standalone-policy.aipl"
DIFF_SOURCE = ROOT / "examples" / "v2" / "e07" / "standalone-policy-variant.aipl"
EVIDENCE.mkdir(parents=True, exist_ok=True)


def run_cli(command: str, locale: str = "en-US") -> dict[str, object]:
    args = [str(CLI), f"--locale={locale}", command, str(SOURCE)]
    if command == "diff":
        args.append(str(DIFF_SOURCE))
    completed = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", timeout=30)
    return {
        "command": command,
        "locale": locale,
        "exitCode": completed.returncode,
        "stdoutBytes": len(completed.stdout.encode("utf-8")),
        "stdoutSha256": hashlib.sha256(completed.stdout.encode("utf-8")).hexdigest(),
        "stderr": completed.stderr.strip(),
        "passed": completed.returncode == 0 and bool(completed.stdout),
        "semanticChanges": len(json.loads(completed.stdout).get("changes", [])) if command == "diff" and completed.returncode == 0 else None,
    }


commands = ["fmt", "lint", "check", "expand", "normalize", "explain", "witness", "graph", "diff", "migrate", "verify", "conformance"]
results = [run_cli(command) for command in commands]
matrix = {
    "schemaVersion": "aipc.e07.command-matrix.v1",
    "workbenchUsed": False,
    "commands": results,
    "passed": sum(1 for item in results if item["passed"]),
    "failed": sum(1 for item in results if not item["passed"]),
    "gateSatisfied": all(item["passed"] for item in results),
}
matrix["diffDetectedMaterialChange"] = next(item["semanticChanges"] > 0 for item in results if item["command"] == "diff")
matrix["gateSatisfied"] = matrix["gateSatisfied"] and matrix["diffDetectedMaterialChange"]
(EVIDENCE / "command-matrix.json").write_text(json.dumps(matrix, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

help_outputs = {}
for locale in ("pt-BR", "en-US"):
    completed = subprocess.run([str(CLI), f"--locale={locale}", "help"], capture_output=True, text=True, encoding="utf-8", timeout=30)
    help_outputs[locale] = completed.stdout
(EVIDENCE / "bilingual-help.json").write_text(
    json.dumps({"schemaVersion": "aipc.e07.bilingual-help.v1", "locales": help_outputs, "commandNamesStable": all(command in help_outputs["pt-BR"] and command in help_outputs["en-US"] for command in commands)}, ensure_ascii=False, indent=2) + "\n",
    encoding="utf-8",
)


def frame(value: dict[str, object]) -> bytes:
    body = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


uri = SOURCE.resolve().as_uri()
source_text = SOURCE.read_text(encoding="utf-8")
requests = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": {"textDocument": {"uri": uri, "languageId": "aipl", "version": 1, "text": source_text}}},
    {"jsonrpc": "2.0", "id": 2, "method": "textDocument/completion", "params": {"textDocument": {"uri": uri}, "position": {"line": 0, "character": 0}}},
    {"jsonrpc": "2.0", "id": 3, "method": "textDocument/semanticTokens/full", "params": {"textDocument": {"uri": uri}}},
    {"jsonrpc": "2.0", "id": 4, "method": "textDocument/formatting", "params": {"textDocument": {"uri": uri}, "options": {"tabSize": 2, "insertSpaces": True}}},
    {"jsonrpc": "2.0", "method": "textDocument/didChange", "params": {"textDocument": {"uri": uri, "version": 2}, "contentChanges": [{"text": "policy broken {"}]}},
    {"jsonrpc": "2.0", "id": 5, "method": "shutdown", "params": None},
]
completed = subprocess.run([str(LSP)], input=b"".join(frame(item) for item in requests), capture_output=True, timeout=30)


def parse_frames(data: bytes) -> list[dict[str, object]]:
    values = []
    offset = 0
    while offset < len(data):
        header_end = data.find(b"\r\n\r\n", offset)
        if header_end < 0:
            break
        headers = data[offset:header_end].decode("ascii")
        length = int(next(line.split(":", 1)[1].strip() for line in headers.split("\r\n") if line.lower().startswith("content-length:")))
        body_start = header_end + 4
        body = data[body_start:body_start + length]
        values.append(json.loads(body.decode("utf-8")))
        offset = body_start + length
    return values


responses = parse_frames(completed.stdout)
diagnostic_notifications = [item for item in responses if item.get("method") == "textDocument/publishDiagnostics"]
transcript = {
    "schemaVersion": "aipc.e07.lsp-transcript.v1",
    "processExitCode": completed.returncode,
    "requestMethods": [item["method"] for item in requests],
    "responses": responses,
    "initializePresent": any(item.get("id") == 1 and "result" in item for item in responses),
    "completionItems": next((len(item["result"]) for item in responses if item.get("id") == 2), 0),
    "semanticTokenIntegers": next((len(item["result"]["data"]) for item in responses if item.get("id") == 3), 0),
    "formattingEdits": next((len(item["result"]) for item in responses if item.get("id") == 4), 0),
    "diagnosticNotifications": len(diagnostic_notifications),
    "malformedDiagnosticCount": len(diagnostic_notifications[-1]["params"]["diagnostics"]) if diagnostic_notifications else 0,
}
transcript["gateSatisfied"] = all([
    transcript["processExitCode"] == 0,
    transcript["initializePresent"],
    transcript["completionItems"] >= 19,
    transcript["semanticTokenIntegers"] > 0,
    transcript["formattingEdits"] == 1,
    transcript["diagnosticNotifications"] == 2,
    transcript["malformedDiagnosticCount"] > 0,
])
(EVIDENCE / "lsp-transcript.json").write_text(json.dumps(transcript, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

session = {
    "schemaVersion": "aipc.e07.standalone-editor-session.v1",
    "source": SOURCE.relative_to(ROOT).as_posix(),
    "workbenchUsed": False,
    "author": True,
    "validate": next(item["passed"] for item in results if item["command"] == "check"),
    "expand": next(item["passed"] for item in results if item["command"] == "expand"),
    "inspectWitnesses": next(item["passed"] for item in results if item["command"] == "witness"),
    "migrate": next(item["passed"] for item in results if item["command"] == "migrate"),
    "lsp": transcript["gateSatisfied"],
}
session["gateSatisfied"] = all(value for key, value in session.items() if key not in {"schemaVersion", "source", "workbenchUsed"}) and not session["workbenchUsed"]
(EVIDENCE / "standalone-editor-session.json").write_text(json.dumps(session, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

if not matrix["gateSatisfied"] or not transcript["gateSatisfied"] or not session["gateSatisfied"]:
    raise SystemExit(1)
print(json.dumps({"commands": matrix["passed"], "lspResponses": len(responses), "standaloneGate": session["gateSatisfied"]}, indent=2))
