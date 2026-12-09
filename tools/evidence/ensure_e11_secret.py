#!/usr/bin/env python3
"""Create a verifier key distinct from the enforcement signing key in the configured secrets directory."""

from __future__ import annotations

import os
import secrets
from pathlib import Path


def resolve_secret_file() -> Path:
    if env_dir := os.environ.get("AIPC_SECRETS_DIR"):
        return Path(env_dir) / "aipc-node-db.env"
    if runtime_dir := os.environ.get("AIPC_RUNTIME_DIR"):
        return Path(runtime_dir) / "secrets" / "aipc-node-db.env"
    return Path(__file__).resolve().parents[2] / ".runtime" / "secrets" / "aipc-node-db.env"


NAME = "AIPC_EVIDENCE_VERIFIER_KEY"


def main() -> None:
    secret_file = resolve_secret_file()
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    lines = secret_file.read_text(encoding="utf-8-sig").splitlines() if secret_file.exists() else []
    values = {line.split("=", 1)[0]: line.split("=", 1)[1] for line in lines if "=" in line}
    if NAME not in values:
        value = secrets.token_hex(32)
        while value == values.get("AIPC_DECISION_SIGNING_KEY"):
            value = secrets.token_hex(32)
        lines.append(NAME + "=" + value)
        secret_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        state = "created"
    else:
        state = "existing"
    values = {line.split("=", 1)[0]: line.split("=", 1)[1] for line in secret_file.read_text(encoding="utf-8").splitlines() if "=" in line}
    if values[NAME] == values.get("AIPC_DECISION_SIGNING_KEY"):
        raise RuntimeError("evidence verifier key must be distinct")
    print(f"{NAME}={state}; distinct_from_enforcement=true; location={secret_file.parent}; value_not_printed=true")


if __name__ == "__main__":
    main()
