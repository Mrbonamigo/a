#!/usr/bin/env python3
"""Create the E10 decision-signing secret in the configured runtime secrets directory without exposing it."""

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


KEY_NAME = "AIPC_DECISION_SIGNING_KEY"


def main() -> None:
    secret_file = resolve_secret_file()
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    lines = secret_file.read_text(encoding="utf-8-sig").splitlines() if secret_file.exists() else []
    if not any(line.startswith(KEY_NAME + "=") for line in lines):
        lines.append(KEY_NAME + "=" + secrets.token_hex(32))
        secret_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        state = "created"
    else:
        state = "existing"
    print(f"{KEY_NAME}={state}; location={secret_file.parent}; value_not_printed=true")


if __name__ == "__main__":
    main()
