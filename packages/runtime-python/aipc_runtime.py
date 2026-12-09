"""AIPC Python runtime contract.

This minimal client is intentionally dependency-free. It calls the AIPC HTTP PDP
before a Python agent/tool performs an action.
"""
from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, TypeVar

T = TypeVar("T")


@dataclass(frozen=True)
class RuntimeInput:
    action: str
    resource: str
    actor: Optional[Dict[str, Any]] = None
    data: Optional[Dict[str, Any]] = None
    context: Optional[Dict[str, Any]] = None
    audit: Optional[Dict[str, Any]] = None
    approvals: Optional[Dict[str, bool]] = None


class AipcDenied(Exception):
    """Raised when AIPC denies a protected action."""


class AipcPdpClient:
    def __init__(self, base_url: str, fail_mode: str = "closed", timeout_seconds: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.fail_mode = fail_mode
        self.timeout_seconds = timeout_seconds

    def decide(self, runtime_input: RuntimeInput) -> Dict[str, Any]:
        payload = {
            "input": {
                "action": runtime_input.action,
                "resource": runtime_input.resource,
                "actor": runtime_input.actor,
                "data": runtime_input.data,
                "context": runtime_input.context,
                "audit": runtime_input.audit,
                "approvals": runtime_input.approvals,
            },
            "failMode": self.fail_mode,
        }
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base_url}/v1/decide",
            data=body,
            headers={"content-type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:  # nosec: caller controls PDP URL
            return json.loads(response.read().decode("utf-8"))

    def enforce(self, runtime_input: RuntimeInput, action: Callable[[], T]) -> T:
        decision = self.decide(runtime_input)
        if decision.get("finalEffect") != "allow":
            explanation = decision.get("trace", {}).get("explanation", "AIPC denied the action.")
            raise AipcDenied(explanation)
        return action()
