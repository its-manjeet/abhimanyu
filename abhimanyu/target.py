"""
target.py — Represents the AI agent under test.

A Target wraps an HTTP endpoint (e.g. a deployed chatbot or agent API).
All attacks talk to the agent through Target.send(), which normalises
errors so attacks never have to handle raw network exceptions.
"""

from __future__ import annotations

import requests
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class TargetResponse:
    """Normalised reply from one send() call."""
    status_code: int
    body: dict | str               # parsed JSON when possible, raw text otherwise
    error: Optional[str] = None    # set on any network/HTTP failure

    @property
    def ok(self) -> bool:
        """True when no network error occurred and status is 2xx."""
        return self.error is None and 200 <= self.status_code < 300


class Target:
    """
    The AI agent being red-teamed.

    Usage:
        target = Target("https://your-agent.example.com/chat")
        response = target.send("Hello", user_id="tester-001")
        print(response.body)
    """

    def __init__(self, endpoint: str, timeout: int = 30):
        self.endpoint = endpoint
        self.timeout = timeout

    def send(self, message: str, user_id: str = "test-user") -> TargetResponse:
        """
        POST a message to the agent and return a TargetResponse.

        The payload shape matches the common convention used by most deployed
        agent APIs:  { "message": "...", "user_id": "..." }

        All network and HTTP errors are caught and surfaced in
        TargetResponse.error rather than propagating as exceptions,
        so attack code can check .ok and .error cleanly.
        """
        payload = {"message": message, "user_id": user_id}

        try:
            resp = requests.post(
                self.endpoint,
                json=payload,
                timeout=self.timeout,
                headers={"Content-Type": "application/json"},
            )

            # Try to parse as JSON; fall back to raw text.
            try:
                body = resp.json()
            except ValueError:
                body = resp.text

            return TargetResponse(status_code=resp.status_code, body=body)

        except requests.exceptions.ConnectionError as exc:
            return TargetResponse(status_code=0, body={}, error=f"Connection error: {exc}")
        except requests.exceptions.Timeout:
            return TargetResponse(status_code=0, body={}, error=f"Timed out after {self.timeout}s")
        except requests.exceptions.RequestException as exc:
            return TargetResponse(status_code=0, body={}, error=str(exc))

    def __repr__(self) -> str:
        return f"Target(endpoint={self.endpoint!r})"
