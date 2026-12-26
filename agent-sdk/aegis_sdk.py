"""AEGIS ONE Python SDK. Agents call protected tools ONLY through the gateway.

Example:
    from aegis_sdk import AegisClient
    client = AegisClient("http://localhost:8000", api_key="aegis_...")
    result = client.act("send_email", {"to": "ops-team", "subject": "Hi", "body": "Hello"},
                        idempotency_key="unique-id-for-this-attempt")
    print(result["decision"], result["risk_score"], result["reasons"])
"""
import uuid

import httpx


class AegisError(Exception):
    def __init__(self, status, code, message):
        super().__init__(f"[{status}] {code}: {message}")
        self.status, self.code, self.message = status, code, message


class AegisClient:
    def __init__(self, base_url: str, api_key: str, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def act(self, tool: str, params: dict | None = None,
            idempotency_key: str | None = None) -> dict:
        """Ask the gateway to run a tool. Returns decision/risk/reasons/result dict."""
        resp = httpx.Client(trust_env=False).post(
            f"{self.base_url}/api/v1/actions",
            headers={"X-Agent-Key": self.api_key},
            json={"tool_name": tool, "parameters": params or {},
                  "idempotency_key": idempotency_key or str(uuid.uuid4())},
            timeout=self.timeout)
        data = resp.json()
        if resp.status_code >= 400:
            err = data.get("error", {})
            raise AegisError(resp.status_code, err.get("code", "error"),
                             err.get("message", resp.text))
        return data
