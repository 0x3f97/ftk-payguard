"""Remote Pre-Flight Risk Gate client for https://api.ftkai.io/v1/payguard/preflight."""
from __future__ import annotations

import json
import math
from typing import Any
from urllib.parse import urlparse

import httpx

from ftk_payguard.types import (
    PayGuardError,
    PaymentIntent,
    PolicyConfigError,
    resolve_and_verify_public_ips,
    validate_finite_number,
    validate_https_url,
)

MAX_PREFLIGHT_RESPONSE_BYTES = 65_536


class PreflightError(PayGuardError):
    """Raised when the remote preflight risk API is unreachable, errors, or returns malformed data."""


class PreflightClient:
    """Fail-closed HTTP client for the FTK PayGuard Pre-Flight Risk API.

    Hardening:
      - Strict HTTPS URL + DNS public-IP validation (blocks SSRF/rebinding).
      - `trust_env=False` (prevents HTTP_PROXY/HTTPS_PROXY interception of x-api-key).
      - Streaming response read capped strictly at 64 KiB before JSON parsing.
      - All raised PreflightError exceptions use `from None` with sanitized messages
        so `x-api-key` headers are NEVER leaked via exception `__cause__`.
    """

    def __init__(
        self,
        url: str,
        *,
        timeout_s: float = 3.0,
        api_key: str | None = None,
        http_client: httpx.Client | None = None,
        allow_http_local: bool = False,
    ) -> None:
        self._allow_http_local = bool(allow_http_local)
        self.url = validate_https_url(
            url,
            name="preflight_api_url",
            allow_http_local=self._allow_http_local,
            resolve_dns=(http_client is None),
        )
        self.timeout_s = validate_finite_number(
            timeout_s, "preflight_timeout_s", allow_zero=False, maximum=30.0
        )
        self._api_key = api_key.strip() if isinstance(api_key, str) and api_key.strip() else None
        self._http_client = http_client

    def evaluate(self, intent: PaymentIntent) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "chain": intent.chain,
            "to": intent.to,
            "value_usd": intent.value_usd,
        }
        if intent.token:
            payload["token"] = intent.token
        if intent.calldata:
            payload["calldata"] = intent.calldata
        if intent.spender:
            payload["spender"] = intent.spender
        if intent.x402_resource:
            payload["x402_resource"] = intent.x402_resource

        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self._api_key:
            headers["x-api-key"] = self._api_key

        own = self._http_client is None
        if own and not self._allow_http_local:
            parsed = urlparse(self.url)
            host = (parsed.hostname or "").lower().rstrip(".")
            try:
                resolve_and_verify_public_ips(host, parsed.port or 443, name="preflight_api_url")
            except PolicyConfigError:
                raise PreflightError("Pre-flight API target failed public-IP verification") from None

        client = self._http_client or httpx.Client(
            timeout=self.timeout_s,
            follow_redirects=False,
            trust_env=False,
        )
        status_code: int
        raw_chunks: list[bytes] = []
        total = 0
        try:
            with client.stream("POST", self.url, json=payload, headers=headers) as resp:
                status_code = resp.status_code
                cl = resp.headers.get("content-length")
                if cl is not None:
                    try:
                        if int(cl) > MAX_PREFLIGHT_RESPONSE_BYTES:
                            raise PreflightError("Pre-flight API response exceeded size limit") from None
                    except ValueError:
                        pass
                for chunk in resp.iter_bytes():
                    total += len(chunk)
                    if total > MAX_PREFLIGHT_RESPONSE_BYTES:
                        raise PreflightError("Pre-flight API response exceeded size limit") from None
                    raw_chunks.append(chunk)
        except PreflightError:
            raise
        except Exception as exc:
            # Never chain exc (__cause__) or leak request headers containing x-api-key
            raise PreflightError(f"Pre-flight API request failed ({type(exc).__name__})") from None
        finally:
            if own:
                client.close()

        if status_code != 200:
            raise PreflightError(f"Pre-flight API returned HTTP {status_code}") from None

        try:
            data = json.loads(b"".join(raw_chunks).decode("utf-8"))
        except Exception:
            raise PreflightError("Pre-flight API returned invalid JSON") from None

        if not isinstance(data, dict):
            raise PreflightError("Pre-flight API response must be a JSON object") from None

        verdict = data.get("verdict")
        if verdict not in ("ALLOW", "WARN", "BLOCK"):
            raise PreflightError(f"Pre-flight API returned invalid verdict: {verdict!r}") from None

        risk_score = data.get("risk_score")
        if isinstance(risk_score, bool) or not isinstance(risk_score, (int, float)):
            raise PreflightError("Pre-flight API returned invalid risk_score") from None
        try:
            score = float(risk_score)
        except (OverflowError, ValueError):
            raise PreflightError("Pre-flight API risk_score overflowed float bounds") from None
        if math.isnan(score) or math.isinf(score) or not (0.0 <= score <= 100.0):
            raise PreflightError("Pre-flight API risk_score out of range [0, 100]") from None

        return data
