"""Educational HMAC-SHA256 webhook signature verifier with replay protection.

Demonstrates common webhook security practices used by commerce, payment,
and delivery APIs:
- Signing and verifying exact raw request bytes (avoiding JSON re-serialization pitfalls)
- Constant-time signature comparison via ``hmac.compare_digest``
- Timestamp skew tolerance and delivery-ID replay cache
- Zero-downtime secret rotation (active + previous secrets)
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import time
from typing import Any


DEFAULT_TOLERANCE_SECONDS = 300
REQUIRED_EVENT_FIELDS = ("event_id", "event_type", "occurred_at")


@dataclass(frozen=True)
class VerificationResult:
    """Structured outcome returned by webhook verification."""

    ok: bool
    status_code: int
    code: str
    message: str
    expected_signature: str | None = None
    received_signature: str | None = None
    matched_key_slot: str | None = None
    timestamp_delta_seconds: int | None = None
    checks: list[dict[str, Any]] = field(default_factory=list)
    payload: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the result into a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "status_code": self.status_code,
            "code": self.code,
            "message": self.message,
            "expected_signature": self.expected_signature,
            "received_signature": self.received_signature,
            "matched_key_slot": self.matched_key_slot,
            "timestamp_delta_seconds": self.timestamp_delta_seconds,
            "checks": self.checks,
            "payload": self.payload,
        }


class ReplayCache:
    """In-memory TTL cache preventing duplicate delivery processing."""

    def __init__(self, ttl_seconds: int = DEFAULT_TOLERANCE_SECONDS) -> None:
        self.ttl_seconds = ttl_seconds
        self._seen: dict[str, int] = {}

    def prune(self, now: int) -> None:
        """Evict entries older than ``ttl_seconds``."""
        expired = [key for key, seen_at in self._seen.items() if now - seen_at > self.ttl_seconds]
        for key in expired:
            del self._seen[key]

    def register_or_detect(self, cache_key: str, now: int) -> bool:
        """Record a key if fresh; return True when a replay is detected."""
        self.prune(now)
        if cache_key in self._seen:
            return True
        self._seen[cache_key] = now
        return False


def compute_hmac_hex(secret: str, message: bytes) -> str:
    """Compute lowercase hexadecimal HMAC-SHA256 for raw bytes."""
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def build_signed_message(raw_body: bytes, timestamp: int | None = None, include_timestamp: bool = True) -> bytes:
    """Build the canonical signed message bytes (``<ts>.<raw_body>`` or ``<raw_body>``)."""
    if not include_timestamp or timestamp is None:
        return raw_body
    return f"{timestamp}.".encode("utf-8") + raw_body


def sign_webhook(
    raw_body: bytes,
    secret: str,
    timestamp: int | None = None,
    header_style: str = "timestamped",
) -> dict[str, str]:
    """Generate webhook signature headers for testing and simulation."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    if header_style == "v1":
        msg = build_signed_message(raw_body, ts, include_timestamp=True)
        digest = compute_hmac_hex(secret, msg)
        return {"X-Signature-Suite": f"t={ts},v1={digest}"}

    if header_style == "raw":
        digest = compute_hmac_hex(secret, raw_body)
        return {"X-Webhook-Signature": f"sha256={digest}"}

    msg = build_signed_message(raw_body, ts, include_timestamp=True)
    digest = compute_hmac_hex(secret, msg)
    return {
        "X-Webhook-Timestamp": str(ts),
        "X-Webhook-Signature": f"sha256={digest}",
    }


def parse_signature_headers(headers: dict[str, str]) -> tuple[int | None, str | None, str]:
    """Extract timestamp, hex digest, and signing mode from case-insensitive headers."""
    normalized = {k.lower(): v.strip() for k, v in headers.items() if v is not None}

    suite = normalized.get("x-signature-suite") or normalized.get("stripe-signature")
    if suite:
        parts: dict[str, str] = {}
        for item in suite.split(","):
            if "=" in item:
                k, v = item.split("=", 1)
                parts[k.strip()] = v.strip()
        ts_str = parts.get("t")
        v1 = parts.get("v1")
        ts = int(ts_str) if ts_str and ts_str.lstrip("-").isdigit() else None
        return ts, v1.lower() if v1 else None, "timestamped"

    sig_header = normalized.get("x-webhook-signature") or normalized.get("x-hub-signature-256")
    ts_header = normalized.get("x-webhook-timestamp")
    ts = int(ts_header) if ts_header and ts_header.lstrip("-").isdigit() else None

    if not sig_header:
        return ts, None, "timestamped" if ts is not None else "raw"

    digest = sig_header[7:] if sig_header.lower().startswith("sha256=") else sig_header
    mode = "timestamped" if ts is not None else "raw"
    return ts, digest.strip().lower(), mode


def verify_webhook_request(
    raw_body: bytes,
    headers: dict[str, str],
    secrets: dict[str, str] | list[str],
    *,
    now: int | None = None,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
    replay_cache: ReplayCache | None = None,
    require_timestamp: bool = True,
) -> VerificationResult:
    """Verify webhook signature, timestamp window, replay cache, and JSON schema."""
    current_ts = int(time.time()) if now is None else int(now)
    checks: list[dict[str, Any]] = []
    secret_slots = (
        secrets
        if isinstance(secrets, dict)
        else {f"slot_{idx}": value for idx, value in enumerate(secrets)}
    )
    normalized_headers = {k.lower(): v.strip() for k, v in headers.items() if v is not None}

    timestamp, received_digest, mode = parse_signature_headers(normalized_headers)

    if not received_digest or len(received_digest) != 64 or any(c not in "0123456789abcdef" for c in received_digest):
        checks.append({"step": "header_parse", "ok": False, "detail": "Ausente ou assinatura SHA-256 malformada"})
        return VerificationResult(
            ok=False,
            status_code=401,
            code="MISSING_OR_MALFORMED_SIGNATURE",
            message="Assinatura HMAC-SHA256 ausente ou em formato inválido.",
            received_signature=received_digest,
            checks=checks,
        )
    checks.append({"step": "header_parse", "ok": True, "detail": f"Digest hex 64 chars extraído ({mode})"})

    delta: int | None = None
    if require_timestamp or timestamp is not None:
        if timestamp is None:
            checks.append({"step": "timestamp_window", "ok": False, "detail": "Header X-Webhook-Timestamp ausente"})
            return VerificationResult(
                ok=False,
                status_code=401,
                code="MISSING_TIMESTAMP",
                message="Timestamp obrigatório ausente para proteção contra replay.",
                received_signature=received_digest,
                checks=checks,
            )
        delta = current_ts - timestamp
        if delta > tolerance_seconds:
            checks.append({
                "step": "timestamp_window",
                "ok": False,
                "detail": f"Expirado há {delta}s (janela máxima: ±{tolerance_seconds}s)",
            })
            return VerificationResult(
                ok=False,
                status_code=401,
                code="TIMESTAMP_EXPIRED",
                message=f"Janela de replay expirada ({delta}s > {tolerance_seconds}s).",
                received_signature=received_digest,
                timestamp_delta_seconds=delta,
                checks=checks,
            )
        if delta < -tolerance_seconds:
            checks.append({
                "step": "timestamp_window",
                "ok": False,
                "detail": f"Timestamp no futuro ({delta}s < -{tolerance_seconds}s)",
            })
            return VerificationResult(
                ok=False,
                status_code=401,
                code="TIMESTAMP_IN_FUTURE",
                message="Timestamp adiantado fora da janela permitida.",
                received_signature=received_digest,
                timestamp_delta_seconds=delta,
                checks=checks,
            )
        checks.append({
            "step": "timestamp_window",
            "ok": True,
            "detail": f"Dentro da tolerância ({delta:+d}s / ±{tolerance_seconds}s)",
        })

    signed_message = build_signed_message(raw_body, timestamp, include_timestamp=(mode == "timestamped"))

    matched_slot: str | None = None
    primary_expected: str | None = None
    for slot_name, secret_value in secret_slots.items():
        if not secret_value:
            continue
        candidate = compute_hmac_hex(secret_value, signed_message)
        if primary_expected is None:
            primary_expected = candidate
        if hmac.compare_digest(candidate, received_digest):
            matched_slot = slot_name
            primary_expected = candidate
            break

    if matched_slot is None:
        checks.append({
            "step": "hmac_compare_digest",
            "ok": False,
            "detail": "Digest divergente em timing-safe compare_digest (payload adulterado ou segredo incorreto)",
        })
        return VerificationResult(
            ok=False,
            status_code=401,
            code="INVALID_SIGNATURE",
            message="Assinatura HMAC-SHA256 inválida para os bytes recebidos.",
            expected_signature=primary_expected,
            received_signature=received_digest,
            timestamp_delta_seconds=delta,
            checks=checks,
        )

    checks.append({
        "step": "hmac_compare_digest",
        "ok": True,
        "detail": f"Assinatura confirmada em tempo constante (chave '{matched_slot}')",
    })

    delivery_id = normalized_headers.get("x-delivery-id")
    if replay_cache is not None:
        replay_key = f"id:{delivery_id}" if delivery_id else f"sig:{received_digest}"
        if replay_cache.register_or_detect(replay_key, current_ts):
            checks.append({
                "step": "replay_cache",
                "ok": False,
                "detail": f"Entrega duplicada bloqueada ({replay_key})",
            })
            return VerificationResult(
                ok=False,
                status_code=409,
                code="REPLAY_DETECTED",
                message="Evento já processado anteriormente na janela de proteção contra replay.",
                expected_signature=primary_expected,
                received_signature=received_digest,
                matched_key_slot=matched_slot,
                timestamp_delta_seconds=delta,
                checks=checks,
            )
        checks.append({"step": "replay_cache", "ok": True, "detail": f"Chave inédita registrada ({replay_key})"})

    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        checks.append({"step": "json_schema", "ok": False, "detail": f"JSON inválido: {exc}"})
        return VerificationResult(
            ok=False,
            status_code=400,
            code="INVALID_JSON",
            message="Assinatura válida, mas o corpo não é um JSON UTF-8 válido.",
            expected_signature=primary_expected,
            received_signature=received_digest,
            matched_key_slot=matched_slot,
            timestamp_delta_seconds=delta,
            checks=checks,
        )

    if not isinstance(parsed, dict):
        checks.append({"step": "json_schema", "ok": False, "detail": "Payload raiz precisa ser objeto JSON"})
        return VerificationResult(
            ok=False,
            status_code=422,
            code="INVALID_EVENT_SCHEMA",
            message="Objeto JSON esperado na raiz do webhook.",
            expected_signature=primary_expected,
            received_signature=received_digest,
            matched_key_slot=matched_slot,
            timestamp_delta_seconds=delta,
            checks=checks,
        )

    missing = [field for field in REQUIRED_EVENT_FIELDS if not parsed.get(field)]
    if missing:
        checks.append({
            "step": "json_schema",
            "ok": False,
            "detail": f"Campos obrigatórios ausentes: {', '.join(missing)}",
        })
        return VerificationResult(
            ok=False,
            status_code=422,
            code="INVALID_EVENT_SCHEMA",
            message=f"Contrato do evento incompleto: faltando {', '.join(missing)}.",
            expected_signature=primary_expected,
            received_signature=received_digest,
            matched_key_slot=matched_slot,
            timestamp_delta_seconds=delta,
            checks=checks,
            payload=parsed,
        )

    checks.append({
        "step": "json_schema",
        "ok": True,
        "detail": f"Evento {parsed['event_type']} ({parsed['event_id']}) validado",
    })
    return VerificationResult(
        ok=True,
        status_code=200,
        code="VERIFIED",
        message="Webhook autenticado com HMAC-SHA256 e protegido contra replay.",
        expected_signature=primary_expected,
        received_signature=received_digest,
        matched_key_slot=matched_slot,
        timestamp_delta_seconds=delta,
        checks=checks,
        payload=parsed,
    )


def make_handler(secrets: dict[str, str], demo_dir: Path, replay_cache: ReplayCache) -> type[BaseHTTPRequestHandler]:
    """Create an HTTP handler serving both POST /webhooks/verify and static demo files."""

    class WebhookDemoHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status_code: int, body: dict[str, Any]) -> None:
            encoded = json.dumps(body, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            target = "index.html" if self.path in ("/", "") else self.path.lstrip("/").split("?")[0]
            file_path = (demo_dir / target).resolve()
            if not str(file_path).startswith(str(demo_dir.resolve())) or not file_path.is_file():
                self._send_json(404, {"error": "Not found"})
                return
            content_type = "text/html; charset=utf-8" if file_path.suffix == ".html" else "application/octet-stream"
            data = file_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:
            if self.path != "/webhooks/verify":
                self._send_json(404, {"error": "Endpoint not found"})
                return
            content_length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(content_length)
            header_dict = {k: v for k, v in self.headers.items()}
            result = verify_webhook_request(raw_body, header_dict, secrets, replay_cache=replay_cache)
            self._send_json(result.status_code, result.to_dict())

    return WebhookDemoHandler


def run_cli_demo() -> int:
    """Run an end-to-end demonstration in stdout."""
    secrets = {"active": "whsec_demo_active_2027", "previous": "whsec_demo_prev_2026"}
    now = 1_800_000_000
    payload = {
        "event_id": "evt_99124",
        "event_type": "order.confirmed",
        "occurred_at": "2027-01-01T19:30:00Z",
        "data": {"order_id": "ord_88421", "amount_cents": 14990, "currency": "BRL"},
    }
    raw_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    headers = sign_webhook(raw_bytes, secrets["active"], timestamp=now)
    headers["X-Delivery-Id"] = "deliv_001"

    cache = ReplayCache()
    scenarios = [
        ("1) Entrega válida", raw_bytes, headers, now),
        ("2) Replay duplicado (mesmo X-Delivery-Id)", raw_bytes, headers, now + 5),
        (
            "3) Payload adulterado (amount_cents alterado)",
            raw_bytes.replace(b"14990", b"100"),
            {**headers, "X-Delivery-Id": "deliv_002"},
            now + 10,
        ),
        (
            "4) Timestamp expirado (600s atrás)",
            raw_bytes,
            {**headers, "X-Delivery-Id": "deliv_003"},
            now + 600,
        ),
    ]

    for label, body, hdrs, ts_now in scenarios:
        res = verify_webhook_request(body, hdrs, secrets, now=ts_now, replay_cache=cache)
        print(f"{label}: HTTP {res.status_code} [{res.code}] -> {res.message}")
    return 0


def main() -> int:
    """CLI entrypoint for signing, running demo, or starting HTTP server."""
    parser = argparse.ArgumentParser(description="HMAC-SHA256 webhook verifier & lab")
    parser.add_argument("--demo", action="store_true", help="Executa cenários de verificação no terminal")
    parser.add_argument("--serve", action="store_true", help="Inicia servidor HTTP local com demo e POST /webhooks/verify")
    parser.add_argument("--port", type=int, default=8094, help="Porta do servidor HTTP (padrão: 8094)")
    parser.add_argument("--secret", default="whsec_demo_active_2027", help="Chave ativa para assinatura/validação")
    parser.add_argument("--prev-secret", default="whsec_demo_prev_2026", help="Chave anterior para rotação")
    args = parser.parse_args()

    if args.serve:
        demo_dir = Path(__file__).resolve().parent / "demo"
        secrets = {"active": args.secret, "previous": args.prev_secret}
        server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(secrets, demo_dir, ReplayCache()))
        print(f"hmac-webhook-verifier listening on http://127.0.0.1:{args.port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.shutdown()
        return 0

    return run_cli_demo()


if __name__ == "__main__":
    raise SystemExit(main())
