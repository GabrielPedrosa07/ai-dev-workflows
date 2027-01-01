"""Unit tests for HMAC-SHA256 webhook signature verification and replay protection."""

import json
import unittest

from verifier import (
    ReplayCache,
    build_signed_message,
    compute_hmac_hex,
    sign_webhook,
    verify_webhook_request,
)


class WebhookVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1_800_000_000
        self.secrets = {
            "active": "whsec_demo_active_2027",
            "previous": "whsec_demo_prev_2026",
        }
        self.payload = {
            "event_id": "evt_1001",
            "event_type": "order.confirmed",
            "occurred_at": "2027-01-01T19:30:00Z",
            "data": {"order_id": "ord_88421", "amount_cents": 14990},
        }
        self.raw_body = json.dumps(self.payload, separators=(",", ":")).encode("utf-8")

    def test_valid_timestamped_signature_passes(self) -> None:
        headers = sign_webhook(self.raw_body, self.secrets["active"], timestamp=self.now)
        headers["X-Delivery-Id"] = "deliv_valid_1"
        res = verify_webhook_request(
            self.raw_body,
            headers,
            self.secrets,
            now=self.now + 12,
            replay_cache=ReplayCache(),
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.code, "VERIFIED")
        self.assertEqual(res.matched_key_slot, "active")
        self.assertEqual(res.timestamp_delta_seconds, 12)

    def test_valid_v1_signature_suite_passes(self) -> None:
        headers = sign_webhook(
            self.raw_body,
            self.secrets["active"],
            timestamp=self.now,
            header_style="v1",
        )
        res = verify_webhook_request(self.raw_body, headers, self.secrets, now=self.now)
        self.assertTrue(res.ok)
        self.assertEqual(res.status_code, 200)

    def test_tampered_payload_is_rejected_with_401(self) -> None:
        headers = sign_webhook(self.raw_body, self.secrets["active"], timestamp=self.now)
        tampered = self.raw_body.replace(b"14990", b"100")
        res = verify_webhook_request(tampered, headers, self.secrets, now=self.now)
        self.assertFalse(res.ok)
        self.assertEqual(res.status_code, 401)
        self.assertEqual(res.code, "INVALID_SIGNATURE")

    def test_reserialized_json_whitespace_breaks_raw_bytes_hmac(self) -> None:
        headers = sign_webhook(self.raw_body, self.secrets["active"], timestamp=self.now)
        pretty_body = json.dumps(self.payload, indent=2).encode("utf-8")
        res = verify_webhook_request(pretty_body, headers, self.secrets, now=self.now)
        self.assertFalse(res.ok)
        self.assertEqual(res.code, "INVALID_SIGNATURE")

    def test_expired_timestamp_blocks_old_replay_attack(self) -> None:
        old_ts = self.now - 450
        headers = sign_webhook(self.raw_body, self.secrets["active"], timestamp=old_ts)
        res = verify_webhook_request(
            self.raw_body,
            headers,
            self.secrets,
            now=self.now,
            tolerance_seconds=300,
        )
        self.assertFalse(res.ok)
        self.assertEqual(res.status_code, 401)
        self.assertEqual(res.code, "TIMESTAMP_EXPIRED")
        self.assertEqual(res.timestamp_delta_seconds, 450)

    def test_duplicate_delivery_within_window_returns_409_replay(self) -> None:
        cache = ReplayCache(ttl_seconds=300)
        headers = sign_webhook(self.raw_body, self.secrets["active"], timestamp=self.now)
        headers["X-Delivery-Id"] = "deliv_dup_42"

        first = verify_webhook_request(
            self.raw_body, headers, self.secrets, now=self.now + 2, replay_cache=cache
        )
        second = verify_webhook_request(
            self.raw_body, headers, self.secrets, now=self.now + 15, replay_cache=cache
        )
        self.assertTrue(first.ok)
        self.assertFalse(second.ok)
        self.assertEqual(second.status_code, 409)
        self.assertEqual(second.code, "REPLAY_DETECTED")

    def test_key_rotation_accepts_previous_secret_slot(self) -> None:
        headers = sign_webhook(self.raw_body, self.secrets["previous"], timestamp=self.now)
        res = verify_webhook_request(self.raw_body, headers, self.secrets, now=self.now + 5)
        self.assertTrue(res.ok)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.matched_key_slot, "previous")

    def test_missing_required_schema_field_returns_422_after_valid_hmac(self) -> None:
        incomplete_body = json.dumps({"event_id": "evt_2", "data": {}}).encode("utf-8")
        headers = sign_webhook(incomplete_body, self.secrets["active"], timestamp=self.now)
        res = verify_webhook_request(incomplete_body, headers, self.secrets, now=self.now)
        self.assertFalse(res.ok)
        self.assertEqual(res.status_code, 422)
        self.assertEqual(res.code, "INVALID_EVENT_SCHEMA")

    def test_wrong_secret_never_matches(self) -> None:
        msg = build_signed_message(self.raw_body, self.now, include_timestamp=True)
        wrong_sig = compute_hmac_hex("whsec_attacker_key", msg)
        headers = {
            "X-Webhook-Timestamp": str(self.now),
            "X-Webhook-Signature": f"sha256={wrong_sig}",
        }
        res = verify_webhook_request(self.raw_body, headers, self.secrets, now=self.now)
        self.assertFalse(res.ok)
        self.assertEqual(res.status_code, 401)
        self.assertEqual(res.code, "INVALID_SIGNATURE")


if __name__ == "__main__":
    unittest.main()
