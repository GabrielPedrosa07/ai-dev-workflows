import unittest
from validator import validate_payload


class WebhookContractValidatorTest(unittest.TestCase):
    def test_valid_delivery_order_event_passes(self) -> None:
        payload = {
            "event_id": "evt_9001",
            "event_type": "ORDER_PLACED",
            "created_at": "2026-12-16T21:00:00Z",
            "order": {
                "id": "ord_12345",
                "currency": "BRL",
                "total_cents": 4590,
                "items": [{"sku": "COMBO-01", "qty": 1}],
            },
        }
        report = validate_payload(payload, "delivery_order_event")
        self.assertTrue(report.ok)
        self.assertEqual(report.errors, [])
        self.assertEqual(report.warnings, [])

    def test_boolean_and_string_type_mismatches_are_caught(self) -> None:
        payload = {
            "event_id": "evt_9002",
            "event_type": "ORDER_PLACED",
            "created_at": "2026-12-16T21:05:00Z",
            "order": {
                "id": "ord_12346",
                "currency": "EUR",
                "total_cents": True,
                "items": [],
            },
            "new_api_field": "v2",
        }
        report = validate_payload(payload, "delivery_order_event")
        self.assertFalse(report.ok)
        self.assertTrue(any("total_cents" in e for e in report.errors))
        self.assertTrue(any("Moeda nao suportada" in e for e in report.errors))
        self.assertTrue(any("new_api_field" in w for w in report.warnings))
        self.assertTrue(any("esta vazia" in w for w in report.warnings))

    def test_valid_marketplace_event_passes_and_rejects_negative_amount(self) -> None:
        valid = {
            "webhook_id": "wh_771",
            "shop_id": "shop_demo_01",
            "type": "ORDER_STATUS_CHANGE",
            "timestamp": 1765929600,
            "data": {
                "order_id": "mkt_9981",
                "status": "AWAITING_SHIPMENT",
                "total_amount": 129.90,
                "sku_list": [{"sku_id": "SKU-9", "quantity": 2}],
            },
        }
        self.assertTrue(validate_payload(valid, "marketplace_order_event").ok)

        invalid = {**valid, "data": {**valid["data"], "total_amount": -10}}
        report = validate_payload(invalid, "marketplace_order_event")
        self.assertFalse(report.ok)
        self.assertTrue(any("Valor negativo" in e for e in report.errors))


if __name__ == "__main__":
    unittest.main()
