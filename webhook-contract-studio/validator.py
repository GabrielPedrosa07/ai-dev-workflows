"""Validador educacional de contratos JSON para webhooks de pedidos/eventos.

Projeto de estudo pessoal focado em boas praticas de integracao de APIs
(padroes comuns em delivery e marketplaces como iFood e TikTok Shop):
validacao de schema aninhado, tipos estritos, checagem de moeda/valores
e deteccao de campos inesperados antes de gravar no banco.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class ValidationReport:
    contract: str
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


CONTRACTS: dict[str, dict[str, Any]] = {
    "delivery_order_event": {
        "required": {
            "event_id": str,
            "event_type": str,
            "created_at": str,
            "order": dict,
        },
        "nested": {
            "order": {
                "required": {
                    "id": str,
                    "currency": str,
                    "total_cents": int,
                    "items": list,
                },
                "allowed_currencies": {"BRL", "USD"},
            }
        },
    },
    "marketplace_order_event": {
        "required": {
            "webhook_id": str,
            "shop_id": str,
            "type": str,
            "timestamp": int,
            "data": dict,
        },
        "nested": {
            "data": {
                "required": {
                    "order_id": str,
                    "status": str,
                    "total_amount": (int, float),
                    "sku_list": list,
                },
            }
        },
    },
}


def _type_matches(value: Any, expected: Any) -> bool:
    if expected is int:
        return isinstance(value, int) and not isinstance(value, bool)
    if isinstance(expected, tuple) and int in expected:
        return isinstance(value, expected) and not isinstance(value, bool)
    return isinstance(value, expected)


def validate_payload(payload: dict[str, Any], contract_name: str) -> ValidationReport:
    if contract_name not in CONTRACTS:
        raise ValueError(f"Contrato desconhecido: {contract_name}")

    spec = CONTRACTS[contract_name]
    report = ValidationReport(contract=contract_name)

    if not isinstance(payload, dict):
        report.errors.append("Payload raiz precisa ser um objeto JSON.")
        return report

    required_root: dict[str, Any] = spec["required"]
    for key, expected_type in required_root.items():
        if key not in payload or payload[key] is None:
            report.errors.append(f"Campo obrigatorio ausente: '{key}'.")
        elif not _type_matches(payload[key], expected_type):
            report.errors.append(
                f"Tipo invalido em '{key}': esperado {expected_type}, recebido {type(payload[key]).__name__}."
            )

    extra_root = sorted(set(payload.keys()) - set(required_root.keys()))
    if extra_root:
        report.warnings.append(f"Campos extras na raiz (avaliar versionamento da API): {', '.join(extra_root)}.")

    for section_key, section_spec in spec.get("nested", {}).items():
        section = payload.get(section_key)
        if not isinstance(section, dict):
            continue

        for key, expected_type in section_spec["required"].items():
            full_key = f"{section_key}.{key}"
            if key not in section or section[key] is None:
                report.errors.append(f"Campo obrigatorio ausente: '{full_key}'.")
            elif not _type_matches(section[key], expected_type):
                report.errors.append(
                    f"Tipo invalido em '{full_key}': esperado {expected_type}, recebido {type(section[key]).__name__}."
                )

        if "allowed_currencies" in section_spec and isinstance(section.get("currency"), str):
            if section["currency"] not in section_spec["allowed_currencies"]:
                report.errors.append(f"Moeda nao suportada em '{section_key}.currency': {section['currency']}.")

        if "total_cents" in section and _type_matches(section["total_cents"], int) and section["total_cents"] < 0:
            report.errors.append(f"Valor negativo nao permitido em '{section_key}.total_cents'.")

        if "total_amount" in section and _type_matches(section["total_amount"], (int, float)) and section["total_amount"] < 0:
            report.errors.append(f"Valor negativo nao permitido em '{section_key}.total_amount'.")

        list_key = "items" if "items" in section else "sku_list" if "sku_list" in section else None
        if list_key and isinstance(section.get(list_key), list) and len(section[list_key]) == 0:
            report.warnings.append(f"Lista '{section_key}.{list_key}' esta vazia.")

    return report


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("Uso: python validator.py <contrato> <arquivo.json>")
        print(f"Contratos disponiveis: {', '.join(CONTRACTS.keys())}")
        return 2

    contract_name, file_path = argv[1], Path(argv[2])
    payload = json.loads(file_path.read_text(encoding="utf-8"))
    report = validate_payload(payload, contract_name)

    status = "VALIDO" if report.ok else "INVALIDO"
    print(f"[{status}] Contrato: {report.contract}")
    for err in report.errors:
        print(f"  ERRO: {err}")
    for warn in report.warnings:
        print(f"  AVISO: {warn}")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
