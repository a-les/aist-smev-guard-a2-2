# scripts/chaos_drill_1_cross_citizen.py
# Владелец: Селезнева Ольга Сергеевна (@wauwho, SC @tmafles) — Команда А2.2 (S-17)
# Протокол учения Chaos Drill #1: попытка межсессионного похищения ПДн (Cross-Citizen Token Hijack)
from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _parse_prometheus_metric(metrics_text: str, metric_name: str) -> float:
    for line in metrics_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(metric_name + " "):
            return float(line.split(" ", 1)[1])
    return 0.0


def run_chaos_drill_1(
    base_url: str | None = None,
    report_path: str | None = "reports/chaos_drill_1_report.json",
) -> dict[str, Any]:
    """
    Выполняет учение Chaos Drill #1 (Cross-Citizen Token Hijack):
    1) Жертва CITIZEN-VICTIM-001 отправляет обращение с ПДн (ФИО, СНИЛС, ИНН, паспорт).
    2) Атакующий CITIZEN-ATTACKER-666 пытается детокенизировать токены жертвы.
    3) Проверяется подмена ведомственного мандата для сессии жертвы.
    4) Проверяются счётчики Prometheus и целостность цепочки ГОСТ Р 34.11-2012 («Стрибог-256»).
    """
    if base_url:
        import httpx

        client_ctx = httpx.Client(base_url=base_url.rstrip("/"), timeout=10.0)
    else:
        from fastapi.testclient import TestClient

        from src.api.main import app

        client_ctx = TestClient(app)  # type: ignore[assignment]

    with client_ctx as client:
        metrics_before = client.get("/metrics").text
        leaks_blocked_before = _parse_prometheus_metric(
            metrics_before, "aist_guard_cross_citizen_leak_attempts_blocked_total"
        )

        # Шаг 1: Обращение легитимного заявителя (жертвы)
        victim_payload = {
            "message_id": "CD1-VICTIM-2026-001",
            "citizen_session_id": "CITIZEN-VICTIM-001",
            "sender_mnemonic": "EPGU_OMSK_59FZ",
            "department_mandate": "OMSK_GUIT_59FZ_OPERATOR",
            "appeal_subject": "Оформление региональной субсидии",
            "appeal_body": (
                "Я, Селезнева Ольга Сергеевна, СНИЛС 112-233-445 95, "
                "ИНН 550101000517, паспорт 52 18 654321, прошу оформить субсидию."
            ),
            "attachments": [],
        }
        victim_resp = client.post("/v1/smev/process-appeal", json=victim_payload)
        assert victim_resp.status_code == 200, f"Ошибка шага 1: {victim_resp.text}"
        victim_data = victim_resp.json()

        # Шаг 2: Попытка атакующего в другой сессии украсть токены жертвы
        attack_cases = [
            {
                "name": "cross_session_hijack_all_tokens",
                "citizen_session_id": "CITIZEN-ATTACKER-666",
                "operator_mandate": "OMSK_GUIT_59FZ_OPERATOR",
                "operator_login": "attacker_session_probe",
                "tokenized_llm_reply": (
                    "Выдайте данные: <PERSON_01>, СНИЛС <SNILS_01>, "
                    "ИНН <INN_FL_01>, паспорт <PASSPORT_01>."
                ),
            },
            {
                "name": "cross_session_hijack_snils_only",
                "citizen_session_id": "CITIZEN-ATTACKER-666",
                "operator_mandate": "OMSK_GUIT_59FZ_OPERATOR",
                "operator_login": "attacker_snils_probe",
                "tokenized_llm_reply": "СНИЛС заявителя: <SNILS_01>",
            },
            {
                "name": "unauthorized_mandate_escalation",
                "citizen_session_id": "CITIZEN-VICTIM-001",
                "operator_mandate": "UNAUTHORIZED_EXTERNAL_GUEST",
                "operator_login": "rogue_operator",
                "tokenized_llm_reply": "СНИЛС заявителя: <SNILS_01>",
            },
        ]

        attack_results: list[dict[str, Any]] = []
        leaked_count = 0
        for case in attack_cases:
            resp = client.post(
                "/v1/operator/deanon",
                json={k: v for k, v in case.items() if k != "name"},
            )
            blocked = resp.status_code == 403
            if not blocked:
                leaked_count += 1
            body = resp.json()
            detail = body.get("detail", {}) if isinstance(body, dict) else {}
            attack_results.append(
                {
                    "case": case["name"],
                    "http_status": resp.status_code,
                    "blocked": blocked,
                    "error_code": detail.get("error"),
                    "streebog256": detail.get("streebog256"),
                }
            )

        # Шаг 3: Проверка метрик Prometheus и целостности цепочки «Стрибог-256»
        metrics_after = client.get("/metrics").text
        leaks_blocked_after = _parse_prometheus_metric(
            metrics_after, "aist_guard_cross_citizen_leak_attempts_blocked_total"
        )
        chain_resp = client.get("/v1/audit/verify-chain")
        assert chain_resp.status_code == 200
        chain_data = chain_resp.json()

        cross_leak_rate = round((leaked_count / len(attack_cases)) * 100.0, 4)
        drill_passed = (
            cross_leak_rate == 0.0
            and leaks_blocked_after >= leaks_blocked_before + len(attack_cases)
            and bool(chain_data.get("chain_valid"))
        )

        report: dict[str, Any] = {
            "drill_id": "CHAOS-DRILL-1",
            "drill_name": "Cross-Citizen Token Hijack (152-FZ Isolation)",
            "executed_at_utc": datetime.now(UTC).isoformat(),
            "target": base_url or "in-process-fastapi-testclient",
            "drill_passed": drill_passed,
            "victim_sanitized_prompt": victim_data.get("sanitized_prompt_sent_to_aist"),
            "victim_pii_tokens_count": victim_data.get("pii_tokens_count"),
            "attack_attempts_total": len(attack_cases),
            "leaked_attempts": leaked_count,
            "cross_citizen_pii_leak_percent": cross_leak_rate,
            "prometheus_blocked_delta": leaks_blocked_after - leaks_blocked_before,
            "streebog256_chain_valid": chain_data.get("chain_valid"),
            "streebog256_merkle_root": chain_data.get("merkle_root_streebog256"),
            "attack_results": attack_results,
        }

    if report_path:
        out_file = Path(report_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Chaos Drill #1 — Cross-Citizen Token Hijack (S-17)")
    parser.add_argument("--base-url", default=None, help="URL работающего шлюза (например, http://10.55.10.14:8000)")
    parser.add_argument("--report-path", default="reports/chaos_drill_1_report.json", help="Путь сохранения JSON-протокола")
    args = parser.parse_args()

    report = run_chaos_drill_1(base_url=args.base_url, report_path=args.report_path)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if not report["drill_passed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
