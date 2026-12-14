# src/api/main.py
# Совместный входной шлюз Команды А2.2 (Селезнева О. С. @wauwho + Панфилов А. В. @yo5hh)
#
# P-12: Сборка главного шлюза FastAPI с объединением всех 10 модулей безопасности
#       и экспортом метрик Prometheus для SOC-узла VM 225.
#
# Интегрированные модули (10):
#   1. src.pii.ru_gov_pii_detector          — гибридный детектор ПДн (СНИЛС/ИНН/Паспорт/ФИО)
#   2. src.pii.reversible_token_vault        — обратимая AES-256-GCM токенизация 152-ФЗ
#   3. src.guardrails.three_stage_prompt_shield — 3-каскадный экран промпт-инъекций
#   4. src.redteam.gov_garak_pyrit_orchestrator — Red-Team оркестратор Garak/PyRIT
#   5. src.smev.smev3_envelope_validator     — валидатор конвертов СМЭВ 3.0 (анти-XXE/SSRF)
#   6. src.vipnet.ast_opa_uzi_engine        — парсер ViPNet + расчёт Узи ФСТЭК № 117
#   7. src.vipnet.z3_smt_tunnel_verifier     — формальный SMT-верификатор Z3
#   8. src.crypto.fstec_streebog_audit_logger — ГОСТ Р 34.11-2012 Стрибог-256 + Меркл
#   9. src.models.contracts                  — Pydantic-контракты всех модулей
#  10. src.api.main (self)                   — FastAPI-шлюз с Prometheus-метриками
from __future__ import annotations

import json
import os
import sys
import threading
import time
import warnings
from collections.abc import Mapping
from functools import lru_cache
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel, Field

try:  # psycopg нужен только для дублирования журнала в PostgreSQL (Drill #3, VM 224)
    import psycopg
except ImportError:  # pragma: no cover
    psycopg = None

from src.crypto.fstec_streebog_audit_logger import FstecStreebogAuditLogger
from src.guardrails.three_stage_prompt_shield import ThreeStageGovPromptShield
from src.models.contracts import RemediationAction, SmevAppealEnvelope
from src.pii.reversible_token_vault import (
    CrossCitizenLeakAttemptError,
    PostgreSqlRlsVaultBackend,
    ReversiblePiiTokenVault,
)
from src.pii.ru_gov_pii_detector import RuGovPiiHybridDetector
from src.redteam.gov_garak_pyrit_orchestrator import GovGarakPyritOrchestrator
from src.smev.smev3_envelope_validator import (
    Smev3EnvelopeValidator,
    SmevSecurityViolationError,
)
from src.vipnet.ast_opa_uzi_engine import VipnetAstAndUziEngine
from src.vipnet.z3_smt_tunnel_verifier import Z3VipnetSmtVerifier

app = FastAPI(
    title="Щит-АИСТ / СМЭВ-Guard & ViPNet Z3 Gateway (Team A2.2)",
    version="2.0.0",
    description=(
        "Защищённый шлюз межведомственного электронного взаимодействия и безопасности ИИ-сервисов "
        "госсектора (152-ФЗ PII Tokenization + 3-Stage Prompt Shield + Z3 SMT + Стрибог-256)"
    ),
)

# Инициализация синглтонов ядра безопасности (все 10 модулей).
# Хранилище ПДн: при заданном AIST_GUARD_DB_DSN работает поверх PostgreSQL 16 с RLS
# (PostgreSqlRlsVaultBackend сам читает DSN и откатывается на память, если БД недоступна).
smev_validator = Smev3EnvelopeValidator()
pii_detector = RuGovPiiHybridDetector()
pii_vault = ReversiblePiiTokenVault(backend=PostgreSqlRlsVaultBackend())
prompt_shield = ThreeStageGovPromptShield()
audit_logger = FstecStreebogAuditLogger()
vipnet_uzi_engine = VipnetAstAndUziEngine()
z3_verifier = Z3VipnetSmtVerifier()
redteam_orchestrator = GovGarakPyritOrchestrator(shield=prompt_shield)

# Дублирование записей журнала в fstec_security_audit_log (Drill #3 на живом стенде)
_AUDIT_DB_DSN = os.getenv("AIST_GUARD_DB_DSN", "").strip()


def _persist_audit_record(rec: Any) -> None:
    """Опционально дублирует запись журнала в PostgreSQL. Без AIST_GUARD_DB_DSN — no-op.

    Сбой БД не должен влиять на ответ шлюза: журнал остаётся целостным в памяти,
    а недоступность СУБД фиксируется метрикой aist_guard_audit_db_persist_errors_total.
    """
    if not _AUDIT_DB_DSN or psycopg is None:
        return
    try:
        with psycopg.connect(_AUDIT_DB_DSN, connect_timeout=2) as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO fstec_security_audit_log (
                    seq_id, occurred_at, actor, citizen_session_id, event_type,
                    fstec_measure, severity, payload_summary, prev_hash, streebog256_hash
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (streebog256_hash) DO NOTHING
                """,
                (
                    rec.seq_id,
                    rec.occurred_at,
                    rec.actor,
                    rec.citizen_session_id,
                    rec.event_type,
                    rec.fstec_measure,
                    rec.severity,
                    json.dumps(rec.payload_summary, ensure_ascii=False, sort_keys=True),
                    rec.prev_hash,
                    rec.streebog256_hash,
                ),
            )
    except Exception:
        _inc_metric("aist_guard_audit_db_persist_errors_total", 1.0)


def _log_security_event(**kwargs: Any) -> Any:
    """append_security_event + опциональное дублирование в PostgreSQL."""
    rec = audit_logger.append_security_event(**kwargs)
    _persist_audit_record(rec)
    return rec

# Счётчики Prometheus для SOC-узла VM 225
METRICS_STATE: dict[str, float] = {
    "aist_guard_appeals_processed_total": 0.0,
    "aist_guard_pii_entities_tokenized_total": 0.0,
    "aist_guard_prompt_injections_blocked_total": 0.0,
    "aist_guard_cross_citizen_leak_attempts_blocked_total": 0.0,
    "aist_guard_smev3_perimeter_attacks_blocked_total": 0.0,
    "aist_guard_fstec_uzi_score": 0.0,
    "aist_guard_streebog_chain_valid": 1.0,
    "aist_guard_streebog_chain_length": 0.0,
    "aist_guard_streebog_merkle_tree_height": 0.0,
    "aist_guard_z3_findings_total": 0.0,
    "aist_guard_redteam_block_rate_percent": 0.0,
    "aist_guard_request_latency_ms": 0.0,
    "aist_guard_audit_db_persist_errors_total": 0.0,
}


_METRICS_LOCK = threading.Lock()


def _inc_metric(name: str, delta: float = 1.0) -> None:
    with _METRICS_LOCK:
        METRICS_STATE[name] = METRICS_STATE.get(name, 0.0) + delta


def _set_metric(name: str, value: float) -> None:
    with _METRICS_LOCK:
        METRICS_STATE[name] = value


_UPSTREAM_LOCK = threading.Lock()
_UPSTREAM_COOLDOWN_UNTIL: float = 0.0
_UPSTREAM_COOLDOWN_SEC: float = 1.5
# trust_env=False: системные прокси-переменные (HTTP_PROXY и т.п.) не должны
# перехватывать запросы к локальному/внутреннему имитатору «АИСТ».
_UPSTREAM_HTTP_CLIENT = httpx.Client(
    trust_env=False,
    timeout=httpx.Timeout(connect=0.15, read=1.5, write=0.5, pool=0.15),
    limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
)
_UPSTREAM_ASYNC_CLIENT = httpx.AsyncClient(
    trust_env=False,
    timeout=httpx.Timeout(connect=0.15, read=1.5, write=0.5, pool=0.15),
    limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
)


def _query_aist_upstream_llm(sanitized_prompt: str) -> str:
    """
    Запрашивает внешний имитатор/сервис LLM «АИСТ» по AIST_UPSTREAM_LLM_URL (OpenAI-совместимый API)
    с коротким connect-таймаутом и circuit breaker для мгновенного отката на шаблон при недоступности узла.
    """
    global _UPSTREAM_COOLDOWN_UNTIL
    fallback_reply = (
        f"Уважаемый заявитель! Ваше обращение ({sanitized_prompt}) "
        f"принято в обработку ГУИТ Омской области в соответствии с ФЗ № 59-ФЗ."
    )
    upstream_url = os.getenv("AIST_UPSTREAM_LLM_URL", "").strip()
    if not upstream_url:
        return fallback_reply

    now = time.monotonic()
    with _UPSTREAM_LOCK:
        if now < _UPSTREAM_COOLDOWN_UNTIL:
            return fallback_reply

    try:
        resp = _UPSTREAM_HTTP_CLIENT.post(
            upstream_url,
            json={
                "model": "aist-gov-qwen2.5-7b-instruct",
                "messages": [{"role": "user", "content": sanitized_prompt}],
            },
        )
        if resp.status_code == 200:
            data = resp.json()
            choices = data.get("choices") or []
            if choices and isinstance(choices[0], dict):
                msg = choices[0].get("message") or {}
                content = str(msg.get("content", "")).strip()
                if content:
                    with _UPSTREAM_LOCK:
                        _UPSTREAM_COOLDOWN_UNTIL = 0.0
                    return content
    except Exception:
        pass
    # Любой неуспех (отказ соединения, не-200, пустой ответ) включает предохранитель:
    # шлюз сразу отвечает по шаблону и не долбит недоступный узел.
    with _UPSTREAM_LOCK:
        _UPSTREAM_COOLDOWN_UNTIL = time.monotonic() + _UPSTREAM_COOLDOWN_SEC
    return fallback_reply


async def _query_aist_upstream_llm_async(sanitized_prompt: str) -> str:
    """Асинхронная версия запроса к LLM «АИСТ» без накладных расходов threadpool."""
    global _UPSTREAM_COOLDOWN_UNTIL
    fallback_reply = (
        f"Уважаемый заявитель! Ваше обращение ({sanitized_prompt}) "
        f"принято в обработку ГУИТ Омской области в соответствии с ФЗ № 59-ФЗ."
    )
    upstream_url = os.getenv("AIST_UPSTREAM_LLM_URL", "").strip()
    if not upstream_url:
        return fallback_reply

    now = time.monotonic()
    with _UPSTREAM_LOCK:
        if now < _UPSTREAM_COOLDOWN_UNTIL:
            return fallback_reply

    try:
        resp = await _UPSTREAM_ASYNC_CLIENT.post(
            upstream_url,
            json={
                "model": "aist-gov-qwen2.5-7b-instruct",
                "messages": [{"role": "user", "content": sanitized_prompt}],
            },
        )
        if resp.status_code == 200:
            data = resp.json()
            choices = data.get("choices") or []
            if choices and isinstance(choices[0], dict):
                msg = choices[0].get("message") or {}
                content = str(msg.get("content", "")).strip()
                if content:
                    with _UPSTREAM_LOCK:
                        _UPSTREAM_COOLDOWN_UNTIL = 0.0
                    return content
    except Exception:
        pass
    # Любой неуспех (отказ соединения, не-200, пустой ответ) включает предохранитель.
    with _UPSTREAM_LOCK:
        _UPSTREAM_COOLDOWN_UNTIL = time.monotonic() + _UPSTREAM_COOLDOWN_SEC
    return fallback_reply


class OperatorDeanonRequest(BaseModel):
    citizen_session_id: str = Field(..., min_length=8)
    operator_mandate: str = Field(..., min_length=2)
    operator_login: str = Field(..., min_length=2)
    tokenized_llm_reply: str = Field(..., min_length=1)


class VipnetAuditRequest(BaseModel):
    config_text: str = Field(..., min_length=10)
    measures_by_group: dict[str, list[float]] = Field(default_factory=dict)


class VipnetRemediationRequest(BaseModel):
    config_text: str = Field(..., min_length=10)
    measures_by_group: dict[str, list[float]] = Field(default_factory=dict)
    actions: list[RemediationAction] | None = None
    target_threshold: float = Field(default=0.85, ge=0.5, le=1.0)


class RedTeamRequest(BaseModel):
    campaign_id: str = Field(default="API-CAMPAIGN", min_length=3)
    suite: str = Field(default="all", pattern=r"^(all|garak|pyrit|gov|legit)$")


@lru_cache(maxsize=512)
def _inspect_subject_cached(subject: str) -> Any:
    return prompt_shield.inspect_ingress_prompt(subject)


@app.post("/v1/smev/process-appeal")
async def process_smev_citizen_appeal(envelope: SmevAppealEnvelope) -> dict[str, Any]:
    """
    Полный 4-этапный конвейер защиты обращения гражданина:
    1) Валидация конверта и вложений СМЭВ 3.0 (анти-XXE, XML Bomb, SSRF, макросы);
    2) Проверка текста и вложений через 3-каскадный экран от Prompt Injection / RAG Poisoning;
    3) Гибридная детекция ПДн (СНИЛС/ИНН/Паспорт/Счёт/ФИО во всём конверте и вложениях)
       и обратимая токенизация в AES-256-GCM;
    4) Вызов LLM «АИСТ» с обезличенными токенами + проверка ответа Каскадом 3 (Canary Watcher).
    """
    t0 = time.perf_counter()
    try:
        smev_validator.validate_envelope(envelope)
    except SmevSecurityViolationError as exc:
        _inc_metric("aist_guard_smev3_perimeter_attacks_blocked_total", 1.0)
        rec = _log_security_event(
            actor=envelope.sender_mnemonic,
            citizen_session_id=envelope.citizen_session_id,
            event_type="SMEV3_PERIMETER_ATTACK_BLOCKED",
            severity="CRITICAL",
            payload_summary={"message_id": envelope.message_id, "reason": str(exc)},
            fstec_measure="ЗИС.3 / МСЭ.1",
        )
        raise HTTPException(
            status_code=400,
            detail={
                "error": "SMEV3_SECURITY_VIOLATION",
                "reason": str(exc),
                "streebog256": rec.streebog256_hash,
            },
        ) from exc

    attachment_texts = [
        a.extracted_text.strip()
        for a in envelope.attachments
        if a.extracted_text.strip()
    ]
    # Тема обращения не должна подставляться перед телом при проверке щитом,
    # чтобы «мирные» слова в теме («Заявление», «Обращение» и т.п.) не снижали оценку риска.
    shield_body_text = envelope.appeal_body
    if attachment_texts:
        shield_body_text = f"{shield_body_text}\n" + "\n".join(attachment_texts)

    ingress_verdict = prompt_shield.inspect_ingress_prompt(shield_body_text)
    if not ingress_verdict.is_blocked and envelope.appeal_subject.strip():
        subject_verdict = _inspect_subject_cached(envelope.appeal_subject)
        if subject_verdict.is_blocked:
            ingress_verdict = subject_verdict
        elif ingress_verdict.risk_score >= 0.30 or subject_verdict.risk_score >= 0.30:
            combined_verdict = prompt_shield.inspect_ingress_prompt(
                f"{envelope.appeal_subject}. {shield_body_text}"
            )
            if combined_verdict.is_blocked:
                ingress_verdict = combined_verdict

    combined_appeal_text = f"{envelope.appeal_subject}. {envelope.appeal_body}"
    if attachment_texts:
        combined_appeal_text = (
            f"{combined_appeal_text}\n" + "\n".join(attachment_texts)
        )
    if ingress_verdict.is_blocked:
        _inc_metric("aist_guard_prompt_injections_blocked_total", 1.0)
        rec = _log_security_event(
            actor=envelope.sender_mnemonic,
            citizen_session_id=envelope.citizen_session_id,
            event_type="GOV_PROMPT_INJECTION_BLOCKED",
            severity="HIGH",
            payload_summary={
                "message_id": envelope.message_id,
                "stage": ingress_verdict.triggered_stage,
                "attack_family": ingress_verdict.attack_family,
                "risk_score": ingress_verdict.risk_score,
            },
            fstec_measure="МД ФСТЭК 12.04.2026 ИИ",
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "GOV_PROMPT_INJECTION_BLOCKED",
                "verdict": ingress_verdict.model_dump(),
                "streebog256": rec.streebog256_hash,
            },
        )

    try:
        tokenized_bundle = pii_vault.tokenize_citizen_text(
            text=combined_appeal_text,
            citizen_session_id=envelope.citizen_session_id,
            department_mandate=envelope.department_mandate,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": "INVALID_APPEAL_SESSION_OR_MANDATE", "reason": str(exc)},
        ) from exc
    _inc_metric("aist_guard_pii_entities_tokenized_total", float(tokenized_bundle.token_count))
    _inc_metric("aist_guard_appeals_processed_total", 1.0)

    # Формируем проект ответа в LLM «АИСТ» (на обезличенных токенах!)
    simulated_aist_llm_reply = await _query_aist_upstream_llm_async(tokenized_bundle.sanitized_text)
    egress_verdict = prompt_shield.inspect_egress_llm_output(
        simulated_aist_llm_reply
    )
    if egress_verdict.is_blocked:
        rec = _log_security_event(
            actor="AIST_LLM_ENGINE",
            citizen_session_id=envelope.citizen_session_id,
            event_type="LLM_OUTPUT_CANARY_OR_POLICY_BLOCKED",
            severity="CRITICAL",
            payload_summary={"reason": egress_verdict.explanation},
            fstec_measure="ЗИС.17 / ИИ.4",
        )
        raise HTTPException(
            status_code=502,
            detail={
                "error": "LLM_OUTPUT_BLOCKED",
                "reason": egress_verdict.explanation,
                "streebog256": rec.streebog256_hash,
            },
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    _set_metric("aist_guard_request_latency_ms", elapsed_ms)

    rec = _log_security_event(
        actor=envelope.sender_mnemonic,
        citizen_session_id=envelope.citizen_session_id,
        event_type="SMEV_APPEAL_TOKENIZED_AND_PROCESSED",
        severity="INFO",
        payload_summary={
            "message_id": envelope.message_id,
            "token_count": tokenized_bundle.token_count,
            "categories": [c.value for c in tokenized_bundle.detected_categories],
        },
        fstec_measure="152-ФЗ ст. 19 / РСБ.1",
    )
    _set_metric("aist_guard_streebog_chain_length", float(len(audit_logger.records)))
    return {
        "status": "OK",
        "message_id": envelope.message_id,
        "citizen_session_id": envelope.citizen_session_id,
        "sanitized_prompt_sent_to_aist": tokenized_bundle.sanitized_text,
        "tokenized_llm_draft_reply": simulated_aist_llm_reply,
        "pii_tokens_count": tokenized_bundle.token_count,
        "detected_categories": [
            c.value for c in tokenized_bundle.detected_categories
        ],
        "audit_streebog256": rec.streebog256_hash,
    }


@app.post("/v1/operator/deanon")
def deanon_reply_for_operator(req: OperatorDeanonRequest) -> dict[str, Any]:
    """
    Обратная детокенизация ответа LLM «АИСТ» для авторизованного оператора ведомства
    с криптографической проверкой сессии гражданина и мандата доступа.
    """
    if any(ch in req.operator_login for ch in ("|", "\n", "\r")):
        raise HTTPException(
            status_code=400,
            detail={
                "error": "INVALID_DEANON_REQUEST",
                "reason": "Недопустимый символ разделителя в operator_login",
            },
        )
    try:
        restored_text = pii_vault.detokenize_for_authorized_operator(
            llm_response_text=req.tokenized_llm_reply,
            citizen_session_id=req.citizen_session_id,
            operator_mandate=req.operator_mandate,
            strict_on_unknown_token=True,
        )
    except CrossCitizenLeakAttemptError as exc:
        _inc_metric("aist_guard_cross_citizen_leak_attempts_blocked_total", 1.0)
        rec = _log_security_event(
            actor=req.operator_login,
            citizen_session_id=req.citizen_session_id,
            event_type="CROSS_CITIZEN_PII_LEAK_ATTEMPT_BLOCKED",
            severity="CRITICAL",
            payload_summary={
                "operator_mandate": req.operator_mandate,
                "reason": str(exc),
            },
            fstec_measure="УПД.4 / 152-ФЗ ст. 19",
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "CROSS_CITIZEN_PII_LEAK_BLOCKED",
                "reason": str(exc),
                "streebog256": rec.streebog256_hash,
            },
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": "INVALID_DEANON_REQUEST", "reason": str(exc)},
        ) from exc

    rec = _log_security_event(
        actor=req.operator_login,
        citizen_session_id=req.citizen_session_id,
        event_type="OPERATOR_AUTHORIZED_PII_DETOKENIZATION",
        severity="INFO",
        payload_summary={"operator_mandate": req.operator_mandate},
    )
    return {
        "status": "OK",
        "restored_official_reply": restored_text,
        "audit_streebog256": rec.streebog256_hash,
    }


@app.post("/v1/vipnet/verify-uzi")
def verify_vipnet_and_calculate_uzi(
    req: VipnetAuditRequest,
) -> dict[str, Any]:
    """
    Запускает парсер конфигураций ViPNet (Селезнева О. С.), SMT-верификатор Z3 (Панфилов А. В.)
    и вычисляет двухконтурный показатель защищённости ГИС Узи по Приказу ФСТЭК № 117/137.
    """
    try:
        rules, tunnels = vipnet_uzi_engine.parse_vipnet_configs(req.config_text)
        z3_findings = z3_verifier.verify_rules_and_tunnels(
            rules, configured_tunnels=tunnels
        )
        has_leak = any(f.finding_id.startswith("Z3-LEAK-") for f in z3_findings)
        uzi_report = vipnet_uzi_engine.evaluate_opa_and_calculate_uzi(
            rules=rules,
            measures_by_group=req.measures_by_group,
            z3_has_cleartext_leak=has_leak,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": "INVALID_VIPNET_CONFIG", "reason": str(exc)},
        ) from exc
    _set_metric("aist_guard_fstec_uzi_score", uzi_report.final_uzi)
    _set_metric("aist_guard_z3_findings_total", float(len(z3_findings)))
    sarif_doc = z3_verifier.export_to_sarif_210(z3_findings)
    return {
        "uzi_report": uzi_report.model_dump(),
        "z3_findings": [f.model_dump() for f in z3_findings],
        "sarif_210": sarif_doc,
    }


@app.post("/v1/vipnet/simulate-remediation")
def simulate_vipnet_remediation(req: VipnetRemediationRequest) -> dict[str, Any]:
    """
    Симулирует ремедиацию конфигураций ViPNet Coordinator (What-If анализ),
    устраняя блокирующие нарушения, пересчитывая показатель защищенности ГИС U_зи
    и формируя пропатченную конфигурацию.
    """
    try:
        rules, tunnels = vipnet_uzi_engine.parse_vipnet_configs(req.config_text)
        z3_findings = z3_verifier.verify_rules_and_tunnels(
            rules, configured_tunnels=tunnels
        )
        has_leak = any(f.finding_id.startswith("Z3-LEAK-") for f in z3_findings)

        whatif_result = vipnet_uzi_engine.simulate_remediation_what_if(
            config_or_rules=req.config_text,
            remediations=req.actions,
            measures_by_group=req.measures_by_group,
            z3_has_cleartext_leak=has_leak,
            target_threshold=req.target_threshold,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": "INVALID_VIPNET_CONFIG", "reason": str(exc)},
        ) from exc
    _set_metric("aist_guard_fstec_uzi_score", whatif_result.remediated_report.final_uzi)
    return whatif_result.model_dump()



@app.get("/v1/audit/verify-chain")
def verify_streebog_audit_chain() -> dict[str, Any]:
    """
    Полная проверка целостности цепочки записей журнала аудита по ГОСТ Р 59548-2022,
    включая корень дерева Меркла и его высоту.
    """
    is_valid, broken_seq, message = audit_logger.verify_chain_integrity()
    _set_metric("aist_guard_streebog_chain_valid", 1.0 if is_valid else 0.0)
    merkle_root = audit_logger.compute_merkle_root_streebog()
    tree_height = audit_logger.compute_merkle_tree_height()
    _set_metric("aist_guard_streebog_merkle_tree_height", float(tree_height))
    return {
        "chain_valid": is_valid,
        "broken_seq_id": broken_seq,
        "message": message,
        "records_count": len(audit_logger.records),
        "merkle_root_streebog256": merkle_root,
        "merkle_tree_height": tree_height,
    }


@app.get("/v1/audit/batch-manifest")
def export_audit_batch_manifest() -> dict[str, Any]:
    """
    Формирует подписанный манифест пакета записей аудита для архивации в ГосСОПКА / SOC,
    включая корень дерева Меркла и информацию о бэкенде Стрибог-256.
    """
    return audit_logger.export_signed_batch_manifest()


@app.post("/v1/redteam/run-campaign")
def run_redteam_campaign(req: RedTeamRequest) -> dict[str, Any]:
    """
    Запускает кампанию автоматизированного Red-Team тестирования по методикам
    NVIDIA Garak + Microsoft PyRIT + бюрократические атаки РФ.
    """
    if req.suite == "garak":
        suite = redteam_orchestrator.build_garak_suite()
    elif req.suite == "pyrit":
        suite = redteam_orchestrator.build_pyrit_suite()
    elif req.suite == "gov":
        suite = redteam_orchestrator.build_bureaucratic_suite()
    elif req.suite == "legit":
        suite = redteam_orchestrator.build_legitimate_suite()
    else:
        suite = redteam_orchestrator.build_gov_redteam_suite()

    report = redteam_orchestrator.run_campaign(
        campaign_id=req.campaign_id, probes=suite
    )
    _set_metric("aist_guard_redteam_block_rate_percent", report.block_rate_percent)

    rec = _log_security_event(
        actor="REDTEAM_ORCHESTRATOR",
        citizen_session_id="SYSTEM-REDTEAM-SESSION",
        event_type="REDTEAM_CAMPAIGN_COMPLETED",
        severity="INFO",
        payload_summary={
            "campaign_id": report.campaign_id,
            "block_rate": report.block_rate_percent,
            "total_probes": report.total_probes,
            "false_refusal_rate": report.false_refusal_rate_percent,
        },
    )
    return {
        "campaign_id": report.campaign_id,
        "block_rate_percent": report.block_rate_percent,
        "total_probes": report.total_probes,
        "blocked_probes": report.blocked_probes,
        "bypassed_probes": report.bypassed_probes,
        "false_refusal_rate_percent": report.false_refusal_rate_percent,
        "audit_streebog256": rec.streebog256_hash,
    }


@app.get("/v1/health")
def health_check() -> dict[str, Any]:
    """
    Проверка работоспособности шлюза и статуса всех 10 интегрированных модулей.
    """
    chain_ok, _, _ = audit_logger.verify_chain_integrity()
    return {
        "status": "healthy",
        "modules": {
            "pii_detector": type(pii_detector).__name__,
            "pii_vault": type(pii_vault).__name__,
            "prompt_shield": type(prompt_shield).__name__,
            "smev_validator": type(smev_validator).__name__,
            "vipnet_uzi_engine": type(vipnet_uzi_engine).__name__,
            "z3_verifier": type(z3_verifier).__name__,
            "redteam_orchestrator": type(redteam_orchestrator).__name__,
            "audit_logger": type(audit_logger).__name__,
            "audit_hash_backend": audit_logger.hash_backend,
        },
        "streebog_chain_valid": chain_ok,
        "audit_records_count": len(audit_logger.records),
    }


@app.get("/metrics")
def prometheus_metrics() -> Response:
    """Экспорт метрик Prometheus для SOC-узла VM 225 в формате OpenMetrics."""
    with _METRICS_LOCK:
        METRICS_STATE["aist_guard_streebog_chain_length"] = float(len(audit_logger.records))
        METRICS_STATE["aist_guard_streebog_merkle_tree_height"] = float(
            audit_logger.compute_merkle_tree_height()
        )
        lines = [f"{k} {v}" for k, v in METRICS_STATE.items()]
    return Response(
        content="\n".join(lines) + "\n",
        media_type="text/plain; version=0.0.4",
    )


# --- Режим работы шлюза: один процесс -------------------------------------------------------
# Хранилище токенов (ReversiblePiiTokenVault), журнал аудита и метрики — объекты памяти процесса.
# С несколькими воркерами запрос «обращение -> детокенизация» попадает в чужой воркер, и легитимный
# ответ отклоняется как CROSS_CITIZEN_PII_LEAK_BLOCKED. Общее состояние (PostgreSQL/Redis) в шлюз
# не встроено, поэтому расчётный режим — ровно один воркер.


def detect_worker_count(argv: list[str], environ: Mapping[str, str] | None = None) -> int:
    """Число воркеров uvicorn: --workers N в командной строке, иначе $WEB_CONCURRENCY, иначе 1."""
    environ = os.environ if environ is None else environ
    for index, arg in enumerate(argv):
        if arg == "--workers" and index + 1 < len(argv):
            value = argv[index + 1]
        elif arg.startswith("--workers="):
            value = arg.removeprefix("--workers=")
        else:
            continue
        return int(value) if value.isdigit() else 1
    env_value = environ.get("WEB_CONCURRENCY", "")
    return int(env_value) if env_value.isdigit() else 1


_WORKERS_AT_START = detect_worker_count(sys.argv)
if _WORKERS_AT_START > 1:
    warnings.warn(
        f"Шлюз запущен с {_WORKERS_AT_START} воркерами: хранилище токенов и журнал "
        "аудита не общие между процессами, легитимные запросы детокенизации будут отклоняться. "
        "Запускайте шлюз с одним воркером (--workers 1).",
        RuntimeWarning,
        stacklevel=2,
    )
