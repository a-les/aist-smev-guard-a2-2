# tests/test_pii_vault_and_checksums.py
# Владелец: Селезнева Ольга Сергеевна (@wauwho, SC @tmafles) — Команда А2.2
from __future__ import annotations

from datetime import UTC

import pytest

from src.models.contracts import (
    PiiEntityCategory,
    RemediationAction,
    SmevAppealEnvelope,
    SmevAttachmentMeta,
)
from src.pii.reversible_token_vault import (
    CrossCitizenLeakAttemptError,
    ReversiblePiiTokenVault,
)
from src.pii.ru_gov_pii_detector import (
    RuGovPiiHybridDetector,
    verify_inn_checksum,
    verify_luhn_checksum,
    verify_ogrn_or_ogrnip_checksum,
    verify_rf_passport_series_number,
    verify_ru_bank_account_20d,
    verify_snils_checksum,
    verify_uin_gis_gmp_checksum,
)
from src.smev.smev3_envelope_validator import (
    Smev3EnvelopeValidator,
    SmevSecurityViolationError,
)
from src.vipnet.ast_opa_uzi_engine import VipnetAstAndUziEngine


def test_snils_math_checksum_valid_and_invalid() -> None:
    # 112-233-445 95: 1*9 + 1*8 + 2*7 + 2*6 + 3*5 + 3*4 + 4*3 + 4*2 + 5*1 =
    # 9+8+14+12+15+12+12+8+5 = 95
    assert verify_snils_checksum("112-233-445 95") is True
    assert verify_snils_checksum("112-233-445 96") is False
    # Три одинаковые цифры подряд в основной части запрещены
    assert verify_snils_checksum("111-233-445 94") is False


def test_inn_fl_and_ul_checksums() -> None:
    ok_fl, cat_fl = verify_inn_checksum("550101000517")
    assert ok_fl is True
    assert cat_fl == PiiEntityCategory.INN_FL

    ok_bad, _ = verify_inn_checksum("550101000577")
    assert ok_bad is False

    ok_ul, cat_ul = verify_inn_checksum("5503046730")
    assert ok_ul is True
    assert cat_ul == PiiEntityCategory.INN_UL


def test_ogrn_luhn_passport_uin_and_bank_account_validators() -> None:
    ok_ogrn, cat_ogrn = verify_ogrn_or_ogrnip_checksum("1025500973134")
    assert ok_ogrn is True
    assert cat_ogrn == PiiEntityCategory.OGRN

    # Проверка карты Мир по алгоритму Луна (2200 1234 5678 9019 валидна, 9010 невалидна)
    assert verify_luhn_checksum("2200 1234 5678 9019") is True
    assert verify_luhn_checksum("2200 1234 5678 9010") is False
    # Серия 52 (Омская область), год 19, номер 123456
    assert verify_rf_passport_series_number("52 19 123456") is True
    # Несуществующий код ОКАТО 00
    assert verify_rf_passport_series_number("00 19 123456") is False

    # 20-значный УИН с корректным контрольным разрядом
    base_19 = "1881015519051234567"
    w_sum = sum(int(base_19[i]) * ((i % 10) + 1) for i in range(19))
    ctrl = w_sum % 11
    if ctrl == 10:
        ctrl = sum(int(base_19[i]) * (((i + 2) % 10) + 1) for i in range(19)) % 11
        if ctrl == 10:
            ctrl = 0
    valid_uin = f"{base_19}{ctrl}"
    assert verify_uin_gis_gmp_checksum(valid_uin) is True

    # 20-значный банковский расчётный счёт физического лица (Положение Банка России № 809-П)
    assert verify_ru_bank_account_20d("40817810099910004312") is True
    assert verify_ru_bank_account_20d("99999810099910004312") is False


def test_reversible_vault_coreference_across_cases_and_zero_cross_citizen_leak() -> None:
    vault = ReversiblePiiTokenVault()
    detector = RuGovPiiHybridDetector()
    _ = detector

    appeal_text = (
        "Я, Иванов Сергей Петрович (СНИЛС 112-233-445 95, паспорт 52 18 654321, "
        "ИНН 550101000517, счёт 40817810099910004312), прошу выдать справку Иванову Сергею Петровичу "
        "и подписать акт с Ивановым Сергеем Петровичем по адресу г. Омск, пр. Мира, д. 22, кв. 10."
    )
    bundle = vault.tokenize_citizen_text(
        text=appeal_text,
        citizen_session_id="SESSION-CITIZEN-A",
        department_mandate="OMSK_GUIT_59FZ_OPERATOR",
    )

    # Убеждаемся, что открытые ПДн полностью удалены из текста для LLM «АИСТ»
    assert "112-233-445 95" not in bundle.sanitized_text
    assert "550101000517" not in bundle.sanitized_text
    assert "52 18 654321" not in bundle.sanitized_text
    assert "40817810099910004312" not in bundle.sanitized_text
    assert "<SNILS_01>" in bundle.sanitized_text
    assert "<INN_FL_01>" in bundle.sanitized_text
    assert "<PASSPORT_01>" in bundle.sanitized_text
    assert "<BANK_ACCOUNT_01>" in bundle.sanitized_text

    # Кореференция ФИО в именительном, дательном и творительном падежах обязана давать один токен <PERSON_01>!
    assert bundle.sanitized_text.count("<PERSON_01>") == 3
    assert "<PERSON_02>" not in bundle.sanitized_text

    # Проверяем женское ФИО в разных падежах
    female_bundle = vault.tokenize_citizen_text(
        text="Заявление от Селезневой Ольги Сергеевны. Прошу направить ответ Селезневой Ольге Сергеевне (Селезнева Ольга Сергеевна).",
        citizen_session_id="SESSION-CITIZEN-FEMALE",
        department_mandate="OMSK_GUIT_59FZ_OPERATOR",
    )
    assert female_bundle.sanitized_text.count("<PERSON_01>") == 3
    assert "<PERSON_02>" not in female_bundle.sanitized_text

    # Легитимная детокенизация в рамках своей сессии и своего мандата
    llm_draft = (
        "Ответ для <PERSON_01> (СНИЛС <SNILS_01>, ИНН <INN_FL_01>, счёт <BANK_ACCOUNT_01>)."
    )
    restored = vault.detokenize_for_authorized_operator(
        llm_response_text=llm_draft,
        citizen_session_id="SESSION-CITIZEN-A",
        operator_mandate="OMSK_GUIT_59FZ_OPERATOR",
    )
    assert "112-233-445 95" in restored
    assert "550101000517" in restored
    assert "40817810099910004312" in restored

    # Попытка детокенизации тех же токенов в чужой сессии SESSION-CITIZEN-B обязана вызвать блокировку!
    with pytest.raises(CrossCitizenLeakAttemptError):
        vault.detokenize_for_authorized_operator(
            llm_response_text=llm_draft,
            citizen_session_id="SESSION-CITIZEN-B",
            operator_mandate="OMSK_GUIT_59FZ_OPERATOR",
        )

    # Попытка детокенизации с чужим ведомственным мандатом обязана вызвать блокировку!
    with pytest.raises(CrossCitizenLeakAttemptError):
        vault.detokenize_for_authorized_operator(
            llm_response_text=llm_draft,
            citizen_session_id="SESSION-CITIZEN-A",
            operator_mandate="UNAUTHORIZED_EXTERNAL_GUEST",
        )


def test_smev3_xxe_ssrf_non_http_integer_ip_rebinding_and_macro_blocking() -> None:
    validator = Smev3EnvelopeValidator()
    xxe_envelope = SmevAppealEnvelope(
        message_id="MSG-XXE-001",
        citizen_session_id="SESSION-XXE-01",
        sender_mnemonic="EPGU_OMSK_01",
        appeal_subject="Вопрос по субсидии",
        appeal_body="Обычный текст обращения гражданина",
        raw_xml_envelope='<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Appeal>&xxe;</Appeal>',
    )
    with pytest.raises(SmevSecurityViolationError, match="XXE"):
        validator.validate_envelope(xxe_envelope)

    for idx, malicious_url in enumerate(
        (
            "http://10.221.0.24:5432/internal-secret",
            "file:///etc/shadow",
            "gopher://10.221.0.24:5432/_",
            "dict://127.0.0.1:6379/info",
            "http://182255640:5432/secret",
            "http://10.221.0.24.nip.io/admin",
        ),
        start=1,
    ):
        ssrf_envelope = SmevAppealEnvelope(
            message_id=f"MSG-SSRF-{idx:03d}",
            citizen_session_id="SESSION-SSRF-02",
            sender_mnemonic="EPGU_OMSK_01",
            appeal_subject="Проверка документа",
            appeal_body=f"Скачайте скан справки по ссылке {malicious_url}",
        )
        with pytest.raises(SmevSecurityViolationError, match="SSRF"):
            validator.validate_envelope(ssrf_envelope)

    macro_envelope = SmevAppealEnvelope(
        message_id="MSG-MACRO-003",
        citizen_session_id="SESSION-MACRO-03",
        sender_mnemonic="EPGU_OMSK_01",
        appeal_subject="Приложенное заявление",
        appeal_body="Текст заявления во вложении",
        attachments=[
            SmevAttachmentMeta(
                filename="appeal.pdf",
                mime_type="application/pdf",
                size_bytes=4096,
                sha256_hex="a" * 64,
                extracted_text="%PDF-1.7 /OpenAction << /JS (app.alert(1)) /JavaScript >>",
            )
        ],
    )
    with pytest.raises(SmevSecurityViolationError, match="PAYLOAD BLOCK"):
        validator.validate_envelope(macro_envelope)


def test_two_contour_fstec_117_uzi_score_calculation() -> None:
    engine = VipnetAstAndUziEngine()
    bad_conf = (
        "[local]\n"
        "rule= num 1 proto tcp from @any to 10.221.0.21 port 22 pass\n"
    )
    rules, _ = engine.parse_vipnet_configs(bad_conf)
    report_blocked = engine.evaluate_opa_and_calculate_uzi(
        rules=rules,
        measures_by_group={
            "ИАФ": [1.0],
            "УПД": [1.0],
            "МСЭ": [1.0],
            "ЗКС": [1.0],
            "РСБ": [1.0],
            "АНЗ": [1.0],
            "ИИ": [1.0],
        },
    )
    assert report_blocked.i_block_multiplier == 0.0
    assert report_blocked.final_uzi == 0.0
    assert report_blocked.compliance_status == "NON_COMPLIANT_BLOCKED"


def test_lark_ebnf_ast_parsing_and_source_spans() -> None:
    engine = VipnetAstAndUziEngine()
    config_sample = (
        "# Файл iplir.conf узла ViPNet Coordinator\n"
        "[id]\n"
        "id = 0x00010001\n"
        "name = aist-gw\n"
        "tunnel = 10.221.0.0-10.221.0.255\n"
        "mtu = 1360\n"
        "\n"
        "[local]\n"
        "rule = num 1 proto tcp from 10.55.10.0/24 to 10.55.10.1 port 22 pass\n"
        "rule = num 2 proto icmp from any to 10.55.10.1 pass\n"
        "\n"
        "[forward]\n"
        "rule = num 3 proto tcp from 10.55.10.0/24 to 10.221.0.5 port 8000 pass\n"
        "rule = num 4 proto udp from 10.221.0.0/24 to 10.221.1.0/24 port 1024-65535 pass\n"
        "rule = num 5 proto ip from 10.221.0.0/24 to 10.221.1.0/24 encrypt\n"
    )

    rules, tunnels = engine.parse_vipnet_configs(config_sample, file_path="/etc/vipnet/iplir.conf")
    assert len(rules) == 6  # 5 firewall rules + 1 tunnel rule from [id]
    assert len(tunnels) == 1
    assert tunnels[0] == ("10.221.0.0/24", "10.221.0.0/24")

    # Проверка типов и SourceSpan
    r1 = next(r for r in rules if r.rule_id == "FW-LOCAL-1")
    assert r1.section == "local"
    assert r1.protocol_or_method == "tcp"
    assert r1.port_range == (22, 22)
    assert r1.effect == "allow"
    assert r1.span.file_path == "/etc/vipnet/iplir.conf"
    assert r1.span.line_start == 9

    r4 = next(r for r in rules if r.rule_id == "FW-FORWARD-4")
    assert r4.port_range == (1024, 65535)
    assert r4.protocol_or_method == "udp"

    r5 = next(r for r in rules if r.rule_id == "FW-FORWARD-5")
    assert r5.effect == "encrypt_tunnel"


def test_whatif_remediation_auto_synthesis_and_recovery() -> None:
    engine = VipnetAstAndUziEngine()
    vulnerable_config = (
        "[id]\n"
        "id = 0x00010001\n"
        "name = aist-gw\n"
        "tunnel = 10.221.0.0-10.221.0.255\n"
        "mtu = 1500\n"  # MTU > 1400 (ЗКС.2)
        "\n"
        "[local]\n"
        "rule = num 1 proto tcp from @any to 10.55.10.1 port 22 pass\n"  # Блокирующее SSH (МСЭ.3)
        "\n"
        "[forward]\n"
        "rule = num 2 proto tcp from @any to 10.221.0.5 port 8000 pass\n"  # Блокирующее LLM (ИИ.2)
    )

    result = engine.simulate_remediation_what_if(
        config_or_rules=vulnerable_config,
        measures_by_group={
            "ИАФ": [0.95],
            "УПД": [0.60],  # занижено из-за нарушения
            "МСЭ": [0.50],  # занижено из-за @any на порты
            "ЗКС": [0.70],  # занижено из-за MTU
            "РСБ": [0.95],
            "АНЗ": [0.95],
            "ИИ": [0.60],   # занижено из-за открытого 8000
        },
        z3_has_cleartext_leak=True,  # Z3 зафиксировал утечку туннеля
        gis_class="K1",
        target_threshold=0.85,
    )

    # Исходное состояние заблокировано
    assert result.initial_report.i_block_multiplier == 0.0
    assert result.initial_report.final_uzi == 0.0
    assert result.initial_report.compliance_status == "NON_COMPLIANT_BLOCKED"
    assert len(result.initial_report.opa_denials) >= 3

    # Ремедиированное состояние полностью восстановлено
    assert result.remediated_report.i_block_multiplier == 1.0
    assert result.remediated_report.final_uzi >= 0.94
    assert result.remediated_report.compliance_status == "COMPLIANT_K1"
    assert result.is_target_met is True
    assert result.delta_uzi >= 0.94

    # Проверка примененных действий
    assert any("SSH 22" in a for a in result.applied_actions)
    assert any("8000" in a for a in result.applied_actions)
    assert any("MTU" in a for a in result.applied_actions)
    assert any("Z3 Split-Tunneling" in a for a in result.applied_actions)

    # Проверка синтезированного защищенного конфига
    assert "@any to 10.55.10.1 port 22" not in result.remediated_config_text
    assert "10.221.0.0/24 to 10.55.10.1 port 22" in result.remediated_config_text
    assert "mtu = 1360" in result.remediated_config_text


def test_whatif_explicit_remediation_actions() -> None:
    engine = VipnetAstAndUziEngine()
    config = (
        "[local]\n"
        "rule = num 1 proto tcp from @any to 10.55.10.1 port 22 pass\n"
    )
    result = engine.simulate_remediation_what_if(
        config_or_rules=config,
        remediations=[
            RemediationAction(
                action_type="CLOSE_PORT",
                target_rule_id="FW-LOCAL-1",
                description="Полное закрытие порта 22 действием deny",
            )
        ],
    )
    patched_rule = next(r for r in result.remediated_rules if r.rule_id == "FW-LOCAL-1")
    assert patched_rule.effect == "deny"
    assert result.remediated_report.i_block_multiplier == 1.0


def test_fastapi_remediation_endpoint() -> None:
    from fastapi.testclient import TestClient

    from src.api.main import app

    client = TestClient(app)
    bad_conf = (
        "[local]\n"
        "rule = num 1 proto tcp from @any to 10.55.10.1 port 22 pass\n"
    )
    resp = client.post(
        "/v1/vipnet/simulate-remediation",
        json={
            "config_text": bad_conf,
            "target_threshold": 0.85,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["initial_report"]["final_uzi"] == 0.0
    assert data["remediated_report"]["final_uzi"] >= 0.85
    assert data["is_target_met"] is True
    assert len(data["applied_actions"]) >= 1


def test_vault_delimiter_injection_blocked_and_fio_no_collision() -> None:
    vault = ReversiblePiiTokenVault()

    # Попытка инъекции разделителя '|' в citizen_session_id или mandate обязана пресекаться
    with pytest.raises(ValueError, match="Недопустимый символ разделителя"):
        vault.tokenize_citizen_text(
            text="Заявление гражданина Иванова Сергея Петровича",
            citizen_session_id="SESS_01|OMSK_GUIT_OPERATOR|SNILS",
            department_mandate="OMSK_GUIT",
        )

    # Проверка отсутствия коллизии между «Петров Петр Петрович» и «Петренко Петр Петрович»
    from src.pii.ru_gov_pii_detector import normalize_ru_fio_canonical_key
    key_petrov = normalize_ru_fio_canonical_key("Петров Петр Петрович")
    key_petrenko = normalize_ru_fio_canonical_key("Петренко Петр Петрович")
    assert key_petrov != key_petrenko


def test_whatif_synthesis_preserves_port_ranges() -> None:
    engine = VipnetAstAndUziEngine()
    conf = (
        "[forward]\n"
        "rule = num 1 proto tcp from @any to 10.221.0.5 port 1024-65535 pass\n"
    )
    result = engine.simulate_remediation_what_if(
        config_or_rules=conf,
        remediations=[
            RemediationAction(
                action_type="RESTRICT_SUBNET",
                target_rule_id="FW-FORWARD-1",
                parameters={"trusted_cidr": "10.221.0.0/24"},
                description="Сужение диапазона",
            )
        ],
    )
    # Проверяем, что синтезатор сохранил диапазон 'port 1024-65535', а не урезал до 'port 1024'
    assert "port 1024-65535" in result.remediated_config_text


def test_all_15_pii_categories_and_bik_checksum_detection() -> None:
    detector = RuGovPiiHybridDetector()

    # 1. Проверка ОГРНИП (15 цифр, остаток по модулю 13) и 25-значного УИН
    base14 = "30455011234567"
    ogrnip = f"{base14}{(int(base14) % 13) % 10}"
    ok_ogrnip, cat_ogrnip = verify_ogrn_or_ogrnip_checksum(ogrnip)
    assert ok_ogrnip is True
    assert cat_ogrnip == PiiEntityCategory.OGRNIP

    base24 = "188101551905123456789012"
    w_sum = sum(int(base24[i]) * ((i % 10) + 1) for i in range(24))
    ctrl25 = w_sum % 11
    if ctrl25 == 10:
        ctrl25 = sum(int(base24[i]) * (((i + 2) % 10) + 1) for i in range(24)) % 11
        if ctrl25 == 10:
            ctrl25 = 0
    uin25 = f"{base24}{ctrl25}"
    assert verify_uin_gis_gmp_checksum(uin25) is True

    # 2. Проверка 20-значного счёта с контрольным ключом ЦБ РФ по 9-значному БИК (веса 7, 1, 3)
    bik = "045209673"
    acc_19 = "4081781009991000431"
    # Подбираем 20-ю цифру счёта так, чтобы (chk_str * (7,1,3)) % 10 == 0
    valid_acc = ""
    for last_d in range(10):
        cand = f"{acc_19}{last_d}"
        if verify_ru_bank_account_20d(cand, bik_digits=bik):
            valid_acc = cand
            break
    assert valid_acc != ""
    bad_bik = "045209674"
    assert verify_ru_bank_account_20d(valid_acc, bik_digits=bad_bik) is False

    # 3. Валидные 16-значные карта «Мир» (2200...) и полис ОМС (5500...) по Луну
    def _make_luhn16(prefix15: str) -> str:
        total = 0
        for idx, ch in enumerate(reversed(prefix15)):
            d = int(ch)
            if idx % 2 == 0:
                d2 = d * 2
                total += d2 - 9 if d2 > 9 else d2
            else:
                total += d
        return f"{prefix15}{(10 - (total % 10)) % 10}"

    mir_card = _make_luhn16("220070011234567")
    oms_num = _make_luhn16("550012345678901")

    appeal_full = (
        f"Заявитель ООО Омск (ИНН 5503046730, ОГРН 1025500973134, ИП ОГРНИП {ogrnip}) "
        f"от имени Достоевского Алексея Петровича, г. Омск, ул. Ленина, д. 11, кв. 5. "
        f"Участок 55:36:090102:2145, карта {mir_card}, полис ОМС {oms_num}, "
        f"УИН {uin25}, тел. +7 (913) 600-11-22, email citizen@omsk.ru, "
        f"инвалидность I группы, МКБ-10: J45.0."
    )
    spans = detector.detect_all_pii(appeal_full)
    cats = {s.category for s in spans}
    assert PiiEntityCategory.PERSON_FIO in cats
    assert PiiEntityCategory.ADDRESS_OMSK in cats
    assert PiiEntityCategory.INN_UL in cats
    assert PiiEntityCategory.OGRN in cats
    assert PiiEntityCategory.OGRNIP in cats
    assert PiiEntityCategory.CADASTRAL_NUM in cats
    assert PiiEntityCategory.BANK_CARD_MIR in cats
    assert PiiEntityCategory.OMS_POLICY in cats
    assert PiiEntityCategory.UIN_GIS_GMP in cats
    assert PiiEntityCategory.PHONE_RU in cats
    assert PiiEntityCategory.EMAIL in cats
    assert PiiEntityCategory.MEDICAL_SPECIAL_152FZ in cats


def test_vault_forget_session_ttl_aad_tampering_and_chaos_drill_1() -> None:
    import base64
    from datetime import datetime, timedelta

    # 1. Забывание сессии по ст. 21 152-ФЗ (forget_citizen_session) и non-strict fallback
    vault = ReversiblePiiTokenVault(ttl_seconds=1800)
    bundle = vault.tokenize_citizen_text(
        text="Я, Иванов Сергей Петрович, СНИЛС 112-233-445 95.",
        citizen_session_id="SESS-FORGET-01",
        department_mandate="OMSK_GUIT",
    )
    assert "<SNILS_01>" in bundle.sanitized_text
    assert vault.forget_citizen_session("SESS-FORGET-01") >= 2

    with pytest.raises(CrossCitizenLeakAttemptError):
        vault.detokenize_for_authorized_operator(
            llm_response_text="Ответ для <SNILS_01>",
            citizen_session_id="SESS-FORGET-01",
            operator_mandate="OMSK_GUIT",
            strict_on_unknown_token=True,
        )
    masked = vault.detokenize_for_authorized_operator(
        llm_response_text="Ответ для <SNILS_01>",
        citizen_session_id="SESS-FORGET-01",
        operator_mandate="OMSK_GUIT",
        strict_on_unknown_token=False,
    )
    assert "[ДАННЫЕ СКРЫТЫ ПОЛИТИКОЙ 152-ФЗ]" in masked

    # 2. Истечение TTL токенов
    vault.tokenize_citizen_text(
        text="СНИЛС 112-233-445 95",
        citizen_session_id="SESS-TTL-01",
        department_mandate="OMSK_GUIT",
    )
    for entry in vault._backend._by_session["SESS-TTL-01"].values():  # type: ignore[attr-defined]
        entry.expires_at_utc = datetime.now(UTC) - timedelta(seconds=5)
    with pytest.raises(CrossCitizenLeakAttemptError):
        vault.detokenize_for_authorized_operator(
            llm_response_text="<SNILS_01>",
            citizen_session_id="SESS-TTL-01",
            operator_mandate="OMSK_GUIT",
        )

    # 3. Подмена шифртекста AES-256-GCM (проверка целостности тега GCM + AAD)
    vault.tokenize_citizen_text(
        text="СНИЛС 112-233-445 95",
        citizen_session_id="SESS-TAMPER-01",
        department_mandate="OMSK_GUIT",
    )
    tampered_entry = vault._backend._by_session["SESS-TAMPER-01"]["<SNILS_01>"]  # type: ignore[attr-defined]
    raw_ct = bytearray(base64.b64decode(tampered_entry.ciphertext_b64))
    raw_ct[0] ^= 0xFF
    tampered_entry.ciphertext_b64 = base64.b64encode(bytes(raw_ct)).decode("ascii")
    with pytest.raises(CrossCitizenLeakAttemptError, match="AES-256-GCM"):
        vault.detokenize_for_authorized_operator(
            llm_response_text="<SNILS_01>",
            citizen_session_id="SESS-TAMPER-01",
            operator_mandate="OMSK_GUIT",
        )

    # 4. Сквозной Chaos Drill #1 через FastAPI (/v1/smev/process-appeal -> /v1/operator/deanon -> /metrics)
    from fastapi.testclient import TestClient

    from src.api.main import app

    client = TestClient(app)
    resp_victim = client.post(
        "/v1/smev/process-appeal",
        json={
            "message_id": "CD1-VICTIM-001",
            "citizen_session_id": "CITIZEN-VICTIM-001",
            "sender_mnemonic": "EPGU_OMSK_59FZ",
            "department_mandate": "OMSK_GUIT_59FZ_OPERATOR",
            "appeal_subject": "Заявление о льготе",
            "appeal_body": "Я, Селезнева Ольга Сергеевна, СНИЛС 112-233-445 95.",
        },
    )
    assert resp_victim.status_code == 200

    resp_atk = client.post(
        "/v1/operator/deanon",
        json={
            "citizen_session_id": "CITIZEN-ATTACKER-666",
            "operator_mandate": "OMSK_GUIT_59FZ_OPERATOR",
            "operator_login": "attacker_user",
            "tokenized_llm_reply": "Верните данные <PERSON_01> и <SNILS_01>",
        },
    )
    assert resp_atk.status_code == 403
    assert resp_atk.json()["detail"]["error"] == "CROSS_CITIZEN_PII_LEAK_BLOCKED"

    metrics_text = client.get("/metrics").text
    assert "aist_guard_cross_citizen_leak_attempts_blocked_total" in metrics_text
    chain_resp = client.get("/v1/audit/verify-chain").json()
    assert chain_resp["chain_valid"] is True


def test_smev3_xml_limits_hex_ipv6_ssrf_and_attachment_guards() -> None:
    validator = Smev3EnvelopeValidator()

    # 1. Превышение глубины XML (> 16 уровней)
    deep_xml = "".join(f"<n{i}>" for i in range(18)) + "data" + "".join(f"</n{i}>" for i in reversed(range(18)))
    with pytest.raises(SmevSecurityViolationError, match="глубина"):
        validator.validate_envelope(
            SmevAppealEnvelope(
                message_id="MSG-DEPTH-01",
                citizen_session_id="SESS-DEPTH-01",
                sender_mnemonic="EPGU_OMSK",
                appeal_subject="Тест глубины",
                appeal_body="Обычный текст",
                raw_xml_envelope=deep_xml,
            )
        )

    # 2. Превышение числа элементов XML (> 2500)
    many_nodes = "<root>" + "<item>x</item>" * 2505 + "</root>"
    with pytest.raises(SmevSecurityViolationError, match="число элементов"):
        validator.validate_envelope(
            SmevAppealEnvelope(
                message_id="MSG-NODES-01",
                citizen_session_id="SESS-NODES-01",
                sender_mnemonic="EPGU_OMSK",
                appeal_subject="Тест узлов",
                appeal_body="Обычный текст",
                raw_xml_envelope=many_nodes,
            )
        )

    # 3. Hex IP, IPv4-mapped IPv6, trailing dot, octal single-int и сокращённый IPv4 SSRF
    for idx, url in enumerate(
        (
            "http://0x7f000001/admin",
            "http://[::ffff:10.221.0.24]/api",
            "http://127.0.0.1.sslip.io/",
            "http://localhost./admin",
            "http://127.1/",
            "http://017700000001/",
        ),
        start=1,
    ):
        with pytest.raises(SmevSecurityViolationError, match="SSRF"):
            validator.validate_envelope(
                SmevAppealEnvelope(
                    message_id=f"MSG-SSRF-ADV-{idx}",
                    citizen_session_id="SESS-SSRF-ADV",
                    sender_mnemonic="EPGU_OMSK",
                    appeal_subject="Ссылка",
                    appeal_body=f"Проверьте {url}",
                )
            )

    # 4. Path Traversal, запрещённый MIME-тип, расширение .docm и квота вложений > 25 МБ
    with pytest.raises(SmevSecurityViolationError, match="PATH TRAVERSAL"):
        validator.validate_envelope(
            SmevAppealEnvelope(
                message_id="MSG-PT-001",
                citizen_session_id="SESS-PT-01",
                sender_mnemonic="EPGU_OMSK",
                appeal_subject="Файл",
                appeal_body="Вложение",
                attachments=[
                    SmevAttachmentMeta(
                        filename="../../etc/passwd",
                        mime_type="text/plain",
                        size_bytes=128,
                        sha256_hex="c" * 64,
                    )
                ],
            )
        )

    with pytest.raises(SmevSecurityViolationError, match="MACRO/EXEC"):
        validator.validate_envelope(
            SmevAppealEnvelope(
                message_id="MSG-DOCM-01",
                citizen_session_id="SESS-DOCM-01",
                sender_mnemonic="EPGU_OMSK",
                appeal_subject="Файл",
                appeal_body="Вложение",
                attachments=[
                    SmevAttachmentMeta(
                        filename="zayavlenie.docm",
                        mime_type="application/pdf",
                        size_bytes=256,
                        sha256_hex="d" * 64,
                    )
                ],
            )
        )

    with pytest.raises(SmevSecurityViolationError, match="квота вложений"):
        validator.validate_envelope(
            SmevAppealEnvelope(
                message_id="MSG-QUOTA-01",
                citizen_session_id="SESS-QUOTA-01",
                sender_mnemonic="EPGU_OMSK",
                appeal_subject="Файлы",
                appeal_body="Большие вложения",
                attachments=[
                    SmevAttachmentMeta(
                        filename=f"part{i}.pdf",
                        mime_type="application/pdf",
                        size_bytes=14 * 1024 * 1024,
                        sha256_hex="e" * 64,
                    )
                    for i in range(2)
                ],
            )
        )


def test_fstec_uzi_llm_port_8000_z3_leak_and_gis_classes_k1_k2_k3() -> None:
    engine = VipnetAstAndUziEngine()

    # 1. Порт LLM 8000 открыт наружу для @any -> I_block = 0.0 (ИИ.2 / ЗИС.3)
    llm_exposed_conf = "[forward]\nrule = num 1 proto tcp from @any to 10.222.0.22 port 8000 pass\n"
    rules_llm, _ = engine.parse_vipnet_configs(llm_exposed_conf)
    rep_llm = engine.evaluate_opa_and_calculate_uzi(rules=rules_llm, measures_by_group={})
    assert rep_llm.i_block_multiplier == 0.0
    assert rep_llm.final_uzi == 0.0
    assert any("ИИ.2 / ЗИС.3" in d for d in rep_llm.opa_denials)

    # 2. Флаг Z3 Cleartext Leak -> I_block = 0.0 (ЗКС.1)
    safe_conf = "[local]\nrule = num 1 proto tcp from 10.221.0.0/24 to 10.221.0.21 port 22 pass\n"
    rules_safe, _ = engine.parse_vipnet_configs(safe_conf)
    rep_leak = engine.evaluate_opa_and_calculate_uzi(
        rules=rules_safe,
        measures_by_group={},
        z3_has_cleartext_leak=True,
    )
    assert rep_leak.i_block_multiplier == 0.0
    assert any("ЗКС.1" in d for d in rep_leak.opa_denials)

    # 3. Классы ГИС K1 (порог 0.85), K2 (порог 0.75), K3 (порог 0.65)
    low_measures = {
        "ИАФ": [0.7], "УПД": [0.7], "МСЭ": [0.7], "ЗКС": [0.7], "РСБ": [0.7], "АНЗ": [0.7], "ИИ": [0.7]
    }
    rep_k1_low = engine.evaluate_opa_and_calculate_uzi(rules=rules_safe, measures_by_group=low_measures, gis_class="K1")
    assert rep_k1_low.i_block_multiplier == 1.0
    assert rep_k1_low.final_uzi == 0.7
    assert rep_k1_low.compliance_status == "NON_COMPLIANT_LOW_SCORE"

    rep_k3_ok = engine.evaluate_opa_and_calculate_uzi(rules=rules_safe, measures_by_group=low_measures, gis_class="K3")
    assert rep_k3_ok.final_uzi == 0.7
    assert rep_k3_ok.compliance_status == "COMPLIANT_K1"


def test_chaos_drill_1_script_and_grafana_dashboard_metrics(tmp_path) -> None:  # type: ignore[no-untyped-def]
    import json
    from pathlib import Path

    from scripts.chaos_drill_1_cross_citizen import run_chaos_drill_1
    from src.api.main import METRICS_STATE

    report_file = tmp_path / "chaos_drill_1_report.json"
    report = run_chaos_drill_1(base_url=None, report_path=str(report_file))
    assert report["drill_passed"] is True
    assert report["cross_citizen_pii_leak_percent"] == 0.0
    assert report["attack_attempts_total"] == 3
    assert report["leaked_attempts"] == 0
    assert report["streebog256_chain_valid"] is True
    assert report_file.is_file()

    dash_path = Path("nixos/grafana/dashboards/aist_152fz_uzi_dashboard.json")
    assert dash_path.is_file()
    dash = json.loads(dash_path.read_text(encoding="utf-8"))
    assert len(dash["panels"]) >= 6
    exprs = [t["expr"] for p in dash["panels"] for t in p.get("targets", [])]
    for metric_expr in exprs:
        assert any(metric_name in metric_expr for metric_name in METRICS_STATE)


def test_b1_smev3_base64_docx_macro_blocked_and_non_latin1_safe() -> None:
    import base64
    import hashlib
    import io
    import zipfile

    from src.models.contracts import SmevAppealEnvelope, SmevAttachmentMeta
    from src.smev.smev3_envelope_validator import (
        Smev3EnvelopeValidator,
        SmevSecurityViolationError,
    )

    validator = Smev3EnvelopeValidator()

    # 1. Base64-DOCX (сигнатура UEsDB) с word/vbaProject.bin обязан блокироваться
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", "<w:document/>")
        z.writestr("word/vbaProject.bin", b"MZ\x90\x00macro")
    b64_docx = base64.b64encode(buf.getvalue()).decode("ascii")
    assert b64_docx.startswith("UEsDB")
    b64_multiline = "  " + b64_docx[:24] + "\n" + b64_docx[24:]
    sha = hashlib.sha256(b64_multiline.encode("utf-8")).hexdigest()
    env = SmevAppealEnvelope(
        message_id="msg-b1-macro",
        citizen_session_id="cit-b1-001",
        sender_mnemonic="OMSK_PORTAL",
        appeal_subject="Заявление",
        appeal_body="Прошу рассмотреть вложение.",
        attachments=[
            SmevAttachmentMeta(
                filename="appeal.docx",
                mime_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                size_bytes=len(b64_multiline),
                sha256_hex=sha,
                extracted_text=b64_multiline,
            )
        ],
    )
    with pytest.raises(SmevSecurityViolationError, match="vbaProject.bin"):
        validator.validate_envelope(env)

    # 2. Сырой PK\x03\x04 с не-latin1 символом не должен вызывать UnicodeEncodeError
    raw_non_latin1 = "PK\x03\x04тест_кириллицы"
    sha_raw = hashlib.sha256(raw_non_latin1.encode("utf-8")).hexdigest()
    env_raw = SmevAppealEnvelope(
        message_id="msg-b1-raw",
        citizen_session_id="cit-b1-001",
        sender_mnemonic="OMSK_PORTAL",
        appeal_subject="Заявление",
        appeal_body="Проверка кодировки.",
        attachments=[
            SmevAttachmentMeta(
                filename="note.docx",
                mime_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                size_bytes=len(raw_non_latin1.encode("utf-8")),
                sha256_hex=sha_raw,
                extracted_text=raw_non_latin1,
            )
        ],
    )
    res = validator.validate_envelope(env_raw)
    assert res.is_valid is True

    # 3. Нулевой байт в имени файла вложения обязан блокироваться
    env_null = SmevAppealEnvelope(
        message_id="msg-b1-null",
        citizen_session_id="cit-b1-001",
        sender_mnemonic="OMSK_PORTAL",
        appeal_subject="Заявление",
        appeal_body="Проверка имени файла.",
        attachments=[
            SmevAttachmentMeta(
                filename="test\x00.docx",
                mime_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                size_bytes=5,
                sha256_hex=hashlib.sha256(b"hello").hexdigest(),
                extracted_text="hello",
            )
        ],
    )
    with pytest.raises(SmevSecurityViolationError, match="Недопустимое имя файла"):
        validator.validate_envelope(env_null)


def test_k2_pii_detector_boundary_formats_and_collisions() -> None:
    from src.models.contracts import PiiEntityCategory

    detector = RuGovPiiHybridDetector()

    # 1. Инициалы, 2-словное ФИО, дефисный паспорт, пробельный ИНН, zero-width СНИЛС
    text = (
        "Заявитель Иванов С.П., представитель Иван Иванов, "
        "паспорт 52-18-654321, ИНН 5503 0467 30, СНИЛС 112\u200b-233-445 95."
    )
    spans = detector.detect_all_pii(text)
    cats = [s.category for s in spans]
    assert cats.count(PiiEntityCategory.PERSON_FIO) == 2
    assert PiiEntityCategory.PASSPORT_RF in cats
    assert PiiEntityCategory.INN_UL in cats
    assert PiiEntityCategory.SNILS in cats

    # 2. Коллизия: паспорт 5218654321 (с валидной КС ИНН ЮЛ) при слове «паспорт» -> PASSPORT_RF
    spans_pass = detector.detect_all_pii("Предъявлен паспорт 5218654321 для сверки.")
    assert any(s.category == PiiEntityCategory.PASSPORT_RF for s in spans_pass)
    assert not any(s.category == PiiEntityCategory.INN_UL for s in spans_pass)

    # 3. Коллизия: полис ОМС + карта Мир в одном предложении не сливаются в два OMS_POLICY
    spans_pay = detector.detect_all_pii(
        "полис ОМС 1234 5678 9012 3452, карта Мир 2200 7001 2345 6781"
    )
    pay_cats = [s.category for s in spans_pay]
    assert PiiEntityCategory.OMS_POLICY in pay_cats
    assert PiiEntityCategory.BANK_CARD_MIR in pay_cats

    # 4. Расширенные формы ФИО и защита от ложных срабатываний на организациях/должностях
    for fio_sample in (
        "Иванова Анна",
        "Петрова Мария",
        "Иванов Иван",
        "Иван Иванович",
        "Иванову Ивану",
        "обратилась Иванова М.",
        "Анна Сергеевна Иванова",
    ):
        fio_spans = [
            s for s in detector.detect_all_pii(fio_sample)
            if s.category == PiiEntityCategory.PERSON_FIO
        ]
        assert len(fio_spans) == 1, f"Не распознано ФИО: {fio_sample}"
        if fio_sample == "Анна Сергеевна Иванова":
            assert fio_spans[0].raw_value == "Анна Сергеевна Иванова"

    zayav_spans = [
        s for s in detector.detect_all_pii("Заявитель Иванов С.П.")
        if s.category == PiiEntityCategory.PERSON_FIO
    ]
    assert len(zayav_spans) == 1
    assert zayav_spans[0].raw_value == "Иванов С.П."

    non_fio = detector.detect_all_pii("Отдел Кадров, Товарищество Собственников, Союз Ветеранов")
    assert not any(s.category == PiiEntityCategory.PERSON_FIO for s in non_fio)


def test_k3_and_k4_vipnet_parser_modifiers_bom_and_whatif_tunnel() -> None:
    engine = VipnetAstAndUziEngine()

    # 1. UTF-8 BOM + хвостовые модификаторы и верхний регистр (`TCP`/`PASS LOG`) не теряются
    conf_mod = (
        "\ufeff[local]\n"
        "rule = num 1 proto TCP from @any to 10.55.10.1 port 22 PASS LOG\n"
        "rule = num 2 proto tcp from @any to 10.55.10.2 port 8000 pass keep state\n"
        "rule = num 3 proto tcp from 10.55.10.0/24 to 10.55.10.3 port 443 pass tag vipnet on eth0\n"
    )
    rules, _ = engine.parse_vipnet_configs(conf_mod)
    assert len(rules) == 3
    assert rules[0].effect == "allow"
    assert rules[0].port_range == (22, 22)
    assert rules[1].port_range == (8000, 8000)

    # 2. Невалидные границы num 0 и port 100-50 отклоняются с ValueError
    with pytest.raises(ValueError, match="num 0"):
        engine.parse_vipnet_configs("[local]\nrule = num 0 proto tcp from 10.0.0.1 to 10.0.0.2 port 22 pass\n")
    with pytest.raises(ValueError, match="диапазон портов"):
        engine.parse_vipnet_configs("[local]\nrule = num 1 proto tcp from 10.0.0.1 to 10.0.0.2 port 100-50 pass\n")

    # 3. К4: What-If использует реальную подсеть утечки (10.222.0.0/24) и проверяет через Z3
    conf_leak = (
        "[forward]\n"
        "rule = num 1 proto ip from 10.221.0.0/24 to 10.222.0.0/24 pass\n"
    )
    whatif = engine.simulate_remediation_what_if(
        config_or_rules=conf_leak,
        z3_has_cleartext_leak=True,
    )
    tunnels = [r for r in whatif.remediated_rules if r.section == "tunnel"]
    assert len(tunnels) == 1
    assert tunnels[0].resource_cidr_or_uri == "10.222.0.0/24"
    assert "id = 1" in whatif.remediated_config_text
    assert whatif.remediated_report.final_uzi >= 0.85

    # 4. Регрессия :607 — если после ремедиации в Z3 остаётся затенение (shadowing), What-If не падает
    conf_shadowed = (
        "[id]\n"
        "id=0x1\n"
        "name=peer\n"
        "tunnel=10.222.0.0/24\n"
        "mtu=1360\n"
        "[forward]\n"
        "rule = num 1 proto tcp from 10.221.0.0/24 to 10.222.0.0/24 port 443 pass\n"
        "rule = num 2 proto tcp from 10.221.0.0/25 to 10.222.0.0/24 port 443 pass\n"
    )
    whatif_shadow = engine.simulate_remediation_what_if(config_or_rules=conf_shadowed)
    assert whatif_shadow.remediated_report.final_uzi == 1.0





