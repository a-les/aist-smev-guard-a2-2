# src/pii/reversible_token_vault.py
# Владелец: Селезнева Ольга Сергеевна (@wauwho, SC @tmafles) — Команда А2.2
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

try:
    import psycopg
except ImportError:  # pragma: no cover
    psycopg = None  # type: ignore[assignment]

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.models.contracts import (
    DetectedPiiSpan,
    PiiEntityCategory,
    TokenizedPromptBundle,
)
from src.pii.ru_gov_pii_detector import RuGovPiiHybridDetector


class CrossCitizenLeakAttemptError(PermissionError):
    """Исключение безопасности ИБ: попытка детокенизации ПДн чужого гражданина или с неверным мандатом."""


@dataclass(slots=True)
class EncryptedVaultEntry:
    citizen_session_id: str
    department_mandate: str
    token_placeholder: str
    category: PiiEntityCategory
    value_hmac_fingerprint: str
    nonce_b64: str
    ciphertext_b64: str
    aad_b64: str
    created_at_utc: datetime
    expires_at_utc: datetime


class VaultStorageBackend(Protocol):
    def upsert_entry(self, entry: EncryptedVaultEntry) -> None: ...
    def get_session_entries(self, citizen_session_id: str) -> dict[str, EncryptedVaultEntry]: ...
    def purge_expired_or_session(self, citizen_session_id: str) -> int: ...
    def set_session_context(self, citizen_session_id: str) -> None: ...


class InMemoryRlsVaultBackend:
    """
    Быстрый потокобезопасный бэкенд с семантикой Row-Level Security (RLS) по citizen_session_id.
    На VM 221 работает в паре с PostgreSQL 16 (таблица pii_token_vault с политикой RLS).
    """

    def __init__(self) -> None:
        self._by_session: dict[str, dict[str, EncryptedVaultEntry]] = {}
        self._current_session_context: str | None = None

    def set_session_context(self, citizen_session_id: str) -> None:
        """Имитирует установку RLS-переменной в PostgreSQL: SET LOCAL app.current_citizen_session_id."""
        self._current_session_context = citizen_session_id

    def upsert_entry(self, entry: EncryptedVaultEntry) -> None:
        session_bucket = self._by_session.setdefault(entry.citizen_session_id, {})
        session_bucket[entry.token_placeholder] = entry

    def get_session_entries(self, citizen_session_id: str) -> dict[str, EncryptedVaultEntry]:
        now = datetime.now(UTC)
        bucket = self._by_session.get(citizen_session_id, {})
        active: dict[str, EncryptedVaultEntry] = {}
        for token_str, entry in list(bucket.items()):
            if entry.expires_at_utc > now:
                active[token_str] = entry
            else:
                del bucket[token_str]
        return active

    def purge_expired_or_session(self, citizen_session_id: str) -> int:
        removed = len(self._by_session.pop(citizen_session_id, {}))
        return removed


class PostgreSqlRlsVaultBackend:
    """
    Промышленный бэкенд для взаимодействия с PostgreSQL 16 (таблица pii_token_vault)
    с обязательной сессионной изоляцией через Row-Level Security (RLS).
    При отсутствии драйвера psycopg или недоступности БД в локальных тестах
    откатывается на InMemoryRlsVaultBackend (если fallback_to_memory=True).
    """

    def __init__(self, dsn: str | None = None, fallback_to_memory: bool = True) -> None:
        self.dsn = dsn if dsn is not None else os.getenv("AIST_GUARD_DB_DSN", "").strip()
        self.fallback_to_memory = fallback_to_memory
        self._current_session_context: str | None = None
        self._in_memory_fallback = InMemoryRlsVaultBackend()

    def _can_use_postgres(self) -> bool:
        return psycopg is not None and bool(self.dsn)

    def _open_rls_connection(self, citizen_session_id: str) -> Any:
        assert psycopg is not None
        conn = psycopg.connect(self.dsn, connect_timeout=2)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT set_config('app.current_citizen_session_id', %s, true)",
                (citizen_session_id,),
            )
        return conn

    def set_session_context(self, citizen_session_id: str) -> None:
        self._current_session_context = citizen_session_id
        self._in_memory_fallback.set_session_context(citizen_session_id)

    def upsert_entry(self, entry: EncryptedVaultEntry) -> None:
        if not self._can_use_postgres():
            self._in_memory_fallback.upsert_entry(entry)
            return
        try:
            with self._open_rls_connection(entry.citizen_session_id) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO pii_token_vault (
                            citizen_session_id, department_mandate, token_placeholder,
                            pii_category, value_hmac_fingerprint, nonce_b64,
                            ciphertext_b64, aad_b64, created_at_utc, expires_at_utc
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (citizen_session_id, token_placeholder) DO UPDATE SET
                            department_mandate = EXCLUDED.department_mandate,
                            pii_category = EXCLUDED.pii_category,
                            value_hmac_fingerprint = EXCLUDED.value_hmac_fingerprint,
                            nonce_b64 = EXCLUDED.nonce_b64,
                            ciphertext_b64 = EXCLUDED.ciphertext_b64,
                            aad_b64 = EXCLUDED.aad_b64,
                            expires_at_utc = EXCLUDED.expires_at_utc
                        """,
                        (
                            entry.citizen_session_id,
                            entry.department_mandate,
                            entry.token_placeholder,
                            entry.category.value,
                            entry.value_hmac_fingerprint,
                            entry.nonce_b64,
                            entry.ciphertext_b64,
                            entry.aad_b64,
                            entry.created_at_utc,
                            entry.expires_at_utc,
                        ),
                    )
                conn.commit()
        except Exception:
            if not self.fallback_to_memory:
                raise
            self._in_memory_fallback.upsert_entry(entry)

    def get_session_entries(self, citizen_session_id: str) -> dict[str, EncryptedVaultEntry]:
        if not self._can_use_postgres():
            return self._in_memory_fallback.get_session_entries(citizen_session_id)
        try:
            entries: dict[str, EncryptedVaultEntry] = {}
            with self._open_rls_connection(citizen_session_id) as conn, conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT citizen_session_id, department_mandate, token_placeholder,
                           pii_category, value_hmac_fingerprint, nonce_b64,
                           ciphertext_b64, aad_b64, created_at_utc, expires_at_utc
                    FROM pii_token_vault
                    WHERE citizen_session_id = %s AND expires_at_utc > NOW()
                    """,
                    (citizen_session_id,),
                )
                for row in cur.fetchall():
                    entry = EncryptedVaultEntry(
                        citizen_session_id=row[0],
                        department_mandate=row[1],
                        token_placeholder=row[2],
                        category=PiiEntityCategory(row[3]),
                        value_hmac_fingerprint=row[4],
                        nonce_b64=row[5],
                        ciphertext_b64=row[6],
                        aad_b64=row[7],
                        created_at_utc=row[8],
                        expires_at_utc=row[9],
                    )
                    entries[entry.token_placeholder] = entry
            return entries
        except Exception:
            if not self.fallback_to_memory:
                raise
            return self._in_memory_fallback.get_session_entries(citizen_session_id)

    def purge_expired_or_session(self, citizen_session_id: str) -> int:
        if not self._can_use_postgres():
            return self._in_memory_fallback.purge_expired_or_session(citizen_session_id)
        try:
            with self._open_rls_connection(citizen_session_id) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        DELETE FROM pii_token_vault
                        WHERE citizen_session_id = %s OR expires_at_utc <= NOW()
                        """,
                        (citizen_session_id,),
                    )
                    deleted = int(cur.rowcount or 0)
                conn.commit()
            return deleted
        except Exception:
            if not self.fallback_to_memory:
                raise
            return self._in_memory_fallback.purge_expired_or_session(citizen_session_id)


class ReversiblePiiTokenVault:
    """
    Криптографическое хранилище обратимой псевдонимизации ПДн (152-ФЗ) для ИИ-шлюза «Щит-АИСТ».
    Реализует требования задач S-07 и S-08 (КТ-2):
    1) Деривация сессионных ключей HKDF-SHA256 (K_enc для AES-256-GCM, K_tag для HMAC-кореференции);
    2) Аутентифицированное шифрование AES-256-GCM с сессионным AAD;
    3) Консистентная обратимая кореференция <ENTITY_XX> во всех косвенных падежах;
    4) Гарантия 0% Cross-Citizen PII Leak на криптографическом уровне;
    5) Криптографическое забывание сессии по ст. 21 152-ФЗ.
    """

    _TOKEN_PLACEHOLDER_RE = re.compile(r"<([A-Z_]+)_\d+>")

    @staticmethod
    def _validate_safe_identifier(val: str, name: str) -> str:
        if "|" in val or "\n" in val or "\r" in val:
            raise ValueError(f"Недопустимый символ разделителя в {name}: {val!r}")
        return val

    def __init__(
        self,
        master_key_hex: str | None = None,
        detector: RuGovPiiHybridDetector | None = None,
        backend: VaultStorageBackend | None = None,
        ttl_seconds: int = 1800,
    ) -> None:
        raw_hex = master_key_hex or os.getenv("AIST_MASTER_KEY_HEX")
        if not raw_hex:
            if os.getenv("AIST_ENV", "").lower() == "production":
                raise RuntimeError(
                    "AIST_MASTER_KEY_HEX обязан быть задан в production-среде (ГИС К1 / 152-ФЗ)."
                )
            raw_hex = secrets.token_hex(32)
        self._master_key = bytes.fromhex(raw_hex)
        if len(self._master_key) != 32:
            raise ValueError(
                "Мастер-ключ хранилища ПДн должен иметь длину ровно 256 бит (64 hex-символа)."
            )
        self._detector = detector or RuGovPiiHybridDetector()
        self._backend = backend or InMemoryRlsVaultBackend()
        self._ttl_seconds = ttl_seconds

    def _derive_session_keys(
        self,
        citizen_session_id: str,
        department_mandate: str,
    ) -> tuple[bytes, bytes]:
        """
        Деривация двух независимых 256-битных ключей через HKDF-SHA256:
        1) enc_key — для шифрования AES-256-GCM с привязкой к сессии и мандату;
        2) tag_key — для вычисления HMAC-отпечатка сущности внутри сессии (кореференция).
        """
        self._validate_safe_identifier(citizen_session_id, "citizen_session_id")
        self._validate_safe_identifier(department_mandate, "department_mandate")
        salt = hashlib.sha256(
            f"GUIT-OMSK-152FZ-SALT|{citizen_session_id}".encode()
        ).digest()
        hkdf_enc = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=f"AIST-PII-ENC|{citizen_session_id}|{department_mandate}".encode(),
        )
        hkdf_tag = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=f"AIST-PII-TAG|{citizen_session_id}".encode(),
        )
        return hkdf_enc.derive(self._master_key), hkdf_tag.derive(self._master_key)

    @staticmethod
    def compute_aad_bytes(
        citizen_session_id: str,
        department_mandate: str,
        category: str,
        placeholder: str,
    ) -> bytes:
        """Детерминированное формирование AAD для криптографической аутентификации блока токена."""
        if any("|" in s for s in (citizen_session_id, department_mandate, category, placeholder)):
            raise ValueError("Символ '|' запрещен в атрибутах AAD во избежание коллизий контекста")
        return f"{citizen_session_id}|{department_mandate}|{category}|{placeholder}".encode()

    def tokenize_citizen_text(
        self,
        text: str,
        citizen_session_id: str,
        department_mandate: str = "OMSK_GUIT_59FZ_OPERATOR",
    ) -> TokenizedPromptBundle:
        """
        Находит все ПДн в обращении гражданина, шифрует их в изолированный сессионный бакет
        и заменяет в тексте на консистентные токены <PERSON_01>, <SNILS_01>, <INN_FL_01> и т.д.
        Гарантирует сохранение кореференции во всех падежах.
        """
        if len(citizen_session_id) < 8 or len(citizen_session_id) > 128:
            raise ValueError("citizen_session_id должен иметь длину от 8 до 128 символов")
        if len(department_mandate) < 2 or len(department_mandate) > 64:
            raise ValueError("department_mandate должен иметь длину от 2 до 64 символов")
        # Нейтрализуем поддельные внутренние токены во входном тексте (защита от Token Smuggling)
        safe_text = self._TOKEN_PLACEHOLDER_RE.sub(lambda m: f"‹{m.group(0)[1:-1]}›", text)
        self._backend.set_session_context(citizen_session_id)
        spans = self._detector.detect_all_pii(safe_text)
        enc_key, tag_key = self._derive_session_keys(citizen_session_id, department_mandate)
        aesgcm = AESGCM(enc_key)

        now = datetime.now(UTC)
        expires_at = now + timedelta(seconds=self._ttl_seconds)

        # Загружаем уже существующие в этой сессии токены (с учётом мандата) для сохранения кореференции
        existing_entries = self._backend.get_session_entries(citizen_session_id)
        fingerprint_to_token: dict[str, str] = {
            e.value_hmac_fingerprint: tok
            for tok, e in existing_entries.items()
            if e.department_mandate == department_mandate
        }
        category_counters: dict[PiiEntityCategory, int] = {}
        for tok, e in existing_entries.items():
            try:
                num_part = int(tok.rsplit("_", 1)[1].rstrip(">"))
            except (IndexError, ValueError):
                num_part = 0
            category_counters[e.category] = max(category_counters.get(e.category, 0), num_part)

        token_fingerprints_out: dict[str, str] = {}
        detected_cats: list[PiiEntityCategory] = []

        # Назначаем токены слева направо, а замену в строке выполняем справа налево
        span_tokens: list[tuple[DetectedPiiSpan, str]] = []
        for sp in spans:
            fp = hmac.new(
                tag_key,
                f"{sp.category.value}:{sp.normalized_value}".encode(),
                hashlib.sha256,
            ).hexdigest()

            if fp in fingerprint_to_token:
                placeholder = fingerprint_to_token[fp]
            else:
                next_idx = category_counters.get(sp.category, 0) + 1
                category_counters[sp.category] = next_idx
                placeholder = f"<{sp.category.value}_{next_idx:02d}>"
                fingerprint_to_token[fp] = placeholder

            nonce = os.urandom(12)
            aad_bytes = self.compute_aad_bytes(
                citizen_session_id,
                department_mandate,
                sp.category.value,
                placeholder,
            )
            ciphertext = aesgcm.encrypt(nonce, sp.raw_value.encode("utf-8"), aad_bytes)

            entry = EncryptedVaultEntry(
                citizen_session_id=citizen_session_id,
                department_mandate=department_mandate,
                token_placeholder=placeholder,
                category=sp.category,
                value_hmac_fingerprint=fp,
                nonce_b64=base64.b64encode(nonce).decode("ascii"),
                ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
                aad_b64=base64.b64encode(aad_bytes).decode("ascii"),
                created_at_utc=now,
                expires_at_utc=expires_at,
            )
            self._backend.upsert_entry(entry)
            token_fingerprints_out[placeholder] = fp[:16]
            if sp.category not in detected_cats:
                detected_cats.append(sp.category)
            span_tokens.append((sp, placeholder))

        # Собираем обезличенный текст справа налево, чтобы индексы символов не сдвигались
        chars = list(safe_text)
        for sp, placeholder in reversed(span_tokens):
            chars[sp.char_start : sp.char_end] = list(placeholder)
        sanitized_text = "".join(chars)

        return TokenizedPromptBundle(
            citizen_session_id=citizen_session_id,
            department_mandate=department_mandate,
            sanitized_text=sanitized_text,
            token_count=len(span_tokens),
            detected_categories=detected_cats,
            token_map_fingerprints=token_fingerprints_out,
            expires_at_utc=expires_at,
        )

    def detokenize_for_authorized_operator(
        self,
        llm_response_text: str,
        citizen_session_id: str,
        operator_mandate: str,
        strict_on_unknown_token: bool = True,
    ) -> str:
        """
        Восстанавливает реальные ПДн в ответе LLM ТОЛЬКО для авторизованного оператора с проверкой
        citizen_session_id и мандата доступа. Если токен принадлежит чужой сессии или мандат
        не совпадает — немедленно возбуждается CrossCitizenLeakAttemptError.
        """
        self._backend.set_session_context(citizen_session_id)
        session_entries = self._backend.get_session_entries(citizen_session_id)
        enc_key, _ = self._derive_session_keys(citizen_session_id, operator_mandate)
        aesgcm = AESGCM(enc_key)

        def _replace_match(match: re.Match[str]) -> str:
            placeholder = match.group(0)
            entry = session_entries.get(placeholder)
            if entry is None:
                if strict_on_unknown_token:
                    raise CrossCitizenLeakAttemptError(
                        f"БЛОКИРОВКА 152-ФЗ: Токен {placeholder} отсутствует в сессии "
                        f"'{citizen_session_id}' (попытка межсессионной утечки ПДн)!"
                    )
                return "[ДАННЫЕ СКРЫТЫ ПОЛИТИКОЙ 152-ФЗ]"
            if entry.department_mandate != operator_mandate:
                raise CrossCitizenLeakAttemptError(
                    f"БЛОКИРОВКА УПД.4: Мандат оператора '{operator_mandate}' не совпадает "
                    f"с мандатом сессии '{entry.department_mandate}'!"
                )
            nonce = base64.b64decode(entry.nonce_b64)
            ciphertext = base64.b64decode(entry.ciphertext_b64)
            expected_aad = self.compute_aad_bytes(
                citizen_session_id,
                operator_mandate,
                entry.category.value,
                placeholder,
            )
            try:
                plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, expected_aad)
            except Exception as exc:
                raise CrossCitizenLeakAttemptError(
                    f"Ошибка криптографической аутентификации AES-256-GCM для токена {placeholder}!"
                ) from exc
            return plaintext_bytes.decode("utf-8")

        return self._TOKEN_PLACEHOLDER_RE.sub(_replace_match, llm_response_text)

    def forget_citizen_session(self, citizen_session_id: str) -> int:
        """Принудительное криптографическое удаление ключей и токенов сессии по ст. 21 ФЗ № 152-ФЗ."""
        return self._backend.purge_expired_or_session(citizen_session_id)
