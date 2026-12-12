# src/crypto/fstec_streebog_audit_logger.py
# Владелец: Панфилов Алексей Владимирович (@yo5hh, SC @nyamskiy) — Команда А2.2
#
# P-11: Реализация криптографического хеширования по ГОСТ Р 34.11-2012 («Стрибог-256»)
#        и дерева Меркла (Merkle Tree) для неизменяемого журнала аудита ГИС К1.
#        Включает: встроенную реализацию ГОСТ Р 34.11-2012 (12-раундовая сеть LPSX,
#        сжатие Миягучи — Пренеля; сверяется с контрольными примерами RFC 6986),
#        генерацию и верификацию инклюзивных доказательств Меркла (Merkle Inclusion Proof),
#        экспорт подписанного пакетного манифеста для архивации в ГосСОПКА / SOC.
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import secrets
import threading
from datetime import UTC, datetime
from typing import Any, Literal

from src.models.contracts import StreebogAuditRecord

# Таблица нелинейной подстановки Pi (S-Box) стандарта ГОСТ Р 34.11-2012 («Стрибог») и ГОСТ Р 34.12-2015 («Кузнечик»)
GOST_PI_SBOX: tuple[int, ...] = (
    0xFC, 0xEE, 0xDD, 0x11, 0xCF, 0x6E, 0x31, 0x16, 0xFB, 0xC4, 0xFA, 0xDA, 0x23, 0xC5, 0x04, 0x4D,
    0xE9, 0x77, 0xF0, 0xDB, 0x93, 0x2E, 0x99, 0xBA, 0x17, 0x36, 0xF1, 0xBB, 0x14, 0xCD, 0x5F, 0xC1,
    0xF9, 0x18, 0x65, 0x5A, 0xE2, 0x5C, 0xEF, 0x21, 0x81, 0x1C, 0x3C, 0x42, 0x8B, 0x01, 0x8E, 0x4F,
    0x05, 0x84, 0x02, 0xAE, 0xE3, 0x6A, 0x8F, 0xA0, 0x06, 0x0B, 0xED, 0x98, 0x7F, 0xD4, 0xD3, 0x1F,
    0xEB, 0x34, 0x2C, 0x51, 0xEA, 0xC8, 0x48, 0xAB, 0xF2, 0x2A, 0x68, 0xA2, 0xFD, 0x3A, 0xCE, 0xCC,
    0xB5, 0x70, 0x0E, 0x56, 0x08, 0x0C, 0x76, 0x12, 0xBF, 0x72, 0x13, 0x47, 0x9C, 0xB7, 0x5D, 0x87,
    0x15, 0xA1, 0x96, 0x29, 0x10, 0x7B, 0x9A, 0xC7, 0xF3, 0x91, 0x78, 0x6F, 0x9D, 0x9E, 0xB2, 0xB1,
    0x32, 0x75, 0x19, 0x3D, 0xFF, 0x35, 0x8A, 0x7E, 0x6D, 0x54, 0xC6, 0x80, 0xC3, 0xBD, 0x0D, 0x57,
    0xDF, 0xF5, 0x24, 0xA9, 0x3E, 0xA8, 0x43, 0xC9, 0xD7, 0x79, 0xD6, 0xF6, 0x7C, 0x22, 0xB9, 0x03,
    0xE0, 0x0F, 0xEC, 0xDE, 0x7A, 0x94, 0xB0, 0xBC, 0xDC, 0xE8, 0x28, 0x50, 0x4E, 0x33, 0x0A, 0x4A,
    0xA7, 0x97, 0x60, 0x73, 0x1E, 0x00, 0x62, 0x44, 0x1A, 0xB8, 0x38, 0x82, 0x64, 0x9F, 0x26, 0x41,
    0xAD, 0x45, 0x46, 0x92, 0x27, 0x5E, 0x55, 0x2F, 0x8C, 0xA3, 0xA5, 0x7D, 0x69, 0xD5, 0x95, 0x3B,
    0x07, 0x58, 0xB3, 0x40, 0x86, 0xAC, 0x1D, 0xF7, 0x30, 0x37, 0x6B, 0xE4, 0x88, 0xD9, 0xE7, 0x89,
    0xE1, 0x1B, 0x83, 0x49, 0x4C, 0x3F, 0xF8, 0xFE, 0x8D, 0x53, 0xAA, 0x90, 0xCA, 0xD8, 0x85, 0x61,
    0x20, 0x71, 0x67, 0xA4, 0x2D, 0x2B, 0x09, 0x5B, 0xCB, 0x9B, 0x25, 0xD0, 0xBE, 0xE5, 0x6C, 0x52,
    0x59, 0xA6, 0x74, 0xD2, 0xE6, 0xF4, 0xB4, 0xC0, 0xD1, 0x66, 0xAF, 0xC2, 0x39, 0x4B, 0x63, 0xB6,
)

# Перестановка Tau (транспонирование матрицы 8x8 байт) по ГОСТ Р 34.11-2012 (RFC 6986, п. 6.3)
GOST_TAU_PERM: tuple[int, ...] = tuple((i % 8) * 8 + (i // 8) for i in range(64))

# Расширенная матрица A линейного преобразования L (ГОСТ Р 34.11-2012; RFC 6986, п. 6.4):
# 64 строки по 64 бита, старший байт первым, в порядке перечисления RFC (j = 0, ..., 63).
# В преобразовании слова a_(k+7)||...||a_k бит j байта a_(k+p), равный 1, прибавляет (XOR)
# строку с номером 63 - 8p - j.
_GOST_L_MATRIX: tuple[int, ...] = tuple(
    int(row, 16)
    for row in (
        "8e20faa72ba0b470", "47107ddd9b505a38", "ad08b0e0c3282d1c", "d8045870ef14980e",
        "6c022c38f90a4c07", "3601161cf205268d", "1b8e0b0e798c13c8", "83478b07b2468764",
        "a011d380818e8f40", "5086e740ce47c920", "2843fd2067adea10", "14aff010bdd87508",
        "0ad97808d06cb404", "05e23c0468365a02", "8c711e02341b2d01", "46b60f011a83988e",
        "90dab52a387ae76f", "486dd4151c3dfdb9", "24b86a840e90f0d2", "125c354207487869",
        "092e94218d243cba", "8a174a9ec8121e5d", "4585254f64090fa0", "accc9ca9328a8950",
        "9d4df05d5f661451", "c0a878a0a1330aa6", "60543c50de970553", "302a1e286fc58ca7",
        "18150f14b9ec46dd", "0c84890ad27623e0", "0642ca05693b9f70", "0321658cba93c138",
        "86275df09ce8aaa8", "439da0784e745554", "afc0503c273aa42a", "d960281e9d1d5215",
        "e230140fc0802984", "71180a8960409a42", "b60c05ca30204d21", "5b068c651810a89e",
        "456c34887a3805b9", "ac361a443d1c8cd2", "561b0d22900e4669", "2b838811480723ba",
        "9bcf4486248d9f5d", "c3e9224312c8c1a0", "effa11af0964ee50", "f97d86d98a327728",
        "e4fa2054a80b329c", "727d102a548b194e", "39b008152acb8227", "9258048415eb419d",
        "492c024284fbaec0", "aa16012142f35760", "550b8e9e21f7a530", "a48b474f9ef5dc18",
        "70a6a56e2440598e", "3853dc371220a247", "1ca76e95091051ad", "0edd37c48a08a6d8",
        "07e095624504536c", "8d70c431ac02a736", "c83862965601dd1b", "641c314b2b8ee083",
    )
)

# Итерационные константы C[1]..C[12] сети LPSX (ГОСТ Р 34.11-2012; RFC 6986, п. 6.5),
# старший байт первым.
_GOST_ROUND_CONSTANTS: tuple[int, ...] = tuple(
    int(constant, 16)
    for constant in (
        ("b1085bda1ecadae9ebcb2f81c0657c1f2f6a76432e45d016714eb88d7585c4fc"
         "4b7ce09192676901a2422a08a460d31505767436cc744d23dd806559f2a64507"),
        ("6fa3b58aa99d2f1a4fe39d460f70b5d7f3feea720a232b9861d55e0f16b5013"
         "19ab5176b12d699585cb561c2db0aa7ca55dda21bd7cbcd56e679047021b19bb7"),
        ("f574dcac2bce2fc70a39fc286a3d843506f15e5f529c1f8bf2ea7514b1297b7b"
         "d3e20fe490359eb1c1c93a376062db09c2b6f443867adb31991e96f50aba0ab2"),
        ("ef1fdfb3e81566d2f948e1a05d71e4dd488e857e335c3c7d9d721cad685e353"
         "fa9d72c82ed03d675d8b71333935203be3453eaa193e837f1220cbebc84e3d12e"),
        ("4bea6bacad4747999a3f410c6ca923637f151c1f1686104a359e35d7800fffb"
         "dbfcd1747253af5a3dfff00b723271a167a56a27ea9ea63f5601758fd7c6cfe57"),
        ("ae4faeae1d3ad3d96fa4c33b7a3039c02d66c4f95142a46c187f9ab49af08ec"
         "6cffaa6b71c9ab7b40af21f66c2bec6b6bf71c57236904f35fa68407a46647d6e"),
        ("f4c70e16eeaac5ec51ac86febf240954399ec6c7e6bf87c9d3473e33197a93c9"
         "0992abc52d822c3706476983284a05043517454ca23c4af38886564d3a14d493"),
        ("9b1f5b424d93c9a703e7aa020c6e41414eb7f8719c36de1e89b4443b4ddbc49a"
         "f4892bcb929b069069d18d2bd1a5c42f36acc2355951a8d9a47f0dd4bf02e71e"),
        ("378f5a541631229b944c9ad8ec165fde3a7d3a1b258942243cd955b7e00d0984"
         "800a440bdbb2ceb17b2b8a9aa6079c540e38dc92cb1f2a607261445183235adb"),
        ("abbedea680056f52382ae548b2e4f3f38941e71cff8a78db1fffe18a1b336103"
         "9fe76702af69334b7a1e6c303b7652f43698fad1153bb6c374b4c7fb98459ced"),
        ("7bcd9ed0efc889fb3002c6cd635afe94d8fa6bbbebab07612001802114846679"
         "8a1d71efea48b9caefbacd1d7d476e98dea2594ac06fd85d6bcaa4cd81f32d1b"),
        ("378ee767f11631bad21380b00449b17acda43c32bcdf1d77f82012d430219f9b"
         "5d80ef9d1891cc86e71da4aa88e12852faf417d5d9b21b9948bc924af11bd720"),
    )
)


def _build_lps_row(byte_index: int) -> tuple[int, ...]:
    """
    Строка таблицы преобразования LPS для байта a_i (i = byte_index): вклад каждого из
    256 значений байта в LPS(a) в виде 512-битного целого (байт a_j — в битах 8j..8j+7).
    Байт проходит нелинейную подстановку pi, перестановка P переносит его на позицию
    tau(i), а линейное преобразование L раскладывает по строкам матрицы A.
    """
    word, byte_in_word = divmod(GOST_TAU_PERM[byte_index], 8)
    row = []
    for value in range(256):
        substituted = GOST_PI_SBOX[value]
        acc = 0
        for bit in range(8):
            if substituted >> bit & 1:
                acc ^= _GOST_L_MATRIX[63 - 8 * byte_in_word - bit]
        row.append(acc << (64 * word))
    return tuple(row)


# Таблица преобразования LPS: 64 позиции байта x 256 значений
_GOST_LPS_TABLE: tuple[tuple[int, ...], ...] = tuple(_build_lps_row(i) for i in range(64))

_MASK_512 = (1 << 512) - 1
# Начальные значения h: IV_512 = 0^512, IV_256 = (0x01)^64
_IV_512 = 0
_IV_256 = int.from_bytes(bytes([0x01]) * 64, "big")


# Распакованные ссылки на строки таблицы LPS для быстрого XOR без накладных расходов цикла/zip
(
    _LPS_00, _LPS_01, _LPS_02, _LPS_03, _LPS_04, _LPS_05, _LPS_06, _LPS_07,
    _LPS_08, _LPS_09, _LPS_10, _LPS_11, _LPS_12, _LPS_13, _LPS_14, _LPS_15,
    _LPS_16, _LPS_17, _LPS_18, _LPS_19, _LPS_20, _LPS_21, _LPS_22, _LPS_23,
    _LPS_24, _LPS_25, _LPS_26, _LPS_27, _LPS_28, _LPS_29, _LPS_30, _LPS_31,
    _LPS_32, _LPS_33, _LPS_34, _LPS_35, _LPS_36, _LPS_37, _LPS_38, _LPS_39,
    _LPS_40, _LPS_41, _LPS_42, _LPS_43, _LPS_44, _LPS_45, _LPS_46, _LPS_47,
    _LPS_48, _LPS_49, _LPS_50, _LPS_51, _LPS_52, _LPS_53, _LPS_54, _LPS_55,
    _LPS_56, _LPS_57, _LPS_58, _LPS_59, _LPS_60, _LPS_61, _LPS_62, _LPS_63,
) = _GOST_LPS_TABLE


def _lps(a: int) -> int:
    """LPS(a) = L(P(S(a))) над 512-битным вектором."""
    b = a.to_bytes(64, "little")
    return (
        _LPS_00[b[0]] ^ _LPS_01[b[1]] ^ _LPS_02[b[2]] ^ _LPS_03[b[3]]
        ^ _LPS_04[b[4]] ^ _LPS_05[b[5]] ^ _LPS_06[b[6]] ^ _LPS_07[b[7]]
        ^ _LPS_08[b[8]] ^ _LPS_09[b[9]] ^ _LPS_10[b[10]] ^ _LPS_11[b[11]]
        ^ _LPS_12[b[12]] ^ _LPS_13[b[13]] ^ _LPS_14[b[14]] ^ _LPS_15[b[15]]
        ^ _LPS_16[b[16]] ^ _LPS_17[b[17]] ^ _LPS_18[b[18]] ^ _LPS_19[b[19]]
        ^ _LPS_20[b[20]] ^ _LPS_21[b[21]] ^ _LPS_22[b[22]] ^ _LPS_23[b[23]]
        ^ _LPS_24[b[24]] ^ _LPS_25[b[25]] ^ _LPS_26[b[26]] ^ _LPS_27[b[27]]
        ^ _LPS_28[b[28]] ^ _LPS_29[b[29]] ^ _LPS_30[b[30]] ^ _LPS_31[b[31]]
        ^ _LPS_32[b[32]] ^ _LPS_33[b[33]] ^ _LPS_34[b[34]] ^ _LPS_35[b[35]]
        ^ _LPS_36[b[36]] ^ _LPS_37[b[37]] ^ _LPS_38[b[38]] ^ _LPS_39[b[39]]
        ^ _LPS_40[b[40]] ^ _LPS_41[b[41]] ^ _LPS_42[b[42]] ^ _LPS_43[b[43]]
        ^ _LPS_44[b[44]] ^ _LPS_45[b[45]] ^ _LPS_46[b[46]] ^ _LPS_47[b[47]]
        ^ _LPS_48[b[48]] ^ _LPS_49[b[49]] ^ _LPS_50[b[50]] ^ _LPS_51[b[51]]
        ^ _LPS_52[b[52]] ^ _LPS_53[b[53]] ^ _LPS_54[b[54]] ^ _LPS_55[b[55]]
        ^ _LPS_56[b[56]] ^ _LPS_57[b[57]] ^ _LPS_58[b[58]] ^ _LPS_59[b[59]]
        ^ _LPS_60[b[60]] ^ _LPS_61[b[61]] ^ _LPS_62[b[62]] ^ _LPS_63[b[63]]
    )


def _compress(h: int, n: int, m: int) -> int:
    """Функция сжатия g_N(h, m) = E(LPS(h ⊕ N), m) ⊕ h ⊕ m."""
    k = _lps(h ^ n)
    x = m
    for constant in _GOST_ROUND_CONSTANTS:
        x = _lps(x ^ k)
        k = _lps(k ^ constant)
    return x ^ k ^ h ^ m


def _gost3411_2012(data: bytes, iv: int) -> int:
    """
    Хеширование по ГОСТ Р 34.11-2012: возвращает 512-битное состояние h.
    Сообщение дополняется до длины, кратной 64 байтам: m := 0^(511-|M|) ‖ 1 ‖ M,
    то есть байт 0x01 стоит старше остатка сообщения; полные блоки обрабатываются
    от конца сообщения к началу, блок дополнения — последним.
    """
    h = iv
    n = 0  # суммарная длина обработанных блоков в битах, mod 2^512
    epsilon = 0  # сумма обработанных блоков как чисел, mod 2^512
    end = len(data)
    tail = end % 64
    offset = end - 64
    while offset >= tail:
        m = int.from_bytes(data[offset : offset + 64], "big")
        h = _compress(h, n, m)
        n = (n + 512) & _MASK_512
        epsilon = (epsilon + m) & _MASK_512
        offset -= 64
    m = int.from_bytes(data[:tail], "big") | (1 << (8 * tail))
    h = _compress(h, n, m)
    n = (n + 8 * tail) & _MASK_512
    epsilon = (epsilon + m) & _MASK_512
    h = _compress(h, 0, n)
    return _compress(h, 0, epsilon)


def gost_streebog256_hex(data: bytes) -> str:
    """
    Вычисляет 256-битный криптографический дайджест по ГОСТ Р 34.11-2012 («Стрибог-256»)
    и возвращает его в виде 64 hex-символов (старшие 256 бит состояния h).
    Сообщение и дайджест записываются в нотации RFC 6986 — старший байт первым;
    тесты сверяют функцию с контрольными примерами RFC 6986 (раздел 10).
    """
    return (_gost3411_2012(data, _IV_256) >> 256).to_bytes(32, "big").hex()


def gost_streebog512_hex(data: bytes) -> str:
    """Вычисляет 512-битный дайджест по ГОСТ Р 34.11-2012 («Стрибог-512») — 128 hex-символов."""
    return _gost3411_2012(data, _IV_512).to_bytes(64, "big").hex()


def hmac_streebog256_hex(key: bytes, data: bytes) -> str:
    """
    Вычисляет ключевой имитовставкой код аутентификации (HMAC-GOST R 34.11-2012-256)
    по Р 50.1.113-2016 / RFC 2104 с размером блока B = 64 байта.
    """
    block_size = 64
    if len(key) > block_size:
        key = bytes.fromhex(gost_streebog256_hex(key))
    key_padded = key.ljust(block_size, b"\x00")
    ipad = bytes(b ^ 0x36 for b in key_padded)
    opad = bytes(b ^ 0x5C for b in key_padded)
    inner_hash = bytes.fromhex(gost_streebog256_hex(ipad + data))
    return gost_streebog256_hex(opad + inner_hash)


class FstecStreebogAuditLogger:
    """
    Неизменяемый криптографический журнал событий безопасности ГИС К1
    по Приказу ФСТЭК России № 17 / № 117, ГОСТ Р 59548-2022 и ГОСТ Р 34.11-2012 («Стрибог-256»).
    """

    GENESIS_PREV_HASH: str = "0" * 64

    def __init__(self, hmac_key: bytes | None = None) -> None:
        self._records: list[StreebogAuditRecord] = []
        # Журнал ведётся в памяти одного процесса шлюза, а его endpoints выполняются в пуле
        # потоков: нумерация и сцепление записей защищаются блокировкой.
        self._lock = threading.Lock()
        # Достоверные дайджесты записей: ключ от всех полей записи -> дайджест «Стрибог-256»
        self._digest_cache: dict[bytes, str] = {}
        # Инкрементальный кэш узлов Меркла (left||right -> parent_hash) и корня
        self._merkle_pair_cache: dict[bytes, str] = {}
        self._merkle_frontier: list[str | None] = []
        self._merkle_cache_fp: bytes | None = None
        self._merkle_cache_root: str | None = None
        # Монотонная привязка длины и головы журнала для обнаружения усечения хвоста
        self._expected_count: int = 0
        self._expected_head_hash: str = self.GENESIS_PREV_HASH
        env_hmac = os.getenv("AIST_AUDIT_HMAC_KEY", "").strip()
        if hmac_key is not None:
            self._hmac_key: bytes = hmac_key
        elif env_hmac:
            self._hmac_key = env_hmac.encode("utf-8")
        else:
            self._hmac_key = secrets.token_bytes(32)
        self.hash_backend: str = "builtin_gost3411_2012_rfc6986"

    @property
    def records(self) -> list[StreebogAuditRecord]:
        return list(self._records)

    @staticmethod
    def _escape_field(val: str) -> str:
        """Экранирует разделитель '|' и обратный слэш в полях конверта."""
        if "\\" in val or "|" in val:
            return val.replace("\\", "\\\\").replace("|", "\\|")
        return val

    @staticmethod
    def _compute_record_streebog(
        seq_id: int,
        occurred_iso: str,
        actor: str,
        citizen_session_id: str,
        event_type: str,
        fstec_measure: str,
        severity: str,
        payload_summary: dict[str, Any],
        prev_hash: str,
    ) -> str:
        canonical_payload = json.dumps(payload_summary, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        payload_digest = gost_streebog256_hex(canonical_payload.encode("utf-8"))
        esc = FstecStreebogAuditLogger._escape_field
        envelope = (
            f"{seq_id}|{prev_hash}|{occurred_iso}|{esc(actor)}|{esc(citizen_session_id)}|"
            f"{esc(event_type)}|{esc(fstec_measure)}|{esc(severity)}|{payload_digest}"
        )
        return gost_streebog256_hex(envelope.encode("utf-8"))

    def append_security_event(
        self,
        actor: str,
        citizen_session_id: str,
        event_type: str,
        severity: Literal["INFO", "WARNING", "HIGH", "CRITICAL"],
        payload_summary: dict[str, Any],
        fstec_measure: str = "РСБ.1 / ГОСТ Р 59548-2022",
    ) -> StreebogAuditRecord:
        """
        Добавляет новую запись в журнал событий ИБ и связывает её с предыдущей записью
        через дайджест «Стрибог-256».
        """
        with self._lock:
            seq_id = len(self._records) + 1
            prev_hash = self._records[-1].streebog256_hash if self._records else self.GENESIS_PREV_HASH
            now = datetime.now(UTC)
            fields = (
                seq_id,
                now.isoformat(),
                actor,
                citizen_session_id,
                event_type,
                fstec_measure,
                severity,
                payload_summary,
                prev_hash,
            )
            digest = self._compute_record_streebog(*fields)
            # Дайджест только что вычислен журналом из этих полей — он достоверен для их ключа
            self._digest_cache[self._cache_key(fields)] = digest
            record = StreebogAuditRecord(
                seq_id=seq_id,
                occurred_at=now,
                actor=actor,
                citizen_session_id=citizen_session_id,
                event_type=event_type,
                fstec_measure=fstec_measure,
                severity=severity,
                payload_summary=payload_summary,
                prev_hash=prev_hash,
                streebog256_hash=digest,
            )
            self._records.append(record)
            self._expected_count = len(self._records)
            self._expected_head_hash = digest
            # Инкрементальное заполнение кэша пар дерева Меркла (амортизированно O(1) хешей на запись)
            node = digest
            level = 0
            while True:
                if level >= len(self._merkle_frontier):
                    self._merkle_frontier.append(node)
                    break
                left = self._merkle_frontier[level]
                if left is None:
                    self._merkle_frontier[level] = node
                    break
                self._merkle_frontier[level] = None
                node = self._hash_merkle_pair(left, node)
                level += 1
        return record

    @staticmethod
    def _cache_key(fields: tuple[Any, ...]) -> bytes:
        """Ключ кэша: Blake2b-128 от канонической записи всех полей, входящих в хеш записи."""
        canonical = json.dumps(fields, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return hashlib.blake2b(canonical.encode("utf-8"), digest_size=16).digest()

    def _record_digest(self, rec: StreebogAuditRecord) -> str:
        """
        Достоверный дайджест для текущих полей записи.

        Журнал хранит вычисленные им самим дайджесты под ключом от всех полей записи (заполняется
        при записи события и при перепроверке). При любом изменении любого поля ключ меняется,
        дайджест по нему не находится, и запись пересчитывается «Стрибогом» заново — поэтому
        проверка остаётся точной, но не повторяет хеширование для каждой записи при каждом опросе
        (GET /v1/health вызывает проверку цепочки).
        """
        fields = (
            rec.seq_id,
            rec.occurred_at.isoformat(),
            rec.actor,
            rec.citizen_session_id,
            rec.event_type,
            rec.fstec_measure,
            rec.severity,
            rec.payload_summary,
            rec.prev_hash,
        )
        key = self._cache_key(fields)
        digest = self._digest_cache.get(key)
        if digest is None:
            digest = self._compute_record_streebog(*fields)
            self._digest_cache[key] = digest
        return digest

    def verify_chain_integrity(self) -> tuple[bool, int | None, str]:
        """
        Полная проверка целостности всей цепочки записей журнала аудита по ГОСТ Р 59548-2022.
        Если хотя бы одно поле любой записи было изменено, нарушен порядок или усечён хвост —
        возвращает (False, номер_скомпрометированной_записи, описание_нарушения).
        """
        records_snapshot = list(self._records)
        if len(records_snapshot) < self._expected_count:
            return (
                False,
                len(records_snapshot) + 1,
                (
                    f"CRITICAL CWE-778: Обнаружено усечение хвоста журнала "
                    f"(ожидалось {self._expected_count} записей, найдено {len(records_snapshot)})!"
                ),
            )

        expected_prev = self.GENESIS_PREV_HASH
        # Снимок списка: параллельные запросы могут добавлять записи во время проверки
        for idx, rec in enumerate(records_snapshot, start=1):
            if rec.seq_id != idx:
                return False, idx, f"Нарушена нумерация seq_id: ожидалось {idx}, получено {rec.seq_id}"
            if rec.prev_hash != expected_prev:
                return False, idx, f"Разрыв prev_hash в записи #{idx} (нарушение сцепления ГОСТ Р 59548-2022)"
            if self._record_digest(rec) != rec.streebog256_hash:
                return (
                    False,
                    idx,
                    f"CRITICAL CWE-778: Несовпадение хеша Стрибог-256 в записи #{idx} (несанкционированная модификация)!",
                )
            expected_prev = rec.streebog256_hash

        if (
            records_snapshot
            and len(records_snapshot) == self._expected_count
            and records_snapshot[-1].streebog256_hash != self._expected_head_hash
        ):
            return (
                False,
                len(records_snapshot),
                "CRITICAL CWE-778: Несовпадение головного хеша журнала!",
            )
        return True, None, f"Цепочка из {len(records_snapshot)} записей ГОСТ Р 34.11-2012 (Стрибог-256) целостна."

    def _hash_merkle_pair(self, left_hex: str, right_hex: str) -> str:
        """Хеширует пару узлов Меркла по Стрибог-256 с инкрементальным кэшем (O(log N) на новую запись)."""
        key = bytes.fromhex(left_hex) + bytes.fromhex(right_hex)
        cached = self._merkle_pair_cache.get(key)
        if cached is not None:
            return cached
        digest = gost_streebog256_hex(key)
        if len(self._merkle_pair_cache) > 250_000:
            self._merkle_pair_cache.clear()
        self._merkle_pair_cache[key] = digest
        return digest

    def compute_merkle_root_streebog(self) -> str:
        """Вычисляет корень дерева Меркла (Merkle Root) по ГОСТ Р 34.11-2012 над всеми записями журнала (с кэшем)."""
        records_snapshot = list(self._records)
        if not records_snapshot:
            return self.GENESIS_PREV_HASH
        leaves = [rec.streebog256_hash for rec in records_snapshot]
        fp = hashlib.blake2b("".join(leaves).encode("ascii", errors="replace"), digest_size=16).digest()
        if self._merkle_cache_fp == fp and self._merkle_cache_root is not None:
            return self._merkle_cache_root

        layer = leaves
        while len(layer) > 1:
            if len(layer) % 2 == 1:
                layer.append(layer[-1])
            next_layer = [self._hash_merkle_pair(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
            layer = next_layer
        root = layer[0]
        self._merkle_cache_fp = fp
        self._merkle_cache_root = root
        return root

    def compute_merkle_tree_height(self) -> int:
        """Вычисляет высоту дерева Меркла (число уровней над листьями) для текущего журнала."""
        n = len(self._records)
        if n <= 1:
            return 0
        return math.ceil(math.log2(n))

    def generate_merkle_inclusion_proof(
        self, record_index: int
    ) -> list[tuple[str, Literal["L", "R"]]]:
        """
        Генерирует инклюзивное доказательство Меркла (Merkle Inclusion Proof) для записи
        с индексом ``record_index`` (0-based). Доказательство — список пар
        ``(sibling_hash, direction)``, где ``direction`` указывает, с какой стороны
        находится сиблинг при конкатенации (``'L'`` — слева, ``'R'`` — справа).
        Верификатор, имея хеш записи, проходит путь от листа к корню и сравнивает
        результат с ``compute_merkle_root_streebog()``.
        """
        if not self._records:
            return []
        if record_index < 0 or record_index >= len(self._records):
            msg = (
                f"Индекс записи {record_index} вне диапазона "
                f"[0, {len(self._records) - 1}]"
            )
            raise IndexError(msg)

        layer: list[str] = [rec.streebog256_hash for rec in self._records]
        proof: list[tuple[str, Literal["L", "R"]]] = []
        idx = record_index

        while len(layer) > 1:
            if len(layer) % 2 == 1:
                layer.append(layer[-1])
            next_layer: list[str] = []
            for i in range(0, len(layer), 2):
                if i == idx or i + 1 == idx:
                    sibling_idx = i + 1 if idx == i else i
                    direction: Literal["L", "R"] = "L" if sibling_idx < idx else "R"
                    proof.append((layer[sibling_idx], direction))
                next_layer.append(self._hash_merkle_pair(layer[i], layer[i + 1]))
            idx = idx // 2
            layer = next_layer

        return proof

    @staticmethod
    def verify_merkle_inclusion_proof(
        leaf_hash: str,
        proof: list[tuple[str, Literal["L", "R"]]],
        expected_root: str,
    ) -> bool:
        """
        Верифицирует инклюзивное доказательство Меркла: проходит путь от листа к корню,
        применяя хеширование Стрибог-256 на каждом уровне, и сравнивает с ожидаемым корнем.

        Возвращает ``True``, если доказательство валидно, ``False`` — если целостность нарушена.
        """
        current = leaf_hash
        for sibling_hash, direction in proof:
            if direction == "L":
                combined = bytes.fromhex(sibling_hash) + bytes.fromhex(current)
            else:
                combined = bytes.fromhex(current) + bytes.fromhex(sibling_hash)
            current = gost_streebog256_hex(combined)
        return current == expected_root

    def export_signed_batch_manifest(self, hmac_key: bytes | None = None) -> dict[str, Any]:
        """Формирует подписанный ключевым HMAC-Стрибог-256 манифест пакета записей аудита для архивации в ГосСОПКА / SOC."""
        chain_ok, broken_seq, status_msg = self.verify_chain_integrity()
        merkle_root = self.compute_merkle_root_streebog()
        records_snapshot = list(self._records)
        manifest: dict[str, Any] = {
            "standard": "ГОСТ Р 59548-2022 / ГОСТ Р 34.11-2012 (Стрибог-256)",
            "hash_backend": self.hash_backend,
            "signature_algorithm": "HMAC-GOST-R-34.11-2012-256",
            "records_count": len(records_snapshot),
            "chain_valid": chain_ok,
            "broken_seq_id": broken_seq,
            "status_message": status_msg,
            "merkle_root_streebog256": merkle_root,
            "merkle_tree_height": self.compute_merkle_tree_height(),
            "head_streebog256": records_snapshot[-1].streebog256_hash if records_snapshot else self.GENESIS_PREV_HASH,
        }
        canonical_manifest = json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        active_key = hmac_key if hmac_key is not None else self._hmac_key
        manifest["manifest_signature_streebog256"] = hmac_streebog256_hex(
            active_key, canonical_manifest.encode("utf-8")
        )
        return manifest

    def verify_signed_batch_manifest(self, manifest: dict[str, Any], hmac_key: bytes | None = None) -> bool:
        """Проверяет ключевую подпись HMAC-Стрибог-256 пакетного манифеста."""
        sig = manifest.get("manifest_signature_streebog256")
        if not isinstance(sig, str) or len(sig) != 64:
            return False
        payload = {k: v for k, v in manifest.items() if k != "manifest_signature_streebog256"}
        canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        active_key = hmac_key if hmac_key is not None else self._hmac_key
        expected = hmac_streebog256_hex(active_key, canonical.encode("utf-8"))
        return hmac.compare_digest(sig, expected)
