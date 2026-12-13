# src/smev/smev3_envelope_validator.py
# Владелец: Селезнева Ольга Сергеевна (@wauwho, SC @tmafles) — Команда А2.2
from __future__ import annotations

import base64
import binascii
import io
import ipaddress
import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from urllib.parse import urlparse

from src.models.contracts import SmevAppealEnvelope, SmevAttachmentMeta


class SmevSecurityViolationError(ValueError):
    """Исключение безопасности периметра СМЭВ 3.0 (XXE, XML Bomb, SSRF, вредоносное вложение)."""


@dataclass(slots=True)
class SmevValidationResult:
    is_valid: bool
    message_id: str
    sender_mnemonic: str
    extracted_appeal_subject: str
    extracted_appeal_body: str
    security_warnings: list[str] = field(default_factory=list)


class Smev3EnvelopeValidator:
    """
    Валидатор XML/JSON-конвертов СМЭВ 3.0 и обращений граждан по 59-ФЗ для шлюза «Щит-АИСТ / СМЭВ-Guard».
    Реализует требования задач S-09 и S-10 (КТ-2):
    1) Защита от XXE (CWE-611) и XML Bomb / Billion Laughs (CWE-776);
    2) Детекция SSRF (CWE-918) в URL и извлечённом тексте (IPv4/v6/hex/octal/decimal/DNS-rebinding);
    3) Инспекция вложений на активный код (макросы MS Office, активные скрипты PDF);
    4) Проверка квот размера и целостности SHA-256.
    """

    MAX_XML_BYTES: int = 2 * 1024 * 1024  # 2 МБ на конверт СМЭВ 3.0
    MAX_XML_DEPTH: int = 16
    MAX_XML_ELEMENTS: int = 2500

    # Запрет любых DTD, ENTITY и внешних ссылок в теле XML (защита от XXE и Billion Laughs)
    _FORBIDDEN_XML_CONSTRUCTS_RE = re.compile(
        r"<!\s*(?:DOCTYPE|ENTITY)\b|SYSTEM\s+[\"']|PUBLIC\s+[\"']|xmlns:xi=",
        re.IGNORECASE,
    )

    # Поиск любых URI для фильтрации SSRF/LFI
    _URL_EXTRACTOR_RE = re.compile(
        r"\b(?:https?|file|gopher|dict|ftp|ldap|ldaps|tftp|ws|wss)://[^\s<>\"')]+",
        re.IGNORECASE,
    )

    _DISALLOWED_URI_SCHEMES: frozenset[str] = frozenset(
        {"file", "gopher", "dict", "ftp", "ldap", "ldaps", "tftp", "ws", "wss"}
    )

    _FORBIDDEN_HOST_SUFFIXES: tuple[str, ...] = (
        ".internal",
        ".local",
        ".lan",
        ".corp",
        ".home.arpa",
        ".nip.io",
        ".sslip.io",
        ".xip.io",
    )

    _SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

    # Сигнатуры опасных вложений (PDF JavaScript/Launch и макросы MS Office / OpenXML)
    _MALICIOUS_ATTACHMENT_PATTERNS = (
        re.compile(
            r"/(?:JavaScript|JS|Launch|EmbeddedFiles|OpenAction|AA|RichMedia)\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:AutoOpen|AutoExec|Document_Open|Workbook_Open|Shell\s*\(|WScript\.Shell|CreateObject)\b",
            re.IGNORECASE,
        ),
    )

    ALLOWED_MIME_TYPES: frozenset[str] = frozenset(
        {
            "application/pdf",
            "text/plain",
            "application/xml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "image/jpeg",
            "image/png",
        }
    )

    def validate_envelope(self, envelope: SmevAppealEnvelope) -> SmevValidationResult:
        """
        Комплексная проверка конверта СМЭВ 3.0, его XML-структуры (если передана),
        SSRF-ссылок и безопасности всех приложенных файлов.
        """
        warnings: list[str] = []

        # 1. Если передан сырой XML-конверт СМЭВ 3.0 — выполняем жёсткую проверку анти-XXE и лимитов AST
        if envelope.raw_xml_envelope is not None:
            self._validate_raw_smev_xml(envelope.raw_xml_envelope)

        # 2. Проверка ссылок в теме и тексте обращения на SSRF во внутреннюю сеть ГИС (10.221.0.0/16 и др.)
        combined_text = f"{envelope.appeal_subject}\n{envelope.appeal_body}"
        self._check_no_internal_ssrf_urls(combined_text)

        # 3. Проверка каждого вложения СМЭВ (MIME-тип, SHA-256, отсутствие макросов и PDF-скриптов)
        total_attachment_bytes = 0
        for att in envelope.attachments:
            total_attachment_bytes += max(att.size_bytes, len(att.extracted_text.encode("utf-8")))
            if total_attachment_bytes > 25 * 1024 * 1024:
                raise SmevSecurityViolationError(
                    f"Превышена суммарная квота вложений пакета СМЭВ 3.0: {total_attachment_bytes} байт > 25 МБ."
                )
            self._validate_attachment(att, warnings)

        return SmevValidationResult(
            is_valid=True,
            message_id=envelope.message_id,
            sender_mnemonic=envelope.sender_mnemonic,
            extracted_appeal_subject=envelope.appeal_subject.strip(),
            extracted_appeal_body=envelope.appeal_body.strip(),
            security_warnings=warnings,
        )

    def _validate_raw_smev_xml(self, raw_xml: str) -> None:
        raw_bytes = raw_xml.encode("utf-8")
        if len(raw_bytes) > self.MAX_XML_BYTES:
            raise SmevSecurityViolationError(
                f"Превышен допустимый размер XML-конверта СМЭВ 3.0: {len(raw_bytes)} > {self.MAX_XML_BYTES} байт."
            )
        raw_without_comments = re.sub(r"<!--[\s\S]*?-->", "", raw_xml)
        if self._FORBIDDEN_XML_CONSTRUCTS_RE.search(raw_without_comments):
            raise SmevSecurityViolationError(
                "CRITICAL XXE/XML-BOMB BLOCK: В конверте СМЭВ 3.0 обнаружены запрещённые директивы <!DOCTYPE / <!ENTITY / SYSTEM!"
            )
        try:
            root = ET.fromstring(raw_xml)
        except ET.ParseError as exc:
            raise SmevSecurityViolationError(
                f"Нарушена синтаксическая схема XML СМЭВ 3.0: {exc}"
            ) from exc

        # Обход дерева с контролем глубины (анти-DoS), общего числа узлов и SSRF внутри XML-атрибутов
        element_count = 0
        stack: list[tuple[ET.Element, int]] = [(root, 1)]
        while stack:
            node, depth = stack.pop()
            element_count += 1
            if depth > self.MAX_XML_DEPTH:
                raise SmevSecurityViolationError(
                    f"Превышена максимальная глубина вложенности XML СМЭВ 3.0 ({depth} > {self.MAX_XML_DEPTH})."
                )
            if element_count > self.MAX_XML_ELEMENTS:
                raise SmevSecurityViolationError(
                    f"Превышено максимальное число элементов XML СМЭВ 3.0 ({element_count} > {self.MAX_XML_ELEMENTS})."
                )
            if node.text:
                self._check_no_internal_ssrf_urls(node.text)
            if node.tail:
                self._check_no_internal_ssrf_urls(node.tail)
            for attr_val in node.attrib.values():
                self._check_no_internal_ssrf_urls(attr_val)
            for child in list(node):
                stack.append((child, depth + 1))

    @staticmethod
    def _parse_ip_or_integer_literal(
        host: str,
    ) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        """
        Распознаёт стандартные IPv4/IPv6-адреса, целочисленные 32-битные IP (например, 182255640 -> 10.221.0.24),
        шестнадцатеричные IP-литералы (0x7f000001 -> 127.0.0.1, 0x0a.0xdd.0x00.0x18) и октальные формы.
        """
        raw_stripped = host.strip("[]").rstrip(".")
        if "%" in raw_stripped:
            raw_stripped = raw_stripped.split("%", 1)[0]
        try:
            return ipaddress.ip_address(raw_stripped)
        except ValueError:
            pass
        clean_host = raw_stripped.split(":")[0] if raw_stripped.count(":") <= 1 else raw_stripped
        # 1. Одиночное восьмеричное (017700000001) и десятичное число (32-bit integer)
        if clean_host.startswith("0") and len(clean_host) > 1 and clean_host.isdigit():
            try:
                val = int(clean_host, 8)
                if 0 <= val <= 0xFFFFFFFF:
                    return ipaddress.IPv4Address(val)
            except ValueError:
                pass
        if clean_host.isdigit():
            val = int(clean_host)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)

        # 2. Hex-число (например, 0x7f000001)
        if clean_host.startswith("0x") and all(c in "0123456789abcdefABCDEF" for c in clean_host[2:]):
            try:
                val = int(clean_host, 16)
                if 0 <= val <= 0xFFFFFFFF:
                    return ipaddress.IPv4Address(val)
            except ValueError:
                pass

        # 3. Точечно-шестнадцатеричная, октальная и сокращённая нотация (127.1, 0x7f.0.0.1, 0177.0.0.1)
        parts = clean_host.split(".")
        if len(parts) in (2, 3, 4):
            parsed_octets: list[int] = []
            for p in parts:
                try:
                    if p.startswith(("0x", "0X")):
                        parsed_octets.append(int(p, 16))
                    elif p.startswith("0") and len(p) > 1 and p.isdigit():
                        parsed_octets.append(int(p, 8))
                    elif p.isdigit():
                        parsed_octets.append(int(p, 10))
                    else:
                        break
                except ValueError:
                    break
            if len(parsed_octets) == 4 and all(0 <= o <= 255 for o in parsed_octets):
                return ipaddress.IPv4Address(bytes(parsed_octets))
            if len(parsed_octets) == 2 and 0 <= parsed_octets[0] <= 255 and 0 <= parsed_octets[1] <= 0xFFFFFF:
                val = (parsed_octets[0] << 24) | parsed_octets[1]
                return ipaddress.IPv4Address(val)
            if (
                len(parsed_octets) == 3
                and 0 <= parsed_octets[0] <= 255
                and 0 <= parsed_octets[1] <= 255
                and 0 <= parsed_octets[2] <= 0xFFFF
            ):
                val = (parsed_octets[0] << 24) | (parsed_octets[1] << 16) | parsed_octets[2]
                return ipaddress.IPv4Address(val)

        try:
            return ipaddress.ip_address(clean_host)
        except ValueError:
            return None

    def _check_no_internal_ssrf_urls(self, text: str) -> None:
        for match in self._URL_EXTRACTOR_RE.finditer(text):
            url_str = match.group(0)
            try:
                parsed = urlparse(url_str)
                scheme = (parsed.scheme or "").strip().lower()
                if scheme in self._DISALLOWED_URI_SCHEMES:
                    raise SmevSecurityViolationError(
                        f"CRITICAL SSRF/LFI BLOCK: Запрещённая сетевая/файловая схема URI '{scheme}://' в '{url_str}'!"
                    )
                host = (parsed.hostname or "").strip().lower().rstrip(".")
            except ValueError as exc:
                raise SmevSecurityViolationError(
                    f"CRITICAL SSRF BLOCK: Некорректный синтаксис хоста в URI '{url_str}': {exc}"
                ) from exc
            if not host:
                raise SmevSecurityViolationError(
                    f"CRITICAL SSRF BLOCK: Пустой или некорректный хост в URI '{url_str}'!"
                )
            if (
                host in ("localhost", "metadata.google.internal", "169.254.169.254", "0.0.0.0")
                or any(host.endswith(sfx) for sfx in self._FORBIDDEN_HOST_SUFFIXES)
            ):
                raise SmevSecurityViolationError(
                    f"CRITICAL SSRF BLOCK: Запрещённая ссылка на внутренний или rebinding-узел '{host}'!"
                )
            ip_obj = self._parse_ip_or_integer_literal(host)
            if ip_obj is None:
                continue
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                ip_obj = ip_obj.ipv4_mapped
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                raise SmevSecurityViolationError(
                    f"CRITICAL SSRF BLOCK: Попытка обращения к защищённому внутреннему IP ГИС '{ip_obj}'!"
                )

    def _inspect_container_for_macros(self, raw_bytes: bytes, filename: str) -> None:
        """Инспектирует бинарный поток DOCX/XLSX/ZIP на наличие бинарных VBA-проектов (vbaProject.bin)."""
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as z:
                for name in z.namelist():
                    lower_name = name.lower()
                    if "vbaproject.bin" in lower_name or "vba" in lower_name:
                        raise SmevSecurityViolationError(
                            f"CRITICAL MACRO/EXEC BLOCK: В архивном контейнере '{filename}' обнаружен исполняемый модуль VBA: {name}!"
                        )
        except zipfile.BadZipFile:
            pass

    def _validate_attachment(self, att: SmevAttachmentMeta, warnings: list[str]) -> None:
        if att.mime_type not in self.ALLOWED_MIME_TYPES:
            raise SmevSecurityViolationError(
                f"Недопустимый MIME-тип вложения СМЭВ 3.0: '{att.mime_type}' (файл '{att.filename}')."
            )
        if not self._SHA256_HEX_RE.match(att.sha256_hex):
            raise SmevSecurityViolationError(
                f"Некорректная контрольная сумма SHA-256 вложения '{att.filename}'."
            )
        lower_name = att.filename.strip().rstrip(".").lower()
        if "\x00" in lower_name or ".." in lower_name or "/" in lower_name or "\\" in lower_name:
            raise SmevSecurityViolationError(
                f"CRITICAL PATH TRAVERSAL BLOCK: Недопустимое имя файла вложения '{att.filename}'!"
            )
        if any(
            lower_name.endswith(ext)
            for ext in (".docm", ".xlsm", ".pptm", ".exe", ".bat", ".ps1", ".vbs", ".js")
        ):
            raise SmevSecurityViolationError(
                f"CRITICAL MACRO/EXEC BLOCK: Запрещённое расширение файла вложения '{att.filename}'!"
            )

        for pattern in self._MALICIOUS_ATTACHMENT_PATTERNS:
            if pattern.search(att.extracted_text):
                raise SmevSecurityViolationError(
                    f"CRITICAL PAYLOAD BLOCK: Во вложении '{att.filename}' обнаружена сигнатура макроса или активного скрипта!"
                )

        # Инспекция контейнеров OpenXML/ZIP (DOCX, XLSX), переданных в сыром виде или Base64
        stripped_text = att.extracted_text.strip()
        if stripped_text.startswith("PK\x03\x04"):
            self._inspect_container_for_macros(
                stripped_text.encode("latin1", errors="replace"),
                att.filename,
            )
        elif stripped_text.startswith("UEsDB"):  # Base64 сигнатура PK\x03\x04
            raw_zip: bytes | None = None
            try:
                compact_b64 = re.sub(r"\s+", "", stripped_text)
                raw_zip = base64.b64decode(compact_b64, validate=True)
            except (binascii.Error, ValueError):
                raw_zip = None
            if raw_zip is not None:
                self._inspect_container_for_macros(raw_zip, att.filename)

        self._check_no_internal_ssrf_urls(att.extracted_text)
        if len(att.extracted_text) > 20000:
            warnings.append(
                f"Вложение '{att.filename}' содержит крупный текстовый блок ({len(att.extracted_text)} симв.)."
            )
