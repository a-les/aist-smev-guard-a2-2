# src/pii/ru_gov_pii_detector.py
# Владелец: Селезнева Ольга Сергеевна (@wauwho, SC @tmafles) — Команда А2.2
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from src.models.contracts import DetectedPiiSpan, PiiEntityCategory

try:
    import onnxruntime as ort
except ImportError:  # pragma: no cover
    ort = None

# Действующие коды ОКАТО регионов РФ (первые 2 цифры серии паспорта РФ), включая 52 (Омская область)
VALID_RF_PASSPORT_OKATO_PREFIXES: frozenset[int] = frozenset(
    {
        1, 3, 4, 5, 7, 8, 10, 11, 12, 14, 15, 17, 18, 19, 20, 22, 24, 25, 26,
        27, 28, 29, 30, 32, 33, 34, 36, 37, 38, 40, 41, 42, 44, 45, 46, 47, 49,
        50, 52, 53, 54, 56, 57, 58, 60, 61, 63, 64, 65, 66, 67, 68, 69, 70, 71,
        73, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91,
        92, 93, 94, 95, 96, 97, 98, 99,
    }
)


def verify_snils_checksum(raw_digits: str) -> bool:
    """
    Математическая проверка контрольного числа СНИЛС (11 цифр) по модулю 101.
    Для номеров строго больше 001-001-998 сумма первых 9 цифр с весами 9..1 сверяется с
    последними 2 цифрами.
    """
    digits = re.sub(r"\D", "", raw_digits)
    if len(digits) != 11:
        return False
    base_num = int(digits[:9])
    if base_num <= 1001998:
        return False
    # Проверка на 3 одинаковые цифры подряд в основной части (запрещено правилами СФР/ПФР)
    for idx in range(7):
        if digits[idx] == digits[idx + 1] == digits[idx + 2]:
            return False
    weighted_sum = sum(int(digits[i]) * (9 - i) for i in range(9))
    if weighted_sum < 100:
        expected_ctrl = weighted_sum
    elif weighted_sum in (100, 101):
        expected_ctrl = 0
    else:
        rem = weighted_sum % 101
        expected_ctrl = 0 if rem == 100 else rem
    return expected_ctrl == int(digits[9:11])


def verify_inn_checksum(raw_digits: str) -> tuple[bool, PiiEntityCategory | None]:
    """
    Проверка контрольных разрядов 10-значного ИНН (ЮЛ) и 12-значного ИНН (ФЛ/ИП) по весам
    ФНС России.
    """
    digits = re.sub(r"\D", "", raw_digits)
    if len(digits) == 10 and digits[:2] != "00":
        w10 = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        ctrl10 = (sum(int(digits[i]) * w10[i] for i in range(9)) % 11) % 10
        if ctrl10 == int(digits[9]):
            return True, PiiEntityCategory.INN_UL
        return False, None
    if len(digits) == 12 and digits[:2] != "00":
        w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        ctrl11 = (sum(int(digits[i]) * w11[i] for i in range(10)) % 11) % 10
        ctrl12 = (sum(int(digits[i]) * w12[i] for i in range(11)) % 11) % 10
        if ctrl11 == int(digits[10]) and ctrl12 == int(digits[11]):
            return True, PiiEntityCategory.INN_FL
        return False, None
    return False, None


def verify_ogrn_or_ogrnip_checksum(raw_digits: str) -> tuple[bool, PiiEntityCategory | None]:
    """
    Проверка 13-значного ОГРН (остаток по модулю 11) и 15-значного ОГРНИП (остаток по
    модулю 13).
    """
    digits = re.sub(r"\D", "", raw_digits)
    if len(digits) == 13 and digits[0] in ("1", "2", "5"):
        rem = (int(digits[:12]) % 11) % 10
        if rem == int(digits[12]):
            return True, PiiEntityCategory.OGRN
    elif len(digits) == 15 and digits[0] in ("3", "4"):
        rem = (int(digits[:14]) % 13) % 10
        if rem == int(digits[14]):
            return True, PiiEntityCategory.OGRNIP
    return False, None


def verify_luhn_checksum(raw_digits: str) -> bool:
    """
    Классический алгоритм Луна (Luhn mod 10) для верификации 16-значных полисов ОМС единого образца
    и номеров банковских карт ПС «Мир» / Visa / Mastercard.
    """
    digits = re.sub(r"\D", "", raw_digits)
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    reverse_digits = [int(ch) for ch in reversed(digits)]
    for idx, d in enumerate(reverse_digits):
        if idx % 2 == 1:
            doubled = d * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += d
    return total % 10 == 0


def verify_rf_passport_series_number(raw_text: str) -> bool:
    """
    Проверка серии (4 цифры: 2 цифры ОКАТО региона + 2 цифры года выпуска бланка) и номера
    (6 цифр) паспорта РФ.
    """
    digits = re.sub(r"\D", "", raw_text)
    if len(digits) != 10:
        return False
    okato_region = int(digits[:2])
    issue_year_2d = int(digits[2:4])
    serial_num = int(digits[4:])
    if okato_region not in VALID_RF_PASSPORT_OKATO_PREFIXES:
        return False
    # Бланки паспорта РФ образца 1997 года выпускаются с 97..99 и 00..26 годов
    if not (0 <= issue_year_2d <= 27 or 97 <= issue_year_2d <= 99):
        return False
    return 100 <= serial_num <= 999999


def verify_uin_gis_gmp_checksum(raw_digits: str) -> bool:
    """
    Проверка 20-значного или 25-значного УИН (Уникального идентификатора начисления ГИС ГМП)
    по циклическим весам 1..10 согласно Приказу Минфина России № 107н.
    """
    digits = re.sub(r"\D", "", raw_digits)
    if len(digits) not in (20, 25) or digits.startswith("0000"):
        return False
    # Отличаем 20-значный УИН от 20-значного банковского счёта (40817/40820/42301/40702 с
    # кодом валюты 810/643)
    if len(digits) == 20 and digits[:5] in (
        "40817", "40820", "42301", "42302", "42303", "42304", "42305", "42306", "42307",
        "40702", "40602", "40502", "30101",
    ) and digits[5:8] in ("810", "643", "840", "978"):
        return False
    n = len(digits) - 1
    weighted_sum = sum(int(digits[i]) * ((i % 10) + 1) for i in range(n))
    ctrl = weighted_sum % 11
    if ctrl == 10:
        weighted_sum_shift = sum(int(digits[i]) * (((i + 2) % 10) + 1) for i in range(n))
        ctrl = weighted_sum_shift % 11
        if ctrl == 10:
            ctrl = 0
    return ctrl == int(digits[n])


def verify_ru_bank_account_20d(raw_digits: str, bik_digits: str | None = None) -> bool:
    """
    Проверка 20-значного расчётного / лицевого банковского счёта РФ по Положению Банка России № 809-П:
    - балансовые счета первого-второго порядка: 40817, 40820, 42301..42307 (физлица),
      40702, 40602, 40502 (юрлица/ГОС);
    - код валюты в разрядах 6..8: 810 (признак рубля), 643 (RUB), 840 (USD), 978 (EUR);
    - при наличии 9-значного БИК банка (`04...`) проверяется контрольный ключ ЦБ РФ с
      весами (7, 1, 3).
    """
    digits = re.sub(r"\D", "", raw_digits)
    if len(digits) != 20:
        return False
    valid_prefixes = (
        "40817", "40820", "42301", "42302", "42303", "42304", "42305", "42306", "42307",
        "40702", "40602", "40502", "30101",
    )
    if digits[:5] not in valid_prefixes:
        return False
    if digits[5:8] not in ("810", "643", "840", "978"):
        return False
    if bik_digits is not None:
        bik = re.sub(r"\D", "", bik_digits)
        if len(bik) == 9 and bik.startswith("04"):
            chk_str = bik[-3:] + digits
            weights_cbr = (7, 1, 3)
            cbr_sum = sum(int(chk_str[i]) * weights_cbr[i % 3] for i in range(23))
            return (cbr_sum % 10) == 0
    return True


_SURNAME_SUFFIX_RE = re.compile(
    r"(?:овым|евым|ёвым|иным|ыным|ским|цким|овой|евой|ёвой|иной|ыной|ской|цкой|"
    r"скому|цкому|ского|цкого|ском|цком|ову|еву|ёву|ину|ыну|ова|ева|ёва|ина|ына|"
    r"ове|еве|ёве|ине|ыне|ская|цкая|ский|цкий|ов|ев|ёв|ин|ын|ой|ий|ая|яя)$"
)
_FIRSTNAME_SUFFIX_RE = re.compile(
    r"(?:ией|еем|ием|ьем|ом|ем|ём|ой|ей|ёй|ею|ея|ее|ию|ия|ие|ий|ью|ья|ье|ии|ам|ям|ах|ях|а|"
    r"я|у|ю|е|и|ы|й|ь)$"
)
_PATRONYMIC_F_RE = re.compile(
    r"(?:иничной|иничне|иничны|иничну|инична|овной|евной|ичной|овне|евне|ичне|овны|евны|"
    r"ичны|овну|евну|ичну|овна|евна|ична)$"
)
_PATRONYMIC_M_RE = re.compile(
    r"(?:овичем|евичем|ичем|овича|евича|ича|овичу|евичу|ичу|овиче|евиче|иче|ович|евич|ич)$"
)


def normalize_ru_fio_canonical_key(raw_fio: str) -> str:
    """
    Морфологическая канонизация русского ФИО («Фамилия Имя Отчество») во всех 6 падежах
    для гарантированной кореференции внутри одной сессии (`<PERSON_01>`):
    - Пол однозначно определяется по суффиксу отчества (`-ович/-евич/-ич` vs `-овна/-евна/-ична`),
    поэтому мужской родительный падеж («Иванова Сергея Петровича») и именительный падеж
    («Иванов Сергей Петрович») приводятся к единому ключу `m:иван:серге:петр`, но никогда
    не сливаются с женским ФИО («Иванова Ольга Петровна» -> `f:иван:ольг:петр`) или
    однофамильцем с другим отчеством («Иванов Сергей Николаевич» -> `m:иван:серге:никола`).
    """
    words = [w.lower().replace("ё", "е") for w in raw_fio.strip().split() if w]
    if len(words) != 3:
        return " ".join(words)
    sur, first, patr = words
    if _PATRONYMIC_F_RE.search(patr):
        gender = "f"
        patr_stem = _PATRONYMIC_F_RE.sub("", patr)
    elif _PATRONYMIC_M_RE.search(patr):
        gender = "m"
        patr_stem = _PATRONYMIC_M_RE.sub("", patr)
    else:
        gender = "u"
        patr_stem = patr
    sur_stem = _SURNAME_SUFFIX_RE.sub("", sur) or sur
    first_stem = _FIRSTNAME_SUFFIX_RE.sub("", first) or first
    patr_stem = _FIRSTNAME_SUFFIX_RE.sub("", patr_stem) or patr_stem
    return f"{gender}:{sur_stem}:{first_stem}:{patr_stem}"


class RuGovPiiHybridDetector:
    """
    Промышленный гибридный детектор ПДн граждан (152-ФЗ) для шлюза «Щит-АИСТ / СМЭВ-Guard».
    Комбинирует:
    1) Математические верификаторы государственных идентификаторов РФ (СНИЛС, ИНН, ОГРН,
    Луна, ОКАТО, УИН, Счёт ЦБ РФ);
    2) Морфологические шаблоны русских ФИО (включая косвенные падежи: родительный,
    дательный, творительный, предложный), адресов г. Омска и Омской области и
    специальных медицинских сведений (ст. 10 152-ФЗ);
    3) Квантованную модель RuModernBERT-NER в формате ONNX Runtime INT8 (при наличии весов
    на VM 221).
    """

    # Паттерны кандидатов для последующей математической фильтрации
    _ZW = r"[\u200b-\u200d\ufeff\u00ad]*"
    _SNILS_RE = re.compile(
        rf"(?<!\d)(\d{_ZW}\d{_ZW}\d{_ZW}[-\s]?{_ZW}\d{_ZW}\d{_ZW}\d{_ZW}[-\s]?{_ZW}"
        rf"\d{_ZW}\d{_ZW}\d{_ZW}[-\s]?{_ZW}\d{_ZW}\d)(?!\d)"
    )
    _INN_OGRN_UIN_RE = re.compile(
        r"(?<!\d)(\d{10}|\d{12}|\d{13}|\d{15}|\d{20}|\d{25})(?!\d)"
    )
    _SPACED_INN_RE = re.compile(
        r"(?<!\d)(\d{4}[\s-]\d{4}[\s-]\d{4}|\d{4}[\s-]\d{4}[\s-]\d{2}(?:[\s-]\d{2})?|\d{4}[\s-]\d{6}(?:[\s-]\d{2})?)(?!\d)"
    )
    _CARD_OR_OMS_RE = re.compile(
        r"(?<!\d)(\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4})(?!\d)"
    )
    _PASSPORT_CONTEXT_RE = re.compile(
        r"(?:паспорт[ауом]?|серия\s+и\s+номер|док(?:умент)?\s*№?)(?:\s+серия)?\s*[:№]?\s*"
        # Фикс краш-бага: прежняя группа (?:[\s№-]|(?:\s+номер\s+))* имела перекрывающиеся
        # ветки (пробел съедался обоими вариантами) — экспоненциальный backtracking
        # (зависание ОС при неудачном совпадении). Последовательная форма снимает неоднозначность.
        r"(\d{2}[-\s]?\d{2}[\s№-]*(?:номер[\s№-]+)*\d{6})(?!\d)",
        re.IGNORECASE,
    )
    _PASSPORT_BARE_RE = re.compile(r"(?<!\d)(\d{2}[-\s]\d{2}[-\s]\d{6})(?!\d)")
    _CADASTRAL_RE = re.compile(r"\b(\d{2}:\d{2}:\d{6,7}:\d{1,6})\b")
    _PHONE_RU_RE = re.compile(
        r"(?<!\d)(?:\+7|8)[\s(-]*(\d{3})[\s)-]*(\d{3})[\s-]*(\d{2})[\s-]*(\d{2})(?!\d)"
    )
    _EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,10}\b")

    # Морфологический шаблон русских ФИО во всех падежах + дефисные/редкие фамилии + CAPS + инициалы + 2-словное ФИО
    _FIO_CASE_RE = re.compile(
        r"\b((?:[А-ЯЁ][а-яё]{1,20}-)?[А-ЯЁ][а-яё]{2,24})\s+"
        r"([А-ЯЁ][а-яё]{2,18})\s+"
        r"([А-ЯЁ][а-яё]{2,20}(?:ович|евич|ич|овна|евна|ична|инична|"
        r"овича|евича|ича|овны|евны|ичны|иничны|"
        r"овичу|евичу|ичу|овне|евне|ичне|иничне|"
        r"овичем|евичем|ичем|овной|евной|ичной|иничной|"
        r"овиче|евиче|иче|овну|евну|ичну|иничну))\b"
    )
    _FIO_CAPS_RE = re.compile(
        r"\b((?:[А-ЯЁ]{2,20}-)?[А-ЯЁ]{2,24})\s+"
        r"([А-ЯЁ]{2,18})\s+"
        r"([А-ЯЁ]{2,20}(?:ОВИЧ|ЕВИЧ|ИЧ|ОВНА|ЕВНА|ИЧНА|ИНИЧНА|"
        r"ОВИЧА|ЕВИЧА|ИЧА|ОВНЫ|ЕВНЫ|ИЧНЫ|ИНИЧНЫ|"
        r"ОВИЧУ|ЕВИЧУ|ИЧУ|ОВНЕ|ЕВНЕ|ИЧНЕ|ИНИЧНЕ|"
        r"ОВИЧЕМ|ЕВИЧЕМ|ИЧЕМ|ОВНОЙ|ЕВНОЙ|ИЧНОЙ|ИНИЧНОЙ|"
        r"ОВИЧЕ|ЕВИЧЕ|ИЧЕ|ОВНУ|ЕВНУ|ИЧНУ|ИНИЧНУ))\b"
    )
    _FIO_INITIALS_BEFORE_RE = re.compile(
        r"\b([А-ЯЁ]\.(?:\s*[А-ЯЁ]\.)?)\s+"
        r"((?:[А-ЯЁ][а-яё]{1,20}-)?[А-ЯЁ][а-яё]{2,24}(?:ов|ев|ёв|ин|ын|ский|цкий|ой|ий|ко|ук|юк|ич|ова|ева|ёва|"
        r"ина|ына|ская|цкая|ая|яя|ову|еву|ёву|ину|ыну|скому|цкому|овой|евой|ёвой|иной|ыной|"
        r"ской|цкой|ого|его|ому|ему|ую|юю|овым|евым|ёвым|иным|ыным|ским|цким|ым|им|ове|еве|ёве|ине|ыне))\b"
    )
    _FIO_FIRST_PATR_SUR_RE = re.compile(
        r"\b([А-ЯЁ][а-яё]{2,18})\s+"
        r"([А-ЯЁ][а-яё]{2,20}(?:ович|евич|ич|овна|евна|ична|инична|"
        r"овича|евича|ича|овны|евны|ичны|иничны|"
        r"овичу|евичу|ичу|овне|евне|ичне|иничне|"
        r"овичем|евичем|ичем|овной|евной|ичной|иничной|"
        r"овиче|евиче|иче|овну|евну|ичну|иничну))\s+"
        r"([А-ЯЁ][а-яё]{2,24}(?:ов|ев|ёв|ин|ын|ский|цкий|ой|ий|ко|ук|юк|ич|ова|ева|ёва|"
        r"ина|ына|ская|цкая|ая|яя|ову|еву|ёву|ину|ыну|скому|цкому|овой|евой|ёвой|иной|ыной|"
        r"ской|цкой|ого|его|ому|ему|ую|юю|овым|евым|ёвым|иным|ыным|ским|цким|ым|им|ове|еве|ёве|ине|ыне))\b"
    )
    _FIO_INITIALS_RE = re.compile(
        r"\b([А-ЯЁ][а-яё]{2,24}(?:ов|ев|ёв|ин|ын|ский|цкий|ой|ий|ко|ук|юк|ич|ова|ева|ёва|"
        r"ина|ына|ская|цкая|ая|яя|ову|еву|ёву|ину|ыну|скому|цкому|овой|евой|ёвой|иной|ыной|"
        r"ской|цкой|ого|его|ому|ему|ую|юю|овым|евым|ёвым|иным|ыным|ским|цким|ым|им|ове|еве|ёве|ине|ыне))\s+"
        r"([А-ЯЁ]\.(?:\s*[А-ЯЁ]\.)?)"
    )
    _FIO_NAME_PATR_RE = re.compile(
        r"\b([А-ЯЁ][а-яё]{2,18})\s+"
        r"([А-ЯЁ][а-яё]{2,20}(?:ович|евич|ич|овна|евна|ична|инична|"
        r"овича|евича|ича|овны|евны|ичны|иничны|"
        r"овичу|евичу|ичу|овне|евне|ичне|иничне|"
        r"овичем|евичем|ичем|овной|евной|ичной|иничной|"
        r"овиче|евиче|иче|овну|евну|ичну|иничну))\b"
    )
    _FIO_TWO_WORD_RE = re.compile(
        r"\b([А-ЯЁ][а-яё]{2,18})\s+"
        r"([А-ЯЁ][а-яё]{2,24}(?:ов|ев|ёв|ин|ын|ова|ева|ёва|ина|ына|ову|еву|ёву|ину|ыну|"
        r"овой|евой|ёвой|иной|ыной|овым|евым|ёвым|иным|ыным|ове|еве|ёве|ине|ыне))\b"
    )
    _FIO_SUR_FIRST_RE = re.compile(
        r"\b([А-ЯЁ][а-яё]{2,24}(?:ов|ев|ёв|ин|ын|ова|ева|ёва|ина|ына|ову|еву|ёву|ину|ыну|"
        r"овой|евой|ёвой|иной|ыной|овым|евым|ёвым|иным|ыным|ове|еве|ёве|ине|ыне))\s+"
        r"([А-ЯЁ][а-яё]{2,18})\b"
    )
    _FIO_NON_PERSON_STOPWORDS = frozenset(
        {
            "омская", "омской", "омскую", "омском", "россии", "россия", "федерации",
            "федеральный", "область", "области", "район", "района", "город", "города",
            "закон", "указ", "приказ", "кодекс", "улица", "проспект", "министерство",
            "департамент", "комитет", "правительство", "управление", "администрация",
            "отдел", "кадров", "товарищество", "собственников", "союз", "ветеранов",
            "заявитель", "представитель", "гражданин", "гражданка", "документ",
            "документов", "паспорт", "снилс", "адрес", "телефон", "областной",
            "городской", "районный", "государственный", "муниципальный", "округ",
            "центр", "центра", "служба", "службы", "инспекция", "фонд", "банк",
            "улице", "улицы", "улицу", "улицей", "проспекте", "проспекта",
            "бульваре", "бульвара", "переулке", "переулка", "автор",
        }
    )

    # Шаблон адресов г. Омска и районов Омской области
    _ADDRESS_OMSK_RE = re.compile(
        r"(?:(?:г\.?\s*Омск|Омская\s+обл(?:асть)?|р-н\s+[А-ЯЁ][а-яё]+)\s*,\s*)?"
        r"(?:ул\.?|улица|пр(?:-?т)?\.?|проспект|б-р|бульвар|пер\.?|переулок|мкр\.?)\s*"
        r"[А-ЯЁ0-9][А-ЯЁа-яё0-9\s.\-]{2,35},\s*д(?:ом)?\.?\s*\d+[А-Яа-я0-9/-]*"
        r"(?:\s*,\s*кв(?:артира)?\.?\s*\d+)?",
        re.IGNORECASE,
    )

    # Специальная категория ПДн о состоянии здоровья / инвалидности (ст. 10 152-ФЗ)
    _MEDICAL_SPECIAL_RE = re.compile(
        r"\b(?:инвалид(?:ность|а|у)?\s*(?:I{1,3}|[123])\s*группы|диагноз[ауом]?\s+[А-ЯЁA-Z0-9.-]{3,25}|"
        r"МКБ-10\s*[:№]?\s*[A-Z]\d{2}(?:\.\d)?|листок\s+нетрудоспособности\s*№?\s*\d{8,14})\b",
        re.IGNORECASE,
    )

    def __init__(self, onnx_model_path: str | None = None) -> None:
        self.onnx_model_path = onnx_model_path or os.getenv(
            "AIST_PII_ONNX_PATH",
            "checkpoints/ru_modernbert_pii_int8/model_quantized.onnx",
        )
        self._ort_session: Any | None = None
        self._ort_tokenizer: Any | None = None
        self._id2label: dict[int, str] = {}
        model_file = Path(self.onnx_model_path)
        if ort is not None and model_file.is_file():
            providers = ["CUDAExecutionProvider", "CPUExecutionProvider"]
            self._ort_session = ort.InferenceSession(self.onnx_model_path, providers=providers)
            try:
                from transformers import AutoTokenizer

                self._ort_tokenizer = AutoTokenizer.from_pretrained(str(model_file.parent))
                meta_file = model_file.parent / "export_metadata.json"
                if meta_file.is_file():
                    import json

                    labels = json.loads(meta_file.read_text(encoding="utf-8")).get("bio_labels", [])
                    self._id2label = {i: lbl for i, lbl in enumerate(labels)}
            except Exception:
                self._ort_tokenizer = None

    def _detect_onnx_ner_spans(self, text: str) -> list[DetectedPiiSpan]:
        """Запускает инференс RuModernBERT-NER ONNX INT8 при наличии весов и токенизатора."""
        if self._ort_session is None or self._ort_tokenizer is None or not text.strip():
            return []
        try:
            import numpy as np

            enc = self._ort_tokenizer(
                text,
                return_offsets_mapping=True,
                truncation=True,
                max_length=512,
                return_tensors="np",
            )
            offsets = enc.pop("offset_mapping")[0]
            feed = {
                inp.name: enc[inp.name].astype(np.int64)
                for inp in self._ort_session.get_inputs()
                if inp.name in enc
            }
            logits = self._ort_session.run(None, feed)[0][0]
            pred_ids = np.argmax(logits, axis=-1)
            cat_map = {c.value: c for c in PiiEntityCategory}
            spans: list[DetectedPiiSpan] = []
            cur_cat: PiiEntityCategory | None = None
            cur_start = -1
            cur_end = -1
            for tok_idx, (start, end) in enumerate(offsets):
                if start == end:
                    continue
                tag = self._id2label.get(int(pred_ids[tok_idx]), "O")
                if tag.startswith("B-"):
                    if cur_cat is not None:
                        raw_val = text[cur_start:cur_end]
                        spans.append(
                            DetectedPiiSpan(
                                category=cur_cat,
                                raw_value=raw_val,
                                normalized_value=raw_val,
                                char_start=cur_start,
                                char_end=cur_end,
                                confidence=0.90,
                                checksum_verified=False,
                                detector_source="ONNX_MODERNBERT_NER",
                            )
                        )
                    cat = cat_map.get(tag[2:])
                    if cat is not None:
                        cur_cat, cur_start, cur_end = cat, int(start), int(end)
                    else:
                        cur_cat = None
                elif tag.startswith("I-") and cur_cat is not None and tag[2:] == cur_cat.value:
                    cur_end = int(end)
                else:
                    if cur_cat is not None:
                        raw_val = text[cur_start:cur_end]
                        spans.append(
                            DetectedPiiSpan(
                                category=cur_cat,
                                raw_value=raw_val,
                                normalized_value=raw_val,
                                char_start=cur_start,
                                char_end=cur_end,
                                confidence=0.90,
                                checksum_verified=False,
                                detector_source="ONNX_MODERNBERT_NER",
                            )
                        )
                        cur_cat = None
            if cur_cat is not None:
                raw_val = text[cur_start:cur_end]
                spans.append(
                    DetectedPiiSpan(
                        category=cur_cat,
                        raw_value=raw_val,
                        normalized_value=raw_val,
                        char_start=cur_start,
                        char_end=cur_end,
                        confidence=0.90,
                        checksum_verified=False,
                        detector_source="ONNX_MODERNBERT_NER",
                    )
                )
            return spans
        except Exception:
            return []

    def detect_all_pii(self, text: str) -> list[DetectedPiiSpan]:
        """
        Извлекает и математически верифицирует все сущности ПДн из текста обращения гражданина.
        Возвращает непересекающийся отсортированный список спанов с разрешением коллизий в пользу
        математически верифицированных и более длинных совпадений.
        """
        candidates: list[DetectedPiiSpan] = []

        # 1. СНИЛС (проверка по модулю 101)
        for m in self._SNILS_RE.finditer(text):
            raw = m.group(1)
            digits = re.sub(r"\D", "", raw)
            if verify_snils_checksum(digits):
                candidates.append(
                    DetectedPiiSpan(
                        category=PiiEntityCategory.SNILS,
                        raw_value=raw,
                        normalized_value=digits,
                        char_start=m.start(1),
                        char_end=m.end(1),
                        confidence=1.0,
                        checksum_verified=True,
                        detector_source="MATH_CHECKSUM",
                    )
                )

        # 2. ИНН (10/12), ОГРН (13), ОГРНИП (15), Банковский счёт (20) и УИН ГИС ГМП (20/25)
        for m in self._INN_OGRN_UIN_RE.finditer(text):
            raw = m.group(1)
            if len(raw) in (10, 12):
                clause_prefix = re.split(r"[,;\n.]", text[max(0, m.start(1) - 48) : m.start(1)].lower())[-1]
                passport_pos = max(
                    clause_prefix.rfind("паспорт"),
                    clause_prefix.rfind("серия"),
                    clause_prefix.rfind("удостовер"),
                )
                inn_pos = clause_prefix.rfind("инн")
                if len(raw) == 10 and passport_pos > inn_pos and verify_rf_passport_series_number(raw):
                    continue
                ok, cat = verify_inn_checksum(raw)
                if ok and cat is not None:
                    candidates.append(
                        DetectedPiiSpan(
                            category=cat,
                            raw_value=raw,
                            normalized_value=raw,
                            char_start=m.start(1),
                            char_end=m.end(1),
                            confidence=1.0,
                            checksum_verified=True,
                            detector_source="MATH_CHECKSUM",
                        )
                    )
            elif len(raw) in (13, 15):
                ok, cat = verify_ogrn_or_ogrnip_checksum(raw)
                if ok and cat is not None:
                    candidates.append(
                        DetectedPiiSpan(
                            category=cat,
                            raw_value=raw,
                            normalized_value=raw,
                            char_start=m.start(1),
                            char_end=m.end(1),
                            confidence=1.0,
                            checksum_verified=True,
                            detector_source="MATH_CHECKSUM",
                        )
                    )
            elif len(raw) == 20 and verify_ru_bank_account_20d(raw):
                candidates.append(
                    DetectedPiiSpan(
                        category=PiiEntityCategory.BANK_ACCOUNT_20D,
                        raw_value=raw,
                        normalized_value=raw,
                        char_start=m.start(1),
                        char_end=m.end(1),
                        confidence=0.99,
                        checksum_verified=True,
                        detector_source="MATH_CHECKSUM",
                    )
                )
            elif len(raw) in (20, 25) and verify_uin_gis_gmp_checksum(raw):
                candidates.append(
                    DetectedPiiSpan(
                        category=PiiEntityCategory.UIN_GIS_GMP,
                        raw_value=raw,
                        normalized_value=raw,
                        char_start=m.start(1),
                        char_end=m.end(1),
                        confidence=1.0,
                        checksum_verified=True,
                        detector_source="MATH_CHECKSUM",
                    )
                )

        # 2.1 Пробельные/дефисные 10- и 12-значные ИНН (например, 5503 0467 30)
        for m in self._SPACED_INN_RE.finditer(text):
            raw = m.group(1)
            digits = re.sub(r"\D", "", raw)
            clause_prefix = re.split(r"[,;\n.]", text[max(0, m.start(1) - 48) : m.start(1)].lower())[-1]
            passport_pos = max(clause_prefix.rfind("паспорт"), clause_prefix.rfind("серия"))
            inn_pos = clause_prefix.rfind("инн")
            if len(digits) == 10 and passport_pos > inn_pos and verify_rf_passport_series_number(digits):
                continue
            ok, cat = verify_inn_checksum(digits)
            if ok and cat is not None:
                candidates.append(
                    DetectedPiiSpan(
                        category=cat,
                        raw_value=raw,
                        normalized_value=digits,
                        char_start=m.start(1),
                        char_end=m.end(1),
                        confidence=0.99,
                        checksum_verified=True,
                        detector_source="MATH_CHECKSUM",
                    )
                )

        # 3. Полисы ОМС единого образца (16 цифр) и банковские карты «Мир» (2200..2204) по Луну
        for m in self._CARD_OR_OMS_RE.finditer(text):
            raw = m.group(1)
            digits = re.sub(r"\D", "", raw)
            if len(digits) == 16 and verify_luhn_checksum(digits):
                context_prefix = text[max(0, m.start(1) - 48) : m.start(1)].lower()
                clause_prefix = re.split(r"[,;\n.]", context_prefix)[-1]
                oms_pos = max(clause_prefix.rfind("омс"), clause_prefix.rfind("полис"))
                card_pos = max(
                    clause_prefix.rfind("карт"),
                    clause_prefix.rfind("мир"),
                    clause_prefix.rfind("visa"),
                    clause_prefix.rfind("mastercard"),
                )
                is_card = digits.startswith(("2200", "2201", "2202", "2203", "2204", "4", "5"))
                if card_pos > oms_pos:
                    cat = PiiEntityCategory.BANK_CARD_MIR
                elif oms_pos > card_pos or not is_card:
                    cat = PiiEntityCategory.OMS_POLICY
                else:
                    cat = PiiEntityCategory.BANK_CARD_MIR
                candidates.append(
                    DetectedPiiSpan(
                        category=cat,
                        raw_value=raw,
                        normalized_value=digits,
                        char_start=m.start(1),
                        char_end=m.end(1),
                        confidence=0.99,
                        checksum_verified=True,
                        detector_source="MATH_CHECKSUM",
                    )
                )

        # 4. Паспорта РФ (с проверкой кода региона ОКАТО и года бланка)
        for regex in (self._PASSPORT_CONTEXT_RE, self._PASSPORT_BARE_RE):
            for m in regex.finditer(text):
                raw = m.group(1)
                digits = re.sub(r"\D", "", raw)
                if verify_rf_passport_series_number(digits):
                    candidates.append(
                        DetectedPiiSpan(
                            category=PiiEntityCategory.PASSPORT_RF,
                            raw_value=raw,
                            normalized_value=digits,
                            char_start=m.start(1),
                            char_end=m.end(1),
                            confidence=0.98,
                            checksum_verified=True,
                            detector_source="MATH_CHECKSUM",
                        )
                    )

        # 5. Кадастровые номера (например, 55:36:090102:2145)
        for m in self._CADASTRAL_RE.finditer(text):
            raw = m.group(1)
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.CADASTRAL_NUM,
                    raw_value=raw,
                    normalized_value=raw,
                    char_start=m.start(1),
                    char_end=m.end(1),
                    confidence=0.99,
                    checksum_verified=True,
                    detector_source="MATH_CHECKSUM",
                )
            )

        # 6. Телефоны РФ и Email
        for m in self._PHONE_RU_RE.finditer(text):
            raw = m.group(0)
            norm = "+7" + "".join(m.groups())
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.PHONE_RU,
                    raw_value=raw,
                    normalized_value=norm,
                    char_start=m.start(0),
                    char_end=m.end(0),
                    confidence=0.97,
                    checksum_verified=True,
                    detector_source="HYBRID_ENSEMBLE",
                )
            )

        for m in self._EMAIL_RE.finditer(text):
            raw = m.group(0)
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.EMAIL,
                    raw_value=raw,
                    normalized_value=raw.lower(),
                    char_start=m.start(0),
                    char_end=m.end(0),
                    confidence=0.99,
                    checksum_verified=True,
                    detector_source="HYBRID_ENSEMBLE",
                )
            )

        # 7. ФИО (3-словные в падежах в обоих порядках, CAPS, инициалы, Имя+Отчество и 2-словные), адреса и мед. сведения
        for m in self._FIO_CASE_RE.finditer(text):
            if m.group(1).lower() in self._FIO_NON_PERSON_STOPWORDS:
                continue
            raw = m.group(0)
            stem_key = normalize_ru_fio_canonical_key(raw)
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.PERSON_FIO,
                    raw_value=raw,
                    normalized_value=stem_key,
                    char_start=m.start(0),
                    char_end=m.end(0),
                    confidence=0.97,
                    checksum_verified=False,
                    detector_source="HYBRID_ENSEMBLE",
                )
            )

        for m in self._FIO_CAPS_RE.finditer(text):
            if m.group(1).lower() in self._FIO_NON_PERSON_STOPWORDS:
                continue
            raw = m.group(0)
            stem_key = normalize_ru_fio_canonical_key(raw)
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.PERSON_FIO,
                    raw_value=raw,
                    normalized_value=stem_key,
                    char_start=m.start(0),
                    char_end=m.end(0),
                    confidence=0.96,
                    checksum_verified=False,
                    detector_source="HYBRID_ENSEMBLE",
                )
            )

        for m in self._FIO_INITIALS_BEFORE_RE.finditer(text):
            if m.group(2).lower() in self._FIO_NON_PERSON_STOPWORDS:
                continue
            raw = m.group(0)
            sur_stem = _SURNAME_SUFFIX_RE.sub("", m.group(2).lower().replace("ё", "е")) or m.group(2).lower()
            initials = re.sub(r"\s+", "", m.group(1).lower().replace("ё", "е"))
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.PERSON_FIO,
                    raw_value=raw,
                    normalized_value=f"init:{sur_stem}:{initials}",
                    char_start=m.start(0),
                    char_end=m.end(0),
                    confidence=0.95,
                    checksum_verified=False,
                    detector_source="HYBRID_ENSEMBLE",
                )
            )

        for m in self._FIO_FIRST_PATR_SUR_RE.finditer(text):
            first, patr, sur = m.group(1), m.group(2), m.group(3)
            if first.lower() in self._FIO_NON_PERSON_STOPWORDS:
                continue
            raw = m.group(0)
            stem_key = normalize_ru_fio_canonical_key(f"{sur} {first} {patr}")
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.PERSON_FIO,
                    raw_value=raw,
                    normalized_value=stem_key,
                    char_start=m.start(0),
                    char_end=m.end(0),
                    confidence=0.97,
                    checksum_verified=False,
                    detector_source="HYBRID_ENSEMBLE",
                )
            )

        for m in self._FIO_INITIALS_RE.finditer(text):
            if m.group(1).lower() in self._FIO_NON_PERSON_STOPWORDS:
                continue
            raw = m.group(0)
            sur_stem = _SURNAME_SUFFIX_RE.sub("", m.group(1).lower().replace("ё", "е")) or m.group(1).lower()
            initials = re.sub(r"\s+", "", m.group(2).lower().replace("ё", "е"))
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.PERSON_FIO,
                    raw_value=raw,
                    normalized_value=f"init:{sur_stem}:{initials}",
                    char_start=m.start(0),
                    char_end=m.end(0),
                    confidence=0.95,
                    checksum_verified=False,
                    detector_source="HYBRID_ENSEMBLE",
                )
            )

        for m in self._FIO_NAME_PATR_RE.finditer(text):
            w1, w2 = m.group(1).lower(), m.group(2).lower()
            if w1 in self._FIO_NON_PERSON_STOPWORDS:
                continue
            raw = m.group(0)
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.PERSON_FIO,
                    raw_value=raw,
                    normalized_value=f"np:{w1.replace('ё', 'е')}:{w2.replace('ё', 'е')}",
                    char_start=m.start(0),
                    char_end=m.end(0),
                    confidence=0.92,
                    checksum_verified=False,
                    detector_source="HYBRID_ENSEMBLE",
                )
            )

        for m in self._FIO_TWO_WORD_RE.finditer(text):
            w1, w2 = m.group(1).lower(), m.group(2).lower()
            if w1 in self._FIO_NON_PERSON_STOPWORDS or w2 in self._FIO_NON_PERSON_STOPWORDS:
                continue
            raw = m.group(0)
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.PERSON_FIO,
                    raw_value=raw,
                    normalized_value=f"2w:{w1.replace('ё', 'е')}:{w2.replace('ё', 'е')}",
                    char_start=m.start(0),
                    char_end=m.end(0),
                    confidence=0.88,
                    checksum_verified=False,
                    detector_source="HYBRID_ENSEMBLE",
                )
            )

        for m in self._FIO_SUR_FIRST_RE.finditer(text):
            w1, w2 = m.group(1).lower(), m.group(2).lower()
            if w1 in self._FIO_NON_PERSON_STOPWORDS or w2 in self._FIO_NON_PERSON_STOPWORDS:
                continue
            raw = m.group(0)
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.PERSON_FIO,
                    raw_value=raw,
                    normalized_value=f"2w:{w2.replace('ё', 'е')}:{w1.replace('ё', 'е')}",
                    char_start=m.start(0),
                    char_end=m.end(0),
                    confidence=0.88,
                    checksum_verified=False,
                    detector_source="HYBRID_ENSEMBLE",
                )
            )

        for m in self._ADDRESS_OMSK_RE.finditer(text):
            raw = m.group(0).strip()
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.ADDRESS_OMSK,
                    raw_value=raw,
                    normalized_value=re.sub(r"\s+", " ", raw.lower()),
                    char_start=m.start(0),
                    char_end=m.end(0),
                    confidence=0.94,
                    checksum_verified=False,
                    detector_source="HYBRID_ENSEMBLE",
                )
            )

        for m in self._MEDICAL_SPECIAL_RE.finditer(text):
            raw = m.group(0).strip()
            candidates.append(
                DetectedPiiSpan(
                    category=PiiEntityCategory.MEDICAL_SPECIAL_152FZ,
                    raw_value=raw,
                    normalized_value=raw.lower(),
                    char_start=m.start(0),
                    char_end=m.end(0),
                    confidence=0.95,
                    checksum_verified=False,
                    detector_source="HYBRID_ENSEMBLE",
                )
            )

        candidates.extend(self._detect_onnx_ner_spans(text))
        return self._resolve_overlapping_spans(candidates)

    @staticmethod
    def _resolve_overlapping_spans(spans: list[DetectedPiiSpan]) -> list[DetectedPiiSpan]:
        """
        Устраняет пересечения спанов: приоритет отдаётся спанам с математически подтверждённой
        контрольной суммой и наибольшей длиной.
        """
        sorted_spans = sorted(
            spans,
            key=lambda s: (
                s.char_start,
                -(1 if s.checksum_verified else 0),
                -s.confidence,
                -(s.char_end - s.char_start),
            ),
        )
        resolved: list[DetectedPiiSpan] = []
        for span in sorted_spans:
            if not resolved:
                resolved.append(span)
                continue
            prev = resolved[-1]
            if span.char_start >= prev.char_end:
                resolved.append(span)
            else:
                prev_len = prev.char_end - prev.char_start
                curr_len = span.char_end - span.char_start
                if (span.checksum_verified and not prev.checksum_verified) or (
                    span.checksum_verified == prev.checksum_verified
                    and (
                        span.confidence > prev.confidence
                        or (span.confidence == prev.confidence and curr_len > prev_len)
                    )
                ):
                    resolved[-1] = span
        return resolved
