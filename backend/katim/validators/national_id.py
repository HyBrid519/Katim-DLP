"""Egyptian 14-digit National ID deterministic mathematical & structural validator.

Format: `C YY MM DD GG SSSS X` (14 digits)
- `C` (`d[0]`): Century code (`2` -> 1900-1999, `3` -> 2000-2099)
- `YYMMDD` (`d[1:7]`): Real calendar birth date (leap-year aware, not in the future)
- `GG` (`d[7:9]`): Official Egyptian Civil Status Organization governorate code (`01`-`35` official list, `88` abroad)
- `SSSS` (`d[9:13]`): Civil registry serial (`!= "0000"`; `d[12]` odd = Male, even = Female)
- `X` (`d[13]`): Ministry check digit (`0`-`9`)

Explicitly suppresses false positives on 14-digit order, invoice, and support-ticket numbers.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Final

from katim.contracts.detector import EntityMatch, EntityType
from katim.normalizer.text_normalizer import NormalizedText, normalize_text

# Official Egyptian Civil Registry Governorate Codes (27 Governorates + 88 Born Abroad)
EGYPT_GOVERNORATES: Final[dict[str, str]] = {
    "01": "Cairo",
    "02": "Alexandria",
    "03": "Port Said",
    "04": "Suez",
    "11": "Damietta",
    "12": "Dakahlia",
    "13": "Sharqia",
    "14": "Qalyubia",
    "15": "Kafr El-Sheikh",
    "16": "Gharbia",
    "17": "Monufia",
    "18": "Beheira",
    "19": "Ismailia",
    "21": "Giza",
    "22": "Beni Suef",
    "23": "Fayoum",
    "24": "Minya",
    "25": "Assiut",
    "26": "Sohag",
    "27": "Qena",
    "28": "Aswan",
    "29": "Luxor",
    "31": "Red Sea",
    "32": "New Valley",
    "33": "Matrouh",
    "34": "North Sinai",
    "35": "South Sinai",
    "88": "Born Abroad",
}

# Candidate 14-digit sequences: contiguous, hyphen-grouped, or space-grouped (consistent separator)
_NID_CANDIDATE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_+])"
    r"("
    r"[23]\d{13}"
    r"|[23]\d{0,6}(?:-\d{1,7}){1,5}"
    r"|[23]\d{0,6}(?: \d{1,7}){1,4}"
    r")"
    r"(?![A-Za-z0-9_])"
)

# Negative context immediately preceding a 14-digit reference (suppresses order/invoice/ticket IDs)
_ORDER_CONTEXT_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:order|ord|invoice|inv|ticket|tkt|awb|sku|shipment|tracking|receipt|po)\s*"
    r"(?:(?:id|no\.?|num|number|ref)\s*)?(?:[#:-]\s*)?$",
    re.IGNORECASE,
)


def parse_egyptian_national_id(
    digits: str,
    *,
    reference_date: dt.date | None = None,
) -> dict[str, str | int] | None:
    """Validate a stripped 14-digit string as an Egyptian National ID.

    Returns non-PII structural metadata (`birth_year`, `governorate_code`, `governorate`, `gender`)
    if mathematically/structurally valid, or `None` otherwise.
    """
    if len(digits) != 14 or not digits.isdigit():
        return None

    century_digit = digits[0]
    if century_digit == "2":
        century_base = 1900
    elif century_digit == "3":
        century_base = 2000
    else:
        return None

    year = century_base + int(digits[1:3])
    month = int(digits[3:5])
    day = int(digits[5:7])

    try:
        birth_date = dt.date(year, month, day)
    except ValueError:
        return None

    today = reference_date or dt.date.today()
    if birth_date > today:
        return None

    gov_code = digits[7:9]
    governorate = EGYPT_GOVERNORATES.get(gov_code)
    if governorate is None:
        return None

    serial = digits[9:13]
    if serial == "0000":
        return None

    # Reject trivial uniform digit runs (e.g. 22222222222222)
    if len(set(digits)) <= 2:
        return None

    gender = "M" if int(digits[12]) % 2 == 1 else "F"
    return {
        "birth_year": year,
        "governorate_code": gov_code,
        "governorate": governorate,
        "gender": gender,
    }


class EgyptianNationalIdValidator:
    """Layer-1 detector for 14-digit Egyptian National IDs."""

    name: str = "egyptian_national_id"

    def __init__(self, *, reference_date: dt.date | None = None) -> None:
        self._reference_date = reference_date

    def detect(self, text: str | NormalizedText) -> list[EntityMatch]:
        norm = text if isinstance(text, NormalizedText) else normalize_text(text)
        matches: list[EntityMatch] = []

        for m in _NID_CANDIDATE_RE.finditer(norm.text):
            candidate = m.group(1)
            digits = candidate.replace(" ", "").replace("-", "")
            if len(digits) != 14:
                continue

            # Suppress explicit order/invoice/ticket numbers that accidentally mimic NID digits
            prefix_window = norm.text[max(0, m.start(1) - 28) : m.start(1)]
            if _ORDER_CONTEXT_RE.search(prefix_window):
                continue

            parsed = parse_egyptian_national_id(digits, reference_date=self._reference_date)
            if parsed is None:
                continue

            raw_start, raw_end = norm.raw_span(m.start(1), m.end(1))
            matches.append(
                EntityMatch(
                    entity_type=EntityType.EG_NATIONAL_ID,
                    start=raw_start,
                    end=raw_end,
                    raw_value=norm.raw[raw_start:raw_end],
                    canonical_value=digits,
                    confidence=1.0,
                    validator_name=self.name,
                    metadata=parsed,
                )
            )

        return matches
