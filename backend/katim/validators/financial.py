"""Financial validators: Egyptian IBAN (ISO 13616 MOD-97) & Payment Cards (Luhn + Meeza/Visa/MC/Amex)."""

from __future__ import annotations

import re
from typing import Final

from katim.contracts.detector import EntityMatch, EntityType
from katim.normalizer.text_normalizer import NormalizedText, normalize_text

# Egyptian IBAN: "EG" + 27 digits = 29 alphanumeric chars (contiguous or space/hyphen-grouped)
_EG_IBAN_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"([Ee][Gg]\d{2}(?:[ -]?\d){25})"
    r"(?![A-Za-z0-9_])"
)

# Payment card PAN candidates: 13-19 digits, contiguous or standard space/hyphen groups
_CARD_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_+])"
    r"("
    r"\d{13,19}"
    r"|\d{4}(?: \d{4}){2,3}(?: \d{1,3})?"
    r"|\d{4}(?:-\d{4}){2,3}(?:-\d{1,3})?"
    r"|\d{4}[ -]\d{6}[ -]\d{5}"
    r")"
    r"(?![A-Za-z0-9_])"
)


def validate_egyptian_iban(iban: str) -> bool:
    """Verify a 29-character Egyptian IBAN (`EG` + 27 digits) via ISO 13616 `MOD-97 == 1`."""
    clean = iban.replace(" ", "").replace("-", "").upper()
    if len(clean) != 29 or not clean.startswith("EG") or not clean[2:].isdigit():
        return False

    rearranged = clean[4:] + clean[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(numeric) % 97 == 1


def luhn_checksum_valid(digits: str) -> bool:
    """Verify a numeric PAN string using the ISO/IEC 7812 Luhn checksum algorithm."""
    if not digits.isdigit() or len(digits) < 13 or len(digits) > 19:
        return False
    if len(set(digits)) == 1:
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def classify_card_scheme(digits: str) -> str | None:
    """Classify card network by BIN/IIN prefix & valid PAN length (including Egyptian Meeza)."""
    length = len(digits)
    if not digits.isdigit():
        return None

    # Egyptian National Payment Scheme — Meeza (507803..507810 / 5078xx, 16 or 19 digits)
    if length in (16, 19) and digits.startswith("5078"):
        return "Meeza"

    # Visa (13, 16, or 19 digits starting with 4)
    if length in (13, 16, 19) and digits.startswith("4"):
        return "Visa"

    # Mastercard (16 digits: 51-55 or 2221-2720)
    if length == 16:
        p2 = int(digits[:2])
        p4 = int(digits[:4])
        if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
            return "Mastercard"

    # American Express (15 digits: 34 or 37)
    if length == 15 and digits[:2] in ("34", "37"):
        return "Amex"

    return None


class EgyptianIbanValidator:
    """Layer-1 detector for 29-character Egyptian IBANs verified with ISO 13616 MOD-97."""

    name: str = "egyptian_iban"

    def detect(self, text: str | NormalizedText) -> list[EntityMatch]:
        norm = text if isinstance(text, NormalizedText) else normalize_text(text)
        matches: list[EntityMatch] = []

        for m in _EG_IBAN_RE.finditer(norm.text):
            candidate = m.group(1)
            clean = candidate.replace(" ", "").replace("-", "").upper()
            if not validate_egyptian_iban(clean):
                continue

            raw_start, raw_end = norm.raw_span(m.start(1), m.end(1))
            matches.append(
                EntityMatch(
                    entity_type=EntityType.EG_IBAN,
                    start=raw_start,
                    end=raw_end,
                    raw_value=norm.raw[raw_start:raw_end],
                    canonical_value=clean,
                    confidence=1.0,
                    validator_name=self.name,
                    metadata={"country": "EG", "bank_code": clean[4:8]},
                )
            )

        return matches


class PaymentCardValidator:
    """Layer-1 detector for Luhn-verified payment card PANs (Meeza, Visa, Mastercard, Amex)."""

    name: str = "payment_card_luhn"

    def detect(self, text: str | NormalizedText) -> list[EntityMatch]:
        norm = text if isinstance(text, NormalizedText) else normalize_text(text)
        matches: list[EntityMatch] = []

        for m in _CARD_RE.finditer(norm.text):
            candidate = m.group(1)
            digits = candidate.replace(" ", "").replace("-", "")
            scheme = classify_card_scheme(digits)
            if scheme is None or not luhn_checksum_valid(digits):
                continue

            raw_start, raw_end = norm.raw_span(m.start(1), m.end(1))
            matches.append(
                EntityMatch(
                    entity_type=EntityType.PAYMENT_CARD,
                    start=raw_start,
                    end=raw_end,
                    raw_value=norm.raw[raw_start:raw_end],
                    canonical_value=digits,
                    confidence=1.0,
                    validator_name=self.name,
                    metadata={"scheme": scheme, "length": len(digits)},
                )
            )

        return matches
