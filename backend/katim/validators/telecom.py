"""Telecom & instant-payment validators: Egyptian Mobile/Wallets & InstaPay IPA handles."""

from __future__ import annotations

import re
from typing import Final

from katim.contracts.detector import EntityMatch, EntityType
from katim.normalizer.text_normalizer import NormalizedText, normalize_text

_CARRIER_MAP: Final[dict[str, str]] = {
    "10": "Vodafone",
    "11": "e&",
    "12": "Orange",
    "15": "WE",
}

# Egyptian mobile & mobile-wallet numbers:
# Supports local `01[0125]XXXXXXXX`, `+20 1[0125]...`, `+2001[0125]...`, and `0020 1[0125]...`
_EG_PHONE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_+])"
    r"("
    r"(?:\+20|0020)[ -]?0?1[0125](?:[ -]?\d){8}"
    r"|01[0125](?:-\d{4}-\d{4}| \d{4} \d{4}|-\d{3}-\d{5}| \d{3} \d{5}|\d{8})"
    r")"
    r"(?![A-Za-z0-9_])"
)

# InstaPay Instant Payment Address (IPA): `handle@instapay`
# Negative lookahead rejects standard email domains like `support@instapay.eg` or `info@instapay.com`
# while allowing trailing sentence punctuation like `tarek.shenawy@instapay.`
_INSTAPAY_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"([A-Za-z0-9][A-Za-z0-9._+-]{1,63}@instapay)"
    r"(?!(?:\.[A-Za-z]{2,}|[A-Za-z0-9_-]))",
    re.IGNORECASE,
)


def canonicalize_egyptian_mobile(raw_candidate: str) -> tuple[str, str] | None:
    """Normalize a matched Egyptian mobile/wallet number to `+201XXXXXXXXX` and return `(e164, carrier)`."""
    cleaned = raw_candidate.replace(" ", "").replace("-", "")
    if cleaned.startswith("+20"):
        rest = cleaned[3:]
    elif cleaned.startswith("0020"):
        rest = cleaned[4:]
    elif cleaned.startswith("0"):
        rest = cleaned[1:]
    else:
        return None

    if rest.startswith("0"):
        rest = rest[1:]

    if len(rest) != 10 or not rest.isdigit():
        return None

    prefix = rest[:2]
    carrier = _CARRIER_MAP.get(prefix)
    if carrier is None:
        return None

    return (f"+20{rest}", carrier)


class EgyptianPhoneValidator:
    """Layer-1 detector for Egyptian mobile & e-wallet numbers (`010/011/012/015`, `+20`/`0020` aware)."""

    name: str = "egyptian_mobile_wallet"

    def detect(self, text: str | NormalizedText) -> list[EntityMatch]:
        norm = text if isinstance(text, NormalizedText) else normalize_text(text)
        matches: list[EntityMatch] = []

        for m in _EG_PHONE_RE.finditer(norm.text):
            candidate = m.group(1)
            # Guard against merging two space-separated numbers
            if "  " in candidate:
                continue
            parsed = canonicalize_egyptian_mobile(candidate)
            if parsed is None:
                continue

            canonical_e164, carrier = parsed
            raw_start, raw_end = norm.raw_span(m.start(1), m.end(1))
            matches.append(
                EntityMatch(
                    entity_type=EntityType.EG_PHONE,
                    start=raw_start,
                    end=raw_end,
                    raw_value=norm.raw[raw_start:raw_end],
                    canonical_value=canonical_e164,
                    confidence=0.98,
                    validator_name=self.name,
                    metadata={"carrier": carrier},
                )
            )

        return matches


class InstaPayValidator:
    """Layer-1 detector for Egyptian InstaPay Instant Payment Addresses (`handle@instapay`)."""

    name: str = "egyptian_instapay"

    def detect(self, text: str | NormalizedText) -> list[EntityMatch]:
        norm = text if isinstance(text, NormalizedText) else normalize_text(text)
        matches: list[EntityMatch] = []

        for m in _INSTAPAY_RE.finditer(norm.text):
            handle = m.group(1)
            raw_start, raw_end = norm.raw_span(m.start(1), m.end(1))
            matches.append(
                EntityMatch(
                    entity_type=EntityType.EG_INSTAPAY,
                    start=raw_start,
                    end=raw_end,
                    raw_value=norm.raw[raw_start:raw_end],
                    canonical_value=handle.lower(),
                    confidence=1.0,
                    validator_name=self.name,
                    metadata={"scheme": "IPN_Egypt"},
                )
            )

        return matches
