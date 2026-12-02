"""Unified Layer-1 deterministic scanner & overlap/risk resolver.

Composes Layer-0 normalization with all Layer-1 mathematical/structural validators
and resolves overlapping spans so downstream callers (FastAPI / Presidio in Days 1-2)
receive sorted, non-overlapping, offset-verified `EntityMatch` instances.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Final, Sequence

from katim.contracts.detector import EntityDetector, EntityMatch, PolicyAction
from katim.normalizer.text_normalizer import NormalizedText, normalize_text
from katim.validators.financial import EgyptianIbanValidator, PaymentCardValidator
from katim.validators.national_id import EgyptianNationalIdValidator
from katim.validators.secrets import SecretScanner
from katim.validators.telecom import EgyptianPhoneValidator, InstaPayValidator

# Egyptian Arabic, Franco-Arab & English financial-dispute context keywords (+10 risk boost per Brief Sec. 06)
_FINANCIAL_CONTEXT_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:qest|tamweel|qard|3ameel|mota2akher|instapay|iban|kyc|loan|installment|dispute|overdue)\b"
    r"|(?:قسط|تمويل|قرض|عميل|متاخر|انستاباي|شكوي|حساب|غراهم|غرامه)",
    re.IGNORECASE,
)


def resolve_overlaps(candidates: Sequence[EntityMatch]) -> list[EntityMatch]:
    """Select optimal non-overlapping `EntityMatch` spans sorted by `start` index.

    Priority order when two candidate spans overlap:
    1. `BLOCK`-tier secrets always take precedence over `PSEUDONYMIZE`-tier PII.
    2. Longer raw character span (`match.length` — e.g. 29-char IBAN beats inner digit sub-runs).
    3. Higher policy risk weight & detector confidence.
    """
    if not candidates:
        return []

    ranked = sorted(
        candidates,
        key=lambda m: (
            1 if m.policy.default_action == PolicyAction.BLOCK else 0,
            m.length,
            m.policy.risk_weight,
            m.confidence,
            -m.start,
        ),
        reverse=True,
    )

    accepted: list[EntityMatch] = []
    for cand in ranked:
        if any(not (cand.end <= kept.start or cand.start >= kept.end) for kept in accepted):
            continue
        accepted.append(cand)

    accepted.sort(key=lambda m: m.start)
    return accepted


def compute_risk_and_action(
    matches: Sequence[EntityMatch],
    normalized_text: str = "",
) -> tuple[int, PolicyAction]:
    """Compute policy risk score (0-100) and default action per Brief Section 06.

    - Any `BLOCK`-tier secret immediately forces `(100, PolicyAction.BLOCK)`.
    - Otherwise, sums entity weights + a `+10` boost when financial/dispute context is present,
      capped at `99` -> `PolicyAction.PSEUDONYMIZE`.
    - Clean prompts return `(0, PolicyAction.ALLOW)`.
    """
    if not matches:
        return (0, PolicyAction.ALLOW)

    if any(m.policy.default_action == PolicyAction.BLOCK for m in matches):
        return (100, PolicyAction.BLOCK)

    score = sum(m.policy.risk_weight for m in matches)
    if normalized_text and _FINANCIAL_CONTEXT_RE.search(normalized_text):
        score += 10

    return (min(score, 99), PolicyAction.PSEUDONYMIZE)


class Layer1Scanner:
    """Orchestrates Layer-0 normalization and all Layer-1 deterministic validators."""

    def __init__(
        self,
        *,
        detectors: Sequence[EntityDetector] | None = None,
        reference_date: dt.date | None = None,
    ) -> None:
        self._detectors: tuple[EntityDetector, ...] = (
            tuple(detectors)
            if detectors is not None
            else (
                SecretScanner(),
                EgyptianIbanValidator(),
                PaymentCardValidator(),
                EgyptianNationalIdValidator(reference_date=reference_date),
                EgyptianPhoneValidator(),
                InstaPayValidator(),
            )
        )

    def detect(self, text: str | NormalizedText) -> list[EntityMatch]:
        """Run all deterministic validators and return non-overlapping offset-verified matches."""
        norm = text if isinstance(text, NormalizedText) else normalize_text(text)
        raw_candidates: list[EntityMatch] = []
        for detector in self._detectors:
            raw_candidates.extend(detector.detect(norm))

        resolved = resolve_overlaps(raw_candidates)
        # Built-in safety assertion: every returned span must exactly match `raw[start:end]`
        for match in resolved:
            if norm.raw[match.start : match.end] != match.raw_value:
                raise AssertionError(
                    f"Offset mismatch in {match.validator_name}: "
                    f"raw[{match.start}:{match.end}] != {match.raw_value!r}"
                )
        return resolved
