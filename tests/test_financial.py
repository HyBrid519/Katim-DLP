"""Unit tests for Egyptian IBAN (MOD-97) & Payment Cards (Luhn) (`katim.validators.financial`)."""

from __future__ import annotations

import pytest

from katim.contracts import EntityType
from katim.validators import (
    EgyptianIbanValidator,
    PaymentCardValidator,
    luhn_checksum_valid,
    validate_egyptian_iban,
)


def test_valid_egyptian_iban_compact_spaced_and_arabic_indic() -> None:
    iban_compact = "EG380019000500000000263180002"
    iban_spaced = "EG38 0019 0005 0000 0000 2631 8000 2"
    iban_arabic_indic = "EG٣٨٠٠١٩٠٠٠٥٠٠٠٠٠٠٠٠٢٦٣١٨٠٠٠٢"

    assert validate_egyptian_iban(iban_compact) is True
    assert validate_egyptian_iban(iban_spaced) is True

    validator = EgyptianIbanValidator()
    prompt = f"Transfer installment to {iban_spaced} or {iban_arabic_indic}."
    matches = validator.detect(prompt)

    assert len(matches) == 2
    assert matches[0].entity_type == EntityType.EG_IBAN
    assert matches[0].raw_value == iban_spaced
    assert matches[0].canonical_value == iban_compact
    assert prompt[matches[1].start : matches[1].end] == iban_arabic_indic


@pytest.mark.parametrize(
    "bad_iban",
    [
        "EG380019000500000000263180003",   # Corrupted check digit -> MOD-97 != 1
        "EG000019000500000000263180002",   # Invalid check digits 00
        "EG38001900050000000026318000",    # 28 chars (too short)
        "EG3800190005000000002631800029",  # 30 chars (too long)
        "DE89370400440532013000",          # German IBAN (not EG)
    ],
)
def test_invalid_egyptian_ibans_rejected(bad_iban: str) -> None:
    assert validate_egyptian_iban(bad_iban) is False
    assert EgyptianIbanValidator().detect(f"Account {bad_iban}") == []


@pytest.mark.parametrize(
    ("pan_text", "expected_scheme", "expected_canonical"),
    [
        ("5078 0312 3456 7890", "Meeza", "5078031234567890"),
        ("٥٠٧٨-٠٣١٢-٣٤٥٦-٧٨٩٠", "Meeza", "5078031234567890"),
        ("4532-0151-1283-0366", "Visa", "4532015112830366"),
        ("5425 2334 3010 9903", "Mastercard", "5425233430109903"),
        ("3782 822463 10005", "Amex", "378282246310005"),
    ],
)
def test_payment_cards_detected_across_meeza_visa_mastercard_amex(
    pan_text: str,
    expected_scheme: str,
    expected_canonical: str,
) -> None:
    validator = PaymentCardValidator()
    prompt = f"Card used in dispute: {pan_text} (settled)."
    matches = validator.detect(prompt)

    assert len(matches) == 1
    assert matches[0].entity_type == EntityType.PAYMENT_CARD
    assert matches[0].metadata["scheme"] == expected_scheme
    assert matches[0].canonical_value == expected_canonical
    assert prompt[matches[0].start : matches[0].end] == pan_text


def test_invalid_luhn_and_egyptian_nid_not_flagged_as_cards() -> None:
    validator = PaymentCardValidator()
    assert luhn_checksum_valid("5078031234567891") is False  # Bad Luhn check digit
    assert validator.detect("Bad card 5078 0312 3456 7891") == []
    # A 14-digit Egyptian National ID must never be misclassified as a payment card
    assert validator.detect("NID 29804150102345") == []
