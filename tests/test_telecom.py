"""Unit tests for Egyptian Mobile/Wallets & InstaPay (`katim.validators.telecom`)."""

from __future__ import annotations

import pytest

from katim.contracts import EntityType
from katim.validators import EgyptianPhoneValidator, InstaPayValidator


@pytest.mark.parametrize(
    ("phone_str", "expected_e164", "expected_carrier"),
    [
        ("01012345678", "+201012345678", "Vodafone"),
        ("010-1234-5678", "+201012345678", "Vodafone"),
        ("+20 111 234 5678", "+201112345678", "e&"),
        ("+2001223456789", "+201223456789", "Orange"),
        ("0020 155 123 4567", "+201551234567", "WE"),
        ("٠١٠٩٨٧٦٥٤٣٢", "+201098765432", "Vodafone"),
    ],
)
def test_valid_egyptian_mobile_and_wallet_formats(
    phone_str: str,
    expected_e164: str,
    expected_carrier: str,
) -> None:
    validator = EgyptianPhoneValidator()
    prompt = f"Wallet transfer to {phone_str} confirmed."
    matches = validator.detect(prompt)

    assert len(matches) == 1
    assert matches[0].entity_type == EntityType.EG_PHONE
    assert matches[0].canonical_value == expected_e164
    assert matches[0].metadata["carrier"] == expected_carrier
    assert prompt[matches[0].start : matches[0].end] == phone_str


def test_two_phones_separated_by_spaced_hyphen_detected_independently() -> None:
    prompt = "Contact numbers: 01012345678 - 01198765432"
    matches = EgyptianPhoneValidator().detect(prompt)
    assert len(matches) == 2
    assert [m.raw_value for m in matches] == ["01012345678", "01198765432"]


@pytest.mark.parametrize(
    "non_mobile",
    [
        "01312345678",   # 013 is not an Egyptian mobile carrier (Banha landline code)
        "01912345678",   # Invalid 019 prefix
        "0227951234",    # Cairo landline (10 digits)
        "0101234567",    # Too short (10 digits)
        "010123456789",  # Too long (12 digits)
    ],
)
def test_invalid_egyptian_phone_numbers_rejected(non_mobile: str) -> None:
    assert EgyptianPhoneValidator().detect(f"Dial {non_mobile}") == []


def test_instapay_handles_detected_and_corporate_emails_ignored() -> None:
    validator = InstaPayValidator()
    prompt = "Client paid tarek.shenawy@instapay. For help email support@instapay.eg or ops@company.com."
    matches = validator.detect(prompt)

    assert len(matches) == 1
    assert matches[0].entity_type == EntityType.EG_INSTAPAY
    assert matches[0].raw_value == "tarek.shenawy@instapay"
    assert prompt[matches[0].start : matches[0].end] == "tarek.shenawy@instapay"
