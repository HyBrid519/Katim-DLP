"""Unit tests for Egyptian 14-digit National ID validator (`katim.validators.national_id`)."""

from __future__ import annotations

import datetime as dt

import pytest

from katim.contracts import EntityType
from katim.validators import EgyptianNationalIdValidator, parse_egyptian_national_id


@pytest.mark.parametrize(
    ("nid", "expected_year", "expected_gov", "expected_gender"),
    [
        ("29804150102345", 1998, "Cairo", "F"),         # 1998-04-15, Cairo (01), 13th digit 4 (even -> F)
        ("29804150102355", 1998, "Cairo", "M"),         # 1998-04-15, Cairo (01), 13th digit 5 (odd -> M)
        ("30311242104528", 2003, "Giza", "F"),          # 2003-11-24, Giza (21), 13th digit 2 (even -> F)
        ("29207088801934", 1992, "Born Abroad", "M"),   # 1992-07-08, Born Abroad (88), 13th digit 3 (odd -> M)
        ("29602290201451", 1996, "Alexandria", "M"),    # Valid leap year: Feb 29, 1996, 13th digit 5
    ],
)
def test_valid_egyptian_national_ids(
    nid: str,
    expected_year: int,
    expected_gov: str,
    expected_gender: str,
    reference_date: dt.date,
) -> None:
    parsed = parse_egyptian_national_id(nid, reference_date=reference_date)
    assert parsed is not None
    assert parsed["birth_year"] == expected_year
    assert parsed["governorate"] == expected_gov
    assert parsed["gender"] == expected_gender


@pytest.mark.parametrize(
    ("invalid_nid", "reason"),
    [
        ("19804150102345", "invalid century digit 1"),
        ("40104150102345", "invalid century digit 4"),
        ("29813150102345", "invalid month 13"),
        ("29800150102345", "invalid month 00"),
        ("29804310102345", "April has 30 days"),
        ("29802290102345", "1998 is not a leap year"),
        ("32901010102345", "future birth date 2029 > 2026"),
        ("29804150002345", "unassigned governorate 00"),
        ("29804150502345", "unassigned governorate gap 05"),
        ("29804152002345", "unassigned governorate gap 20"),
        ("29804153602345", "unassigned governorate 36"),
        ("29804159902345", "unassigned governorate 99"),
        ("29804150100005", "zero civil registry serial 0000"),
        ("22222222222222", "uniform repeated digits"),
        ("2980415010234", "too short (13 digits)"),
        ("298041501023459", "too long (15 digits)"),
    ],
)
def test_invalid_egyptian_national_ids_rejected(
    invalid_nid: str,
    reason: str,
    reference_date: dt.date,
) -> None:
    assert parse_egyptian_national_id(invalid_nid, reference_date=reference_date) is None, reason


def test_detects_arabic_indic_and_hyphenated_nid_with_exact_raw_offsets(
    reference_date: dt.date,
) -> None:
    validator = EgyptianNationalIdValidator(reference_date=reference_date)
    prompt = "العميل رقم قومي ٢٩٨-٠٤١٥-٠١٠٢٣٤٥ مسجل في الفرع"
    matches = validator.detect(prompt)

    assert len(matches) == 1
    m = matches[0]
    assert m.entity_type == EntityType.EG_NATIONAL_ID
    assert m.canonical_value == "29804150102345"
    assert m.raw_value == "٢٩٨-٠٤١٥-٠١٠٢٣٤٥"
    assert prompt[m.start : m.end] == "٢٩٨-٠٤١٥-٠١٠٢٣٤٥"


@pytest.mark.parametrize(
    "clean_business_prompt",
    [
        "Please check Order #29804150102345 for delivery delay.",
        "Customer Invoice ID: 29804150102345 amounted to EGP 12,400.",
        "Support Ticket #30105120102345 was resolved yesterday.",
        "Tracking number 84920194857261 shipped from Cairo warehouse.",
        "Transaction reference 10000000984512 settled on 2026-11-30.",
    ],
)
def test_suppresses_false_positives_on_14_digit_order_and_ticket_ids(
    clean_business_prompt: str,
    reference_date: dt.date,
) -> None:
    validator = EgyptianNationalIdValidator(reference_date=reference_date)
    assert validator.detect(clean_business_prompt) == []
