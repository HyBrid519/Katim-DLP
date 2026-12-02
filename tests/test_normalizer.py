"""Unit tests for Layer 0 — Egyptian & Arabic Text Normalizer (`katim.normalizer`)."""

from __future__ import annotations

import pytest

from katim.normalizer import normalize_text


def test_arabic_indic_and_persian_numerals_map_to_ascii() -> None:
    raw = "الرقم: ٢٩٨٠٤١٥٠١٠٢٣٤٥ والمبلغ ۴۵۰۰"
    norm = normalize_text(raw)
    assert "29804150102345" in norm.text
    assert "4500" in norm.text

    idx = norm.text.index("29804150102345")
    assert norm.raw_slice(idx, idx + 14) == "٢٩٨٠٤١٥٠١٠٢٣٤٥"


def test_arabic_orthography_variants_unified() -> None:
    raw = "أحمد إبراهيم آية مصطفى شركة"
    norm = normalize_text(raw)
    # Alef variants (أ/إ/آ -> ا), Ta Marbuta (ة -> ه), Alef Maksura (ى -> ي)
    assert norm.text == "احمد ابراهيم ايه مصطفي شركه"


def test_tatweel_diacritics_and_zero_width_stripped_preserving_raw_offsets() -> None:
    # Includes Tatweel (\u0640), Fatha (\u064e), zero-width joiner (\u200d), and en-dash (\u2013)
    raw = "طـ\u064eارق: ٢٩٨\u200d–٠٤١٥–٠١٠٢٣٤٥ تم"
    norm = normalize_text(raw)

    assert "طارق: 298-0415-0102345 تم" == norm.text
    nid_norm_start = norm.text.index("298-0415-0102345")
    nid_norm_end = nid_norm_start + len("298-0415-0102345")

    # Exact slice in raw text must span from '٢' through '٥' including the hidden ZWJ & en-dashes
    assert norm.raw_slice(nid_norm_start, nid_norm_end) == "٢٩٨\u200d–٠٤١٥–٠١٠٢٣٤٥"


def test_collapse_digit_runs_preserves_offsets_without_merging_separate_numbers() -> None:
    raw = "NID 298-0415-0102345 | Phones: 01012345678 - 01198765432"
    norm = normalize_text(raw)
    collapsed, col_to_raw = norm.collapse_digit_runs()

    assert "29804150102345" in collapsed
    # Spaced hyphen (" - ") between two distinct phone numbers must NOT collapse them into 22 digits
    assert "01012345678 - 01198765432" in collapsed

    c_idx = collapsed.index("29804150102345")
    raw_start = col_to_raw[c_idx]
    raw_end = col_to_raw[c_idx + 13] + 1
    assert raw[raw_start:raw_end] == "298-0415-0102345"


def test_invalid_span_raises_value_error() -> None:
    norm = normalize_text("hello")
    with pytest.raises(ValueError):
        norm.raw_span(-1, 2)
    with pytest.raises(ValueError):
        norm.raw_span(3, 2)
    with pytest.raises(ValueError):
        norm.raw_span(0, 99)
