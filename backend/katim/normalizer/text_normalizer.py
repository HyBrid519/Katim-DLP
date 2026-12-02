"""Layer 0 — Egyptian & Arabic text normalizer with exact raw-offset tracking.

Normalizes:
1. Arabic-Indic (`٠-٩`) and Extended Arabic-Indic (`۰-۹`) numerals -> ASCII `0-9`.
2. Arabic orthography variants:
   - Alef (`أ`, `إ`, `آ`, `ٱ`) -> bare Alef (`ا`)
   - Ta Marbuta (`ة`) -> Ha (`ه`)
   - Alef Maksura / Farsi Yeh (`ى`, `ی`) -> Yeh (`ي`)
   - Keheh (`ک`) -> Kaf (`ك`)
3. Strips Tatweel (`ـ`), Arabic diacritics (Tashkeel), and zero-width / bidi control marks
   while maintaining a 1-to-1 index map (`norm_to_raw`) so every match in normalized text
   maps back to its exact `[start, end)` character slice in the original raw prompt.
4. Provides `strip_separators_with_offsets` for collapsing spaces/hyphens inside structured
   numeric/IBAN runs without losing exact original raw offsets.
"""

from __future__ import annotations

from dataclasses import dataclass

# 1-to-1 character translation table (preserves token boundaries)
_CHAR_MAP: dict[str, str] = {
    # Eastern Arabic-Indic digits (U+0660 .. U+0669)
    "\u0660": "0",
    "\u0661": "1",
    "\u0662": "2",
    "\u0663": "3",
    "\u0664": "4",
    "\u0665": "5",
    "\u0666": "6",
    "\u0667": "7",
    "\u0668": "8",
    "\u0669": "9",
    # Extended / Persian Arabic-Indic digits (U+06F0 .. U+06F9)
    "\u06f0": "0",
    "\u06f1": "1",
    "\u06f2": "2",
    "\u06f3": "3",
    "\u06f4": "4",
    "\u06f5": "5",
    "\u06f6": "6",
    "\u06f7": "7",
    "\u06f8": "8",
    "\u06f9": "9",
    # Alef variants -> bare Alef
    "\u0623": "\u0627",  # أ
    "\u0625": "\u0627",  # إ
    "\u0622": "\u0627",  # آ
    "\u0671": "\u0627",  # ٱ
    # Ta Marbuta -> Ha
    "\u0629": "\u0647",  # ة -> ه
    # Alef Maksura & Farsi Yeh -> Arabic Yeh
    "\u0649": "\u064a",  # ى -> ي
    "\u06cc": "\u064a",  # ی -> ي
    # Keheh -> Arabic Kaf
    "\u06a9": "\u0643",  # ک -> ك
    # Dash variants -> standard ASCII hyphen-minus
    "\u2010": "-",
    "\u2011": "-",
    "\u2012": "-",
    "\u2013": "-",
    "\u2014": "-",
    "\u2212": "-",
}

# Characters stripped during Layer-0 normalization (evasion/formatting noise)
_STRIP_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x0640,  # Arabic Tatweel (ـ)
        0x0670,  # Superscript Alef
        0x00AD,  # Soft hyphen
        0x200B,  # Zero-width space
        0x200C,  # Zero-width non-joiner
        0x200D,  # Zero-width joiner
        0x200E,  # Left-to-right mark
        0x200F,  # Right-to-left mark
        0x202A,  # LRE
        0x202B,  # RLE
        0x202C,  # PDF
        0x202D,  # LRO
        0x202E,  # RLO
        0x2066,  # LRI
        0x2067,  # RLI
        0x2068,  # FSI
        0x2069,  # PDI
        0xFEFF,  # Zero-width no-break space (BOM)
        *range(0x064B, 0x0660),  # Arabic Tashkeel / Harakat (Fathatan .. Wavy Hamza)
    }
)


@dataclass(frozen=True, slots=True)
class NormalizedText:
    """Immutable Layer-0 normalized view with exact raw-offset mapping."""

    raw: str
    text: str
    norm_to_raw: tuple[int, ...]

    def raw_span(self, norm_start: int, norm_end: int) -> tuple[int, int]:
        """Map a half-open `[norm_start, norm_end)` slice in `self.text` back to `self.raw`."""
        if norm_start < 0 or norm_end < norm_start or norm_end > len(self.text):
            raise ValueError(
                f"Invalid normalized span ({norm_start}, {norm_end}) for length {len(self.text)}"
            )
        if norm_start == norm_end:
            pos = self.norm_to_raw[norm_start] if norm_start < len(self.norm_to_raw) else len(self.raw)
            return (pos, pos)
        raw_start = self.norm_to_raw[norm_start]
        raw_end = self.norm_to_raw[norm_end - 1] + 1
        return (raw_start, raw_end)

    def raw_slice(self, norm_start: int, norm_end: int) -> str:
        """Return the exact original substring from `self.raw` for `[norm_start, norm_end)`."""
        r_start, r_end = self.raw_span(norm_start, norm_end)
        return self.raw[r_start:r_end]

    def collapse_digit_runs(self) -> tuple[str, tuple[int, ...]]:
        """Collapse single intra-number spaces or hyphens (e.g. `298-0415-0102345`) to contiguous runs.

        Preserves exact mapping back to `self.raw` indices while refusing to merge separate
        numbers divided by spaced hyphens (`01012345678 - 01198765432`).
        """
        out_chars: list[str] = []
        out_to_raw: list[int] = []
        n = len(self.text)

        for i, ch in enumerate(self.text):
            if ch in (" ", "-") and 0 < i < n - 1:
                prev_ch = self.text[i - 1]
                next_ch = self.text[i + 1]
                # Collapse single space/hyphen strictly between digits, or between IBAN country code & digits
                between_digits = prev_ch.isdigit() and next_ch.isdigit()
                after_eg_prefix = (
                    ch == " "
                    and i >= 4
                    and self.text[i - 4 : i - 2].upper() == "EG"
                    and self.text[i - 2 : i].isdigit()
                    and next_ch.isdigit()
                )
                if between_digits or after_eg_prefix:
                    continue
            out_chars.append(ch)
            out_to_raw.append(self.norm_to_raw[i])

        return ("".join(out_chars), tuple(out_to_raw))


def normalize_text(raw: str) -> NormalizedText:
    """Normalize Arabic/Egyptian text while recording exact raw character positions."""
    norm_chars: list[str] = []
    norm_to_raw: list[int] = []

    for raw_idx, ch in enumerate(raw):
        if ord(ch) in _STRIP_CODEPOINTS:
            continue
        norm_chars.append(_CHAR_MAP.get(ch, ch))
        norm_to_raw.append(raw_idx)

    return NormalizedText(
        raw=raw,
        text="".join(norm_chars),
        norm_to_raw=tuple(norm_to_raw),
    )
