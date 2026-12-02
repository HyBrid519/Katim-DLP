"""Shared pytest fixtures for Katim Milestone 0 unit tests."""

from __future__ import annotations

import datetime as dt

import pytest

from katim.validators import Layer1Scanner


@pytest.fixture
def reference_date() -> dt.date:
    """Deterministic reference date (Dec 2, 2026) for birth-date validation."""
    return dt.date(2026, 12, 2)


@pytest.fixture
def scanner(reference_date: dt.date) -> Layer1Scanner:
    """Pre-configured Layer-1 deterministic scanner."""
    return Layer1Scanner(reference_date=reference_date)
