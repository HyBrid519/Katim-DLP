"""End-to-end Layer 0 + Layer 1 Golden Suite, Pydantic API Contract & Zero-PII SQLite tests."""

from __future__ import annotations

import hashlib
import json
import pathlib
import sqlite3

import pytest
from pydantic import ValidationError

from katim.contracts import (
    AnalyzeRequest,
    AnalyzeResponse,
    DetectedEntitySummary,
    EntityType,
    IncidentTelemetryRecord,
    PolicyAction,
    StatsResponse,
)
from katim.normalizer import normalize_text
from katim.validators import Layer1Scanner, compute_risk_and_action

SCHEMA_SQL_PATH = pathlib.Path(__file__).resolve().parents[1] / "backend" / "schema.sql"


def test_brief_scenario_a_fintech_dispute_pseudonymize_tier(scanner: Layer1Scanner) -> None:
    """Matches Scenario A on Page 4 of `Katim_Technical_Brief.pdf` (Layer-1 structured entities)."""
    prompt = (
        "Summarize this dispute and draft a formal apology email to the client: "
        "Client Tarek Abdelrahman El-Shenawy (National ID 29804150102345 - Mobile 01012345678) "
        "el 3ameel 7awal qest el tamweel to IBAN EG380019000500000000263180002 and InstaPay "
        "handle tarek.shenawy@instapay, but the system mistakenly charged a late fee."
    )
    norm = normalize_text(prompt)
    matches = scanner.detect(norm)

    detected_types = [m.entity_type for m in matches]
    assert detected_types == [
        EntityType.EG_NATIONAL_ID,
        EntityType.EG_PHONE,
        EntityType.EG_IBAN,
        EntityType.EG_INSTAPAY,
    ]

    # Verify non-overlapping spans and exact raw slices
    for i, m in enumerate(matches):
        assert prompt[m.start : m.end] == m.raw_value
        if i > 0:
            assert matches[i - 1].end <= m.start

    risk_score, action = compute_risk_and_action(matches, norm.text)
    assert action == PolicyAction.PSEUDONYMIZE
    # NID (35) + Phone (10) + IBAN (30) + InstaPay (20) + Franco financial boost (10) = 105 -> capped at 99
    assert risk_score == 99


def test_brief_scenario_b_developer_webhook_hard_block_tier(scanner: Layer1Scanner) -> None:
    """Matches Scenario B on Page 4 of `Katim_Technical_Brief.pdf`."""
    prompt = (
        "Fix the timeout bug in our Egyptian payment webhook handler:\n"
        'PAYMOB_LIVE_SECRET="paymob_sk_live_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"\n'
        'DB_URI="postgresql://prod_admin:K9#mP2$vL8qR@10.0.4.21:5432/kyc_core"'
    )
    matches = scanner.detect(prompt)

    detected_types = {m.entity_type for m in matches}
    assert EntityType.PAYMENT_GATEWAY_SECRET in detected_types
    assert EntityType.DB_CREDENTIALS in detected_types

    risk_score, action = compute_risk_and_action(matches, prompt)
    assert action == PolicyAction.BLOCK
    assert risk_score == 100


@pytest.mark.parametrize(
    "clean_prompt",
    [
        "Draft a Python retry decorator with exponential backoff for HTTP 503 responses.",
        "On 2026-12-06, total BNPL disbursements reached EGP 1,450,250.75 across 312 orders.",
        "Order #29804150102345 and Invoice #30102100105678 are scheduled for warehouse dispatch.",
        'Use os.environ["PAYMOB_KEY"] instead of hardcoding credentials in settings.py.',
    ],
)
def test_clean_prompts_allow_with_zero_false_positives(
    clean_prompt: str,
    scanner: Layer1Scanner,
) -> None:
    matches = scanner.detect(clean_prompt)
    assert matches == []
    assert compute_risk_and_action(matches, clean_prompt) == (0, PolicyAction.ALLOW)


def test_pydantic_api_contracts_match_brief_specification() -> None:
    req = AnalyzeRequest(
        employee_id="emp_ops_04",
        department="Customer Disputes",
        platform="chatgpt.com",
        text="Client Tarek El-Shenawy (NID 29804150102345) paid via InstaPay tarek.s@instapay",
    )
    assert req.platform == "chatgpt.com"

    resp = AnalyzeResponse(
        action=PolicyAction.PSEUDONYMIZE,
        risk_score=85,
        latency_ms=92,
        sanitized_text="Client [CLIENT_1] (NID [EG_NID_1]) paid via InstaPay [INSTAPAY_1]",
        vault_entries={
            "[CLIENT_1]": "Tarek El-Shenawy",
            "[EG_NID_1]": "29804150102345",
            "[INSTAPAY_1]": "tarek.s@instapay",
        },
        detected_entities=[
            DetectedEntitySummary(type=EntityType.PERSON_NAME, count=1, law_ref="PDPL Art. 2 & 14"),
            DetectedEntitySummary(type=EntityType.EG_NATIONAL_ID, count=1, law_ref="PDPL Art. 14 / FRA KYC"),
            DetectedEntitySummary(type=EntityType.EG_INSTAPAY, count=1, law_ref="CBE / FRA Financial Privacy"),
        ],
    )
    assert resp.action == PolicyAction.PSEUDONYMIZE
    assert resp.vault_entries["[EG_NID_1]"] == "29804150102345"

    # StatsResponse strictly enforces `raw_pii_bytes_stored == 0`
    stats = StatsResponse(
        prompts_scanned=1284,
        prompts_pseudonymized=212,
        secrets_blocked=9,
        median_latency_ms=88,
    )
    assert stats.raw_pii_bytes_stored == 0
    with pytest.raises(ValidationError):
        StatsResponse(
            prompts_scanned=10,
            prompts_pseudonymized=1,
            secrets_blocked=0,
            median_latency_ms=50,
            raw_pii_bytes_stored=1,
        )


def test_zero_pii_sqlite_schema_executes_and_enforces_constraints() -> None:
    ddl = SCHEMA_SQL_PATH.read_text(encoding="utf-8")
    conn = sqlite3.connect(":memory:")
    conn.executescript(ddl)

    emp_hash = hashlib.sha256(b"katim_salt:emp_ops_04").hexdigest()
    entities_payload = json.dumps({"EG_NATIONAL_ID": 1, "EG_INSTAPAY": 1})

    cur = conn.execute(
        """
        INSERT INTO incidents (ts, employee_hash, department, platform, action, risk_score, entities_json, law_refs, latency_ms)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "2026-12-10T11:04:22Z",
            emp_hash,
            "Customer Disputes",
            "chatgpt.com",
            "PSEUDONYMIZE",
            85,
            entities_payload,
            "PDPL Art. 14 / FRA KYC",
            92,
        ),
    )
    row_id = cur.lastrowid
    assert row_id == 1

    # Validate round-trip into IncidentTelemetryRecord contract
    row = conn.execute("SELECT * FROM incidents WHERE id = ?", (row_id,)).fetchone()
    record = IncidentTelemetryRecord(
        id=row[0],
        ts=row[1],
        employee_hash=row[2],
        department=row[3],
        platform=row[4],
        action=PolicyAction(row[5]),
        risk_score=row[6],
        entities_json=json.loads(row[7]),
        law_refs=row[8],
        latency_ms=row[9],
    )
    assert record.risk_score == 85

    # Unhashed employee ID (length != 64) or invalid action must fail SQLite CHECK constraints
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            """
            INSERT INTO incidents (ts, employee_hash, department, platform, action, risk_score, entities_json)
            VALUES ('2026-12-10T11:05:00Z', 'raw_employee_name', 'Ops', 'chatgpt.com', 'PSEUDONYMIZE', 50, '{}')
            """
        )

    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            """
            INSERT INTO incidents (ts, employee_hash, department, platform, action, risk_score, entities_json)
            VALUES ('2026-12-10T11:05:00Z', ?, 'Ops', 'chatgpt.com', 'INVALID_ACTION', 50, '{}')
            """,
            (emp_hash,),
        )
    conn.close()
