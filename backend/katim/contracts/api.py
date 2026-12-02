"""Locked REST API Pydantic v2 contracts matching Page 7 of `Katim_Technical_Brief.pdf`.

Note (Milestone 0 Scope):
These models lock the exact request/response schemas shared across all 4 team tracks
(AI Detection, Chrome Extension, Backend/SOC Dashboard, and Offline AI Simulator).
Live FastAPI HTTP routes and stateful pseudonymization are intentionally scheduled for Day 1-2.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from katim.contracts.detector import EntityType, PolicyAction


class AnalyzeRequest(BaseModel):
    """Payload posted by the Katim Chrome Extension to `POST /api/v1/analyze`."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    employee_id: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description="Pseudonymous employee identifier (salted & hashed before telemetry logging).",
        examples=["emp_ops_04"],
    )
    department: str = Field(
        default="General",
        min_length=1,
        max_length=64,
        examples=["Customer Disputes"],
    )
    platform: str = Field(
        default="chatgpt.com",
        min_length=1,
        max_length=128,
        examples=["chatgpt.com"],
    )
    text: str = Field(
        ...,
        min_length=1,
        max_length=50_000,
        description="Raw prompt text intercepted locally prior to external transmission.",
    )


class DetectedEntitySummary(BaseModel):
    """Aggregated non-PII summary of a detected entity class."""

    model_config = ConfigDict(extra="forbid")

    type: EntityType
    count: int = Field(..., ge=1)
    law_ref: str = Field(..., min_length=1, examples=["PDPL Art. 14 / FRA KYC"])


class AnalyzeResponse(BaseModel):
    """Response returned by `POST /api/v1/analyze` to the employee's browser extension.

    Zero-Knowledge Invariant:
    `vault_entries` is returned strictly over the local network response body for
    client-side `chrome.storage.session` rehydration and is NEVER written to SQLite or logs.
    """

    model_config = ConfigDict(extra="forbid")

    action: PolicyAction
    risk_score: int = Field(..., ge=0, le=100)
    latency_ms: int = Field(..., ge=0)
    sanitized_text: str
    vault_entries: dict[str, str] = Field(default_factory=dict)
    detected_entities: list[DetectedEntitySummary] = Field(default_factory=list)


class IncidentTelemetryRecord(BaseModel):
    """Zero-PII row stored in SQLite `incidents` and streamed via `GET /api/v1/events`."""

    model_config = ConfigDict(extra="forbid")

    id: int = Field(..., ge=1)
    ts: str = Field(..., description="ISO-8601 UTC timestamp")
    employee_hash: str = Field(..., min_length=64, max_length=64, description="Salted SHA-256 hex")
    department: str
    platform: str
    action: PolicyAction
    risk_score: int = Field(..., ge=0, le=100)
    entities_json: dict[EntityType, int]
    law_refs: str
    latency_ms: int = Field(..., ge=0)


class StatsResponse(BaseModel):
    """Aggregated SOC & Compliance KPI metrics returned by `GET /api/v1/stats`."""

    model_config = ConfigDict(extra="forbid")

    prompts_scanned: int = Field(..., ge=0)
    prompts_pseudonymized: int = Field(..., ge=0)
    secrets_blocked: int = Field(..., ge=0)
    median_latency_ms: int = Field(..., ge=0)
    raw_pii_bytes_stored: int = Field(default=0, ge=0, le=0)
    entity_distribution: dict[EntityType, int] = Field(default_factory=dict)
    department_incidents: dict[str, int] = Field(default_factory=dict)


class HealthResponse(BaseModel):
    """Engine health & warm-model check returned by `GET /api/v1/health`."""

    model_config = ConfigDict(extra="forbid")

    status: str = Field(default="ok")
    version: str
    ner_model_loaded: bool = Field(default=False)
    zero_pii_mode: bool = Field(default=True)
