"""Locked architecture & API contracts for Katim (Design Artifacts)."""

from katim.contracts.api import (
    AnalyzeRequest,
    AnalyzeResponse,
    DetectedEntitySummary,
    HealthResponse,
    IncidentTelemetryRecord,
    StatsResponse,
)
from katim.contracts.detector import (
    ENTITY_POLICY_DEFAULTS,
    EntityDetector,
    EntityMatch,
    EntityPolicySpec,
    EntityType,
    PolicyAction,
)

__all__ = [
    "AnalyzeRequest",
    "AnalyzeResponse",
    "DetectedEntitySummary",
    "ENTITY_POLICY_DEFAULTS",
    "EntityDetector",
    "EntityMatch",
    "EntityPolicySpec",
    "EntityType",
    "HealthResponse",
    "IncidentTelemetryRecord",
    "PolicyAction",
    "StatsResponse",
]
