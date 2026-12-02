"""Detector protocol, entity taxonomy, and default Egyptian policy weights.

Designed so both Layer-1 deterministic validators (Milestone 0) and Layer-2 local
Arabic/Franco-Arab NER models (Presidio / GLiNER / CAMeLBERT in Hackathon Day 2)
implement the exact same `EntityDetector` interface and emit offset-accurate `EntityMatch` spans.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Mapping, Protocol, runtime_checkable

from katim.normalizer.text_normalizer import NormalizedText


class PolicyAction(StrEnum):
    """Enforcement action applied by Katim's policy router."""

    ALLOW = "ALLOW"
    PSEUDONYMIZE = "PSEUDONYMIZE"
    BLOCK = "BLOCK"
    MONITOR = "MONITOR"


class EntityType(StrEnum):
    """Canonical entity types recognized across Katim's hybrid detection layers."""

    # Tier 1 — Customer & Personal PII (Default: PSEUDONYMIZE & Rehydrate)
    PERSON_NAME = "PERSON_NAME"
    EG_NATIONAL_ID = "EG_NATIONAL_ID"
    EG_IBAN = "EG_IBAN"
    PAYMENT_CARD = "PAYMENT_CARD"
    EG_PHONE = "EG_PHONE"
    EG_INSTAPAY = "EG_INSTAPAY"
    EG_ADDRESS = "EG_ADDRESS"

    # Tier 2 — Technical Credentials & Secrets (Default: HARD BLOCK)
    PAYMENT_GATEWAY_SECRET = "PAYMENT_GATEWAY_SECRET"
    AWS_CREDENTIALS = "AWS_CREDENTIALS"
    JWT_TOKEN = "JWT_TOKEN"
    PRIVATE_KEY = "PRIVATE_KEY"
    DB_CREDENTIALS = "DB_CREDENTIALS"
    HIGH_ENTROPY_SECRET = "HIGH_ENTROPY_SECRET"


@dataclass(frozen=True, slots=True)
class EntityPolicySpec:
    """Default risk weight, regulatory reference, and enforcement action per entity class."""

    risk_weight: int
    law_ref: str
    default_action: PolicyAction
    placeholder_prefix: str


ENTITY_POLICY_DEFAULTS: Mapping[EntityType, EntityPolicySpec] = {
    EntityType.PERSON_NAME: EntityPolicySpec(
        risk_weight=20,
        law_ref="PDPL Art. 2 & 14",
        default_action=PolicyAction.PSEUDONYMIZE,
        placeholder_prefix="CLIENT",
    ),
    EntityType.EG_NATIONAL_ID: EntityPolicySpec(
        risk_weight=35,
        law_ref="PDPL Art. 14 / FRA KYC",
        default_action=PolicyAction.PSEUDONYMIZE,
        placeholder_prefix="EG_NID",
    ),
    EntityType.EG_IBAN: EntityPolicySpec(
        risk_weight=30,
        law_ref="CBE / FRA Banking Secrecy",
        default_action=PolicyAction.PSEUDONYMIZE,
        placeholder_prefix="EG_IBAN",
    ),
    EntityType.PAYMENT_CARD: EntityPolicySpec(
        risk_weight=35,
        law_ref="CBE / FRA Card Privacy",
        default_action=PolicyAction.PSEUDONYMIZE,
        placeholder_prefix="CARD",
    ),
    EntityType.EG_PHONE: EntityPolicySpec(
        risk_weight=10,
        law_ref="PDPL Art. 2 / NTRA",
        default_action=PolicyAction.PSEUDONYMIZE,
        placeholder_prefix="EG_PHONE",
    ),
    EntityType.EG_INSTAPAY: EntityPolicySpec(
        risk_weight=20,
        law_ref="CBE / FRA Financial Privacy",
        default_action=PolicyAction.PSEUDONYMIZE,
        placeholder_prefix="INSTAPAY",
    ),
    EntityType.EG_ADDRESS: EntityPolicySpec(
        risk_weight=15,
        law_ref="PDPL Art. 2",
        default_action=PolicyAction.PSEUDONYMIZE,
        placeholder_prefix="EG_ADDR",
    ),
    EntityType.PAYMENT_GATEWAY_SECRET: EntityPolicySpec(
        risk_weight=100,
        law_ref="FRA Cyber Risk / Corporate Secrecy",
        default_action=PolicyAction.BLOCK,
        placeholder_prefix="BLOCKED_SECRET",
    ),
    EntityType.AWS_CREDENTIALS: EntityPolicySpec(
        risk_weight=100,
        law_ref="FRA Cyber Risk / Cloud Security",
        default_action=PolicyAction.BLOCK,
        placeholder_prefix="BLOCKED_SECRET",
    ),
    EntityType.JWT_TOKEN: EntityPolicySpec(
        risk_weight=100,
        law_ref="FRA Cyber Risk / Session Security",
        default_action=PolicyAction.BLOCK,
        placeholder_prefix="BLOCKED_SECRET",
    ),
    EntityType.PRIVATE_KEY: EntityPolicySpec(
        risk_weight=100,
        law_ref="FRA Cyber Risk / Key Management",
        default_action=PolicyAction.BLOCK,
        placeholder_prefix="BLOCKED_SECRET",
    ),
    EntityType.DB_CREDENTIALS: EntityPolicySpec(
        risk_weight=100,
        law_ref="PDPL Art. 18 / FRA DB Security",
        default_action=PolicyAction.BLOCK,
        placeholder_prefix="BLOCKED_SECRET",
    ),
    EntityType.HIGH_ENTROPY_SECRET: EntityPolicySpec(
        risk_weight=100,
        law_ref="FRA Cyber Risk / Secret Protection",
        default_action=PolicyAction.BLOCK,
        placeholder_prefix="BLOCKED_SECRET",
    ),
}


@dataclass(frozen=True, slots=True)
class EntityMatch:
    """Exact span of a detected PII identifier or secret in the original raw text."""

    entity_type: EntityType
    start: int
    end: int
    raw_value: str
    canonical_value: str
    confidence: float = 1.0
    validator_name: str = ""
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise ValueError(f"Invalid EntityMatch span [{self.start}, {self.end})")
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError(f"Confidence must be in [0.0, 1.0], got {self.confidence}")

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def policy(self) -> EntityPolicySpec:
        return ENTITY_POLICY_DEFAULTS[self.entity_type]


@runtime_checkable
class EntityDetector(Protocol):
    """Unified detector interface shared by Layer-1 validators and Layer-2 NER."""

    def detect(self, text: str | NormalizedText) -> list[EntityMatch]:
        """Return non-overlapping or candidate `EntityMatch` spans in raw-text coordinates."""
        ...
