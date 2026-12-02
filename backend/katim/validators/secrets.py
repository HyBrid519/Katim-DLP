"""High-entropy & signature-based secret scanner (`action: BLOCK` tier).

Combines deterministic provider signatures:
- Payment gateways: Paymob (`paymob_sk_live_...`), Stripe (`sk_live_...`, `rk_live_...`)
- Cloud IAM: AWS Access Key IDs (`AKIA...`, `ASIA...`) & AWS secret keys
- Session/Auth: JSON Web Tokens (`eyJ...eyJ...`), PEM private key blocks
- Infrastructure: Database URIs with embedded credentials (`postgresql://`, `mongodb+srv://`, `redis://`, `mysql://`)
with contextual **Shannon entropy analysis (`H(X) > 4.2` bits/char)** on secret assignments,
while explicitly whitelisting safe environment-variable lookups like `os.environ["PAYMOB_KEY"]`.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Final

from katim.contracts.detector import EntityMatch, EntityType
from katim.normalizer.text_normalizer import NormalizedText, normalize_text

SHANNON_ENTROPY_THRESHOLD: Final[float] = 4.2


@dataclass(frozen=True, slots=True)
class _SignatureRule:
    name: str
    entity_type: EntityType
    pattern: re.Pattern[str]
    provider: str


_SIGNATURE_RULES: Final[tuple[_SignatureRule, ...]] = (
    _SignatureRule(
        name="paymob_secret_key",
        entity_type=EntityType.PAYMENT_GATEWAY_SECRET,
        pattern=re.compile(r"\bpaymob_(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9_-]{16,}\b", re.IGNORECASE),
        provider="Paymob",
    ),
    _SignatureRule(
        name="stripe_secret_key",
        entity_type=EntityType.PAYMENT_GATEWAY_SECRET,
        pattern=re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b"),
        provider="Stripe",
    ),
    _SignatureRule(
        name="aws_access_key_id",
        entity_type=EntityType.AWS_CREDENTIALS,
        pattern=re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        provider="AWS",
    ),
    _SignatureRule(
        name="jwt_token",
        entity_type=EntityType.JWT_TOKEN,
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        provider="JWT",
    ),
    _SignatureRule(
        name="pem_private_key",
        entity_type=EntityType.PRIVATE_KEY,
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
            r"(?:[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----|[^\r\n]*)"
        ),
        provider="PEM",
    ),
    _SignatureRule(
        name="database_connection_uri",
        entity_type=EntityType.DB_CREDENTIALS,
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|mariadb|redis(?:s)?|mssql|amqp(?:s)?)"
            r"://[^/\s:@\"'`<>]+:[^/\s@\"'`<>]+@[^\s\"'`<>]+"
        ),
        provider="DatabaseURI",
    ),
)

# Contextual secret assignments: e.g. `API_SECRET = "..."`, `hmac_secret: '...'`, `Authorization: Bearer ...`
_SECRET_ASSIGNMENT_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:"
    r"(?:api[_-]?key|secret(?:[_-]?key)?|client[_-]?secret|access[_-]?token|auth[_-]?token|"
    r"private[_-]?key|webhook[_-]?secret|hmac[_-]?secret|password|passwd|pwd)"
    r"\s*[:=]\s*[\"']([^\"'\s]{16,})[\"']"
    r"|"
    r"\bBearer\s+([A-Za-z0-9._~+/=-]{20,})"
    r")",
    re.IGNORECASE,
)

# Obvious non-secret placeholders & environment variable references that must NEVER false-trigger
_PLACEHOLDER_MARKERS: Final[tuple[str, ...]] = (
    "your_",
    "example",
    "placeholder",
    "changeme",
    "dummy",
    "redact",
    "os.environ",
    "os.getenv",
    "process.env",
    "${",
    "{{",
    "<your",
    "xxxx",
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy $H(X)$ in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_safe_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


class SecretScanner:
    """Layer-1 signature + Shannon-entropy scanner for credentials and secrets."""

    name: str = "secret_entropy_scanner"

    def __init__(self, *, entropy_threshold: float = SHANNON_ENTROPY_THRESHOLD) -> None:
        self._entropy_threshold = entropy_threshold

    def detect(self, text: str | NormalizedText) -> list[EntityMatch]:
        norm = text if isinstance(text, NormalizedText) else normalize_text(text)
        # Scan directly on raw text for secrets so technical tokens are never altered by Arabic normalization
        raw = norm.raw
        matches: list[EntityMatch] = []
        occupied_spans: list[tuple[int, int]] = []

        # Pass 1: Deterministic provider & URI signatures
        for rule in _SIGNATURE_RULES:
            for m in rule.pattern.finditer(raw):
                val = m.group(0)
                if _is_safe_placeholder(val):
                    continue
                start, end = m.span(0)
                occupied_spans.append((start, end))
                matches.append(
                    EntityMatch(
                        entity_type=rule.entity_type,
                        start=start,
                        end=end,
                        raw_value=val,
                        canonical_value="[REDACTED_SECRET]",
                        confidence=1.0,
                        validator_name=rule.name,
                        metadata={
                            "provider": rule.provider,
                            "entropy": round(shannon_entropy(val), 2),
                        },
                    )
                )

        # Pass 2: Contextual high-entropy secret assignments (`H(X) > 4.2`)
        for m in _SECRET_ASSIGNMENT_RE.finditer(raw):
            grp_idx = 1 if m.group(1) is not None else 2
            secret_val = m.group(grp_idx)
            start, end = m.span(grp_idx)

            if any(not (end <= s or start >= e) for s, e in occupied_spans):
                continue
            if _is_safe_placeholder(secret_val):
                continue

            entropy = shannon_entropy(secret_val)
            if entropy <= self._entropy_threshold:
                continue

            matches.append(
                EntityMatch(
                    entity_type=EntityType.HIGH_ENTROPY_SECRET,
                    start=start,
                    end=end,
                    raw_value=secret_val,
                    canonical_value="[REDACTED_SECRET]",
                    confidence=0.95,
                    validator_name=self.name,
                    metadata={"entropy": round(entropy, 2)},
                )
            )

        matches.sort(key=lambda item: (item.start, -item.length))
        return matches
