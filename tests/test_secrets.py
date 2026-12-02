"""Unit tests for High-Entropy Secret Scanner (`katim.validators.secrets`)."""

from __future__ import annotations

import pytest

from katim.contracts import EntityType, PolicyAction
from katim.validators import SHANNON_ENTROPY_THRESHOLD, SecretScanner, shannon_entropy


def test_shannon_entropy_calculation() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaaaaaaaaaa") == 0.0
    high_rand = "v9$Qp2#Lm8@Xz4!Kr7&Wt5^Bn3"
    assert shannon_entropy(high_rand) > SHANNON_ENTROPY_THRESHOLD


@pytest.mark.parametrize(
    ("snippet", "expected_type"),
    [
        (
            'PAYMOB_LIVE_SECRET="paymob_sk_live_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"',
            EntityType.PAYMENT_GATEWAY_SECRET,
        ),
        (
            "stripe_key = 'sk_live_51N8xQpL9kM2vR4tY7wZ1aB3cD5eF7gH9'",
            EntityType.PAYMENT_GATEWAY_SECRET,
        ),
        (
            "AWS_ACCESS_KEY_ID=AKIA9F8A7B6C5D4E3F2A",
            EntityType.AWS_CREDENTIALS,
        ),
        (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJ1c2VyXzEyMyIsInJvbGUiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            EntityType.JWT_TOKEN,
        ),
        (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4\n-----END RSA PRIVATE KEY-----",
            EntityType.PRIVATE_KEY,
        ),
        (
            'DB_URI="postgresql://prod_admin:K9#mP2$vL8qR@10.0.4.21:5432/kyc_core"',
            EntityType.DB_CREDENTIALS,
        ),
        (
            'DB_URI="mongodb+srv://svc_risk:Tr8!qW4$zP9#nL2@cluster0.fintech.internal/loans"',
            EntityType.DB_CREDENTIALS,
        ),
        (
            'WEBHOOK_HMAC_SECRET = "v9$Qp2#Lm8@Xz4!Kr7&Wt5^Bn3_Zy6"',
            EntityType.HIGH_ENTROPY_SECRET,
        ),
    ],
)
def test_critical_secrets_detected_and_routed_to_hard_block(
    snippet: str,
    expected_type: EntityType,
) -> None:
    scanner = SecretScanner()
    matches = scanner.detect(snippet)

    assert len(matches) >= 1
    types = {m.entity_type for m in matches}
    assert expected_type in types
    for m in matches:
        assert m.policy.default_action == PolicyAction.BLOCK
        assert snippet[m.start : m.end] == m.raw_value


@pytest.mark.parametrize(
    "safe_code_snippet",
    [
        'PAYMOB_KEY = os.environ["PAYMOB_KEY"]',
        'db_url = os.getenv("DATABASE_URL")',
        "const secret = process.env.STRIPE_WEBHOOK_SECRET;",
        'API_KEY = "your_api_key_placeholder_here"',
        'password = "aaaaaaaaaaaaaaaaaaaa"',  # Zero entropy dummy string
        "AWS_ACCESS_KEY_ID = AKIAIOSFODNN7EXAMPLE",  # Official AWS documentation example token
    ],
)
def test_safe_env_vars_and_placeholders_do_not_false_trigger(safe_code_snippet: str) -> None:
    assert SecretScanner().detect(safe_code_snippet) == []
