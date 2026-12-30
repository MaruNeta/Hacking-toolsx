"""Regex definitions and validators for secret detection."""

from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

from core.models import Severity

SecretValidator = Callable[[str], bool]


@dataclass(frozen=True)
class SecretPattern:
    """A detection rule with an optional structural validator."""

    id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    remediation: str
    validate: SecretValidator | None = None


def _entropy(value: str) -> float:
    """Return Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


_PLACEHOLDER = re.compile(
    r"(example|placeholder|change[_ -]?me|dummy|redacted|x{4,}|your[_-]|<[^>]*>|\{[^}]*\})",
    re.IGNORECASE,
)


def _valid_generic_secret(value: str) -> bool:
    """Reject placeholders, URLs, and low-entropy values from generic matches."""
    if len(value) < 16:
        return False
    if value.startswith(("http://", "https://")):
        return False
    if _PLACEHOLDER.search(value):
        return False
    return _entropy(value) >= 3.5


def _valid_jwt(value: str) -> bool:
    """Accept only compact JWS-shaped tokens with a decodable header or payload."""
    parts = value.split(".")
    if len(parts) != 3:
        return False
    for segment in (parts[0], parts[1]):
        try:
            padded = segment + "=" * (-len(segment) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded))
        except (ValueError, TypeError):
            continue
        if isinstance(data, dict) and ("alg" in data or "typ" in data):
            return True
    return False


def _valid_private_key(value: str) -> bool:
    """Accept only blocks that explicitly begin and end with a private-key marker."""
    return "BEGIN" in value and "PRIVATE KEY" in value and "END" in value


def _valid_aws_access_key(value: str) -> bool:
    if len(value) != 20 or not value.startswith(("AKIA", "ASIA", "AIDA", "AROA")):
        return False
    return value.isalnum() and value == value.upper()


def _valid_stripe_key(value: str) -> bool:
    return len(value) > 12 and value.split("_", 1)[0] in {"sk", "rk"}


AWS_ACCESS_KEY = r"(?P<secret>\b(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{16}\b)"
AWS_SECRET_KEY = r"(?i)aws_?secret_?access_?key\s*[:=]\s*[\"']?(?P<secret>[A-Za-z0-9/+=]{40})"
GOOGLE_API_KEY = r"(?P<secret>\bAIza[0-9A-Za-z_-]{35}\b)"
GITHUB_TOKEN = r"(?P<secret>\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b)"
GITLAB_TOKEN = r"(?P<secret>\bglpat-[0-9A-Za-z_-]{20}\b)"
NPM_TOKEN = r"(?P<secret>\bnpm_[0-9A-Za-z]{36}\b)"
PYPI_TOKEN = r"(?P<secret>\bpypi-[A-Za-z0-9_-]{50,}\b)"
DIGITALOCEAN_TOKEN = r"(?P<secret>\bdop_v1_[0-9A-Za-z]{64}\b)"
SLACK_TOKEN = r"(?P<secret>\bxox[abprs]-[0-9A-Za-z-]{10,}\b)"
SLACK_WEBHOOK = r"(?P<secret>https://hooks\.slack\.services/[A-Za-z0-9/]{20,})"
STRIPE_LIVE_KEY = r"(?P<secret>\bsk_live_[0-9A-Za-z]{24,}\b)"
STRIPE_TEST_KEY = r"(?P<secret>\bsk_test_[0-9A-Za-z]{24,}\b)"
SENDGRID_KEY = r"(?P<secret>\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}\b)"
JWT = r"(?P<secret>eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
PRIVATE_KEY = (
    r"(?P<secret>-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r"[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)"
)
DISCORD_WEBHOOK = (
    r"(?P<secret>https://(?:discord\.com/api/webhooks|ptb\.discordapp\.com/api/webhooks)"
    r"/\d+/[A-Za-z0-9_-]+)"
)
GENERIC_ASSIGNMENT = (
    r"(?:api[_-]?key|apikey|secret|token|passwd|password|pwd)"
    r"\s*[:=]\s*[\"'](?P<secret>[^\"'\s]{16,})[\"']"
)

SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        id="aws_access_key",
        title="AWS access key ID",
        severity=Severity.HIGH,
        pattern=re.compile(AWS_ACCESS_KEY),
        remediation="Rotate the AWS access key and store credentials in a managed secret store.",
        validate=_valid_aws_access_key,
    ),
    SecretPattern(
        id="aws_secret_key",
        title="AWS secret access key",
        severity=Severity.CRITICAL,
        pattern=re.compile(AWS_SECRET_KEY),
        remediation="Revoke and rotate the AWS secret key immediately; move secrets to a vault.",
    ),
    SecretPattern(
        id="google_api_key",
        title="Google API key",
        severity=Severity.HIGH,
        pattern=re.compile(GOOGLE_API_KEY),
        remediation="Restrict the Google API key by API and HTTP referrer, then rotate it.",
    ),
    SecretPattern(
        id="github_token",
        title="GitHub token",
        severity=Severity.CRITICAL,
        pattern=re.compile(GITHUB_TOKEN),
        remediation="Revoke the GitHub token and issue a fine-grained token with minimal scope.",
    ),
    SecretPattern(
        id="gitlab_token",
        title="GitLab personal access token",
        severity=Severity.HIGH,
        pattern=re.compile(GITLAB_TOKEN),
        remediation="Revoke the GitLab token and create a new scoped token.",
    ),
    SecretPattern(
        id="npm_token",
        title="npm token",
        severity=Severity.HIGH,
        pattern=re.compile(NPM_TOKEN),
        remediation="Revoke the npm token and replace it with an automated access token.",
    ),
    SecretPattern(
        id="pypi_token",
        title="PyPI token",
        severity=Severity.HIGH,
        pattern=re.compile(PYPI_TOKEN),
        remediation="Revoke the PyPI token and use scoped project tokens.",
    ),
    SecretPattern(
        id="digitalocean_token",
        title="DigitalOcean token",
        severity=Severity.HIGH,
        pattern=re.compile(DIGITALOCEAN_TOKEN),
        remediation="Revoke the DigitalOcean token and regenerate it with least privilege.",
    ),
    SecretPattern(
        id="slack_token",
        title="Slack token",
        severity=Severity.HIGH,
        pattern=re.compile(SLACK_TOKEN),
        remediation="Revoke the Slack token and audit the token's workspace access.",
    ),
    SecretPattern(
        id="slack_webhook",
        title="Slack webhook URL",
        severity=Severity.HIGH,
        pattern=re.compile(SLACK_WEBHOOK),
        remediation="Remove the webhook and recreate it with a restricted channel.",
    ),
    SecretPattern(
        id="stripe_live_key",
        title="Stripe live secret key",
        severity=Severity.CRITICAL,
        pattern=re.compile(STRIPE_LIVE_KEY),
        remediation="Revoke the Stripe key immediately and rotate it in the Stripe dashboard.",
        validate=_valid_stripe_key,
    ),
    SecretPattern(
        id="stripe_test_key",
        title="Stripe test secret key",
        severity=Severity.MEDIUM,
        pattern=re.compile(STRIPE_TEST_KEY),
        remediation="Rotate the test key and confirm production uses a separate restricted key.",
        validate=_valid_stripe_key,
    ),
    SecretPattern(
        id="sendgrid_key",
        title="SendGrid API key",
        severity=Severity.HIGH,
        pattern=re.compile(SENDGRID_KEY),
        remediation="Revoke the SendGrid key and create a scoped restricted key.",
    ),
    SecretPattern(
        id="jwt",
        title="JSON Web Token",
        severity=Severity.MEDIUM,
        pattern=re.compile(JWT),
        remediation=(
            "Treat the token as exposed: rotate its signing key and revoke outstanding sessions."
        ),
        validate=_valid_jwt,
    ),
    SecretPattern(
        id="private_key",
        title="Private key block",
        severity=Severity.CRITICAL,
        pattern=re.compile(PRIVATE_KEY),
        remediation=(
            "Remove the private key from the repository, rotate it, and store it in a vault."
        ),
        validate=_valid_private_key,
    ),
    SecretPattern(
        id="discord_webhook",
        title="Discord webhook URL",
        severity=Severity.HIGH,
        pattern=re.compile(DISCORD_WEBHOOK),
        remediation="Delete the Discord webhook and recreate it with minimal permissions.",
    ),
    SecretPattern(
        id="generic_secret_assignment",
        title="Generic credential assignment",
        severity=Severity.MEDIUM,
        pattern=re.compile(GENERIC_ASSIGNMENT, re.IGNORECASE),
        remediation=(
            "Remove the value from source control, rotate it, and load secrets from an "
            "environment or vault."
        ),
        validate=_valid_generic_secret,
    ),
)
