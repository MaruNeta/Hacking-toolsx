"""Security-header analysis."""

from __future__ import annotations

import re
from collections.abc import Mapping

from core.models import Finding, Location, Severity, make_finding

_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)


def _get(headers: Mapping[str, str], name: str) -> str | None:
    return headers.get(name.lower())


def _finding(
    url: str,
    kind: str,
    title: str,
    severity: Severity,
    detail: str,
    remediation: str,
    evidence: dict[str, str | None],
) -> Finding:
    return make_finding(
        module="recon",
        kind=kind,
        title=title,
        severity=severity,
        detail=detail,
        evidence=evidence,
        location=Location(url=url),
        remediation=remediation,
        target=url,
    )


def analyze_headers(headers: Mapping[str, str], url: str) -> list[Finding]:
    """Return security-header findings for one response."""
    normalized = {key.lower(): value for key, value in headers.items()}
    findings: list[Finding] = []

    if url.startswith("https://"):
        hsts = _get(normalized, "strict-transport-security")
        if hsts is None:
            findings.append(
                _finding(
                    url,
                    "missing_hsts",
                    "Missing HSTS header",
                    Severity.MEDIUM,
                    "The response did not include Strict-Transport-Security.",
                    "Serve Strict-Transport-Security with max-age of at least "
                    "31536000 and includeSubDomains.",
                    {"header": None},
                )
            )
        else:
            match = _MAX_AGE_RE.search(hsts)
            max_age = int(match.group(1)) if match else 0
            if max_age < 15552000:
                findings.append(
                    _finding(
                        url,
                        "short_hsts",
                        "Short HSTS max-age",
                        Severity.LOW,
                        f"HSTS max-age is {max_age} seconds, below the recommended 31536000.",
                        "Increase max-age to at least one year.",
                        {"header": hsts},
                    )
                )
            elif "includesubdomains" not in hsts.lower():
                findings.append(
                    _finding(
                        url,
                        "hsts_no_subdomains",
                        "HSTS without includeSubDomains",
                        Severity.INFO,
                        "HSTS is present but does not include includeSubDomains.",
                        "Add includeSubDomains if all subdomains are HTTPS-only.",
                        {"header": hsts},
                    )
                )

    csp = _get(normalized, "content-security-policy")
    if csp is None:
        findings.append(
            _finding(
                url,
                "missing_csp",
                "Missing Content-Security-Policy",
                Severity.MEDIUM,
                "No Content-Security-Policy was provided.",
                "Deploy a Content-Security-Policy that restricts script and object sources.",
                {"header": None},
            )
        )
    elif "unsafe-inline" in csp or "unsafe-eval" in csp:
        findings.append(
            _finding(
                url,
                "weak_csp",
                "Weak Content-Security-Policy",
                Severity.LOW,
                "The CSP allows unsafe-inline or unsafe-eval.",
                "Replace unsafe directives with nonces or hashes where possible.",
                {"header": csp},
            )
        )

    xfo = _get(normalized, "x-frame-options")
    if xfo is None:
        findings.append(
            _finding(
                url,
                "missing_x_frame_options",
                "Missing X-Frame-Options",
                Severity.MEDIUM,
                "The page can be embedded in a frame unless another frame protection is present.",
                "Send X-Frame-Options: DENY or SAMEORIGIN, or use a CSP frame-ancestors directive.",
                {"header": None},
            )
        )
    elif xfo.upper().startswith("ALLOW-FROM"):
        findings.append(
            _finding(
                url,
                "weak_x_frame_options",
                "Weak X-Frame-Options",
                Severity.LOW,
                "X-Frame-Options uses ALLOW-FROM, which is deprecated and limited.",
                "Use DENY, SAMEORIGIN, or CSP frame-ancestors.",
                {"header": xfo},
            )
        )

    referrer = _get(normalized, "referrer-policy")
    if referrer is None:
        findings.append(
            _finding(
                url,
                "missing_referrer_policy",
                "Missing Referrer-Policy",
                Severity.LOW,
                "No Referrer-Policy was provided.",
                "Send Referrer-Policy: strict-origin-when-cross-origin or stricter.",
                {"header": None},
            )
        )
    elif referrer.lower() in {"unsafe-url", ""}:
        findings.append(
            _finding(
                url,
                "weak_referrer_policy",
                "Weak Referrer-Policy",
                Severity.LOW,
                f"The Referrer-Policy is '{referrer}', which leaks full URLs.",
                "Use strict-origin-when-cross-origin or no-referrer.",
                {"header": referrer},
            )
        )

    xcto = _get(normalized, "x-content-type-options")
    if xcto is None:
        findings.append(
            _finding(
                url,
                "missing_x_content_type_options",
                "Missing X-Content-Type-Options",
                Severity.LOW,
                "The server did not prevent MIME sniffing.",
                "Send X-Content-Type-Options: nosniff.",
                {"header": None},
            )
        )
    elif xcto.lower() != "nosniff":
        findings.append(
            _finding(
                url,
                "weak_x_content_type_options",
                "Weak X-Content-Type-Options",
                Severity.INFO,
                f"X-Content-Type-Options is '{xcto}' instead of nosniff.",
                "Set X-Content-Type-Options: nosniff.",
                {"header": xcto},
            )
        )

    if _get(normalized, "permissions-policy") is None:
        findings.append(
            _finding(
                url,
                "missing_permissions_policy",
                "Missing Permissions-Policy",
                Severity.INFO,
                "Feature permissions are not restricted.",
                "Define a Permissions-Policy for features the application does not need.",
                {"header": None},
            )
        )

    for header, title in (
        ("cross-origin-opener-policy", "Missing Cross-Origin-Opener-Policy"),
        ("cross-origin-resource-policy", "Missing Cross-Origin-Resource-Policy"),
    ):
        if _get(normalized, header) is None:
            findings.append(
                _finding(
                    url,
                    f"missing_{header}",
                    title,
                    Severity.INFO,
                    "A cross-origin isolation header is absent.",
                    "Add the header where the application requires isolation.",
                    {"header": None},
                )
            )

    for header in ("server", "x-powered-by"):
        value = _get(normalized, header)
        if value:
            findings.append(
                _finding(
                    url,
                    f"technology_disclosure_{header.replace('-', '_')}",
                    f"Technology disclosure: {header}",
                    Severity.INFO,
                    f"The response reveals '{header}: {value}'.",
                    "Remove or obscure version-specific server banners.",
                    {"header": value},
                )
            )

    return findings
