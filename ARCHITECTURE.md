# SecOps-Toolkit — Architecture and Interfaces

Status: Phases 1-4 implemented (core engine, `recon`, `osint`, `defend`, and `lab`). This file is the memory anchor: every later phase reads it
before changing shared interfaces.

## 1. Scope and guardrails

SecOps-Toolkit is one CLI with four modules:

| Command | Purpose | Network |
| --- | --- | --- |
| `recon` | Passive certificate-transparency enumeration, read-only HTTP path discovery, security-header analysis | Public HTTPS, read-only |
| `osint` | Regex secret scanning of local files/directories, EXIF/document metadata extraction | None |
| `defend` | Web/SSH log analysis, file integrity monitoring (SHA-256 baseline) | None |
| `lab` | Local vulnerable-by-design demo app with a secure/insecure toggle | Loopback only |

Non-negotiable rules:

1. No exploitation payloads, no credential cracking, no weaponized scripts.
2. All network checks are read-only GET/HEAD requests, rate limited, with bounded concurrency.
3. `lab` binds to loopback by default; a non-loopback bind requires an explicit override flag.
4. Every run prints an authorization/use disclaimer.
5. Secret values are redacted in reports by default; only a fingerprint and masked value are written.

## 2. Design principles

- Thin CLI adapter, rich modules. `core/cli.py` only parses options, builds a context, calls a
  module, writes reports, and maps results to exit codes.
- Async I/O for network work; synchronous parsing for local files/logs, with local blocking work
  offloaded to a thread pool when it can block the event loop.
- One result object per run. Reporters are pure functions over that object.
- Fail per item, not per run: individual timeouts and parse errors become `ScanError` entries and
  still produce a report. Fatal configuration errors produce an error result and exit code 3.
- No placeholders. When a phase lands, the code is complete and tested.
- Type hints and docstrings everywhere; `ruff` clean; no dead code.

## 3. Directory tree

```
secops-toolkit/
├── pyproject.toml                 # packaging, dependencies, tool config
├── README.md                      # expanded in Phase 5
├── ARCHITECTURE.md                # this document
├── LICENSE                        # Phase 5 (MIT)
├── .gitignore
├── .github/
│   └── workflows/
│       └── ci.yml                 # Phase 5 (pytest + ruff)
├── core/
│   ├── __init__.py
│   ├── cli.py                     # Typer app: thin adapter, exit codes
│   ├── config.py                  # settings from options + environment
│   ├── context.py                 # ScanContext shared by all modules
│   ├── disclaimer.py              # startup legal/use notice
│   ├── exit_codes.py              # exit-code contract
│   ├── http.py                    # AsyncHTTPClient: retries, backoff, limits
│   ├── logging.py                 # Rich logging and verbosity
│   ├── models.py                  # Severity, Finding, ScanError, ScanResult
│   ├── registry.py                # Module protocol + registry
│   └── reporting/
│       ├── __init__.py
│       ├── json_report.py
│       └── markdown_report.py
├── modules/
│   ├── __init__.py
│   ├── recon/
│   │   ├── __init__.py            # Module implementation + registration
│   │   ├── ct.py                  # certificate transparency lookup
│   │   ├── discovery.py           # wordlist path discovery
│   │   ├── headers.py             # security-header analysis
│   │   └── wordlist.py            # wordlist loading + built-in fallback
│   ├── osint/
│   │   ├── __init__.py
│   │   ├── patterns.py            # secret regex definitions
│   │   ├── scanner.py             # file/directory walk + matches
│   │   └── metadata.py            # EXIF/PDF/Office metadata
│   └── defend/
│       ├── __init__.py
│       ├── logs.py                # nginx/Apache/sshd parsing + detection
│       └── fim.py                 # baseline create/compare
├── lab/
│   ├── __init__.py
│   ├── app.py                     # FastAPI factory, mode switch, bind guard, server launcher
│   ├── security.py                # demo accounts, API-key auth, loopback guard
│   ├── routes_insecure.py         # vulnerable handlers (XSS, IDOR, missing authz)
│   ├── routes_secure.py           # hardened handlers (escaping, auth+ownership, admin role)
│   └── templates/                 # base/index/search/account/admin HTML
├── wordlists/
│   ├── __init__.py                # data package
│   └── sensitive_paths.txt        # 50+ sensitive paths (Phase 2)
├── tests/
│   ├── conftest.py
│   ├── test_models.py
│   ├── test_osint_patterns.py
│   ├── test_osint_scan.py
│   ├── test_osint_metadata.py
│   ├── test_defend_logs.py
│   ├── test_defend_fim.py
│   ├── test_cli_osint_defend.py
│   ├── test_lab.py
│   ├── meta_helpers.py
│   ├── test_patterns.py
│   ├── test_logs.py
│   ├── test_fim.py
│   ├── test_reporting.py
│   └── test_cli.py
└── wordlists/ ... (see tree)
```

`wordlists/` is a package so the starter wordlist ships inside the installed wheel and can be
read with `importlib.resources`. `tests/` is excluded from the wheel.

## 4. CLI hierarchy

```
secops --version
secops --list-modules
secops recon <target> [options]
secops osint scan <path> [options]
secops osint exif <path> [options]
secops defend logs <path> [options]
secops defend fim baseline <dir> --baseline <file> [options]
secops defend fim check <dir> --baseline <file> [options]
`secops lab run [--secure|--insecure] [options]`
`secops lab run --secure --port 8000`
```

Global options: `-v/--verbose`, `--timeout SECONDS` (default 10), `--threads N` (default 10,
max 50), `--format json|md|both` (default both), `--output DIR` (default `reports`),
`--fail-on severity` (default `medium`).

`recon <target>` — target is a domain (`example.com`) or URL (`https://example.com/path`).
Options: `--rate-limit RPS`, `--max-subdomains N` (default 200), `--wordlist PATH`,
`--skip-ct` (offline/air-gapped runs).

`osint scan <path>` — file or directory. Options: `--max-file-size MB` (default 5),
`--max-files N` (default 5000), `--include-hidden`.

`osint exif <path>` — image, PDF, or Office document. No scanning options.

`defend logs <path>` — file or directory of logs. Options: `--window-minutes N` (default 15),
`--failure-threshold N` (default 20), `--request-threshold N` (default 200),
`--path-threshold N` (default 100).

`defend fim baseline <dir> --baseline <file>` — create the SHA-256 baseline (repeatable
`--exclude` globs). `defend fim check <dir> --baseline <file>` — compare and report
added/modified/deleted/symlink changes using the same exclusions.

`lab run` — `--secure` enables hardened handlers, `--insecure` (default) enables the demo flaws.
`--host` defaults to `127.0.0.1`, `--port` to 8000; `--allow-nonlocal` is required to bind
anything else, and the process exits with code 2 on a non-loopback bind without it.

Exit codes:

- `0` — completed, no findings at or above `--fail-on`.
- `1` — completed with findings at or above `--fail-on` (or FIM changes detected).
- `2` — usage error (Typer/click).
- `3` — operational error (invalid target, missing baseline, fatal configuration) or a run
  that produced errors but no findings.

## 5. Core components

- `core/cli.py` — Typer application, disclaimer, option parsing, dispatch, report writing,
  exit-code mapping. Contains no scanning logic.
- `core/context.py` — `ScanContext`: target, resolved options, HTTP client, concurrency
  semaphore, logger, output settings, cancellation event.
- `core/http.py` — `AsyncHTTPClient` built on `aiohttp`. GET/HEAD only. Per-request timeout,
  connector limit, retry with exponential backoff and jitter for 429/500/502/503/504 and
  connection errors; honors `Retry-After` up to a cap. Returns a small result object instead of
  raising for recoverable HTTP failures.
- `core/models.py` — shared schema (next section). Modules import only this layer for results.
- `core/reporting/` — JSON and Markdown writers plus a `write_reports()` helper. Reports are
  deterministic enough to diff (stable finding IDs, sorted findings).
- `core/registry.py` — `Module` protocol (`name`, `description`, `run(ctx)`), a registry, and a
  decorator to register implementations. The CLI lists modules from the registry.
- `core/logging.py` — Rich console/logger; verbose mode adds debug detail; secrets are never
  logged.
- `core/disclaimer.py` — printed once per process to stderr: authorized-use-only notice.

## 6. Shared schema

```python
class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class Location:
    path: str | None = None
    line: int | None = None
    url: str | None = None
    ip: str | None = None


@dataclass
class Finding:
    id: str  # stable sha256 prefix
    module: str
    kind: str
    title: str
    severity: Severity
    detail: str
    remediation: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)  # redacted
    location: Location | None = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class ScanError:
    module: str
    kind: str  # timeout, http_502, parse_error, ...
    message: str
    target: str | None = None
    retryable: bool = True


@dataclass
class ScanResult:
    schema_version: str
    tool: str
    tool_version: str
    target: str
    started_at: datetime
    finished_at: datetime
    duration_s: float
    findings: list[Finding]
    errors: list[ScanError]
    metadata: dict[str, Any]

    def counts(self) -> dict[str, int]:
        """Finding counts per severity, plus total."""
```

Finding ID rule: `sha256(f"{module}|{kind}|{target}|{location}|{normalized evidence}")[:12]`,
so reruns are stable and reports can be diffed.

Report JSON shape (versioned):

```json
{
  "schema_version": "1.0",
  "tool": "secops-toolkit",
  "tool_version": "0.5.0",
  "target": "example.com",
  "started_at": "2026-12-31T03:00:00Z",
  "finished_at": "2026-12-31T03:02:00Z",
  "duration_s": 120.4,
  "summary": {"total": 3, "critical": 0, "high": 1, "medium": 1, "low": 1, "info": 0},
  "findings": [
    {
      "id": "a1b2c3d4e5f6",
      "module": "recon",
      "title": "Missing HSTS header",
      "severity": "medium",
      "detail": "The response did not include Strict-Transport-Security.",
      "remediation": "Serve Strict-Transport-Security with a long max-age.",
      "evidence": {"header": null},
      "location": {"url": "https://example.com/"}
    }
  ],
  "errors": [],
  "metadata": {"threads": 10, "timeout_s": 10}
}
```

Markdown reports: header with target/timestamps, summary table by severity, findings grouped
high-to-low, each finding with title, severity, detail, evidence, and remediation; an errors
section; an appendix of raw metadata.

Redaction rule: string values that look like secrets become `prefix***suffix` plus
`sha256(value)[:12]`; full values never appear in reports or logs.

## 7. Module contracts

`recon`:

- Certificate transparency: query `crt.sh` (`?q=%25.<domain>&output=json`) with retries and a
  fallback to the Cert Spotter API (unauthenticated, limited). Deduplicate names, filter to the
  requested domain and its subdomains, cap at `--max-subdomains`.
- Discovery: load the wordlist (file or bundled fallback), request each path with GET and read
  at most 64 KiB for a title, then record status, content length, and interesting responses.
  Read-only.
- Headers: check CSP, HSTS, X-Frame-Options, Referrer-Policy, X-Content-Type-Options,
  Permissions-Policy, COOP/CORP. Missing or weak values produce findings with explicit
  remediation. Map severity by impact, not by header count.

`osint scan`:

- Walk the target (file or directory), skip hidden entries and `.git` by default (use
  `--include-hidden` to include them), skip binaries and files over the size cap, decode as
  UTF-8 with errors ignored.
- Apply patterns from `patterns.py` with structural validation (prefix/length, JWT segment shape,
  PEM block boundaries). Provider verification calls are out of scope.
- Report masked evidence plus a fingerprint; never the full secret.

`osint exif`:

- Images via Pillow: camera/software/date, and GPS IFD converted to decimal lat/long.
- PDFs via pypdf: Info dictionary fields (author, creator, producer, dates).
- Office documents via zipfile: `docProps/core.xml` and `docProps/app.xml`.
- Any GPS or author/company data becomes an informational/low finding about privacy exposure.

`defend logs`:

- Parse Apache/Nginx combined and sshd auth formats; count unparsed lines instead of failing.
- Brute force: failures per IP inside the sliding window; a successful login from an IP with a
  recent failure burst becomes a critical "possible compromise" finding, otherwise a
  high/medium brute-force finding.
- Path traversal: `../`, `..\`, encoded `%2e%2e`, double-encoding, and overlong variants.
- Spikes: request rate and distinct paths per IP above `--request-threshold` and
  `--path-threshold` (defaults 200/100).

`defend fim`:

- Baseline: relative paths, size, mtime_ns, SHA-256, plus file type and symlink target.
- Check: added, modified (hash or size), deleted; symlink target changes reported separately.
- Exclusion globs supported; symlinks are not followed by default; atomic baseline write.

`lab`:

- FastAPI with Jinja2 templates, in-memory seeded demo accounts, no persistence, no external calls.
- Insecure mode: reflected XSS at `/search`, IDOR at `/account/{id}`, and broken access control
  at `/admin`.
- Secure mode: autoescaped output, `X-API-Key` authentication plus ownership checks (404 for
  other accounts), and an admin role check (403 for authenticated non-admins).
- Loopback bind by default; a non-loopback bind is rejected unless `--allow-nonlocal` is passed.
  `/health` reports the active mode. Demo API keys are documented on the index page.

## 8. HTTP and network policy

- `aiohttp` with a shared `TCPConnector(limit=threads)`, total and socket timeouts from options.
- Retries: 3 attempts for 429/500/502/503/504 and connection errors; backoff 0.5s * 2^n plus
  jitter, capped at 30s; honor `Retry-After` when present.
- Concurrency bounded by `--threads` and a per-host semaphore; `--rate-limit` paces requests.
- User-Agent identifies the tool and authorized use; no browser spoofing.
- Only GET/HEAD. No POST, no payloads, no authentication attempts against third parties.
- If every source fails, the run records errors and a partial result; it never fabricates data.

## 9. Packaging and dependencies

- Python >= 3.11; flat top-level packages `core`, `modules`, `lab`, `wordlists` (the last is a
  data package). `tests/` excluded from the wheel.
- Core runtime: `typer`, `rich`, `aiohttp`, `pillow`, `pypdf`.
- Optional `[lab]`: `fastapi`, `uvicorn`, `jinja2`. Optional `[dev]`: `pytest`, `pytest-asyncio`,
  `ruff`, `fastapi`, `httpx2`, `jinja2` (TestClient support).
- Dependencies are lower-bound only, per the brief, to avoid conflict pinning.
- Entry point: `secops = "core.cli:app"`.

## 10. Testing strategy

- Unit tests for ID/redaction, secret patterns (positive and negative fixtures), metadata
  extraction (EXIF/GPS, PDF, Office), log parsers, FIM baseline round-trip, and report JSON
  validity.
- HTTP behavior tested with mocked transports; no real outbound calls in CI.
- CLI smoke tests via Typer's `CliRunner`, including exit codes.
- CI (`.github/workflows/ci.yml`, Phase 5): `ruff check`, `ruff format --check`, `pytest` on a
  small Python matrix.

## 11. Phases and gates

- Phase 1 (this): tree, CLI hierarchy, `pyproject.toml`, `.gitignore`, this document. Gate:
  approval to proceed.
- Phase 2: core engine, reporting, `recon`. Gate: core tests pass and a mocked recon run emits
  valid JSON + Markdown.
- Phase 3: `osint` and `defend`. Gate: scanner, metadata, log parser, and FIM tests pass.
- Phase 4: `lab` with secure/insecure toggles, loopback-only.
- Phase 5: pytest suite, CI, LICENSE, README with Mermaid diagrams.
- Phase 6: git history and GitHub deployment. `gh` is not installed in this environment, so
  manual commands will be provided if automated deployment is unavailable.

Phase status: Phases 1-5 are implemented — 107 tests pass (1 skipped on Windows for symlink
privileges), `ruff check` and `ruff format --check` are clean, CI workflow and MIT LICENSE are
committed-ready, and the editable install plus the `secops` console entry were verified with local
fixtures, end-to-end osint/defend smoke runs, real `secops lab run` servers in both modes, and a
built wheel. Phase 6 remains.

## 12. Extension points

Add `modules/<name>/` with a `Module` implementation, register it with the decorator, expose a
CLI command or registry entry, add tests, and update this document if a shared interface changes.
