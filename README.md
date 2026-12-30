# SecOps-Toolkit

A modular, open-source cybersecurity auditing suite with one CLI: passive reconnaissance,
local secret/metadata OSINT, defensive log and file-integrity analysis, and a localhost-only
AppSec learning lab.

Status: Phase 5 (core, `recon`, `osint`, `defend`, `lab`, CI, LICENSE, and docs) implemented. Phase 6 is planned.

> Use only on systems you own or have explicit written authorization to test. The suite is
> non-destructive and does not include exploitation or credential-cracking tools.

## What works now

- `secops recon <target>` — certificate-transparency subdomain enumeration (crt.sh with
  retries and a Cert Spotter fallback), read-only sensitive-path discovery, and security-header
  analysis (CSP, HSTS, X-Frame-Options, Referrer-Policy, and related headers).
- Concurrency, per-host pacing, per-request timeouts, and bounded retries for 429/5xx responses.
- `secops osint scan <path>` — regex secret scanning (cloud tokens, JWTs, private keys, generic
  credential assignments) with masked/fingerprinted evidence, binary/size limits, and hidden-file
  control.
- `secops osint exif <path>` — EXIF/GPS coordinates, camera/software fields, PDF Info entries, and
  Office core/app metadata.
- `secops defend logs <path>` — web/SSH log parsing for brute force, possible compromise, path
  traversal, and request spikes.
- `secops defend fim baseline|check <dir>` — SHA-256 baselines with added/modified/deleted/symlink
  detection and repeatable exclusion globs.
- `secops lab run [--secure|--insecure]` — localhost-only AppSec lab with deliberately vulnerable
  and hardened handlers, plus a loopback bind guard.
- JSON and Markdown reports with stable finding IDs, severity summaries, remediation guidance,
  and automatic redaction of secret-like values.
- Shared core: typed result schema, registry, HTTP client, logging, and exit codes.

## Installation

```bash
python -m pip install -e .
secops --version
secops --list-modules
```

The `lab` extra is needed to run the demo app:

```bash
python -m pip install -e ".[lab]"
```

## Usage

```bash
# Offline run that skips certificate-transparency lookups
secops recon example.com --skip-ct --output reports --format both

# Tune concurrency, pacing, and subdomain retention
secops recon https://example.com --threads 20 --rate-limit 5 --max-subdomains 500

# Fail the run (exit code 1) only on high-severity or critical findings
secops recon example.com --skip-ct --fail-on high

# Scan a directory or file for exposed secrets
secops osint scan ./src --output reports --format both

# Audit a photo for GPS/device metadata, or a PDF for author/producer fields
secops osint exif ./photo.jpg --fail-on low
secops osint exif ./doc.pdf --format json

# Analyze a web/SSH log, then track directory changes with a SHA-256 baseline
secops defend logs /var/log/nginx/access.log --failure-threshold 20
secops defend fim baseline ./data --baseline baseline.json --exclude "*.log"
secops defend fim check ./data --baseline baseline.json

# Run the local AppSec lab (insecure by default, loopback-only)
secops lab run
secops lab run --secure --port 8000
```

Reports are written as `reports/recon-<target>-<UTC timestamp>.json` and `.md`.
Use `--skip-ct` for air-gapped networks or when crt.sh/Cert Spotter are unreachable; the run
still performs discovery and header checks and records the lookup failure.

Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `medium`), `2` usage
error, `3` operational error or a run with errors but no findings.

## Architecture

```mermaid
flowchart TB
  user["Developer / auditor"] --> cli["secops CLI (Typer)"]
  cli --> recon["recon<br/>CT, discovery, headers"]
  cli --> osint["osint<br/>secret scan, metadata"]
  cli --> defend["defend<br/>log analysis, FIM"]
  cli --> lab["lab<br/>FastAPI, loopback guard"]
  recon --> core["core<br/>schema, HTTP, registry, reporting"]
  osint --> core
  defend --> core
  core --> reports["JSON / Markdown reports"]
```

The audit modules share the core result schema and reporters. The lab is intentionally separate: it is a local training target, not a scanner.

```mermaid
flowchart LR
  subgraph insecure["Insecure mode"]
    i1["/search reflected XSS"]
    i2["/account/:id no auth"]
    i3["/admin public"]
  end
  subgraph secure["Secure mode"]
    s1["/search escaped"]
    s2["/account/:id key + owner"]
    s3["/admin admin role"]
  end
  insecure -->|same routes, patched behavior| secure
```

## Development

```bash
python -m pytest
python -m ruff check .
python -m ruff format --check .
```

Tests use mocked fetchers and a local HTTP server; they do not call external services.
Current suite: 107 passed, 1 skipped (Windows symlink privilege test). CI runs `ruff`, `pytest`
on Python 3.11-3.13, and a clean wheel install via `.github/workflows/ci.yml`.

## Layout

See [ARCHITECTURE.md](ARCHITECTURE.md) for the directory tree, CLI hierarchy, shared schemas,
module contracts, and the phase plan.

## Status by phase

| Phase | Contents | State |
| --- | --- | --- |
| 1 | Architecture, CLI hierarchy, packaging, `.gitignore` | Done |
| 2 | Core engine, reporting, `recon` | Done |
| 3 | `osint` and `defend` | Done |
| 4 | `lab` with secure/insecure toggles | Done |
| 5 | Tests, CI, LICENSE, README with diagrams | Done |
| 6 | Git and GitHub deployment | Planned |
