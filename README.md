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

Requirements: Python **3.11 or newer** (`python --version` / `python3 --version`), Git (or a ZIP
download), and internet access for `recon` (certificate-transparency lookups). Core dependencies
ship as prebuilt wheels, so a compiler is normally not needed. Always install into a virtual
environment — it keeps the tool isolated and avoids breaking the system Python.

```bash
git clone https://github.com/MaruNeta/Hacking-toolsx.git
cd Hacking-toolsx
```

No Git? Download the ZIP from the repository page, extract it, and `cd` into the folder.

### macOS

1. Install Python 3.11+ and Git if they are missing:

   ```bash
   brew install python git
   ```

   Without Homebrew, install Python from <https://www.python.org/downloads/macos/> and Git from
   <https://git-scm.com/download/mac> (`xcode-select --install` also provides Git).

2. Create and activate a virtual environment, then install the project including the `lab` extra:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   python -m pip install --upgrade pip
   python -m pip install -e ".[lab]"
   ```

3. Verify:

   ```bash
   secops --version
   secops --list-modules
   ```

Notes:
- Activate the venv again in every new terminal (`source .venv/bin/activate`).
- If `secops` is not found, the venv is probably not active; reactivate it or run `.venv/bin/secops --version`.
- Apple Silicon and Intel are both supported. macOS may ask about an "incoming connection" when you
  start `secops lab run`; the lab binds to 127.0.0.1 by default, so denying the prompt is fine for local use.

### Windows

Requirements: Windows 10/11, Python 3.11+ (from <https://www.python.org/downloads/>, ticking
"Add python.exe to PATH", or `winget install Python.Python.3.12`), and Git for Windows or a ZIP
download.

1. Open PowerShell (or Command Prompt) in the folder where you want the project, then:

   ```powershell
   git clone https://github.com/MaruNeta/Hacking-toolsx.git
   cd Hacking-toolsx
   ```

2. Create and activate a virtual environment, then install:

   ```powershell
   py -3 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install --upgrade pip
   python -m pip install -e ".[lab]"
   ```

3. Verify:

   ```powershell
   secops --version
   secops --list-modules
   ```

Notes:
- If `py` is not recognized, use `python -m venv .venv`.
- If PowerShell blocks the activation script ("running scripts is disabled on this system"), either run
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once (per-user, no admin) or use Command Prompt
  and run `.\.venv\Scripts\activate.bat`.
- If `secops` is still not found, call it directly: `.\.venv\Scripts\secops.exe --version`.
- Clone to a simple local path such as `C:\Tools\Hacking-toolsx` if the folder is inside OneDrive or
  has spaces/special characters — sync clients can lock files during installation.
- No administrator rights are needed for the venv install. The lab listens on 127.0.0.1 by default;
  a Windows Firewall prompt may appear — allow it only if you need LAN access, and never expose the
  insecure lab to the internet.

### Linux

Requirements: Python 3.11+, `venv`, `pip`, and Git. Install the distro packages first.

Ubuntu / Debian:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git
```

Fedora:

```bash
sudo dnf install -y python3.12 python3.12-pip git
```

Arch:

```bash
sudo pacman -S --needed python python-pip git
```

Then, from the project folder:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[lab]"
secops --version
```

Notes:
- Do **not** run `sudo pip install`. Recent distros block it with `error: externally-managed-environment`
  (PEP 668); the virtual environment is the supported fix.
- If `python3 -m venv` reports a missing module, install the venv package for your distro
  (`python3-venv` on Debian/Ubuntu).
- If `secops` is not found, check that the venv is active (`which secops`) or run `.venv/bin/secops --version`.
- Reading system logs (for example `/var/log/...`) may require group membership (`adm`,
  `systemd-journal`, or `shadow` for SSH logs) rather than root. Prefer your own logs or a copy, and
  avoid running the whole tool as root.
- WSL works like Linux. Use Linux paths (`/home/you/...`) rather than `/mnt/c/...`; the Windows
  filesystem is much slower for scanning many files.

### Termux (Android)

Use Termux from F-Droid or the GitHub releases page — the Google Play build is outdated. Android 8+
is a reasonable minimum.

1. Update Termux and install Python and Git:

   ```bash
   pkg update && pkg upgrade -y
   pkg install -y python git
   python --version
   ```

2. Clone and install (same virtual-environment flow as Linux):

   ```bash
   cd ~
   git clone https://github.com/MaruNeta/Hacking-toolsx.git
   cd Hacking-toolsx
   python -m venv .venv
   source .venv/bin/activate
   pip install --upgrade pip
   pip install -e ".[lab]"
   secops --version
   ```

Notes:
- If a dependency fails to build (`clang`, missing headers, and similar errors), install the build
  toolchain and retry: `pkg install -y clang make` (plus the library/header package named in the
  error). If it still fails, install the core only with `pip install -e .` and skip the `lab` extra;
  the lab needs FastAPI/uvicorn.
- If `python -m venv` is unavailable in your Termux build, use `pip install --user -e ".[lab]"` and
  run `~/.local/bin/secops`.
- Access shared storage with `termux-setup-storage` once; then `~/storage/shared/Download` maps to
  Downloads. Scan a specific folder, not all of shared storage — it is slow and full of unrelated files.
- `recon` needs a network connection; crt.sh can be slow or rate-limited. Retry, or use `--skip-ct`
  for an offline run. Lower `--threads` (e.g. 4) to reduce battery/heat on a phone.
- The lab runs on the device's loopback; open `http://127.0.0.1:8000` in the phone's browser. Do not
  use `--allow-nonlocal` on a mobile network.
- If `secops` is not found after activation, confirm you are inside the venv (`which python`,
  `which pip`) and reinstall with `pip install -e ".[lab]"` in that same environment.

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

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `secops: command not found` | Activate the venv in the current terminal. On Windows use `.\.venv\Scripts\secops.exe`; on macOS/Linux `.venv/bin/secops`. |
| `error: externally-managed-environment` | You installed outside a venv. Create/activate `.venv` and reinstall; do not use `--break-system-packages`. |
| "requires Python 3.11" / interpreter too old | Install Python 3.11+ (see the OS section) and recreate the venv. |
| `ModuleNotFoundError: No module named 'core'` | You are not in the project root or the package is not installed. `cd` to the repo folder, activate the venv, run `pip install -e ".[lab]"`. |
| `SSL: CERTIFICATE_VERIFY_FAILED` or crt.sh timeout | Network, VPN, proxy, or a crt.sh outage. Retry, or run offline with `--skip-ct`. |
| `Permission denied` on a log or file | Fix permissions or copy the file; do not run the tool as root. |
| `Address already in use` / port busy | Use another port, e.g. `secops lab run --port 8001`. |
| Lab refuses a non-loopback address | Expected: the default is `127.0.0.1`. Add `--allow-nonlocal` only for a deliberate local-network test. |
| Termux build errors | Install the build toolchain (see Termux notes), or install core only with `pip install -e .` and skip `lab`. |

## Uninstall

```bash
# inside the activated venv, from the project folder
deactivate
rm -rf .venv
```

On Windows PowerShell the last line is `Remove-Item -Recurse -Force .venv`.
If the package was also installed outside the venv, run `pip uninstall secops-toolkit` there.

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
