# API-Gapwolf

A local security scanner for web APIs. You give it the address of an API you own and,
optionally, its OpenAPI, Postman or HAR file. It runs a set of safe, non-destructive checks,
groups the results by risk, and exports reports. Everything runs on your own computer.

It is a learning and portfolio project, built to show how API weaknesses are found and
reported. It is not a replacement for a manual penetration test.

## Authorized use only

Only scan systems you own or have written permission to test. Reports list weaknesses, so
share them carefully. A finding is evidence for review, not proof, and a clean scan does not
mean an API is secure.

## What it does

- **51 checks** across authentication, authorization, injection, rate limiting, configuration,
  GraphQL, OAuth, API inventory and LLM-backed APIs.
- **Imports** OpenAPI (JSON or YAML), Postman collections and HAR files.
  Only paths, parameter names and cleaned example bodies are kept; headers, cookies and
  auth blocks are never read.
- **Triage**: mark a finding confirmed, suspected, manual review, false positive or fixed.
  False-positive decisions are remembered for the same problem on the same target.
- **Tags and score**: every check carries OWASP, CWE and MITRE ATT&CK tags, and every finding
  a 0-10 score. The score is CVSS-style, not real CVSS (see `backend/app/scanner/scoring.py`).
- **Attack chains**: 7 fixed rules link findings, for example a forged token that is accepted
  plus an admin function that is reachable. Chains are hints to review, not proof.
- **Retest and compare**: re-run only the checks that failed, and compare two scans as new,
  still open, resolved, not retested or closed by a person.
- **Reports**: PDF, JSON, a self-contained HTML page and SARIF 2.1.0.
- **Command line**: run a scan from a terminal or CI and fail the build above a chosen severity.
- **Optional local AI notes**: plain-language explanations through Ollama. Off by default and
  never used to detect anything.

### Check families

| Family | Examples |
|---|---|
| Authentication | no login, invalid, expired and malformed tokens, inconsistent rules |
| Authorization | BOLA / IDOR, role checks, PUT / PATCH / DELETE on other users' data, role matrix |
| JWT | `alg: none`, changed payload, removed signature, missing expiry (no secret guessing) |
| Mass assignment | extra fields such as `admin` or `role` on writes, confirmed by reading the object back |
| Injection indicators | SQL, NoSQL, command, path traversal and template markers (harmless payloads) |
| Resource use | huge page size, 1 MB body, deeply nested JSON |
| Rate limiting | limit present, threshold, HTTP 429, recovery |
| Configuration | HTTPS, security headers, CORS, cookie flags, risky methods, debug and docs paths, data exposure |
| GraphQL | introspection, field suggestions, batching, alias overload, GET queries |
| OAuth 2.0 | redirect URI validation, scope abuse (unsupported flows are listed in `oauth_checks.py`) |
| Inventory | fixed list of common paths, old API versions |
| LLM APIs | prompt injection, system prompt leakage and unsafe output indicators (lab only, manual review) |

## Safety design

- The backend listens on 127.0.0.1 only, and CORS allows only the dashboard address.
- Every request goes through one safety gate: scope, allowed ports, private and metadata
  addresses blocked, redirects revalidated, request budget, timeout, concurrency limit and a
  1 MB response cap.
- Checks that write data (POST, PUT, PATCH) run only against the local practice lab.
- No password cracking, brute force, destructive tests or denial of service.
- Logins live in memory only. Evidence is masked before it is saved or shown.
- Reports escape all values. The HTML report has no scripts and a strict content security policy.
- The database upgrades itself and writes a backup copy before the first upgrade.

## Requirements

- Python 3.14
- Node.js 22 or newer
- Docker Desktop (optional, for the Docker setup and the lab)

## Quick start

Easiest, with only Docker Desktop installed: `.\run.ps1` (see the Docker section). Without Docker:

Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1
```

Linux or macOS: `bash start.sh`. It installs everything, then opens http://localhost:5173.
Add `-Lab` (Windows) or `--lab` (Linux, macOS) to also start the practice lab.

## Docker (includes the VAmPI lab)

Windows PowerShell, with Docker Desktop running:

```powershell
.\run.ps1
```

This starts the dashboard and the VAmPI practice lab, then opens http://localhost:5173.
Stop everything with `.\stop.ps1`. All ports are bound to 127.0.0.1. Docker support was
tested on Windows with Docker Desktop.

To start it by hand instead:

```powershell
docker compose up --build
Invoke-RestMethod http://127.0.0.1:5000/createdb   # in a second window
```

## Manual setup and tests

```powershell
git clone https://github.com/Arjun37arju/api-gapwolf.git
cd api-gapwolf\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
python -m pytest -q
```

The test suite has 600+ tests, including fuzz tests for the URL check and the OpenAPI parser.

## Command line

```powershell
cd backend
python -m app.cli http://127.0.0.1:5000 --i-have-permission --spec spec.json --format html --out report.html
```

| Option | Meaning |
|---|---|
| `--spec FILE` | OpenAPI file to import |
| `--endpoints FILE` | JSON list of endpoints (entries here replace spec entries) |
| `--checks a,b` | run only these checks |
| `--fail-on LEVEL` | exit code 1 at or above this severity (default high) |
| `--format` / `--out` | json, html or sarif output |
| `--verbose` | print the outcome of every check |
| `--explain` | optional local AI notes (`GAPWOLF_AI=true`, Ollama running) |

Tokens come from `GAPWOLF_TOKEN_A`, `GAPWOLF_TOKEN_B` and `GAPWOLF_TOKEN_ADMIN`.
Exit codes: 0 clean, 1 finding at or above the limit, 2 error or unfinished scan.
Set `LAB_PORT` to test a lab on another local port.

## AI features

AI is used in two separate ways. Neither one detects weaknesses.

**1. Optional local AI notes (`--explain`).** After a command line scan, a local model can write a
short plain-language explanation of each finding.

```powershell
$env:GAPWOLF_AI = "true"
python -m app.cli http://127.0.0.1:5000 --i-have-permission --explain
```

- Off by default. It needs [Ollama](https://ollama.com) running on your own computer.
- Nothing leaves your machine. There is no cloud service.
- The model only sees each finding's title, severity, impact and fix. It never sees evidence,
  tokens or response bodies.
- Detection, scores and OWASP / CWE / ATT&CK tags are fixed rules, never written by AI.

**2. Checks for AI-backed APIs.** If your API sits in front of a language model, three lab-only
checks look for prompt injection, system prompt leakage and unsafe output. They run on endpoints
marked with an `llm_field` and always need a person to review the result. They are skipped when
no such endpoint exists, as with VAmPI.

## Benchmark: VAmPI

Tested against the VAmPI practice lab running in Docker, using its published OpenAPI file and
three lab accounts. The answer key is in `backend/benchmarks/vampi_key.json`.

| ID | Planted weakness | Result |
|---|---|---|
| V1 | Mass assignment on register | Found |
| V2 | SQL injection in the username path | Missed |
| V3 | Another user's book readable (BOLA) | Missed |
| V4 | Change another user's password | Missed |
| V5 | Debug endpoint exposes user data | Found |
| V6 | No rate limit | Found |

**3 of 6 found.** Why the others are missed:

- V2: the safety gate injects only into query parameters, and this weakness is in the URL path.
- V3 and V4: these checks were skipped because they need per-user object IDs that are not yet
  configured for VAmPI.

The scan also reported findings outside the answer key. Some are real (open debug console, missing
headers). Others are noise: it flags lab pages such as `/` and `/createdb` as "works with no login".
This is one lab, run once, with a key written by hand. Treat the numbers as a snapshot, not a
measure of accuracy. crAPI and DVGA are not benchmarked yet.

## API and reports

| Endpoint | Purpose |
|---|---|
| `POST /targets/import` | import OpenAPI, Postman or HAR |
| `PATCH /scans/{id}/findings/{code}` | triage a finding |
| `GET /scans/{id}/chains`, `/risk` | attack chains, risk score |
| `POST /scans/{id}/retest` | re-run failed checks |
| `POST /compare` | compare two scans |
| `GET /scans/{id}/export/{json,html,sarif,pdf}` | reports |

The dashboard does not have buttons for all of these yet.

## Known limits

- Tested mainly against practice labs, not against real production APIs.
- Findings marked suspected or manual review need a person to confirm them.
- Path-parameter injection is not tested; IDs for BOLA checks must be configured by hand.
- Rate-limit checks use 20 requests. Higher limits may exist.
- The SARIF output was checked by hand, not against the official schema.
- OWASP, CWE and ATT&CK tags are a best-effort mapping. Verify them before quoting them.
- A missing security header is not always a weakness for a pure JSON API.
- The optional OWASP ZAP adapter is not finished.
- Not built yet: Garak and Promptfoo adapters, an excessive-agency check, multi-user login,
  a hosted version, and a GraphQL depth test.

## Project layout

```
backend/app/scanner/    checks, payloads, tags, scoring, attack chains
backend/app/core/       safety gate, URL validation, masking, settings
backend/app/services/   scan manager, importers, compare, AI helper
backend/app/reports/    PDF, JSON, HTML and SARIF exporters
backend/app/cli.py      command line scanner
backend/benchmarks/     lab answer key and endpoint lists
frontend/               React dashboard
lab/                    small built-in practice API (fake data)
docs/                   test records and the lab answer key
```

## License and credits

Released under the MIT License (see `LICENSE`). Practice labs used: VAmPI by
erev0s and the built-in lab. Standards referenced: OWASP API Security Top 10 (2023),
OWASP Top 10 for LLM Applications, CWE and MITRE ATT&CK.

## Screenshots

![Target setup](docs/target-setup.png)
![Scan progress](docs/progress.png)
![Findings](docs/findings.png)

A sample PDF report from the built-in lab is in [docs/sample-report.pdf](docs/sample-report.pdf).
