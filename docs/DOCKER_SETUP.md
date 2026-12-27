# Deployment Instructions (Docker Compose)

Self-hosted deployment guide for the **UNICC × IITGN AI & Cybersecurity Capstone Platform** using `docker-compose.yml` at the repository root.

> **Verification status:** Commands, ports, volumes, env defaults, and file sizes in this guide were verified against the repository source (`docker-compose.yml`, `deployment/docker/*`, `.env.example`, `scripts/docker/*`, `security_platform/backend/*`, `threat_retrieval_engine/*`, `llm/*`, and `retrieval-data/BUNDLE.json`). The `retrieval-data` quick check (`python scripts/docker/retrieval_data.py check retrieval-data`) was executed and passed. **Docker was not installed on the review host, so `docker compose build/up`, container health checks, Ollama pull, and live HTTP smoke tests were not runtime-tested in this session.**

---

## Contents

1. [What gets deployed](#1-what-gets-deployed)
2. [Prerequisites](#2-prerequisites)
3. [Quick start](#3-quick-start)
4. [Obtaining, checking, and building `retrieval-data`](#4-obtaining-checking-and-building-retrieval-data)
5. [Configuration reference (`.env`)](#5-configuration-reference-env)
6. [First login, user roles, and accounts](#6-first-login-user-roles-and-accounts)
7. [AI backend setup: Gemini vs Ollama](#7-ai-backend-setup-gemini-vs-ollama)
8. [Verification checklist](#8-verification-checklist)
9. [Network sensor setup](#9-network-sensor-setup)
10. [Day-to-day operations](#10-day-to-day-operations)
11. [Production security checklist](#11-production-security-checklist)
12. [Troubleshooting](#12-troubleshooting)

---

## 1. What gets deployed

Compose project name: `unicc-cyber-ai` (`docker-compose.yml`). All containers run with `restart: unless-stopped`.

```text
Browser ──► backend :8080 ──► retrieval :8000 ──► /data (retrieval-data, read-only)
               │
               ├──► Google Gemini API (HTTPS, internet)
               └──► ollama :11434 (on-premise, optional --profile ollama)
```

| Service | Image / Dockerfile | Host Port Binding | Exposure | Persistent Storage | Non-root User | Health Check |
|---|---|---|---|---|---|---|
| `backend` | `unicc-cyber-ai/backend:local` (`deployment/docker/Dockerfile.backend`, `python:3.13-slim`) | `${APP_PORT:-8080}:8080` | All interfaces by default (restrict with `APP_PORT=127.0.0.1:8080` behind a proxy) | Named volume `unicc-cyber-ai_app-data` → `/data` (`app.db`, `network_sensor/`); read-only bind `./.env` → `/app/.env` | `app` (UID `10001`) | `GET http://127.0.0.1:8080/` == 200 (`start-period=30s`, `interval=30s`, `timeout=5s`, `retries=3`) |
| `retrieval` | `unicc-cyber-ai/retrieval:local` (`deployment/docker/Dockerfile.retrieval`, `python:3.12-slim`) | `127.0.0.1:${RETRIEVAL_PORT:-8000}:8000` | Loopback only (backend connects internally via `http://retrieval:8000`) | Read-only bind `${RETRIEVAL_DATA_DIR:-./retrieval-data}` → `/data`; read-only bind `./.env` → `/app/.env`; named volume `unicc-cyber-ai_retrieval-state` → `/state` (PoC cache, `HF_HOME`) | `app` (UID `10001`) | `/tmp/retrieval-warm` exists **and** `GET http://127.0.0.1:8000/api/v1/ready` == 200 (`start-period=300s`, `interval=30s`, `timeout=10s`, `retries=3`) |
| `ollama` *(optional, `--profile ollama`)* | `ollama/ollama:0.40.16` (pinned digest) | `127.0.0.1:11434:11434` | Loopback only (backend connects internally via `http://ollama:11434`) | Named volume `unicc-cyber-ai_ollama-models` → `/root/.ollama` | Image default | None configured in `docker-compose.yml` |

Base images (`python:3.13-slim`, `python:3.12-slim`, `ghcr.io/astral-sh/uv:latest`, and `ollama/ollama:0.40.16`) are pinned by SHA-256 digest for reproducible builds.

> **Backend health endpoint note:** `backend` has no JSON `/health` endpoint. Docker checks `GET /` (the static dashboard HTML).

---

## 2. Prerequisites

| Requirement | Minimum | Recommended |
|---|---|---|
| CPU | 4 cores, x86-64 | 8+ cores |
| RAM available to Docker | 8 GB (`TRE_TECHNIQUES=0`) / 12 GB (`TRE_TECHNIQUES=1`) | **16 GB** (+8 GB or more if running bundled Ollama with `OLLAMA_NUM_CTX=16384`) |
| Free disk | 25 GB | 40 GB (more for Ollama models and CIC-IDS2017 datasets) |
| Docker | Docker Engine 24+ with Compose plugin (`docker compose version`), or Docker Desktop 4.x | Current stable release |
| Python (host, optional) | Python 3.9+ (stdlib only) to run `scripts/docker/retrieval_data.py` and generate `JWT_SECRET` | Python 3.12+ |
| GPU | **Not required** (retrieval is CPU-only) | Only helpful if running larger local Ollama models externally |
| Network (build time) | Access to Docker Hub, `ghcr.io`, PyPI, `download.pytorch.org` | Configure Docker proxy settings if behind a corporate proxy |
| Network (runtime) | None for core retrieval & dashboard login | Outbound HTTPS for Gemini API, PoC OSINT sources (GitHub, Mastodon, Bluesky), and NSL-KDD download |

**Measured service memory (from repo docs):**
- `retrieval`: ~5.2 GB right after start with `TRE_TECHNIQUES=1` (~2.5 GB with `TRE_TECHNIQUES=0`); long-running server grew to ~7.8 GB.
- `backend`: ~0.5 GB.

**Windows / macOS Docker Desktop memory cap:**
Docker Desktop limits RAM for its Linux VM. Too little memory causes `retrieval` to be killed while loading (exit code `137`, restart loop).
- **Windows (WSL2):** Edit `%UserProfile%\.wslconfig`:
  ```ini
  [wsl2]
  memory=16GB
  ```
  Then apply it:
  ```powershell
  wsl --shutdown
  ```
  Store `retrieval-data` on a local SSD (not a network share or slow USB drive).
- **macOS:** *Docker Desktop → Settings → Resources → Memory* → set to at least 12–16 GB (24 GB if running bundled Ollama).

---

## 3. Quick start

Run these commands from a Linux/macOS shell (PowerShell equivalents are shown where syntax differs).

### Step 1 — Clone the repository

```bash
git clone https://github.com/1357koushik/unicc-iitgn-capstone.git
cd unicc-iitgn-capstone
```

### Step 2 — Place and verify `retrieval-data`

Obtain the prebuilt `retrieval-data` folder (or `retrieval-data.tar`, ~7.9 GiB / 8.48 GB decimal) from the project handover package and place it so `./retrieval-data/BUNDLE.json` exists (see [Section 4](#4-obtaining-checking-and-building-retrieval-data) to pack or rebuild it):

```bash
# If delivered as a tarball (PowerShell also ships bsdtar as tar.exe):
tar -xf /path/to/retrieval-data.tar

# Verify structure, cross-build consistency, sizes, and SHA-256 checksums (~1 min):
python3 scripts/docker/retrieval_data.py check retrieval-data --full
# Windows PowerShell (if python3 is not aliased):
# python scripts/docker/retrieval_data.py check retrieval-data --full
```

Expected final line:
```text
OK: retrieval data in retrieval-data (checksums verified): store ..., lexical ..., dense ..., attack ..., techniques ...; models: bge-large-en-v1.5, Qwen3-Embedding-0.6B
```

To store the bundle elsewhere on disk, set `RETRIEVAL_DATA_DIR` in `.env` (Step 3).

### Step 3 — Create and configure `.env`

```bash
cp .env.example .env
# PowerShell: Copy-Item .env.example .env

python3 -c "import secrets; print(secrets.token_urlsafe(48))"
# PowerShell: python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Edit `.env` and paste the generated string after `JWT_SECRET=`.

- `JWT_SECRET` must be at least **32 characters** (`backend/auth/auth_service.py` refuses shorter values or the old published dev secret with a `RuntimeError`).
- The AI key (`GEMINI_API_KEY`) can be added now in `.env` or later in the dashboard (**System Config → Google Gemini**).

### Step 4 — Build and start

```bash
# Standard deployment (Gemini or external Ollama):
docker compose up -d --build

# Include bundled on-premise Ollama container:
docker compose --profile ollama up -d --build
```

The first build downloads CPU-only PyTorch 2.6.0 and pinned Python dependencies (~1.3 GB installed for `retrieval`, ~0.3 GB for `backend`). Note `docker-compose.yml` uses `bind.create_host_path: false`, so Docker fails immediately if `./.env` or `RETRIEVAL_DATA_DIR` is missing rather than creating an empty directory.

### Step 5 — Wait for healthy status (1–3 minutes)

```bash
docker compose ps
```

Both `backend` and `retrieval` must reach `(healthy)`. Follow retrieval startup progress with:

```bash
docker compose logs -f retrieval
```

During startup `scripts/docker/retrieval_start.py`:
1. Runs the quick `retrieval_data.py check` against `/data`.
2. Auto-selects thread count (`min(8, available CPUs)` unless `TRE_NUM_THREADS` is set).
3. Loads indexes and models into RAM.
4. Sends 3 warm-up queries to `/api/v1/threats/match`.
5. Writes `/tmp/retrieval-warm` and logs `ready for requests`.

### Step 6 — Retrieve the generated first-start passwords

On the very first start with an empty database, `backend` creates three accounts with random passwords and logs them **once**:

```bash
# Linux / macOS:
docker compose logs backend | grep -A4 "No user accounts existed"

# Windows PowerShell:
docker compose logs backend | Select-String -Context 0,4 "No user accounts existed"
```

Save the printed passwords for `admin_user`, `investigator_1`, and `auditor_1`.

### Step 7 — Log in and configure AI

Open `http://localhost:8080` (or `http://<server-ip>:8080`), sign in as `admin_user`, open **System Config**, and configure Gemini or Ollama (see [Section 7](#7-ai-backend-setup-gemini-vs-ollama)).

Proceed to [Section 8](#8-verification-checklist) to run smoke checks.

---

## 4. Obtaining, checking, and building `retrieval-data`

The retrieval container sets `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1`; it never downloads models or builds indexes at runtime.

### Bundle layout and sizes

Measured from the handover bundle (`retrieval-data/BUNDLE.json`, `total_bytes`: `8,483,067,336` bytes — **7.90 GiB / 8.48 GB decimal**, plus 5 tiny `LATEST` files):

```text
retrieval-data/
  BUNDLE.json                              build IDs, byte sizes, and SHA-256 of every file
  store/LATEST       store/<build>/        3.00 GiB (3.23 GB) — store.sqlite: 424,176 CVEs (405,013 searchable)
  lexical/LATEST     lexical/<build>/      481 MiB (504 MB)   — SQLite FTS5 + BM25 impact matrix (406,840 docs)
  dense/LATEST       dense/<build>/        1.78 GiB (1.91 GB) — vectors.npy (406,840 × 1,024 float32), doc_ids.txt, documents.jsonl (240 MB)
  attack/LATEST      attack/<build>/       23.6 MiB (24.7 MB) — MITRE ATT&CK 20.1 graph & names (1,827 objects)
  techniques/LATEST  techniques/<build>/   254 MiB (267 MB)   — optional; 706 techniques, 18,342 entries (4 precomputed encoder .npy files)
  models/bge-large-en-v1.5/                1.25 GiB (1.34 GB) — dense query encoder
  models/Qwen3-Embedding-0.6B/             1.12 GiB (1.21 GB) — optional; technique-ranking encoder
```

Pinned handover build IDs (evaluated configuration):

| Component | Build ID |
|---|---|
| `store` | `20261115T091739Z-f7f744ffa8` |
| `lexical` | `20261115T203653Z-bfacb4bb1c` |
| `dense` | `20261118T022104Z-ac852d4454` |
| `attack` | `20261115T190948Z-917121fbde` |
| `techniques` | `20261118T074915Z-9ee875f803` |

### Verifying a bundle

```bash
# Fast structure, cross-build consistency, and byte-size check (seconds; also run on container start):
python3 scripts/docker/retrieval_data.py check retrieval-data

# Full SHA-256 verification (~1 minute):
python3 scripts/docker/retrieval_data.py check retrieval-data --full

# Skip techniques/ and Qwen3-Embedding-0.6B/ check when running with TRE_TECHNIQUES=0:
python3 scripts/docker/retrieval_data.py check retrieval-data --no-techniques --full
```

### Low-memory mode (without technique ranking)

Set `TRE_TECHNIQUES=0` in `.env` and recreate `retrieval`. This skips loading `techniques/` and `models/Qwen3-Embedding-0.6B/`, saving ~2.5 GB RAM (`attack_techniques` is omitted and `"techniques"` appears in `skipped_stages`). Those two directories may then be omitted from `retrieval-data`.

### Packing a bundle from existing build outputs (maintainers)

Each `--<part>` flag accepts either a build directory (containing `manifest.json`) or a parent directory containing a `LATEST` pointer. `--link` hard-links instead of copying when on the same filesystem:

```bash
python3 scripts/docker/retrieval_data.py pack --out retrieval-data \
  --store data/store \
  --lexical data/lexical/20261115T203653Z-bfacb4bb1c \
  --dense data/dense/20261118T022104Z-ac852d4454 \
  --attack data/attack \
  --techniques data/techniques \
  --models data/models

tar -cf retrieval-data.tar retrieval-data
```

`pack` refuses mismatched cross-build inputs and verifies `dense` files and encoder weights against the SHA-256 checksums recorded in `dense/manifest.json`. Note that if `TRE_TECH_ENCODERS` is set in your environment, `pack` and `check` validate those encoders instead of the default `bge-large,qwen3-emb`.

### Rebuilding from public sources (advanced)

Only needed to refresh data. Run each command with `--help` for arguments, in order:
1. `python scripts/collect/collect_all.py` and Team 1 CVE feeds under `knowledge_foundation/feeds`.
2. `python -m threat_retrieval_engine.store.build`
3. `python -m threat_retrieval_engine.attack.build`
4. `python -m threat_retrieval_engine.lexical.build --attack <attack-build-dir>`
5. `python -m threat_retrieval_engine.dense.build documents|encode|assemble` (~15 hours on CPU, minutes on GPU)
6. `python scripts/v2/build_techniques.py`

After rebuilding, benchmark figures in `docs/BENCHMARKS.md` no longer apply until re-evaluated.

---

## 5. Configuration reference (`.env`)

Copy `.env.example` to `.env` (never commit `.env`). Docker mounts `.env` read-only at `/app/.env` in both `backend` and `retrieval`.

**Applying `.env` edits in Docker:** Most editors save files atomically (replacing the inode), which a single-file Docker bind mount does not see until the container is recreated:

```bash
docker compose up -d --force-recreate backend     # web-app, auth, LLM settings
docker compose up -d --force-recreate retrieval   # TRE_*, RETRIEVAL_*, PoC credentials (1-3 min reload)
```

*(Exception: Gemini key/model saved in the dashboard take effect immediately without recreating.)*

### Security & session settings (`backend`)

| Variable | Req | Default | Notes |
|---|---|---|---|
| `JWT_SECRET` | **Yes** (prod) | Random per start | Signs login JWTs. **Minimum 32 characters**; old published dev secret is rejected. If empty, every restart logs out all users. |
| `SESSION_MINUTES` | No | `60` | JWT / login cookie lifetime in minutes. |
| `COOKIE_SECURE` | No | `false` | Set `true` when served over HTTPS. Leave `false` only for local `http://localhost`. |
| `ALLOWED_ORIGINS` | No | empty | Comma-separated CORS origins (leave empty when using the built-in dashboard). `*` is rejected at startup. |
| `FORWARDED_ALLOW_IPS` | No | `127.0.0.1` | IP(s) of trusted reverse proxy so per-IP rate limiting sees client IPs (uvicorn honors this env var and enables proxy headers by default). **Never set `*` while port 8080 is directly reachable.** |
| `LOGIN_MAX_FAILURES_PER_USER` | No | `5` | Failed logins allowed per username within `LOGIN_BLOCK_MINUTES`. `0` disables. |
| `LOGIN_MAX_FAILURES_PER_IP` | No | `20` | Failed logins allowed per client IP within `LOGIN_BLOCK_MINUTES`. Set `0` to disable if users share a single NAT/proxy IP without forwarded headers. |
| `LOGIN_BLOCK_MINUTES` | No | `15` | Rolling window / lockout duration in minutes. In-memory only (resets on container restart). |

### AI gateway settings (`backend`)

| Variable | Req | Default | Notes |
|---|---|---|---|
| `DEFAULT_LLM_BACKEND` | No | `gemini` | `gemini` or `ollama`. Applied **only on first start** (persisted to `app.db`); afterwards change in **System Config**. |
| `GEMINI_API_KEY` | If Gemini | empty | Optional in `.env` — can also be entered in **System Config → Google Gemini**, which overrides `.env` and validates against Google before saving. |
| `GEMINI_MODEL` | No | `gemma-4-26b-a4b-it` | Dashboard setting overrides `.env`. Check current model names at `https://ai.google.dev/gemini-api/docs/models`. |
| `OLLAMA_HOST` | No | `http://ollama:11434` (Compose) / `http://localhost:11434` (code) | Empty in `.env.example` (uses the bundled `--profile ollama` container via Compose default). Set to an external server URL (e.g. `http://host.docker.internal:11434` or lab server IP) if not using `--profile ollama`. Note: bare `localhost`/`127.0.0.1`/`0.0.0.0` without a port is rewritten to `localhost:11434`. |
| `OLLAMA_MODEL` | No | `llama3.2:3b` (`.env.example`) / `llama3:8b` (code fallback if unset) | Model name must already be pulled in Ollama. Explicitly keep `OLLAMA_MODEL=llama3.2:3b` in `.env` if you pull `llama3.2:3b`. |
| `OLLAMA_NUM_CTX` | No | `16384` *(undocumented in `.env.example`)* | Context window passed to Ollama (`OLLAMA_CONTEXT_LENGTH` is also accepted). Not forwarded by `docker-compose.yml` — if RAM is tight, add it to `backend.environment` (e.g. `4096` or `8192`). |

### Docker & retrieval settings (`retrieval` + Compose)

| Variable | Req | Default | Notes |
|---|---|---|---|
| `APP_PORT` | No | `8080` | Host binding for `backend` (e.g. `8090` or `127.0.0.1:8080` behind a local proxy). |
| `RETRIEVAL_PORT` | No | `8000` | Host loopback binding for `retrieval` (`127.0.0.1:<port>:8000`). |
| `RETRIEVAL_DATA_DIR` | No | `./retrieval-data` | Host path mounted read-only at `/data` inside `retrieval`. |
| `TRE_TECHNIQUES` | No | `1` | `0`, `false`, or `off` (lowercase, exact match!) disables ATT&CK technique ranking and skips loading Qwen3 (~2.5 GB RAM saved). |
| `TRE_NUM_THREADS` | No | Auto (`min(8, CPUs)`) | Sets `TRE_NUM_THREADS`, `TRE_TORCH_THREADS`, and `TRE_BLAS_THREADS` via `retrieval_start.py` when empty. |

### PoC OSINT credentials (optional, read from `/app/.env` by `retrieval`)

Only these keys are loaded from `/app/.env` into `retrieval` by `threat_retrieval_engine/runtime.py`: `GITHUB_TOKEN` (or `GITHUB_PAT`), `BLUESKY_HANDLE`, `BLUESKY_APP_PASSWORD`, `MASTODON_ACCESS_TOKEN`, `MASTODON_INSTANCE_URL`.

| Variable | Default | Actual behavior when unset |
|---|---|---|
| `GITHUB_TOKEN` | empty | Still performs **anonymous** repo search (60 req/hr; code search skipped). Setting a PAT raises limit to 5,000 req/hr and enables code search. |
| `MASTODON_ACCESS_TOKEN` | empty | Still queries federated instances anonymously (instances without unauthenticated search return 401/403 warnings). |
| `MASTODON_INSTANCE_URL` | `https://infosec.exchange` | **Currently unused by `MastodonPoCSource`**, which reads `poc_intelligence.sources.mastodon.instances` (`infosec.exchange`, `defcon.social`) from `config/retrieval_config.yaml`. |
| `BLUESKY_HANDLE`, `BLUESKY_APP_PASSWORD` | empty | Falls back to unauthenticated `public.api.bsky.app`, which frequently returns **HTTP 403 (`access_restricted`)**. Create a Bluesky App Password to authenticate via `bsky.social`. |
| `X_ENABLED`, `X_BEARER_TOKEN`, `X_ALLOW_PAID_REQUESTS` | `false`, empty, `false` | **Legacy / unused:** the X (Twitter) connector was removed; requesting source `x` returns `source_not_supported`. |

### Variables in `.env.example` ignored in Docker, and advanced `TRE_*` overrides

- `DATABASE_URL` — **ignored in Docker** (`Dockerfile.backend` hardcodes `ENV DATABASE_URL=sqlite:////data/app.db`, which takes precedence over `.env`).
- `TEAM2_API_URL` — **ignored in Docker** (`docker-compose.yml` hardcodes `TEAM2_API_URL=http://retrieval:8000`).
- **Not passed by `docker-compose.yml` (require adding under `retrieval.environment` in Compose or an override file):**
  - `TRE_PIPELINE=v1` (rollback; **note:** v1 also requires legacy Qdrant/SQLite/BM25 data — not the v2 `retrieval-data/` bundle — and `v1-rollback-20261118.zip` referenced in `docs/V2_API_CHANGES.md` is not present in this repository).
  - `TRE_MATCH_HARD_LIMIT` (default `30.0` s; match stage deadline is `0.85 × hard_limit`).
  - `TRE_INFERENCE_SLOTS` (default `2`), `TRE_ADMISSION_QUEUE` (default `80`).
  - `TRE_TECH_ENCODERS` (default `bge-large,qwen3-emb`; also read by `retrieval_data.py`), `TRE_TECH_RERANKER` (default `none`).
  - `TRE_CALIBRATION` (default bundled `threat_retrieval_engine/v2/calibration.json`).
  - `SERVICE_AUTH_ENABLED`, `RETRIEVAL_API_KEY` (optional service-to-service header auth; `backend` does not currently send `X-API-Key`).

---

## 6. First login, user roles, and accounts

On first startup against an empty `/data/app.db`, `backend` creates three accounts with random 16-character passwords (`secrets.token_urlsafe(12)`) and prints them **once** to the container log (Step 6). Old hardcoded passwords (`adminpassword`, `invpassword`, `audpassword`) are explicitly rejected at login.

| Username | Role | Capabilities |
|---|---|---|
| `admin_user` | `admin` | Full access: System Config (LLM backend, Gemini key/model), user list & dataset permissions (`allowed_datasets`: `ALL` or comma-separated `NVD`, `CISA_KEV`, `MITRE_ATTACK`), Audit Logs, Investigate, Network Sensor |
| `investigator_1` | `investigator` | Investigate reports (`.txt`/`.pdf`/`.docx` upload or paste), threat matching, LLM summaries, PoC discovery, Network Sensor |
| `auditor_1` | `auditor` | Read-only access to Audit Logs (viewing logs is itself audited) |

### User management commands

Passwords must be **12–72 UTF-8 bytes** (bcrypt limit) and cannot match published default passwords. Resetting a password immediately invalidates all active sessions for that user.

```bash
docker compose exec backend python -m backend.manage_users list
docker compose exec backend python -m backend.manage_users add <username> <investigator|auditor|admin>
docker compose exec backend python -m backend.manage_users reset-password admin_user
```

*(Note: `manage_users.py` prints usage when given unknown flags like `--help`, but exits with status code `1`.)*

Accounts, hashed passwords, revoked tokens, session resets, audit logs, and dashboard-saved Gemini settings are persisted in the `unicc-cyber-ai_app-data` volume.

---

## 7. AI backend setup: Gemini vs Ollama

LLM calls generate report summaries, extract threat actors/malware families, and produce investigation assessments. Switch backends anytime in **System Config → LLM Backend** (admin only).

### Option A — Google Gemini (cloud, requires outbound HTTPS)

1. Generate an API key at `https://aistudio.google.com/apikey`.
2. In the dashboard: **System Config → Google Gemini** → paste the key → click **Check and save**.
   - Validates the key and model via a non-generating `GET /v1beta/models/<model>` call (no tokens consumed).
   - Saves to `/data/app.db` and takes effect immediately without restart.
   - Only the last 4 characters are shown afterwards. **Remove saved key** falls back to `.env`.
3. Alternatively, set `GEMINI_API_KEY=...` (and optionally `GEMINI_MODEL=...`) in `.env` and run `docker compose up -d --force-recreate backend`. Dashboard settings override `.env`.

### Option B — Ollama (on-premise, no runtime internet required)

**Using the bundled container:**

Leave `OLLAMA_HOST=` empty in `.env`, then:

```bash
docker compose --profile ollama up -d
docker compose exec ollama ollama pull llama3.2:3b      # must match OLLAMA_MODEL in .env
docker compose exec ollama ollama list                  # verify model is present
```

Then select **Ollama (On-Premise)** in **System Config**.

**Using an existing external Ollama server:**

Set `OLLAMA_HOST=http://<ollama-ip>:11434` and `OLLAMA_MODEL=<pulled-model>` in `.env`, then run `docker compose up -d --force-recreate backend`.

> **Memory note:** `OllamaLocalProvider` sends `num_ctx: 16384` by default, which increases RAM use noticeably on CPU. Larger models are slower on CPU (provider HTTP timeout is 1800 s).

---

## 8. Verification checklist

### 1. Container status and health

```bash
docker compose ps
```

Confirm `backend` and `retrieval` both show `(healthy)`.

### 2. Backend HTTP check (no JSON `/health` route exists)

```bash
curl -fsS -o /dev/null -w "%{http_code}\n" http://localhost:8080/
# Expected: 200
```

PowerShell:
```powershell
(Invoke-WebRequest http://localhost:8080/ -UseBasicParsing).StatusCode
# Expected: 200
```

### 3. Retrieval readiness & health

```bash
curl -fsS http://127.0.0.1:8000/api/v1/ready
# Expected: {"status":"ready"}

curl -fsS http://127.0.0.1:8000/api/v1/health
```

PowerShell:
```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/v1/ready
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health | ConvertTo-Json -Depth 5
```

Confirm `/api/v1/health` returns:
- `"status": "healthy"`, `"pipeline_version": "v2"`, `"hard_limit_s": 30.0`
- `components.store`, `lexical`, `dense`, `attack` matching the build IDs in Section 4
- `components.reranker`: `"off (TRE_RERANK_WEIGHT=0)"`
- `components.confidence_model`: `"calibrated"`
- `components.techniques`: object with info (or `"unavailable"` when `TRE_TECHNIQUES=0`)
- `degraded_components`: `[]`

### 4. Sample threat match queries (`POST /api/v1/threats/match`)

```bash
curl -fsS -X POST http://127.0.0.1:8000/api/v1/threats/match \
  -H "Content-Type: application/json" \
  -d '{"query": "EternalBlue SMB remote code execution", "top_k": 3}'
```

PowerShell:
```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8000/api/v1/threats/match `
  -ContentType "application/json" `
  -Body '{"query": "EternalBlue SMB remote code execution", "top_k": 3}' | ConvertTo-Json -Depth 5
```

Expected smoke results:
- `"EternalBlue SMB remote code execution"` → `CVE-2017-0144` ranked #1
- `"CVE-2021-44228"` → `CVE-2021-44228` ranked #1, `confidence_tier: "EXACT"`
- `"Lazarus Group spear phishing"` → `attack:G0032` ranked #1, with ATT&CK techniques (e.g. `T1566.003`) in `attack_techniques` (when `TRE_TECHNIQUES=1`)

### 5. End-to-end dashboard smoke check

1. Log in at `http://localhost:8080` as `investigator_1`.
2. Open **Investigate**, paste:
   `Attackers used EternalBlue (MS17-010) against our SMB file servers`
   and run the full analysis.
3. Confirm entity extraction, matched threat (`CVE-2017-0144`), and (with Gemini/Ollama configured) executive summary succeed.
4. Log in as `admin_user` or `auditor_1` and confirm **Audit Logs** records login and investigation steps.

---

## 9. Network sensor setup

The network sensor packages are pre-installed in `backend`, but models are **not** pre-trained. Train once (artifacts persist in `unicc-cyber-ai_app-data` at `/data/network_sensor/`):

### NSL-KDD (default, quick setup)

```bash
docker compose exec backend python -m network_sensor.download_data   # downloads ~22 MB; verifies SHA-256
docker compose exec backend python -m network_sensor.train           # under 1 minute
docker compose exec backend python -m network_sensor.evaluate        # writes report under /data/network_sensor/reports/
```

**Offline hosts:** copy `KDDTrain+.txt` and `KDDTest+.txt` first, then run `download_data` (existing files with matching fingerprints are kept):

```bash
docker compose exec backend mkdir -p /data/network_sensor/nsl_kdd
docker compose cp KDDTrain+.txt backend:/data/network_sensor/nsl_kdd/
docker compose cp KDDTest+.txt backend:/data/network_sensor/nsl_kdd/
docker compose exec backend python -m network_sensor.download_data
```

### CIC-IDS2017 (optional)

Download `MachineLearningCSV.zip` from `https://www.unb.ca/cic/datasets/ids-2017.html`, then:

```bash
docker compose cp MachineLearningCSV.zip backend:/tmp/MachineLearningCSV.zip
docker compose exec backend python -m network_sensor.cicids2017 /tmp/MachineLearningCSV.zip
docker compose exec backend python -m network_sensor.train --dataset cicids2017
docker compose exec backend python -m network_sensor.evaluate --dataset cicids2017
```

### Custom labelled traffic (recommended before production use)

Public datasets do not generalize well across networks (cross-dataset check in `security_platform/network_sensor/README.md`). Copy labelled CICFlowMeter CSV files into the container and run:

```bash
docker compose cp own-flows backend:/tmp/own-flows
docker compose exec backend python -m network_sensor.train --own-data /tmp/own-flows
```

> **Note on upload limits:** `security_platform/network_sensor/README.md` still states `5 MB / 25,000 rows`, but the actual backend code enforces **50 MB** (`MAX_NETWORK_FILE_BYTES`) and **250,000 rows** (`MAX_CONNECTIONS`). Live mode replays uploaded CSVs (it does not sniff host packets). Trained `.joblib` files are Python pickles — only load models trained by your team.

---

## 10. Day-to-day operations

| Task | Command |
|---|---|
| Check status | `docker compose ps` |
| Tail logs | `docker compose logs -f backend` (or `retrieval`, `ollama`) |
| Stop / start without removing | `docker compose stop` / `docker compose start` |
| Apply `.env` edits | `docker compose up -d --force-recreate backend` (and/or `retrieval`) |
| Update code (preserves volumes) | `git pull && docker compose up -d --build` |
| Swap `retrieval-data` bundle | Verify new dir with `check --full`, update dir or `RETRIEVAL_DATA_DIR`, then **`docker compose up -d --force-recreate retrieval`** *(do not use `restart` if the folder inode or path changed)* |
| Remove containers (keep data) | `docker compose down` |
| Remove containers **and all volumes** | `docker compose down -v` *(irreversible: deletes accounts, audit log, saved settings, sensor models, PoC cache, Ollama models)* |

### Backup and restore `app-data`

Accounts, audit logs, dashboard-saved Gemini settings, and network sensor models live in `unicc-cyber-ai_app-data`:

```bash
# Backup (Linux/macOS):
docker compose stop backend
docker run --rm -v unicc-cyber-ai_app-data:/data -v "$PWD":/backup alpine \
  tar -czf /backup/app-data-backup.tgz -C /data .
docker compose start backend

# Backup (Windows PowerShell):
docker compose stop backend
docker run --rm -v unicc-cyber-ai_app-data:/data -v "${PWD}:/backup" alpine `
  tar -czf /backup/app-data-backup.tgz -C /data .
docker compose start backend
```

Restore into a stopped `backend`:

```bash
docker compose stop backend
docker run --rm -v unicc-cyber-ai_app-data:/data -v "$PWD":/backup alpine \
  tar -xzf /backup/app-data-backup.tgz -C /data
docker compose start backend
```

Back up `.env` securely alongside the archive. `retrieval-data` is read-only and only needs the original handover tarball.

### Migrating an older `data/app.db`

Before first login on a new deployment:

```bash
docker compose cp data/app.db backend:/data/app.db
docker compose exec -u root backend chown 10001:10001 /data/app.db
docker compose restart backend
```

*(Setting ownership to UID `10001` ensures the non-root `app` user can write to the copied SQLite database.)*

---

## 11. Production security checklist

1. **Strong `JWT_SECRET`:** Generated with `secrets.token_urlsafe(48)` (≥ 32 chars). Lock down `.env` permissions (Linux: `chmod 600 .env`). Never commit `.env`.
2. **HTTPS reverse proxy:** Terminate TLS at nginx, Caddy, Traefik, or corporate ingress. Then set:
   - `COOKIE_SECURE=true`
   - `FORWARDED_ALLOW_IPS=<proxy-ip>` (never `*`)
   - `APP_PORT=127.0.0.1:8080` (if the proxy runs on the same host) or firewall port `8080` so only the proxy reaches it.
3. **Keep internal ports private:** Leave `retrieval` (`127.0.0.1:8000`) and `ollama` (`127.0.0.1:11434`) bound to loopback — neither service enables authentication by default.
4. **Rotate initial credentials:** Change the three bootstrap passwords if logs were shared, and only add accounts that are needed (`manage_users.py`).
5. **Data egress policy:** Gemini sends report text to Google's API. For sensitive or classified reports, switch to on-premise Ollama (`--profile ollama` or internal server) and keep outbound PoC lookups off (`include_pocs: false`, the default).
6. **Least privilege & read-only data:** Both app containers run as UID `10001` (non-root) and `/data` in `retrieval` is mounted read-only; keep it that way.
7. **Regular backups:** Schedule backups of `unicc-cyber-ai_app-data` (holds the audit log) and verify restores.
8. **Image updates:** Base images and `ollama` are digest-pinned. To update intentionally, inspect the new digest (`docker buildx imagetools inspect <image>`), update the Dockerfile/`docker-compose.yml`, rebuild, and re-run Section 8 checks.

---

## 12. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `bind source path does not exist: .../.env` | `.env` not created | `cp .env.example .env` (PowerShell: `Copy-Item .env.example .env`) and set `JWT_SECRET`. |
| `bind source path does not exist: .../retrieval-data` | Bundle missing or `RETRIEVAL_DATA_DIR` wrong | Unpack bundle at `./retrieval-data` or fix `RETRIEVAL_DATA_DIR` in `.env`. |
| `retrieval` loops; log ends with `The retrieval data in /data is not usable` | Missing file, bad size, mismatched build ID, or wrong `LATEST` | Run `python3 scripts/docker/retrieval_data.py check <dir> --full` on the host; replace corrupted/missing parts and run `docker compose up -d --force-recreate retrieval`. |
| `retrieval` exits silently during startup or `docker compose ps` shows exit code `137` | Out-of-memory (OOM kill) | Increase Docker/WSL2 RAM (Section 2, `.wslconfig` `memory=16GB` + `wsl --shutdown`), or set `TRE_TECHNIQUES=0` in `.env` and run `docker compose up -d`. |
| `retrieval` stays `(health: starting)` > 5 minutes | Slow disk or network share | Move `retrieval-data` to a local SSD; inspect progress with `docker compose logs retrieval`. |
| Match returns HTTP `503` (*Threat matching is not available right now* or *Service busy*) | `retrieval` still warming up, unhealthy, or admission queue full (`TRE_INFERENCE_SLOTS=2`, `TRE_ADMISSION_QUEUE=80`) | Check `docker compose ps` and `docker compose logs retrieval`; retry after `Retry-After` header. Admins see the error details and reference code in Audit Logs (`stage: retrieval`). |
| `POST /api/v1/pocs/find` returns HTTP `502` (*Failed to query PoC service*) | `retrieval` unreachable (`Dockerfile.backend` does not bundle `threat_retrieval_engine`, so backend's local fallback cannot import) | Wait for `retrieval` to be `(healthy)` and inspect `docker compose logs retrieval`. |
| Bluesky PoC lookup returns HTTP `403` (`access_restricted`) | Unauthenticated requests to `public.api.bsky.app` blocked / challenged | Set both `BLUESKY_HANDLE` and `BLUESKY_APP_PASSWORD` (create an App Password in Bluesky Settings) in `.env`, then `docker compose up -d --force-recreate retrieval`. |
| Ollama returns HTTP `404` (*model not found*) | Model named in `OLLAMA_MODEL` was not pulled | Run `docker compose exec ollama ollama pull <model>` matching `OLLAMA_MODEL` (check `docker compose exec ollama ollama list`). |
| Ollama connection refused | `--profile ollama` not started, or `OLLAMA_HOST` wrong | Start with `docker compose --profile ollama up -d`, or verify `OLLAMA_HOST` in `.env` and recreate `backend`. |
| Gemini rejected key / model not found / cannot connect | Invalid key, retired model name, or no outbound HTTPS | Save a valid key and current model in **System Config → Google Gemini** (**Check and save**); for offline hosts switch to Ollama. |
| Everyone logged out after restart, or `backend` crashes on startup mentioning `JWT_SECRET` | `JWT_SECRET` empty, `< 32` chars, or set to old published value | Generate a 64-char secret with `secrets.token_urlsafe(48)`, save in `.env`, and run `docker compose up -d --force-recreate backend`. |
| Missed first-start passwords | Backend logs scrolled/rotated | `docker compose exec backend python -m backend.manage_users reset-password admin_user` |
| Port `8080` (or `8000`) already in use | Host process holds the port | Set `APP_PORT=8090` (or `RETRIEVAL_PORT=8001`) in `.env` and run `docker compose up -d`. |
| Image build fails downloading packages | No internet or proxy blocking PyPI / `download.pytorch.org` / `ghcr.io` | Configure Docker proxy settings (*Docker Desktop → Settings → Resources → Proxies*, or Docker daemon systemd proxy config on Linux). |
| `.env` change had no effect | Atomic editor save replaced file inode, or `restart` was used instead of recreate | Run `docker compose up -d --force-recreate backend` (and/or `retrieval`). |
| `TRE_TECHNIQUES=False` still loads Qwen3 | Check is case-sensitive (`0`, `false`, `off`) | Use `TRE_TECHNIQUES=0` and recreate `retrieval`. |

---

## Further documentation

- `docs/V2_API_CHANGES.md` — v2 API fields, tiers, notices, ATT&CK techniques
- `docs/API_REFERENCE.md` — legacy v1 API baseline (check `V2_API_CHANGES.md` for current v2 behavior)
- `security_platform/network_sensor/README.md` — sensor methodology, CICFlowMeter notes, limitations
- `TEAM2_REPORT.md`, `docs/BENCHMARKS.md`, `docs/EXTERNAL_BENCHMARKS.md` — evaluation results
