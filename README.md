# UNICC × IITGN AI & Cybersecurity Capstone

A cyber threat intelligence (CTI) platform built by four teams for the UNICC × IIT Gandhinagar capstone. It combines CVE and MITRE ATT&CK v20.1 hybrid retrieval with calibrated confidence scoring, multi-source PoC lookup, evidence-grounded LLM triage (Gemini, Ollama, or OpenAI-compatible APIs), an RBAC-protected analyst dashboard with audit logging, and a scikit-learn network intrusion sensor.

## Architecture

```text
Browser
  │
  ▼
Team 4: security_platform/backend (:8080, FastAPI)
  ├── Auth (JWT + bcrypt), RBAC (admin / investigator / auditor), audit log (app-data volume)
  ├── Report ingestion (.txt / .pdf / .docx, up to 200 MB) & network sensor
  ├── Team 3: llm/ v0.2.1 (imported in-process)
  │     ├── Google Gemini API (cloud)
  │     ├── Ollama (:11434, optional --profile ollama or external host)
  │     ├── OpenAI-compatible HTTP endpoint
  │     └── Mock provider (tests/CI)
  │
  └── HTTP (http://retrieval:8000 inside Docker)
        │
        ▼
Team 2: threat_retrieval_engine (:8000, loopback only on host, CPU-only)
  ├── Reads ./retrieval-data mounted read-only at /data (~8 GB bundle)
  │     ├── store.sqlite       424,176 CVEs (405,013 searchable)
  │     ├── lexical index      SQLite FTS5 + precomputed BM25 numpy arrays
  │     ├── dense index        406,840 × 1,024 bge-large-en-v1.5 vectors.npy (in RAM)
  │     ├── attack.sqlite      MITRE ATT&CK Enterprise v20.1 STIX 2.1 + 3,042-name gazetteer
  │     └── techniques/        706 ATT&CK techniques + 17,636 procedure examples (optional)
  ├── PoC lookup (separate deadline): GitHub, Bluesky, Mastodon (5 default instances)
  └── PoC cache stored in retrieval-state volume
```

Offline data sources feeding Team 2's store come from Team 1 (`knowledge_foundation/`: NVD, CVE List V5, CISA KEV, EPSS) plus Team 2's enrichment sources (Exploit-DB, Metasploit, nuclei templates, PoC-in-GitHub, CWE, and Wikidata).

## Stack

| Layer | Component | Implementation |
| --- | --- | --- |
| **Team 1: Feeds** | CVE normalization | NVD, CVE List V5, CISA KEV, EPSS lookup and normalization (`knowledge_foundation/`) |
| **Team 2: Store & lexical** | Corpus & keyword search | SQLite CVE store + SQLite FTS5 with precomputed BM25 numpy arrays (248 MiB, loaded into RAM) |
| **Team 2: Dense search** | Semantic retrieval | `BAAI/bge-large-en-v1.5` (1,024-dim), `vectors.npy` (1.6 GB, 406,840 normalized vectors in RAM; exact dot-product cosine similarity, no Qdrant) |
| **Team 2: Fusion & aliases** | Hybrid ranking | Reciprocal Rank Fusion over top-100 lexical + top-100 dense hits (`1/(2 + rank_lex) + 0.35/(2 + rank_dense)`), exact CVE ID lookup, 589 vulnerability nicknames, no cross-encoder reranker in v2 |
| **Team 2: Knowledge graph** | MITRE ATT&CK | Enterprise v20.1 STIX 2.1 in SQLite (`attack.sqlite`: 1,827 searchable objects, 21,114 relationships, 3,042 gazetteer names; no Neo4j) |
| **Team 2: Technique route** | ATT&CK technique ranking | Separate index over 706 technique descriptions + 17,636 procedure examples using BM25 + `bge-large-en-v1.5` + `Qwen3-Embedding-0.6B` (RRF `k=60`; disable with `TRE_TECHNIQUES=0`) |
| **Team 2: Confidence** | Tier classification | `EXACT` for literal CVE/ATT&CK ID matches; otherwise calibrated logistic regression (`threat_retrieval_engine/v2/calibration.json`, version `c7`) mapping to `STRONG` / `PARTIAL` / `WEAK` / `UNSUPPORTED` |
| **Team 2: PoC discovery** | OSINT lookup | GitHub, Bluesky (requires app password), and Mastodon (default 5 instances: `infosec.exchange`, `defcon.social`, `chaos.social`, `ioc.exchange`, `hachyderm.io`). X is unsupported (`source_not_supported`). Rule-based filter flags suspicious repos |
| **Team 3: LLM** | Gateway & workflows (`v0.2.1`) | In-process Python package: `gemini`, `local` (Ollama), `api` (OpenAI-compatible), and `mock` backends; summarization, entity extraction, RAG investigation with Pydantic validation |
| **Team 4: Platform** | Web app & IDS | FastAPI, SQLAlchemy (SQLite), JWT + bcrypt auth, RBAC, audit logging, report upload, vanilla JS dashboard, scikit-learn network sensor |

## Repository Layout & Ownership

| Path | Team | Purpose |
| --- | --- | --- |
| `knowledge_foundation/` | Team 1 | Normalized CVE data guide and NVD / CVE List V5 / CISA KEV / EPSS lookup/update notebooks |
| `threat_retrieval_engine/` | Team 2 | Retrieval v2 service (`v2/`), FastAPI server (`api/`), `store/`, `lexical/`, `dense/`, `attack/`, `poc_intelligence/`, legacy `benchmarks/` |
| `benchmarks_v2/` | Team 2 | v2 benchmark builder (`build/`) and evaluation harness (`eval/`) |
| `scripts/` | Team 2 | Build, collection, evaluation, and Docker bundle scripts (`scripts/docker/retrieval_data.py`) |
| `config/` | Team 2 | Runtime configuration (`config/retrieval_config.yaml`) |
| `results/` | Team 2 | Evaluation reports, calibration summaries, latency measurements, and baseline artifacts |
| `data/labels/` | Team 2 | Tracked v1 labeled datasets (runtime corpus and indexes live in `./retrieval-data`, gitignored) |
| `verify/` | Team 2 | Legacy/v1 pytest suite |
| `llm/` | Team 3 | `gateway/` (providers & factory), `workflows/`, `schemas/`, `prompts/`, `evaluation/` |
| `security_platform/` | Team 4 | `backend/` (FastAPI, auth, RBAC, audit), `frontend/` (analyst UI), `network_sensor/`, `tests/` |
| `tests/` | Shared | Pytest suites for retrieval v2, bundles, benchmarks, Team 3 (`test_llm_subsystem.py`), and Team 4 integration |
| `deployment/docker/` | Shared | `Dockerfile.backend` and `Dockerfile.retrieval` (pinned base digests, non-root UID `10001`, CPU-only PyTorch `2.6.0`) |
| `docs/` | Shared | Setup, API change notes, architecture, benchmark specs, and dev notes |

## Quick Start (Docker)

Prerequisites: Docker Engine 24+ (or Docker Desktop 4.x), 4+ CPU cores (8+ recommended), 25 GB free disk, and **12 GB RAM** for Docker with technique ranking enabled (**8 GB** with `TRE_TECHNIQUES=0`; **16 GB** recommended; measured retrieval RAM is 5.2 GB at startup, 2.5 GB without techniques, up to 7.8 GB long-running). No GPU is required.

1. **Clone the repository:**

   ```bash
   git clone https://github.com/1357koushik/unicc-iitgn-capstone.git
   cd unicc-iitgn-capstone
   ```

2. **Place and verify the `retrieval-data` bundle (~8 GB, distributed separately by the project team):**

   ```bash
   tar -xf /path/to/retrieval-data.tar          # creates ./retrieval-data/BUNDLE.json
   python3 scripts/docker/retrieval_data.py check retrieval-data --full
   ```

3. **Create `.env` and set `JWT_SECRET`:**

   ```bash
   cp .env.example .env                         # PowerShell: Copy-Item .env.example .env
   python3 -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

   Paste the output after `JWT_SECRET=` in `.env`. Optionally add `GEMINI_API_KEY` (or configure it later in the dashboard under **System Config -> Google Gemini**), and PoC credentials (`GITHUB_TOKEN`, `BLUESKY_HANDLE` + `BLUESKY_APP_PASSWORD`, `MASTODON_ACCESS_TOKEN`).

4. **Build and start:**

   ```bash
   docker compose up -d --build
   # Optional bundled Ollama container:
   # docker compose --profile ollama up -d --build
   # docker compose exec ollama ollama pull llama3.2:3b
   ```

5. **Wait for healthy containers and get first-start passwords:**

   ```bash
   docker compose ps
   curl -s http://127.0.0.1:8000/api/v1/health
   docker compose logs backend | grep -A4 "No user accounts existed"
   # PowerShell: docker compose logs backend | Select-String -Context 0,4 "No user accounts existed"
   ```

   Open `http://localhost:8080` and sign in with `admin_user`, `investigator_1`, or `auditor_1`.

For memory tuning, rebuilding indexes, Ollama setup, network sensor training, backups, HTTPS/proxy hardening, and troubleshooting, see [docs/DOCKER_SETUP.md](docs/DOCKER_SETUP.md).

### Local development (without Docker)

Dependencies are split per subsystem (there is no root `requirements.txt`):

- Retrieval service: `requirements-retrieval-docker.txt` (exact CPU pins used in Docker, Python 3.12) or `requirements-retrieval.txt` (loose ranges)
- Web backend: `requirements-backend.txt`
- Network sensor: `requirements-network-sensor.txt`

```powershell
# Retrieval API (expects retrieval data / env vars configured)
uvicorn threat_retrieval_engine.api.main:app --host 127.0.0.1 --port 8000

# Backend web app
$env:PYTHONPATH = ".;security_platform"      # Linux/macOS: export PYTHONPATH=.:security_platform
python -m uvicorn backend.api.main:app --port 8080
```

## Core API Endpoints

### Retrieval service (`:8000`, bound to `127.0.0.1` in Docker)

| Method & Path | Purpose |
| --- | --- |
| `POST /api/v1/threats/match` | Full v2 matching (`query` up to 40,960 chars, `top_k` 1–500, `allowed_sources`, `include_pocs`, `include_techniques`; `alpha` accepted and ignored in v2). Default `TRE_MATCH_HARD_LIMIT` is `30.0` s; returns `503` when busy instead of `504` |
| `POST /api/v1/search/hybrid` | Lexical + dense RRF search without confidence tier labels |
| `GET`/`POST /api/v1/entities/lookup` | Exact lookup for CVE IDs, nicknames, ATT&CK IDs, or names |
| `POST /api/v1/pocs/find` | PoC discovery for one CVE (`max_results` 1–1,000; `sources`: `github`, `mastodon`, `bluesky`; `x` returns `source_not_supported`) |
| `GET /api/v1/health` | Build IDs, loaded components, degraded status, and `confidence_model` |
| `GET /api/v1/ready` | Readiness check |

Legacy aliases (`/health`, `/ready`, `/match`, `/query`, `/`, `/pocs/find`) remain deprecated. See [docs/V2_API_CHANGES.md](docs/V2_API_CHANGES.md) for v1 -> v2 payload differences.

### Web backend (`:8080`)

| Area | Endpoints |
| --- | --- |
| Auth | `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me` |
| Investigation | `POST /api/v1/investigation/analyze`, `POST /api/v1/investigation/upload`, `POST /api/v1/investigation/entities`, `POST /api/v1/investigation/threats`, `POST /api/v1/llm/summarize`, `POST /api/v1/investigation/decision`, `POST /api/v1/pocs/find` |
| Admin & audit | `GET /api/v1/admin/users`, `PUT /api/v1/admin/users/{user_id}/permissions`, `GET /api/v1/admin/audit-logs`, `GET`/`POST /api/v1/admin/config`, `POST /api/v1/admin/config/gemini`, `POST /api/v1/admin/config/gemini/test` |
| Network sensor | `GET /api/v1/network/status`, `POST /api/v1/network/scan`, `POST /api/v1/network/scan/alerts.csv`, `POST /api/v1/network/live/start`, `POST /api/v1/network/live/{session_id}/next`, `POST /api/v1/network/live/{session_id}/stop` |

## Evaluation Snapshot

All retrieval numbers below come from saved **dev-split** artifacts (not the sealed test split).

- **Retrieval v2 (`results/v2/reports/v2_served-dev-judged.md`, provisional: 416 / 13,290 top-10 docs unjudged, 3.1%):**
  - Overall (`n=1,329` answerable queries): `S@1` `0.660`, `S@5` `0.814`, `MRR@10` `0.730`, `nDCG@10` `0.775`, `R@10` `0.826`, `R@100` `0.904`.
  - CVE IDs (`T1`, `n=150`): `S@1` `1.000`, `nDCG@10` `1.000`.
  - Nicknames (`T2`, `n=99`): `S@1` `0.717`, `S@5` `0.798`, `nDCG@10` `0.751` (up from `0.566` / `0.697` / `0.617` without the nickname route).
- **Calibration (`results/v2/calibration.md`, 5-fold OOF on dev; 23,679 top-10 rows from 2,396 dev+train questions):**
  - `ECE 0.0334`; `STRONG` (`>= 0.9275`): `0.96` precision (`n=50`); `PARTIAL` (`>= 0.4121`): `0.701` precision at or above; `WEAK` (`>= 0.0884`): `0.300` precision at or above.
- **CPU latency (`n=300`, `top_k=5`, 300/300 HTTP 200):**
  - With technique route (`results/v2/latency/e2e-served-techniques.json`): `p50 516 ms` / `p95 696 ms` cold, `p50 409 ms` / `p95 536 ms` warm.
  - Without technique route (`results/v2/latency/e2e-served-20261118-100932.json`): `p50 179 ms` / `p95 253 ms` cold, `p50 51 ms` / `p95 56 ms` warm.
- **External technique/CTI benchmarks (`docs/EXTERNAL_BENCHMARKS.md`):**
  - Text2TTP (`n=3,539`): `Recall@10` `0.906` (authors' pipeline `0.921` on their own 1,212-sentence split).
  - CTID KEV (`419` CVEs): `Hits@10` `0.730` (note: a fixed list of 10 common techniques scores `0.795`).
  - CTIConnect: `ATD Hit@5` `0.529`, `ATA Hit@5` `0.681`, `WIM Hit@5` `0.666`.

**Not yet benchmarked:** The `2,406`-query sealed test split in benchmark v2.0 has not been opened or evaluated. `llm/evaluation/benchmark_results.json` currently stores a `mock`-backend run, so no live LLM evaluation score is reported here. Team 1 CVE normalization/summaries have no automated quality benchmark.

## Known Limitations

- **No IOC data in corpus:** Queries containing IPs, file hashes, or domains emit the notice `no_ioc_data_in_corpus`; indicator-only queries return no matches.
- **Static, manual corpus refresh:** Indexes ship as an ~8 GB `retrieval-data` snapshot. Updating CVEs requires re-running collection and index builds offline (dense encoding on CPU takes hours; minutes on GPU).
- **Below-target retrieval slices & unopened test split:** On dev, nicknames (`S@5 0.798` vs `0.90` target), advisory/rule wording (`T3+T4 R@10 0.818` vs `0.90`), and confusable sibling CVEs (`T8 S@1 0.583` vs `0.80`) miss internal draft gates, and CTIConnect trails published OpenAI-embedding RAG averages.
- **PoC discovery limits:** Bluesky requires an app password (unauthenticated search returns `403`), X is unsupported, and the rule-based malware filter catches common payload/dropper patterns but can still surface auto-generated CVE tracker bots as candidates.
- **Memory footprint:** Serving the full retrieval stack requires 5.2–7.8 GB RAM on CPU (2.5 GB with `TRE_TECHNIQUES=0`).

## Tests

From the repository root (matches `pyproject.toml` and `.github/workflows/docker.yml`):

```powershell
# Full pytest suite (verify/ and tests/)
python -m pytest -q

# Retrieval data bundle validation tests (no heavy dependencies)
python -m pytest -q tests/test_retrieval_data_bundle.py

# Network sensor unit tests
$env:PYTHONPATH = ".;security_platform"      # Linux/macOS: export PYTHONPATH=.:security_platform
python -m unittest discover -s security_platform/tests

# Docker Compose syntax check
docker compose config --quiet
```

## Documentation

- [docs/DOCKER_SETUP.md](docs/DOCKER_SETUP.md) — full Docker deployment, data bundle packing, Ollama/Gemini setup, backups, and security checklist
- [docs/V2_API_CHANGES.md](docs/V2_API_CHANGES.md) — v1 to v2 API behavior changes and ATT&CK technique route notes
- [docs/EXTERNAL_BENCHMARKS.md](docs/EXTERNAL_BENCHMARKS.md) — Text2TTP, CTID KEV, and CTIConnect evaluation details
- [docs/benchmark_dataset_card.md](docs/benchmark_dataset_card.md) — benchmark v2.0 construction, slices, and leakage checks
- [docs/RETRIEVAL_V2_PLAN.md](docs/RETRIEVAL_V2_PLAN.md) — retrieval v2 design plan and build log
- [results/v2/calibration.md](results/v2/calibration.md) — C7 confidence calibration table
- [results/v2/reports/v2_served-dev-judged.md](results/v2/reports/v2_served-dev-judged.md) — full dev evaluation report
- [knowledge_foundation/NORMALIZED_CVE_DATA_GUIDE.md](knowledge_foundation/NORMALIZED_CVE_DATA_GUIDE.md) — Team 1 CVE schema and normalization rules
- [security_platform/README.md](security_platform/README.md) & [security_platform/network_sensor/README.md](security_platform/network_sensor/README.md) — Team 4 platform and network sensor guides

## License

Licensed under the [Apache License 2.0](LICENSE). Built as a research and engineering capstone in collaboration with UNICC and IIT Gandhinagar.
