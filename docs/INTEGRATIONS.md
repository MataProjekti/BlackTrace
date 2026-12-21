# BLACKTRACE — Vulnerability Data Integrations

BLACKTRACE uses two real, public sources for vulnerability intelligence:

- **NVD CVE API 2.0** — authoritative CVE records, CVSS scores, CPE applicability, references, and CWE identifiers.
- **CISA KEV** — Known Exploited Vulnerabilities feed, which adds exploitation evidence and remediation deadlines.

Simulator-generated events are a separate pipeline and are always stored with `is_simulated=true` and `source='simulator'`. Real NVD/CISA records are never marked simulated, and simulated records are never presented as real attacks.

## 1. Getting an NVD API key

1. Request a key from <https://nvd.nist.gov/developers/request-an-api-key>.
2. Add it to your local `.env` as `NVD_API_KEY=...` (never commit `.env`; `.env.example` has the key placeholder).
3. Restart the backend/Celery containers so the new environment is loaded.

The key is optional. Without it, the client must respect the public limit of **5 requests per rolling 30 seconds**. With a key, the limit is **50 requests per rolling 30 seconds**. The client enforces the limit locally, adds a small safety margin, and retries `429`/`503` responses with exponential backoff plus jitter.

## 2. NVD sync strategy

- **First run:** backfill a bounded window (default `NVD_BACKFILL_DAYS=120`, maximum 120 days per request) so a fresh deployment does not attempt the entire CVE corpus in one pass.
- **Incremental runs:** query `lastModStartDate` / `lastModEndDate`; any window larger than 120 days is split into 120-day chunks.
- **Pagination:** follow `resultsPerPage` / `startIndex` until all pages are consumed.
- **Idempotency:** upsert by `cve_id`; the original source payload is preserved in `cves.raw_source` (JSONB). Re-running a sync never creates duplicate CVE rows or duplicate affected-product rows.
- **CPE parsing:** `cve_affected_products` is built from CPE 2.3 match criteria, including `versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding`, and `versionEndExcluding` bounds.
- **Run tracking:** every run writes one `sync_runs` row with source `nvd`, started/finished timestamps, status, created/updated/failed counts, and a non-sensitive error summary.

## 3. CISA KEV sync strategy

- Fetch the JSON feed from `CISA_KEV_URL`.
- Merge into `cves` by `cve_id`, setting `is_kev=true` plus `kev_date_added`, `kev_due_date`, `kev_required_action`, and `kev_ransomware_use`.
- If a CVE is not yet present from NVD, create a minimal placeholder record and let a later NVD sync enrich it.
- One `sync_runs` row per run with source `cisa`.

## 4. Scheduling and manual triggers

| Job | Frequency | Celery task |
| --- | --- | --- |
| NVD incremental sync | Every 2 hours | `app.integrations.nvd.tasks.incremental_sync` |
| CISA KEV sync | Every 6 hours | `app.integrations.cisa.tasks.sync_kev` |

Manual CLI commands:

```bash
# Apply schema first
docker compose run --rm backend alembic upgrade head

# Bounded first-run backfill (last 120 days by default)
docker compose run --rm backend python -m app.integrations.nvd.cli --days 120

# Refresh CISA KEV
docker compose run --rm backend python -m app.integrations.cisa.cli
```

Manual API trigger (admin or owner):

```bash
curl -X POST http://localhost:8000/api/v1/vulnerabilities/sync \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"source": "nvd", "days": 120}'
```

The response returns a `sync_run_id`; poll `GET /api/v1/vulnerabilities/sync/{sync_run_id}` for status and counts.

Verify that the real sync populated the database:

```bash
docker compose exec postgres psql -U blacktrace -d blacktrace -c "SELECT count(*) FROM cves;"
```

## 5. Search performance

The search endpoint is backed by:

- B-tree indexes on `cves.cve_id`, `cves.cvss_score`, `cves.published`, severity/KEV columns, and `organization_id` on tenant-owned correlation tables.
- A PostgreSQL `pg_trgm` GIN index on `cves.description` for fast substring/keyword matching (`ILIKE '%term%'`).

Target: keyword/CVE-id search returns in under 300 ms with roughly 50,000 rows. Validate with `EXPLAIN ANALYZE` after loading a representative dataset; tune `resultsPerPage` and connection pooling before changing the index strategy.

## 6. Testing policy

Integration tests must never call the real APIs. Use `respx` or `httpx.MockTransport` with small real-format fixtures stored under `backend/tests/fixtures/`:

- NVD page 1 + page 2 fixture to prove pagination.
- NVD `429` fixture to prove rate-limit backoff and retry.
- CPE fixture with all four version-bound forms.
- CISA KEV fixture with one ransomware-use entry.

Coverage must include idempotent re-sync (no duplicates), KEV merge, and sync-run counts.
