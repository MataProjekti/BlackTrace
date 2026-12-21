# BLACKTRACE ERD (Phase 1)

This ERD describes the Phase 1 schema. The authoritative definitions are the SQLAlchemy models in `backend/app/models/` and the Alembic migration in `backend/migrations/versions/`.

## Entity relationship diagram

```mermaid
erDiagram
    organizations ||--o{ memberships : has
    users ||--o{ memberships : joins
    organizations ||--o{ assets : owns
    organizations ||--o{ asset_software : owns
    assets ||--o{ asset_software : has
    cves ||--o{ cve_affected_products : has
    organizations ||--o{ asset_vulnerabilities : tracks
    assets ||--o{ asset_vulnerabilities : has
    cves ||--o{ asset_vulnerabilities : matches
    organizations ||--o{ incidents : owns
    incidents ||--o{ incident_assets : links
    assets ||--o{ incident_assets : linked_to
    organizations ||--o{ incident_events : owns
    incidents ||--o{ incident_events : records
    organizations ||--o{ comments : owns
    users ||--o{ comments : authors
    incidents ||--o{ comments : receives
    assets ||--o{ comments : receives
    organizations ||--o{ audit_logs : records
    users ||--o{ audit_logs : acts
    organizations ||--o{ sync_runs : runs
    organizations ||--o{ asset_relationships : owns
    assets ||--o{ asset_relationships : source
    assets ||--o{ asset_relationships : target
    organizations ||--o{ asset_change_history : records
    assets ||--o{ asset_change_history : has
    users ||--o{ asset_change_history : changed_by
    organizations ||--o{ security_events : owns
    organizations ||--o{ refresh_tokens : owns
    users ||--o{ refresh_tokens : owns

    organizations {
        uuid id PK
        varchar name UK
        varchar slug UK
        boolean is_active
        timestamp created_at
        timestamp updated_at
    }

    users {
        uuid id PK
        varchar email UK
        varchar full_name
        varchar hashed_password
        boolean is_active
        boolean is_superuser
        boolean mfa_enabled
        varchar mfa_secret
        timestamp created_at
        timestamp updated_at
    }

    memberships {
        uuid id PK
        uuid organization_id FK
        uuid user_id FK
        varchar role
        timestamp created_at
        timestamp updated_at
    }

    assets {
        uuid id PK
        uuid organization_id FK
        varchar hostname
        varchar ip_address
        varchar asset_type
        varchar status
        varchar criticality
        varchar owner_team
        jsonb raw_source
        boolean is_deleted
        timestamp deleted_at
        timestamp created_at
        timestamp updated_at
    }

    asset_software {
        uuid id PK
        uuid organization_id FK
        uuid asset_id FK
        varchar name
        varchar version
        varchar vendor
        timestamp detected_at
        jsonb raw_source
        timestamp created_at
        timestamp updated_at
    }

    cves {
        uuid id PK
        varchar cve_id UK
        text description
        float cvss_score
        varchar cvss_vector
        timestamp published
        timestamp last_modified
        boolean is_kev
        jsonb raw_source
        timestamp created_at
        timestamp updated_at
    }

    cve_affected_products {
        uuid id PK
        uuid cve_id FK
        varchar vendor
        varchar product
        varchar version_range
        jsonb raw_source
        timestamp created_at
    }

    asset_vulnerabilities {
        uuid id PK
        uuid organization_id FK
        uuid asset_id FK
        uuid cve_id FK
        varchar status
        timestamp first_seen
        timestamp last_seen
        text notes
        timestamp created_at
        timestamp updated_at
    }

    incidents {
        uuid id PK
        uuid organization_id FK
        varchar title
        text description
        varchar severity
        varchar status
        timestamp detected_at
        timestamp resolved_at
        boolean is_deleted
        timestamp deleted_at
        timestamp created_at
        timestamp updated_at
    }

    incident_assets {
        uuid id PK
        uuid organization_id FK
        uuid incident_id FK
        uuid asset_id FK
        timestamp created_at
    }

    incident_events {
        uuid id PK
        uuid organization_id FK
        uuid incident_id FK
        varchar event_type
        varchar severity
        text message
        jsonb payload
        timestamp occurred_at
        timestamp created_at
    }

    comments {
        uuid id PK
        uuid organization_id FK
        uuid incident_id FK
        uuid asset_id FK
        uuid author_id FK
        text body
        timestamp created_at
        timestamp updated_at
    }

    audit_logs {
        uuid id PK
        uuid organization_id FK
        uuid actor_id FK
        varchar action
        varchar resource_type
        uuid resource_id
        jsonb changes
        varchar ip_address
        timestamp created_at
    }

    sync_runs {
        uuid id PK
        uuid organization_id FK
        varchar source
        varchar status
        timestamp started_at
        timestamp finished_at
        integer records_processed
        text error_message
        jsonb raw_source
        timestamp created_at
    }

    asset_relationships {
        uuid id PK
        uuid organization_id FK
        uuid source_asset_id FK
        uuid target_asset_id FK
        varchar relation_type
        varchar protocol
        integer port
        text notes
        timestamp created_at
    }

    asset_change_history {
        uuid id PK
        uuid organization_id FK
        uuid asset_id FK
        uuid changed_by FK
        varchar change_type
        jsonb changes
        timestamp created_at
    }

    security_events {
        uuid id PK
        uuid organization_id FK
        boolean is_simulated
        varchar source
        varchar scenario_id
        varchar severity
        varchar mitre_tactic
        jsonb payload
        timestamp occurred_at
        timestamp created_at
        timestamp updated_at
    }

    refresh_tokens {
        uuid id PK
        uuid organization_id FK
        uuid user_id FK
        varchar token_hash UK
        timestamp expires_at
        timestamp revoked_at
        timestamp created_at
    }
```

## Notes

- **Global reference data:** `cves` and `cve_affected_products` are shared NVD/CISA reference data and do not carry `organization_id`. Tenant context is applied through tenant-owned tables such as `asset_vulnerabilities`, `incidents`, and `security_events`.
- **Tenant-owned tables:** all other tables carry `organization_id` (nullable only on `sync_runs` for global source syncs). Repositories must filter by it and services must authorize before access.
- **Keys and indexes:** all primary keys are UUIDs. Unique constraints include `organizations.name`, `organizations.slug`, `users.email`, `assets(organization_id, hostname)`, `memberships(user_id, organization_id)`, `refresh_tokens.token_hash`, and `cves.cve_id`. Indexes cover `cves.cve_id`, `cves.cvss_score`, `organization_id` on tenant tables, `incidents.severity`, `incidents.status`, `security_events.created_at`, and `security_events.severity`.
- **Raw source metadata:** `cves.raw_source` and `asset_vulnerabilities`/`security_events` JSONB fields preserve source payload/context for traceability.
- **Soft delete:** only `assets` and `incidents` use `is_deleted` plus `deleted_at`.
- **Simulated data labeling:** simulator-generated `security_events` must always have `is_simulated=true` and `source='simulator'`. They must remain distinguishable from real data in the database, API, UI, and exports. `scenario_id` links events to a named simulator scenario.
- **Recorded relationships only:** `asset_relationships` stores only relationships that were actually recorded from a source. It never claims to discover unmeasured connections; `protocol`, `port`, and `notes` describe the recorded observation.
