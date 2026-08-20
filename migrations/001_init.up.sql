-- Phase 1 core schema for Autonomous Security Validation Platform
-- UUID PKs, JSONB metadata, content hashes, dedup keys.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ---------------------------------------------------------------------------
-- Assets & related inventory
-- ---------------------------------------------------------------------------

CREATE TABLE assets (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind            TEXT NOT NULL CHECK (kind IN ('host', 'domain', 'ip', 'url', 'unknown')),
    display_name    TEXT NOT NULL,
    primary_key     TEXT NOT NULL, -- stable natural key (IP, FQDN, URL host, …)
    criticality     INT  NOT NULL DEFAULT 50 CHECK (criticality BETWEEN 0 AND 100),
    tags            JSONB NOT NULL DEFAULT '[]'::jsonb,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (kind, primary_key)
);

CREATE TABLE domains (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    fqdn            TEXT NOT NULL UNIQUE,
    parent_domain   TEXT,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE ip_addresses (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    address         INET NOT NULL UNIQUE,
    version         SMALLINT NOT NULL CHECK (version IN (4, 6)),
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE hosts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    hostname        TEXT,
    os_family       TEXT,
    os_version      TEXT,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX hosts_asset_id_uidx ON hosts(asset_id);

CREATE TABLE network_services (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    ip_address_id   UUID REFERENCES ip_addresses(id) ON DELETE SET NULL,
    protocol        TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp', 'sctp')),
    port            INT  NOT NULL CHECK (port BETWEEN 0 AND 65535),
    state           TEXT NOT NULL DEFAULT 'open',
    service_name    TEXT,
    product         TEXT,
    version         TEXT,
    banner          TEXT,
    fingerprint     TEXT NOT NULL,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (asset_id, protocol, port)
);

CREATE TABLE web_endpoints (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    service_id      UUID REFERENCES network_services(id) ON DELETE SET NULL,
    url             TEXT NOT NULL,
    method          TEXT NOT NULL DEFAULT 'GET',
    status_code     INT,
    title           TEXT,
    tech            JSONB NOT NULL DEFAULT '[]'::jsonb,
    fingerprint     TEXT NOT NULL,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (fingerprint)
);

-- ---------------------------------------------------------------------------
-- Vulnerabilities (cache stubs for Phase 4)
-- ---------------------------------------------------------------------------

CREATE TABLE vulnerabilities (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cve_id          TEXT UNIQUE,
    title           TEXT NOT NULL,
    description     TEXT,
    cvss_score      NUMERIC(4,1),
    cvss_vector     TEXT,
    epss_score      NUMERIC(6,5),
    kev             BOOLEAN NOT NULL DEFAULT false,
    refs            JSONB NOT NULL DEFAULT '[]'::jsonb,
    versions        JSONB NOT NULL DEFAULT '{}'::jsonb,
    exploit_signals JSONB NOT NULL DEFAULT '{}'::jsonb,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Findings
-- ---------------------------------------------------------------------------

CREATE TABLE findings (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    service_id      UUID REFERENCES network_services(id) ON DELETE SET NULL,
    endpoint_id     UUID REFERENCES web_endpoints(id) ON DELETE SET NULL,
    scanner         TEXT NOT NULL,
    title           TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    status          TEXT NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open', 'confirmed', 'false_positive', 'resolved', 'suppressed')),
    confidence      NUMERIC(4,3) NOT NULL DEFAULT 0.500,
    dedup_key       TEXT NOT NULL,
    fingerprint     TEXT NOT NULL,
    description     TEXT,
    remediation     TEXT,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (dedup_key),
    UNIQUE (fingerprint)
);

CREATE TABLE finding_evidence (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id      UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL DEFAULT 'raw',
    summary         TEXT,
    payload         JSONB NOT NULL DEFAULT '{}'::jsonb,
    content_hash    TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX finding_evidence_finding_id_idx ON finding_evidence(finding_id);

CREATE TABLE finding_vulnerabilities (
    finding_id        UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    vulnerability_id  UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    PRIMARY KEY (finding_id, vulnerability_id)
);

-- ---------------------------------------------------------------------------
-- Scanner runs & raw results
-- ---------------------------------------------------------------------------

CREATE TABLE scanner_runs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scanner         TEXT NOT NULL,
    profile         TEXT NOT NULL DEFAULT 'safe',
    target          TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'cancelled')),
    started_at      TIMESTAMPTZ,
    finished_at     TIMESTAMPTZ,
    error_message   TEXT,
    request         JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary         JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE raw_scanner_results (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scanner_run_id  UUID NOT NULL REFERENCES scanner_runs(id) ON DELETE CASCADE,
    scanner         TEXT NOT NULL,
    content_type    TEXT NOT NULL DEFAULT 'application/json',
    content_hash    TEXT NOT NULL,
    payload         BYTEA NOT NULL,
    byte_size       INT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (scanner_run_id, content_hash)
);

-- ---------------------------------------------------------------------------
-- History / events
-- ---------------------------------------------------------------------------

CREATE TABLE asset_events (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    event_type      TEXT NOT NULL,
    payload         JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE service_history (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    service_id      UUID NOT NULL REFERENCES network_services(id) ON DELETE CASCADE,
    event_type      TEXT NOT NULL,
    before_state    JSONB,
    after_state     JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE endpoint_history (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id     UUID NOT NULL REFERENCES web_endpoints(id) ON DELETE CASCADE,
    event_type      TEXT NOT NULL,
    before_state    JSONB,
    after_state     JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE finding_history (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id      UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    event_type      TEXT NOT NULL,
    before_state    JSONB,
    after_state     JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Jobs (SKIP LOCKED workers)
-- ---------------------------------------------------------------------------

CREATE TABLE jobs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_type        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'claimed', 'running', 'succeeded', 'failed', 'cancelled')),
    priority        INT  NOT NULL DEFAULT 100,
    payload         JSONB NOT NULL DEFAULT '{}'::jsonb,
    attempts        INT  NOT NULL DEFAULT 0,
    max_attempts    INT  NOT NULL DEFAULT 3,
    last_error      TEXT,
    available_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    claimed_at      TIMESTAMPTZ,
    claimed_by      TEXT,
    started_at      TIMESTAMPTZ,
    finished_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX jobs_claim_idx ON jobs (status, available_at, priority, created_at)
    WHERE status = 'pending';

-- ---------------------------------------------------------------------------
-- Policies, alerts, assessments, risk, validation (schema early)
-- ---------------------------------------------------------------------------

CREATE TABLE scan_policies (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL UNIQUE,
    enabled         BOOLEAN NOT NULL DEFAULT true,
    cron_expr       TEXT,
    scope_type      TEXT NOT NULL CHECK (scope_type IN ('ip', 'cidr', 'url')),
    scope_value     TEXT NOT NULL,
    scanners        JSONB NOT NULL DEFAULT '[]'::jsonb,
    profile         TEXT NOT NULL DEFAULT 'safe',
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE alerts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind            TEXT NOT NULL,
    severity        TEXT NOT NULL DEFAULT 'medium',
    title           TEXT NOT NULL,
    body            TEXT,
    status          TEXT NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open', 'acked', 'resolved', 'suppressed')),
    finding_id      UUID REFERENCES findings(id) ON DELETE SET NULL,
    asset_id        UUID REFERENCES assets(id) ON DELETE SET NULL,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE agent_assessments (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_name      TEXT NOT NULL,
    finding_id      UUID REFERENCES findings(id) ON DELETE CASCADE,
    assessment      JSONB NOT NULL DEFAULT '{}'::jsonb,
    model           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE risk_scores (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id      UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    score           NUMERIC(5,2) NOT NULL CHECK (score BETWEEN 0 AND 100),
    components      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id)
);

CREATE TABLE validation_results (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id      UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    status          TEXT NOT NULL DEFAULT 'unvalidated'
                    CHECK (status IN (
                        'unvalidated', 'likely', 'confirmed',
                        'not_applicable', 'false_positive', 'inconclusive'
                    )),
    method          TEXT,
    evidence        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX findings_asset_id_idx ON findings(asset_id);
CREATE INDEX findings_severity_idx ON findings(severity);
CREATE INDEX network_services_asset_id_idx ON network_services(asset_id);
CREATE INDEX scanner_runs_status_idx ON scanner_runs(status);
