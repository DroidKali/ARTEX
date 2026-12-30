CREATE TABLE IF NOT EXISTS verification_claims (
    id          UUID PRIMARY KEY,
    lineage_id  UUID NOT NULL,
    finding_id  BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    version     INTEGER NOT NULL CHECK (version > 0),
    current     BOOLEAN NOT NULL DEFAULT true,
    kind        TEXT NOT NULL CHECK (kind IN (
                    'defect_exists',
                    'trigger_condition',
                    'entrypoint_reachable',
                    'demonstrated_impact'
                )),
    statement   TEXT NOT NULL,
    conditions  TEXT NOT NULL DEFAULT '',
    actor_kind  TEXT NOT NULL,
    actor_name  TEXT NOT NULL,
    actor_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (lineage_id, version)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_verification_claims_current
    ON verification_claims(lineage_id) WHERE current;
CREATE INDEX IF NOT EXISTS idx_verification_claims_finding
    ON verification_claims(finding_id, current, created_at);

CREATE TABLE IF NOT EXISTS verification_evidence (
    id                 UUID PRIMARY KEY,
    finding_id         BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    source_key         TEXT NOT NULL,
    kind               TEXT NOT NULL CHECK (kind IN (
                           'file_snapshot',
                           'static_analysis',
                           'cryptographic_material',
                           'lab_execution',
                           'command_output',
                           'configuration',
                           'control'
                       )),
    proof_basis        TEXT NOT NULL CHECK (proof_basis IN (
                           'static_analysis',
                           'cryptographic_check',
                           'lab_execution'
                       )),
    description        TEXT NOT NULL,
    media_type         TEXT NOT NULL,
    original_name      TEXT NOT NULL,
    size_bytes         BIGINT NOT NULL CHECK (size_bytes >= 0),
    plain_sha256       TEXT NOT NULL CHECK (plain_sha256 ~ '^[0-9a-f]{64}$'),
    sensitivity        TEXT NOT NULL CHECK (sensitivity IN ('normal','secret')),
    storage_key        TEXT NOT NULL,
    data_key           TEXT NOT NULL,
    actor_kind         TEXT NOT NULL,
    actor_name         TEXT NOT NULL,
    actor_user_id      BIGINT REFERENCES users(id) ON DELETE SET NULL,
    imported_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id, source_key)
);

CREATE INDEX IF NOT EXISTS idx_verification_evidence_finding
    ON verification_evidence(finding_id, imported_at);

CREATE TABLE IF NOT EXISTS verification_claim_evidence (
    claim_id    UUID NOT NULL REFERENCES verification_claims(id) ON DELETE CASCADE,
    evidence_id UUID NOT NULL REFERENCES verification_evidence(id) ON DELETE CASCADE,
    role        TEXT NOT NULL CHECK (role IN ('supports','contradicts','context')),
    PRIMARY KEY (claim_id, evidence_id, role)
);

CREATE TABLE IF NOT EXISTS verification_checks (
    id            UUID PRIMARY KEY,
    finding_id    BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    evidence_ids  UUID[] NOT NULL,
    validator     TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('passed','failed','skipped')),
    summary       TEXT NOT NULL,
    details       JSONB NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_verification_checks_inputs
    ON verification_checks USING GIN(evidence_ids);

CREATE TABLE IF NOT EXISTS verification_runs (
    id                UUID PRIMARY KEY,
    finding_id        BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    status            TEXT NOT NULL CHECK (status IN ('queued','running','completed','failed')),
    policy_version    TEXT NOT NULL,
    model             TEXT NOT NULL DEFAULT '',
    snapshot          JSONB NOT NULL,
    snapshot_sha256   TEXT NOT NULL CHECK (snapshot_sha256 ~ '^[0-9a-f]{64}$'),
    claim_sha256      JSONB NOT NULL DEFAULT '{}',
    actor_kind        TEXT NOT NULL,
    actor_name        TEXT NOT NULL,
    actor_user_id     BIGINT REFERENCES users(id) ON DELETE SET NULL,
    error             TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at        TIMESTAMPTZ,
    finished_at       TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_verification_runs_active
    ON verification_runs(finding_id) WHERE status IN ('queued','running');
CREATE INDEX IF NOT EXISTS idx_verification_runs_finding
    ON verification_runs(finding_id, created_at DESC);

CREATE TABLE IF NOT EXISTS verification_verdicts (
    id           UUID PRIMARY KEY,
    run_id       UUID NOT NULL REFERENCES verification_runs(id) ON DELETE CASCADE,
    claim_id     UUID NOT NULL REFERENCES verification_claims(id) ON DELETE CASCADE,
    verdict      TEXT NOT NULL CHECK (verdict IN (
                     'confirmed','refuted','inconclusive','blocked'
                 )),
    proof_basis  TEXT NOT NULL CHECK (proof_basis IN (
                     'none',
                     'static_analysis',
                     'cryptographic_check',
                     'lab_execution',
                     'independent_reproduction'
                 )),
    rationale    TEXT NOT NULL,
    evidence_ids UUID[] NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (run_id, claim_id)
);

CREATE INDEX IF NOT EXISTS idx_verification_verdicts_claim
    ON verification_verdicts(claim_id, created_at DESC);

CREATE TABLE IF NOT EXISTS verification_decisions (
    id          UUID PRIMARY KEY,
    claim_id    UUID NOT NULL REFERENCES verification_claims(id) ON DELETE CASCADE,
    run_id      UUID NOT NULL REFERENCES verification_runs(id) ON DELETE CASCADE,
    decision    TEXT NOT NULL CHECK (decision IN (
                    'confirmed','refuted','inconclusive','blocked'
                )),
    rationale   TEXT NOT NULL,
    actor_name  TEXT NOT NULL,
    actor_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_verification_decisions_claim
    ON verification_decisions(claim_id, created_at DESC);
