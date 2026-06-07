-- migrations/001_initial.sql
-- Run with: sqlx migrate run

CREATE TYPE trust_level AS ENUM ('registered', 'verified_owner');

-- Owners / developers who register agents
CREATE TABLE owners (
    owner_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    -- argon2 hash of their API key
    api_key_hash    TEXT NOT NULL,
    identity_verified   BOOLEAN NOT NULL DEFAULT FALSE,
    -- optional: government ID ref, OAuth subject, etc.
    verification_ref    TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Registered AI agents
CREATE TABLE agents (
    agent_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id        UUID NOT NULL REFERENCES owners(owner_id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    description     TEXT,
    -- SHA3-256 hex of model weights
    model_hash      TEXT NOT NULL,
    model_label     TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_agents_owner ON agents(owner_id);
CREATE INDEX idx_agents_model_hash ON agents(model_hash);

-- Issued certificates
CREATE TABLE certificates (
    cert_id         UUID PRIMARY KEY,
    agent_id        UUID NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
    owner_identity  TEXT NOT NULL,
    model_hash      TEXT NOT NULL,
    model_label     TEXT,
    trust_level     trust_level NOT NULL,
    -- JSON array of capability strings
    capabilities    JSONB NOT NULL DEFAULT '[]',
    issued_at       TIMESTAMPTZ NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked         BOOLEAN NOT NULL DEFAULT FALSE,
    revocation_reason TEXT,
    -- hex-encoded ML-DSA signature
    signature       TEXT NOT NULL,
    -- hex-encoded CA public key at time of issuance
    ca_public_key   TEXT NOT NULL
);

CREATE INDEX idx_certs_agent ON certificates(agent_id);
CREATE INDEX idx_certs_revoked ON certificates(revoked) WHERE revoked = FALSE;
CREATE INDEX idx_certs_expires ON certificates(expires_at);

-- Audit log: every significant action is recorded
CREATE TABLE audit_log (
    log_id          BIGSERIAL PRIMARY KEY,
    action          TEXT NOT NULL,
    actor_id        UUID,          -- owner_id or NULL for system
    target_id       UUID,          -- agent_id or cert_id
    detail          JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_target ON audit_log(target_id);
CREATE INDEX idx_audit_actor ON audit_log(actor_id);
