-- migrations/002_bot_keys.sql
-- v0.2 schema: bots hold their own keys, certificates bind those keys.
--
-- WARNING: replaces the v0.1 tables. Existing owners, agents and certificates
-- are dropped (v0.1 certificates bound no agent key, so they cannot be carried over).

DROP TABLE IF EXISTS audit_log, certificates, agents, owners CASCADE;
DROP TYPE IF EXISTS trust_level;

CREATE TABLE owners (
    owner_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email               TEXT NOT NULL UNIQUE,
    display_name        TEXT NOT NULL,
    -- SHA3-256 of the API key (keys are 256-bit random)
    api_key_hash        BYTEA NOT NULL UNIQUE CHECK (octet_length(api_key_hash) = 32),
    identity_verified   BOOLEAN NOT NULL DEFAULT FALSE,
    verification_ref    TEXT,
    verified_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE agents (
    agent_id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id              UUID NOT NULL REFERENCES owners(owner_id) ON DELETE CASCADE,
    name                  TEXT NOT NULL,
    description           TEXT,
    -- the bot's ML-DSA-65 public key; the secret key never reaches the CA
    public_key            BYTEA NOT NULL UNIQUE,
    -- SHA3-256 of the model weights, declared by the owner
    model_hash            BYTEA NOT NULL CHECK (octet_length(model_hash) = 32),
    model_label           TEXT,
    -- ceiling on what this bot may be certified for
    allowed_capabilities  TEXT[] NOT NULL DEFAULT '{}',
    status                TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (owner_id, name)
);

CREATE INDEX idx_agents_owner ON agents(owner_id);

-- Nonces of accepted certificate requests, kept until their timestamp window closes.
CREATE TABLE request_nonces (
    nonce       BYTEA PRIMARY KEY,
    expires_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_request_nonces_expires ON request_nonces(expires_at);

-- Every field the CA signed is stored as-is, so a certificate can be
-- re-served and re-verified without joining other tables.
CREATE TABLE certificates (
    cert_id             UUID PRIMARY KEY,
    version             SMALLINT NOT NULL,
    agent_id            UUID NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
    owner_id            UUID NOT NULL REFERENCES owners(owner_id) ON DELETE CASCADE,
    agent_name          TEXT NOT NULL,
    agent_public_key    BYTEA NOT NULL,
    model_hash          BYTEA NOT NULL,
    model_label         TEXT,
    trust_level         SMALLINT NOT NULL CHECK (trust_level >= 0),
    capabilities        TEXT[] NOT NULL,
    not_before          BIGINT NOT NULL,   -- unix seconds
    not_after           BIGINT NOT NULL,   -- unix seconds
    issuer_key_id       BYTEA NOT NULL,
    signature           BYTEA NOT NULL,
    revoked_at          TIMESTAMPTZ,
    revocation_reason   TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_certs_agent_live ON certificates(agent_id, not_after) WHERE revoked_at IS NULL;
CREATE INDEX idx_certs_owner ON certificates(owner_id);

CREATE TABLE audit_log (
    log_id      BIGSERIAL PRIMARY KEY,
    action      TEXT NOT NULL,
    actor_id    UUID,
    target_id   UUID,
    detail      JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_target ON audit_log(target_id);
CREATE INDEX idx_audit_actor ON audit_log(actor_id);
