-- The decoy service (decoyd): one row per decoy container an admin added.
-- token_hash is the SHA-256 of its pal_decoy_ token; seed_sealed is the persona seed, sealed like 2FA seeds.
CREATE TABLE decoy_services (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    agent_id BIGINT,
    token_hash VARCHAR(64) NOT NULL,
    prefix VARCHAR(32) NOT NULL,
    seed_sealed TEXT NOT NULL,
    enabled BIGINT NOT NULL,
    exposure VARCHAR(16) NOT NULL,
    internet_by VARCHAR(255),
    created_at BIGINT NOT NULL,
    created_by VARCHAR(255),
    last_seen_at BIGINT,
    last_ip VARCHAR(64),
    version VARCHAR(64),
    kernel VARCHAR(128),
    runtime VARCHAR(16),
    served BIGINT NOT NULL DEFAULT 0,
    hidden BIGINT NOT NULL DEFAULT 0,
    preflight_json TEXT,
    preflight_at BIGINT,
    verdict VARCHAR(16),
    override_by VARCHAR(255),
    override_at BIGINT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE UNIQUE INDEX idx_decoy_services_token ON decoy_services(token_hash);
-- What visitors did on a decoy; every text column is attacker-written and capped.
CREATE TABLE decoy_events (
    id VARCHAR(36) PRIMARY KEY,
    decoy_id VARCHAR(36) NOT NULL,
    at BIGINT NOT NULL,
    ip VARCHAR(64) NOT NULL,
    face VARCHAR(16) NOT NULL,
    strength VARCHAR(8) NOT NULL,
    method VARCHAR(16),
    path VARCHAR(255),
    user_agent VARCHAR(255),
    detail VARCHAR(255),
    tags VARCHAR(128)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX idx_decoy_events_at ON decoy_events(at);
CREATE INDEX idx_decoy_events_decoy ON decoy_events(decoy_id);
-- Honeytokens a decoy planted (its sign-ins and keys) point at it; Palisade manages them.
ALTER TABLE honeytokens ADD COLUMN decoy_id VARCHAR(36);
