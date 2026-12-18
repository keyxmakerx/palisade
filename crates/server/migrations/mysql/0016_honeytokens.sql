-- Honeytokens: fake API tokens, agent tokens, sign-ins and URLs that only an intruder would use (agent_id NULL is this server).
-- lookup is the SHA-256 Palisade matches on (of the secret, the lowercased user name or the path); no decoy secret is stored.
CREATE TABLE honeytokens (
    id VARCHAR(36) PRIMARY KEY,
    agent_id BIGINT,
    kind VARCHAR(16) NOT NULL,
    label VARCHAR(255) NOT NULL,
    lookup VARCHAR(64) NOT NULL,
    hint VARCHAR(255) NOT NULL,
    created_at BIGINT NOT NULL,
    created_by VARCHAR(255),
    revoked_at BIGINT,
    trips BIGINT NOT NULL DEFAULT 0,
    last_tripped_at BIGINT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE UNIQUE INDEX idx_honeytokens_lookup ON honeytokens(lookup);
-- One row per recorded use (throttled per token and address), with the ban taken from it, if any.
CREATE TABLE honeytoken_trips (
    id VARCHAR(36) PRIMARY KEY,
    token_id VARCHAR(36) NOT NULL,
    at BIGINT NOT NULL,
    ip VARCHAR(64) NOT NULL,
    user_agent VARCHAR(255),
    via VARCHAR(16) NOT NULL,
    banned_at BIGINT,
    banned_by VARCHAR(255),
    ban_via VARCHAR(16)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX idx_honeytoken_trips_at ON honeytoken_trips(at);
CREATE INDEX idx_honeytoken_trips_token ON honeytoken_trips(token_id);
