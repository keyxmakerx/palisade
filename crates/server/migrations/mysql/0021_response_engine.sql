-- Response engine (W14): one row per decision the engine made or would have made in simulate mode.
-- mode is simulate, live or manual; outcome is simulated, applied, alert, button, refused, capped or failed.
CREATE TABLE response_decisions (
    id VARCHAR(36) PRIMARY KEY,
    at BIGINT NOT NULL,
    source VARCHAR(16) NOT NULL,
    source_id VARCHAR(36),
    decoy_id VARCHAR(36),
    label VARCHAR(255),
    ip VARCHAR(64) NOT NULL,
    tier BIGINT NOT NULL,
    planned VARCHAR(16) NOT NULL,
    action VARCHAR(16) NOT NULL,
    mode VARCHAR(16) NOT NULL,
    outcome VARCHAR(16) NOT NULL,
    reason VARCHAR(255),
    secs BIGINT NOT NULL DEFAULT 0,
    expires_at BIGINT,
    via VARCHAR(16),
    decided_by VARCHAR(255),
    undone_at BIGINT,
    undone_by VARCHAR(255)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX idx_response_decisions_at ON response_decisions(at);
CREATE INDEX idx_response_decisions_ip ON response_decisions(ip);
-- Addresses and ranges the engine never blocks on its own, with an optional expiry.
CREATE TABLE response_protected (
    id VARCHAR(36) PRIMARY KEY,
    cidr VARCHAR(64) NOT NULL,
    note VARCHAR(120) NOT NULL,
    created_at BIGINT NOT NULL,
    created_by VARCHAR(255),
    expires_at BIGINT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
-- The engine's own state (mode, policy, breaker), kept apart from the Configuration Center settings.
CREATE TABLE response_state (
    name VARCHAR(64) PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at BIGINT NOT NULL,
    updated_by VARCHAR(255)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
