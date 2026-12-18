-- Baselines this server keeps for each host (agent_id 0 is this server), so a host cannot quietly replace its own.
-- integrity_baselines: the AIDE database, rkhunter properties and drift hashes last accepted; drift_baselines: the drift state itself.
CREATE TABLE integrity_baselines (
    agent_id BIGINT NOT NULL,
    tool VARCHAR(16) NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    pinned_at BIGINT NOT NULL,
    pinned_by VARCHAR(255),
    accept_until BIGINT NOT NULL,
    accept_by VARCHAR(255),
    PRIMARY KEY (agent_id, tool)
);
CREATE TABLE drift_baselines (
    agent_id BIGINT NOT NULL PRIMARY KEY,
    items_json MEDIUMTEXT NOT NULL,
    accepted_at BIGINT NOT NULL,
    accepted_by VARCHAR(255)
);
