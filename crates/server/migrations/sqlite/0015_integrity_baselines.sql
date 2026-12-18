-- The AIDE database and rkhunter properties hash each host last had accepted, kept here so a baseline rebuilt on the host alerts.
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
