-- Short-lived agent enrollment codes (only their hash is kept), and a stable host id per agent for re-enrollment.
CREATE TABLE agent_enrollments (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    code_hash VARCHAR(64) NOT NULL,
    prefix VARCHAR(32) NOT NULL,
    uses_total BIGINT NOT NULL,
    uses_left BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    name VARCHAR(64),
    allow_hint VARCHAR(255),
    created_by VARCHAR(255) NOT NULL,
    created_by_id VARCHAR(64),
    created_at BIGINT NOT NULL,
    last_used_at BIGINT,
    revoked_at BIGINT,
    CONSTRAINT uk_agent_enrollments_code UNIQUE (code_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX idx_agent_enrollments_expires ON agent_enrollments(expires_at);
ALTER TABLE agents ADD COLUMN host_id VARCHAR(64);
CREATE UNIQUE INDEX uk_agents_host ON agents(host_id);
