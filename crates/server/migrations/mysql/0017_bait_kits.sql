-- Bait kits: generated files planted in one folder on a host, each watched as a canary and holding honeytokens (agent_id NULL is this server).
CREATE TABLE bait_kits (
    id VARCHAR(36) PRIMARY KEY,
    agent_id BIGINT,
    dir TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    created_by VARCHAR(255),
    CONSTRAINT fk_bait_kits_agent FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX idx_bait_kits_agent ON bait_kits(agent_id);
-- The kit a canary belongs to; bait is the file's sealed contents, cleared once the host reports the file in place.
ALTER TABLE canaries ADD COLUMN kit_id VARCHAR(36);
ALTER TABLE canaries ADD COLUMN bait TEXT;
-- The kit a honeytoken was minted for, so retiring the kit retires its tokens.
ALTER TABLE honeytokens ADD COLUMN kit_id VARCHAR(36);
