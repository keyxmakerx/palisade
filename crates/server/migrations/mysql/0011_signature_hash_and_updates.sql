-- SHA-256 of a detected file when Palisade streamed its bytes, and the latest pending-updates snapshot per host.
ALTER TABLE detections ADD COLUMN sha256 VARCHAR(64);
CREATE TABLE host_updates (
    host_key VARCHAR(64) PRIMARY KEY,
    agent_id BIGINT,
    snapshot TEXT NOT NULL,
    checked_at BIGINT NOT NULL,
    security_since BIGINT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
