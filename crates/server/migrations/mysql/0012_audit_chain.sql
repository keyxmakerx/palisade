-- Tamper-evident audit log: new rows are hash-chained; rows up to genesis_after predate the chain and stay as they were.
ALTER TABLE audit_events ADD COLUMN chain_seq BIGINT;
ALTER TABLE audit_events ADD COLUMN prev_hash VARCHAR(64);
ALTER TABLE audit_events ADD COLUMN row_hash VARCHAR(64);
CREATE UNIQUE INDEX uk_audit_chain_seq ON audit_events(chain_seq);
CREATE TABLE audit_chain (
    id BIGINT PRIMARY KEY,
    genesis_after BIGINT NOT NULL,
    seq BIGINT NOT NULL,
    head_hash VARCHAR(64),
    anchor_id BIGINT,
    anchor_seq BIGINT,
    anchor_hash VARCHAR(64),
    anchor_at BIGINT,
    updated_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
INSERT INTO audit_chain (id, genesis_after, seq, updated_at)
SELECT 1, COALESCE(MAX(id), 0), 0, 0 FROM audit_events;
