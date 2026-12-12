-- Extra signature sets clamd loads from its database folder, rules switched off locally, and false-positive marks on detections.
CREATE TABLE signature_sets (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    kind VARCHAR(8) NOT NULL,
    source VARCHAR(8) NOT NULL,
    url TEXT,
    pin_sha256 VARCHAR(64),
    enabled BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    created_by VARCHAR(255),
    content_sha256 VARCHAR(64),
    content_bytes BIGINT,
    rules BIGINT,
    fetched_at BIGINT,
    checked_at BIGINT,
    error TEXT,
    error_since BIGINT,
    CONSTRAINT uk_signature_sets_name UNIQUE (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE signature_ignores (
    signature VARCHAR(255) NOT NULL PRIMARY KEY,
    reason VARCHAR(255),
    created_at BIGINT NOT NULL,
    created_by VARCHAR(255)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
ALTER TABLE detections ADD COLUMN triage VARCHAR(16);
ALTER TABLE detections ADD COLUMN triage_by VARCHAR(255);
ALTER TABLE detections ADD COLUMN triage_at BIGINT;
