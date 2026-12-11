-- Alert destinations added in the UI; the URL and token are sealed with SECRET_KEY_FILE.
CREATE TABLE alert_destinations (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    format VARCHAR(16) NOT NULL,
    host VARCHAR(255) NOT NULL,
    url_sealed TEXT NOT NULL,
    token_sealed TEXT,
    send_scans BIGINT NOT NULL,
    send_clean BIGINT NOT NULL,
    send_intrusion BIGINT NOT NULL,
    send_health BIGINT NOT NULL,
    enabled BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    updated_by VARCHAR(255)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
