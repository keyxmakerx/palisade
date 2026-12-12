-- Shared clamd for apps: each app is known by its source networks; one row per scan it sends (verdict and size only, never content).
CREATE TABLE apps (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    sources TEXT NOT NULL,
    max_file_mb BIGINT NOT NULL,
    requests_per_minute BIGINT NOT NULL,
    max_connections BIGINT NOT NULL,
    enabled BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    created_by VARCHAR(255),
    last_seen_at BIGINT,
    last_ip VARCHAR(64),
    CONSTRAINT uk_apps_name UNIQUE (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE app_scans (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    app_id BIGINT NOT NULL,
    at BIGINT NOT NULL,
    size_bytes BIGINT NOT NULL,
    verdict VARCHAR(16) NOT NULL,
    signature VARCHAR(255),
    error_code VARCHAR(32),
    duration_ms BIGINT NOT NULL,
    job_id VARCHAR(36),
    CONSTRAINT fk_app_scans_app FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX idx_app_scans_app ON app_scans(app_id, at);
CREATE INDEX idx_app_scans_at ON app_scans(at);
