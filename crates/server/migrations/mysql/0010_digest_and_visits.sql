-- Weekly digest settings and claim, health state changes, and each user's last visit.
CREATE TABLE digest_settings (
    id VARCHAR(16) PRIMARY KEY,
    enabled BIGINT NOT NULL,
    day_of_week BIGINT NOT NULL,
    hour_of_day BIGINT NOT NULL,
    time_zone VARCHAR(64),
    schedule_key VARCHAR(128),
    last_slot BIGINT,
    last_sent_at BIGINT,
    last_result VARCHAR(255),
    updated_at BIGINT NOT NULL,
    updated_by VARCHAR(255)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
INSERT INTO digest_settings (id, enabled, day_of_week, hour_of_day, updated_at) VALUES ('weekly', 0, 1, 8, 0);
CREATE TABLE health_events (
    id VARCHAR(36) PRIMARY KEY,
    happened_at BIGINT NOT NULL,
    event_name VARCHAR(64) NOT NULL,
    check_key VARCHAR(191) NOT NULL,
    subject VARCHAR(255) NOT NULL,
    detail VARCHAR(512) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX idx_health_events_at ON health_events(happened_at);
ALTER TABLE users ADD COLUMN visit_seen_at BIGINT;
ALTER TABLE users ADD COLUMN visit_prev_at BIGINT;
