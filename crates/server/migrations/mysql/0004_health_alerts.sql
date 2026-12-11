-- The last health state an alert was sent for, so a restart never re-alerts it.
CREATE TABLE health_alerts (
    check_key VARCHAR(191) PRIMARY KEY,
    state VARCHAR(16) NOT NULL,
    since_at BIGINT NOT NULL,
    alerted_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
