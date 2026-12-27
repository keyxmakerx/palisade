-- A random id for each host, made by this server: names change, and an id made on a host can't be trusted.
-- agent_id 0 is this server; NULL is an agent that was deleted (its cases stay).
CREATE TABLE host_ids (
    id VARCHAR(36) PRIMARY KEY,
    agent_id BIGINT,
    name VARCHAR(255) NOT NULL,
    created_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE UNIQUE INDEX idx_host_ids_agent ON host_ids(agent_id);
-- What several alarms on one host belong to. Only a person closes a case.
CREATE TABLE cases (
    id VARCHAR(36) PRIMARY KEY,
    host_id VARCHAR(36) NOT NULL,
    previous_id VARCHAR(36),
    severity BIGINT NOT NULL,
    strong BIGINT NOT NULL,
    sensors VARCHAR(255) NOT NULL,
    opened_at BIGINT NOT NULL,
    first_at BIGINT NOT NULL,
    last_at BIGINT NOT NULL,
    active_at BIGINT NOT NULL,
    incomplete BIGINT NOT NULL,
    changed BIGINT NOT NULL,
    closed_at BIGINT,
    closed_by VARCHAR(255),
    outcome VARCHAR(16),
    evidence_enough BIGINT,
    note VARCHAR(500)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX idx_cases_host ON cases(host_id, opened_at);
CREATE INDEX idx_cases_changed ON cases(changed);
CREATE INDEX idx_cases_last ON cases(last_at);
-- The alarms themselves. case_id is NULL while one alone is too weak for a case.
CREATE TABLE case_events (
    id VARCHAR(36) PRIMARY KEY,
    host_id VARCHAR(36) NOT NULL,
    case_id VARCHAR(36),
    sensor VARCHAR(16) NOT NULL,
    severity BIGINT NOT NULL,
    fingerprint VARCHAR(64) NOT NULL,
    happened_at BIGINT NOT NULL,
    received_at BIGINT NOT NULL,
    last_received_at BIGINT NOT NULL,
    times BIGINT NOT NULL,
    fact_json TEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX idx_case_events_case ON case_events(case_id, received_at);
CREATE INDEX idx_case_events_host ON case_events(host_id, fingerprint);
