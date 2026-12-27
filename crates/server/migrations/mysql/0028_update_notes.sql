-- Which of a host's changed files its package updates explain, from its newest AIDE run (agent_id 0 is this server).
CREATE TABLE update_notes (
    agent_id BIGINT NOT NULL PRIMARY KEY,
    ran_at BIGINT NOT NULL,
    notes_json MEDIUMTEXT NOT NULL,
    accepted_by VARCHAR(255)
);
