-- Agent host secrets (only their hash), which code and when an agent last enrolled, and codes bound to one agent.
ALTER TABLE agents ADD COLUMN host_secret_hash VARCHAR(64);
ALTER TABLE agents ADD COLUMN enroll_code_id BIGINT;
ALTER TABLE agents ADD COLUMN enrolled_at BIGINT;
ALTER TABLE agent_enrollments ADD COLUMN agent_id BIGINT;
