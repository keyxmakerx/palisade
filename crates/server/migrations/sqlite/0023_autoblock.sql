-- Per-agent automatic blocks. scope is what a decision blocks when that is wider than ip (an IPv6 /64);
-- agent_id is the host whose decoy tripped (NULL is this server).
ALTER TABLE response_decisions ADD COLUMN scope VARCHAR(64);
ALTER TABLE response_decisions ADD COLUMN agent_id BIGINT;
CREATE INDEX idx_response_decisions_scope ON response_decisions(scope);
-- What the agent's host accepts (its AUTOBLOCK): NULL is off, else local or fleet. Set by the host, never here.
ALTER TABLE agents ADD COLUMN autoblock VARCHAR(8);
