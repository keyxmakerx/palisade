-- Relay mode: the agent host reports it has no clamd of its own; an admin allows relaying its files per agent (off by default).
ALTER TABLE agents ADD COLUMN relay_mode BIGINT NOT NULL DEFAULT 0;
ALTER TABLE agents ADD COLUMN relay_allowed BIGINT NOT NULL DEFAULT 0;
