-- The decoy's puzzle (on unless turned off) and its context bomb: 'off', 'stop' (built-in notice) or 'custom' (bomb_text).
ALTER TABLE decoy_services ADD COLUMN puzzle BIGINT NOT NULL DEFAULT 1;
ALTER TABLE decoy_services ADD COLUMN bomb VARCHAR(16) NOT NULL DEFAULT 'off';
ALTER TABLE decoy_services ADD COLUMN bomb_text TEXT;
