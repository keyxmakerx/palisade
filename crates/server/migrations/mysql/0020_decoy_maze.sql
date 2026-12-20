-- Time visitors spent in a decoy's crawler maze, summed per decoy and hour (UTC hour start, ms).
CREATE TABLE decoy_maze (
    decoy_id VARCHAR(36) NOT NULL,
    hour_start BIGINT NOT NULL,
    burned_ms BIGINT NOT NULL,
    pages BIGINT NOT NULL,
    visitors BIGINT NOT NULL,
    PRIMARY KEY (decoy_id, hour_start)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX idx_decoy_maze_hour ON decoy_maze(hour_start);
-- The decoy saw no default route in LAN mode, so it can't spot a proxy hiding client addresses.
ALTER TABLE decoy_services ADD COLUMN no_gateway BIGINT NOT NULL DEFAULT 0;
