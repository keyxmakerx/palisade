-- Pages each user pinned to the top of the menu: comma-separated page keys, unknown keys ignored.
ALTER TABLE users ADD COLUMN nav_pins VARCHAR(255);
