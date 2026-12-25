-- The newest detection id each user has seen on the Detections page, for the count of new ones on the menu. Everything found so far counts as seen.
ALTER TABLE users ADD COLUMN detections_seen_id BIGINT;
UPDATE users SET detections_seen_id = (SELECT COALESCE(MAX(id), 0) FROM detections);
