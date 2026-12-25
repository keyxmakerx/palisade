-- Triage: a note on each detection, and a key (SHA-256 over host, path and signature) that finds repeats of the same file.
ALTER TABLE detections ADD COLUMN triage_note VARCHAR(500);
ALTER TABLE detections ADD COLUMN repeat_key VARCHAR(64);
CREATE INDEX idx_detections_triage ON detections(triage, found_at);
CREATE INDEX idx_detections_repeat ON detections(repeat_key);
