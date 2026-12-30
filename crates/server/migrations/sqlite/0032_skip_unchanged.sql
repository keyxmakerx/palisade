-- Scheduled scans that leave out files found clean since the last full scan began.
ALTER TABLE scan_schedules ADD COLUMN skip_unchanged BIGINT NOT NULL DEFAULT 0;
-- The full scan going on (its start is its number), and the start of the last finished one.
ALTER TABLE scan_schedules ADD COLUMN full_since BIGINT;
ALTER TABLE scan_schedules ADD COLUMN full_done_at BIGINT;
-- How many jobs the current run has; 0 while they are being queued.
ALTER TABLE scan_schedules ADD COLUMN run_jobs BIGINT NOT NULL DEFAULT 0;
-- The number of the full scan a job belongs to, and whether it is part of that scan itself.
ALTER TABLE scan_jobs ADD COLUMN skip_cycle BIGINT;
ALTER TABLE scan_jobs ADD COLUMN full_scan BIGINT NOT NULL DEFAULT 0;
ALTER TABLE scan_jobs ADD COLUMN files_skipped BIGINT;
-- The scan stopped before it had been through the whole folder.
ALTER TABLE scan_jobs ADD COLUMN incomplete BIGINT NOT NULL DEFAULT 0;
-- File systems whose files are scanned every time.
ALTER TABLE scan_jobs ADD COLUMN always_scanned VARCHAR(255);
-- Whether that machine's clamd reports files over its size limits: 1, 0, or NULL when its clamd.conf can't be seen.
ALTER TABLE scan_jobs ADD COLUMN limits_alert BIGINT;
