-- Signed jobs: which actions an agent host says need an approval (JSON), and the approval sent with a job.
ALTER TABLE agents ADD COLUMN signing MEDIUMTEXT;
ALTER TABLE scan_jobs ADD COLUMN approval MEDIUMTEXT;
