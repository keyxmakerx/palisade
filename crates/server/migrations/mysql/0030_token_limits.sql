-- Limits on an API token: the hosts whose cases it may read (ids from host_ids) and the addresses it may be used from, as JSON lists. NULL is no limit.
ALTER TABLE api_tokens ADD COLUMN host_ids TEXT;
ALTER TABLE api_tokens ADD COLUMN allow_from TEXT;
