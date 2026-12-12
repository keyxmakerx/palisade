-- API tokens remember their creator's user id, so a deleted and recreated username never revives them.
ALTER TABLE api_tokens ADD COLUMN created_by_user_id VARCHAR(36);
-- Tie an existing token to its creator only if that user already existed when the token was made; others stay unowned and refused.
UPDATE api_tokens SET created_by_user_id = (
    SELECT u.id FROM users u WHERE u.username = api_tokens.created_by AND u.created_at <= api_tokens.created_at
) WHERE created_by IS NOT NULL;
