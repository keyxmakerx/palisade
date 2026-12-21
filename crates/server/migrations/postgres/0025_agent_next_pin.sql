-- The next server TLS key each agent said it would accept (SHA-256 of the public key, hex); NULL when it knows none.
ALTER TABLE agents ADD COLUMN next_pin VARCHAR(64);
