-- Koda Cloud schema, version 2 (PostgreSQL): AIK history.
--
-- Keep in step with ../sqlite/0002_account_keys.sql, which has the comments.

CREATE TABLE account_keys (
    account_id BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    from_seq   BIGINT NOT NULL CHECK (from_seq >= 0),
    aik_public BYTEA  NOT NULL CHECK (octet_length(aik_public) = 32),
    PRIMARY KEY (account_id, from_seq),
    UNIQUE (account_id, aik_public)
);

INSERT INTO account_keys (account_id, from_seq, aik_public)
SELECT id, 0, aik_public FROM accounts;
