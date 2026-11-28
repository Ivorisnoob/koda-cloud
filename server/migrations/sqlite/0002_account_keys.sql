-- Koda Cloud schema, version 2 (SQLite): AIK history.
--
-- Keep in step with ../postgres/0002_account_keys.sql.
--
-- Every removal hands the account over to a new AIK (spec/v1/chain.md).
-- accounts.aik_public is the key in force; this table keeps every AIK the
-- account has had, by the seq of the first link it signs, so the server can
-- refuse a hand-over back to an old key (a removed device may hold it) and
-- recognise a retry of a link signed before a hand-over. Public keys only.
CREATE TABLE account_keys (
    account_id BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    from_seq   INTEGER NOT NULL CHECK (from_seq >= 0),
    aik_public BLOB    NOT NULL CHECK (length(aik_public) = 32),
    PRIMARY KEY (account_id, from_seq),
    UNIQUE (account_id, aik_public)
) STRICT;

-- Before this version no account could change its AIK, so each account's
-- current AIK is the one that signed its genesis.
INSERT INTO account_keys (account_id, from_seq, aik_public)
SELECT id, 0, aik_public FROM accounts;
