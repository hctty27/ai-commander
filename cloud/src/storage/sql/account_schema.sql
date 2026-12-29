CREATE TABLE IF NOT EXISTS account_credential_schema(id BIGINT PRIMARY KEY CHECK(id=1),version BIGINT NOT NULL);
            INSERT INTO account_credential_schema(id,version) VALUES(1,1) ON CONFLICT(id) DO NOTHING;
            CREATE TABLE IF NOT EXISTS local_accounts(id TEXT PRIMARY KEY,created BIGINT NOT NULL,auth_version BIGINT NOT NULL CHECK(auth_version>0));
            CREATE TABLE IF NOT EXISTS local_account_mail(email TEXT PRIMARY KEY,account_id TEXT NOT NULL UNIQUE REFERENCES local_accounts(id),verified BIGINT NOT NULL,password_phc TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS local_account_challenges(
                id TEXT NOT NULL UNIQUE, token_hash BYTEA PRIMARY KEY CHECK(length(token_hash)=32),
                purpose TEXT NOT NULL CHECK(purpose IN ('signup','reset')),
                email TEXT NOT NULL,account_id TEXT REFERENCES local_accounts(id),auth_version BIGINT NOT NULL,
                created BIGINT NOT NULL,expires BIGINT NOT NULL CHECK(expires>created),
                CHECK((purpose='signup' AND account_id IS NULL AND auth_version=0)
                    OR (purpose='reset' AND account_id IS NOT NULL AND auth_version>0)));
            CREATE INDEX IF NOT EXISTS local_challenge_mail ON local_account_challenges(email,purpose,created);
            CREATE TABLE IF NOT EXISTS local_account_sessions(
                token_hash BYTEA PRIMARY KEY CHECK(length(token_hash)=32),
                account_id TEXT NOT NULL REFERENCES local_accounts(id),auth_version BIGINT NOT NULL CHECK(auth_version>0),
                csrf TEXT NOT NULL CHECK(length(csrf)=43),created BIGINT NOT NULL,expires BIGINT NOT NULL CHECK(expires>created));
            CREATE INDEX IF NOT EXISTS local_session_account ON local_account_sessions(account_id);
            CREATE TABLE IF NOT EXISTS local_account_limits(
                bucket TEXT NOT NULL, subject BYTEA NOT NULL CHECK(length(subject)=32), "window" BIGINT NOT NULL,
                n BIGINT NOT NULL CHECK(n>0),expires BIGINT NOT NULL, PRIMARY KEY(bucket,subject,"window"));
