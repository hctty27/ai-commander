CREATE TABLE tenant_oidc_identities(issuer TEXT NOT NULL, subject TEXT NOT NULL, account_id TEXT NOT NULL REFERENCES local_accounts(id), PRIMARY KEY(issuer,subject));
      CREATE TABLE tenant_oauth_subjects(subject TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES local_accounts(id));
      CREATE TABLE tenant_auth_migration(id BIGINT PRIMARY KEY CHECK(id=1),version BIGINT NOT NULL CHECK(version=2),phase TEXT NOT NULL CHECK(phase IN ('prepared','ready')),legacy_account TEXT NOT NULL REFERENCES local_accounts(id),config_digest BYTEA NOT NULL CHECK(length(config_digest)=32),old_identity BYTEA NOT NULL CHECK(length(old_identity)=32),legacy_session_binding BYTEA NOT NULL CHECK(length(legacy_session_binding)=32),legacy_oauth_subject TEXT NOT NULL,static_client TEXT NOT NULL,static_redirect TEXT NOT NULL);
      ALTER TABLE auth_tokens ADD COLUMN account_id TEXT REFERENCES local_accounts(id);
      ALTER TABLE auth_tokens ADD COLUMN oauth_subject TEXT REFERENCES tenant_oauth_subjects(subject);
      ALTER TABLE browser_sessions ADD COLUMN account_id TEXT REFERENCES local_accounts(id);
