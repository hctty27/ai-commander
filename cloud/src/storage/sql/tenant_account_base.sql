CREATE TABLE IF NOT EXISTS account_credential_schema(id BIGINT PRIMARY KEY CHECK(id=1),version BIGINT NOT NULL);
      INSERT INTO account_credential_schema(id,version) VALUES(1,1) ON CONFLICT(id) DO NOTHING;
      CREATE TABLE IF NOT EXISTS local_accounts(id TEXT PRIMARY KEY,created BIGINT NOT NULL,auth_version BIGINT NOT NULL CHECK(auth_version>0));
