CREATE TABLE IF NOT EXISTS relay_identity(id BIGINT PRIMARY KEY CHECK(id=1), identity BYTEA NOT NULL CHECK(length(identity)=32))
