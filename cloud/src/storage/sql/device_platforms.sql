CREATE TABLE IF NOT EXISTS device_platforms(device_id TEXT PRIMARY KEY REFERENCES devices(id),platform TEXT NOT NULL CHECK(platform IN ('linux','windows')));
