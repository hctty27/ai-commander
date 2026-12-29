CREATE TABLE IF NOT EXISTS device_aliases(device_id TEXT PRIMARY KEY REFERENCES devices(id),alias TEXT);
