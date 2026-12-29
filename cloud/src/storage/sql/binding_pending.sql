ALTER TABLE device_bindings ADD COLUMN wire_pending BIGINT NOT NULL DEFAULT 1 CHECK(wire_pending IN (0,1));
