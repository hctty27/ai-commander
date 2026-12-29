ALTER TABLE device_bindings ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'full_current_account_v1' CHECK(access_mode IN ('full_current_account_v1','full_linux_root_v1'));
