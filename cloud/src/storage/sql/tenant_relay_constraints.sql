CREATE INDEX tenant_devices_owner ON devices(account_id);
      CREATE INDEX tenant_calls_owner_created ON remote_calls(account_id,created);
      CREATE INDEX tenant_audit_owner ON audit(account_id,id);
      CREATE INDEX tenant_support_owner ON support_cases(account_id);
      CREATE UNIQUE INDEX tenant_device_token_unique ON devices(token_hash);
CREATE FUNCTION enforce_relay_owner_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.account_id IS NULL OR NOT EXISTS(SELECT 1 FROM tenant_owners WHERE account_id=NEW.account_id)
 THEN RAISE EXCEPTION 'relay tenant required' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE FUNCTION enforce_relay_owner_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.account_id IS DISTINCT FROM OLD.account_id
 THEN RAISE EXCEPTION 'relay owner immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE FUNCTION enforce_call_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.account_id IS NULL OR NEW.device_id IS NULL OR (NEW.record_json::jsonb ->> 'device') IS DISTINCT FROM NEW.device_id
    OR NOT EXISTS(SELECT 1 FROM devices WHERE id=NEW.device_id AND account_id=NEW.account_id)
 THEN RAISE EXCEPTION 'call tenant required' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE FUNCTION enforce_call_owner_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.device_id IS DISTINCT FROM OLD.device_id
    OR (NEW.record_json::jsonb ->> 'device') IS DISTINCT FROM NEW.device_id
 THEN RAISE EXCEPTION 'call owner immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER tenant_device_insert BEFORE INSERT ON devices FOR EACH ROW EXECUTE FUNCTION enforce_relay_owner_insert();
CREATE TRIGGER tenant_device_owner_update BEFORE UPDATE OF account_id ON devices FOR EACH ROW EXECUTE FUNCTION enforce_relay_owner_update();
CREATE TRIGGER tenant_call_insert BEFORE INSERT ON remote_calls FOR EACH ROW EXECUTE FUNCTION enforce_call_insert();
CREATE TRIGGER tenant_call_owner_update BEFORE UPDATE OF account_id,device_id,record_json ON remote_calls FOR EACH ROW EXECUTE FUNCTION enforce_call_owner_update();
CREATE TRIGGER tenant_audit_insert BEFORE INSERT ON audit FOR EACH ROW EXECUTE FUNCTION enforce_relay_owner_insert();
CREATE TRIGGER tenant_audit_owner_update BEFORE UPDATE OF account_id ON audit FOR EACH ROW EXECUTE FUNCTION enforce_relay_owner_update();
CREATE TRIGGER tenant_support_insert BEFORE INSERT ON support_cases FOR EACH ROW EXECUTE FUNCTION enforce_relay_owner_insert();
CREATE TRIGGER tenant_support_owner_update BEFORE UPDATE OF account_id ON support_cases FOR EACH ROW EXECUTE FUNCTION enforce_relay_owner_update();
