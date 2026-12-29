CREATE INDEX tenant_token_account_client ON auth_tokens(account_id,client_id);
      CREATE INDEX tenant_browser_account ON browser_sessions(account_id);
CREATE FUNCTION enforce_token_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.account_id IS NULL OR NEW.oauth_subject IS NULL OR NEW.client_id IS NULL OR NEW.redirect_uri IS NULL
    OR NOT EXISTS(SELECT 1 FROM tenant_oauth_subjects WHERE subject=NEW.oauth_subject AND account_id=NEW.account_id)
 THEN RAISE EXCEPTION 'token tenant required' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE FUNCTION enforce_token_owner_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.oauth_subject IS DISTINCT FROM OLD.oauth_subject
 THEN RAISE EXCEPTION 'token owner immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE FUNCTION enforce_session_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.account_id IS NULL OR NOT EXISTS(SELECT 1 FROM local_accounts WHERE id=NEW.account_id)
 THEN RAISE EXCEPTION 'session tenant required' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE FUNCTION enforce_session_owner_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.account_id IS DISTINCT FROM OLD.account_id
 THEN RAISE EXCEPTION 'session owner immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER tenant_token_insert BEFORE INSERT ON auth_tokens FOR EACH ROW EXECUTE FUNCTION enforce_token_insert();
CREATE TRIGGER tenant_token_owner_update BEFORE UPDATE OF account_id,oauth_subject ON auth_tokens FOR EACH ROW EXECUTE FUNCTION enforce_token_owner_update();
CREATE TRIGGER tenant_session_insert BEFORE INSERT ON browser_sessions FOR EACH ROW EXECUTE FUNCTION enforce_session_insert();
CREATE TRIGGER tenant_session_owner_update BEFORE UPDATE OF account_id ON browser_sessions FOR EACH ROW EXECUTE FUNCTION enforce_session_owner_update();
