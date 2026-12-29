# Cloud database configuration

AI Commander Cloud supports two alternative storage backends. They are not
replicas: a running Cloud instance uses exactly one backend. Agent clients and
the MCP protocol are unchanged.

## SQLite (default)

Existing installations need no configuration change. Continue using the relay
database path argument and `AIC_AUTH_DB` for the OAuth database, in a private
directory controlled by the Cloud service account.

```dotenv
AIC_DATABASE_BACKEND=sqlite
AIC_AUTH_DB=/data/oauth.sqlite
```

## PostgreSQL

Use a dedicated database and a dedicated non-superuser role with permission to
create and manage schemas in that database. Do not reuse an existing application's
database or role. The Cloud uses two schemas, `aic_relay` and `aic_auth`, in the
selected database. Both are protected by session advisory locks; only one Cloud
instance may use them at once. PostgreSQL by itself is **not** a multi-node
relay deployment.

```dotenv
AIC_DATABASE_BACKEND=postgres
AIC_TENANT_MODE=1
AIC_POSTGRES_URL=postgresql://aic:<percent-encoded-password>@postgres:5432/ai_commander
AIC_POSTGRES_TLS=require
```

Keep connection credentials in the local private container environment or secret
configuration, never in source control. TLS is required and verified by default;
the optional `AIC_POSTGRES_CA_FILE` extends the trusted root certificates for an
operator-controlled private CA. Only on a trusted private local database network
may the operator explicitly use `AIC_POSTGRES_TLS=disable`. Do not expose this
database connection publicly. SQLite files are not opened or written in the
PostgreSQL backend. The existing named-server command can retain its positional
relay path for compatibility.

## Offline SQLite to PostgreSQL migration

1. Provision a **new, empty dedicated PostgreSQL database and role**. Keep the
   existing deploy configuration and SQLite files. Have a verified restore
   procedure before cutover. No source credentials need to be exported.
2. Stop the Cloud service. Both existing SQLite database locks must be available.
   Run the migration as the same Cloud service account, with the source files
   mounted at their original private absolute paths and the target connection
   configuration set.
3. Run the new server binary's offline migration command:

   ```sh
   server migrate-sqlite-to-postgres /data/relay.sqlite /data/oauth.sqlite
   ```

   This accepts a fully prepared v2 multi-account SQLite source, verifies database
   integrity and ownership, and refuses any existing target schemas. It imports
   both schemas in one PostgreSQL transaction. Every table's exact typed row
   contents are verified before commit, including binary hashes, IDs, aliases,
   timestamps, auth/session state and audit sequence high-water marks. It does
   not modify or delete the source SQLite records and does not print record values.
4. Set the PostgreSQL backend and start Cloud with the same issuer, OIDC,
   tenant and origin configuration. Verify current user sessions, authorized
   clients, device IDs/aliases, reconnects, and a real MCP action before allowing
   normal traffic.
5. Before any new writes in the target, rollback consists of selecting SQLite and
   starting with the unchanged source configuration/files. **After PostgreSQL
   accepts new writes, the old SQLite databases no longer contain those changes**;
   do not automatically switch back and lose data. Stop and reconcile/restore
   target changes first.

The migration command intentionally refuses to overwrite or merge an existing
PostgreSQL schema. Test it with disposable copies before a production cutover.
