//! Dormant account credential and verification storage. No live router,
//! OAuth grant, existing owner migration or email delivery is activated here.
//! The named server must supply a private, already authorized SQLite
//! connection and enforce verified tenant ownership at every later boundary.
use anyhow::{Context, Result, ensure};
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

const VERIFY_SECONDS: i64 = 30 * 60;
const RESET_SECONDS: i64 = 15 * 60;
const SESSION_SECONDS: i64 = 7 * 24 * 60 * 60;
const PASSWORD_MEMORY_KIB: u32 = 64 * 1024;
const PASSWORD_ITERATIONS: u32 = 3;
const PASSWORD_LANES: u32 = 1;
const MAX_KDF_IN_FLIGHT: usize = 2;
const MAX_ACCOUNTS: i64 = 100_000;
const MAX_SESSIONS: i64 = 4096;
const MAX_ACCOUNT_SESSIONS: i64 = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(crate) struct AccountId(Uuid);
impl AccountId {
    pub(crate) fn new() -> Self {
        Self(Uuid::new_v4())
    }
    pub(crate) fn from_db(raw: &str) -> Result<Self> {
        let value = Uuid::parse_str(raw)?;
        ensure!(
            !value.is_nil() && raw == value.to_string(),
            "invalid account ID"
        );
        Ok(Self(value))
    }
    pub(crate) fn as_uuid(self) -> Uuid {
        self.0
    }
    pub(crate) fn db(self) -> String {
        self.0.to_string()
    }
}

// A deliberately documented ASCII email policy. Lowercase the exact mailbox
// before delivery and storage; never remove plus tags or dots, infer aliases,
// or equate an OIDC user's email with a verified local credential.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct EmailAddress(String);
impl EmailAddress {
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        ensure!(raw.is_ascii() && raw.len() <= 254, "invalid email");
        let (local, domain) = raw.split_once('@').context("invalid email")?;
        ensure!(
            !local.is_empty()
                && local.len() <= 64
                && !local.starts_with('.')
                && !local.ends_with('.')
                && !local.contains("..")
                && local
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&b)),
            "invalid email"
        );
        ensure!(
            domain.contains('.')
                && domain
                    .rsplit('.')
                    .next()
                    .is_some_and(|label| label.bytes().any(|b| b.is_ascii_alphabetic()))
                && domain.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }),
            "invalid email"
        );
        Ok(Self(raw.to_ascii_lowercase()))
    }
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Purpose {
    Signup,
    Reset,
}
impl Purpose {
    fn db(self) -> &'static str {
        match self {
            Self::Signup => "signup",
            Self::Reset => "reset",
        }
    }
    fn lifetime(self) -> i64 {
        match self {
            Self::Signup => VERIFY_SECONDS,
            Self::Reset => RESET_SECONDS,
        }
    }
}

fn new_secret() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *bytes);
    Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice()))
}
fn canonical_secret(raw: &str) -> bool {
    if raw.len() != 43 {
        return false;
    }
    URL_SAFE_NO_PAD
        .decode(raw)
        .is_ok_and(|value| value.len() == 32 && URL_SAFE_NO_PAD.encode(value) == raw)
}
fn digest(domain: &str, value: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ai-commander/account/v1\0");
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(value.as_bytes());
    hasher.finalize().into()
}
fn valid_time(now: i64) -> Result<()> {
    ensure!(
        now >= 0 && now <= i64::MAX - SESSION_SECONDS - 1,
        "invalid server clock"
    );
    Ok(())
}
pub(crate) fn valid_password(value: &str) -> bool {
    let chars = value.chars().count();
    (8..=256).contains(&chars) && value.len() <= 1024 && !value.contains('\0')
}

// No Debug implementation for any value containing a raw secret or PHC hash.
pub(crate) struct PasswordDigest(String);
fn engine() -> Argon2<'static> {
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(
            PASSWORD_MEMORY_KIB,
            PASSWORD_ITERATIONS,
            PASSWORD_LANES,
            Some(32),
        )
        .expect("fixed bounded Argon2 parameters"),
    )
}
fn hash_sync(value: &str) -> Result<PasswordDigest> {
    ensure!(
        valid_password(value),
        "password must contain 8–256 characters"
    );
    let mut salt_bytes = Zeroizing::new([0u8; 16]);
    OsRng.fill_bytes(&mut *salt_bytes);
    let salt = SaltString::encode_b64(salt_bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("password salt construction failed"))?;
    let phc = engine()
        .hash_password(value.as_bytes(), &salt)
        .map_err(|_| anyhow::anyhow!("password hashing failed"))?;
    Ok(PasswordDigest(phc.to_string()))
}
fn bounded_phc(value: &str) -> Option<PasswordHash<'_>> {
    if value.len() > 256 {
        return None;
    }
    let parsed = PasswordHash::new(value).ok()?;
    let mut salt = [0u8; 64];
    if parsed.algorithm.as_str() != "argon2id"
        || parsed.version != Some(19)
        || parsed.params.iter().count() != 3
        || parsed.params.get_decimal("m") != Some(PASSWORD_MEMORY_KIB)
        || parsed.params.get_decimal("t") != Some(PASSWORD_ITERATIONS)
        || parsed.params.get_decimal("p") != Some(PASSWORD_LANES)
        || parsed.hash.as_ref()?.len() != 32
        || parsed.salt?.decode_b64(&mut salt).ok()?.len() != 16
    {
        return None;
    }
    Some(parsed)
}
#[derive(Clone)]
pub(crate) struct PasswordEngine {
    permits: Arc<Semaphore>,
    dummy: Arc<String>,
}
impl PasswordEngine {
    // Construct once at service startup, never per request. The caller must
    // perform its durable pre-KDF rate limit and release DB locks first.
    pub(crate) fn new() -> Result<Self> {
        let dummy = new_secret();
        Ok(Self {
            permits: Arc::new(Semaphore::new(MAX_KDF_IN_FLIGHT)),
            dummy: Arc::new(hash_sync(dummy.as_str())?.0),
        })
    }
    pub(crate) async fn hash_new(&self, password: String) -> Result<PasswordDigest> {
        let password = Zeroizing::new(password);
        ensure!(
            valid_password(password.as_str()),
            "password must contain 8–256 characters"
        );
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .context("authentication temporarily busy")?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hash_sync(password.as_str())
        })
        .await?
    }
    pub(crate) async fn authenticate(
        &self,
        attempt: LoginAttempt,
        password: String,
    ) -> Result<Option<LoginProof>> {
        let password = Zeroizing::new(password);
        // Refuse oversized inputs before allocating expensive work. Unknown
        // account and incorrect well-bounded password still use one same-cost KDF.
        if password.len() > 1024 {
            return Ok(None);
        }
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .context("authentication temporarily busy")?;
        let dummy = self.dummy.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let known = attempt
                .credential
                .as_ref()
                .and_then(|c| bounded_phc(&c.phc));
            // Keep parsed dummy owned in this local stack frame.
            let dummy_parsed =
                bounded_phc(&dummy).context("internal password verifier unavailable")?;
            let valid = engine()
                .verify_password(password.as_bytes(), known.as_ref().unwrap_or(&dummy_parsed))
                .is_ok();
            if known.is_some() && valid && valid_password(password.as_str()) {
                let c = attempt.credential.expect("known credential");
                Ok(Some(LoginProof {
                    account: c.account,
                    version: c.version,
                }))
            } else {
                Ok(None)
            }
        })
        .await?
    }
}

struct Credential {
    account: AccountId,
    version: i64,
    phc: String,
}
pub(crate) struct LoginAttempt {
    credential: Option<Credential>,
}
pub(crate) struct LoginProof {
    account: AccountId,
    version: i64,
}
impl LoginProof {
    pub(crate) fn account(&self) -> AccountId {
        self.account
    }
}
pub(crate) struct PendingMail {
    id: Uuid,
    purpose: Purpose,
    email: EmailAddress,
    token: Zeroizing<String>,
    expires: i64,
}
impl PendingMail {
    pub(crate) fn id(&self) -> Uuid {
        self.id
    }
    pub(crate) fn purpose(&self) -> Purpose {
        self.purpose
    }
    pub(crate) fn email(&self) -> &EmailAddress {
        &self.email
    }
    pub(crate) fn token(&self) -> &str {
        self.token.as_str()
    }
    pub(crate) fn expires(&self) -> i64 {
        self.expires
    }
}
pub(crate) struct ChallengeProof {
    hash: [u8; 32],
    purpose: Purpose,
    email: EmailAddress,
    account: Option<AccountId>,
    version: i64,
    expires: i64,
}
pub(crate) struct NewSession {
    token: Zeroizing<String>,
    csrf: Zeroizing<String>,
    account: AccountId,
    expires: i64,
}
impl NewSession {
    pub(crate) fn token(&self) -> &str {
        self.token.as_str()
    }
    pub(crate) fn csrf(&self) -> &str {
        self.csrf.as_str()
    }
    pub(crate) fn account(&self) -> AccountId {
        self.account
    }
    pub(crate) fn expires(&self) -> i64 {
        self.expires
    }
}
pub(crate) struct AccountSession {
    account: AccountId,
    version: i64,
    csrf: String,
    expires: i64,
}
impl AccountSession {
    pub(crate) fn account(&self) -> AccountId {
        self.account
    }
    pub(crate) fn expires(&self) -> i64 {
        self.expires
    }
    pub(crate) fn csrf(&self) -> &str {
        &self.csrf
    }
    pub(crate) fn valid_csrf(&self, value: &str) -> bool {
        canonical_secret(value)
            && bool::from(digest("csrf", &self.csrf).ct_eq(&digest("csrf", value)))
    }
}

// No operation accepts a request-supplied account ID. The real application
// will integrate this store only after the existing owner migration and
// typed tenant authorization gates have been verified.
pub(crate) struct AccountStore<'a> {
    conn: &'a mut Connection,
}
impl<'a> AccountStore<'a> {
    pub(crate) fn open(conn: &'a mut Connection) -> Result<Self> {
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        ensure!(
            conn.query_row("PRAGMA foreign_keys", [], |r| r.get::<_, i64>(0))? == 1,
            "foreign keys required"
        );
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("
            CREATE TABLE IF NOT EXISTS account_credential_schema(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL);
            INSERT OR IGNORE INTO account_credential_schema(id,version) VALUES(1,1);
            CREATE TABLE IF NOT EXISTS local_accounts(id TEXT PRIMARY KEY,created INTEGER NOT NULL,auth_version INTEGER NOT NULL CHECK(auth_version>0));
            CREATE TABLE IF NOT EXISTS local_account_mail(email TEXT PRIMARY KEY,account_id TEXT NOT NULL UNIQUE REFERENCES local_accounts(id),verified INTEGER NOT NULL,password_phc TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS local_account_challenges(
                id TEXT NOT NULL UNIQUE, token_hash BLOB PRIMARY KEY CHECK(length(token_hash)=32),
                purpose TEXT NOT NULL CHECK(purpose IN ('signup','reset')),
                email TEXT NOT NULL,account_id TEXT REFERENCES local_accounts(id),auth_version INTEGER NOT NULL,
                created INTEGER NOT NULL,expires INTEGER NOT NULL CHECK(expires>created),
                CHECK((purpose='signup' AND account_id IS NULL AND auth_version=0)
                    OR (purpose='reset' AND account_id IS NOT NULL AND auth_version>0)));
            CREATE INDEX IF NOT EXISTS local_challenge_mail ON local_account_challenges(email,purpose,created);
            CREATE TABLE IF NOT EXISTS local_account_sessions(
                token_hash BLOB PRIMARY KEY CHECK(length(token_hash)=32),
                account_id TEXT NOT NULL REFERENCES local_accounts(id),auth_version INTEGER NOT NULL CHECK(auth_version>0),
                csrf TEXT NOT NULL CHECK(length(csrf)=43),created INTEGER NOT NULL,expires INTEGER NOT NULL CHECK(expires>created));
            CREATE INDEX IF NOT EXISTS local_session_account ON local_account_sessions(account_id);
            CREATE TABLE IF NOT EXISTS local_account_limits(
                bucket TEXT NOT NULL, subject BLOB NOT NULL CHECK(length(subject)=32), window INTEGER NOT NULL,
                n INTEGER NOT NULL CHECK(n>0),expires INTEGER NOT NULL, PRIMARY KEY(bucket,subject,window));
        ")?;
        ensure!(
            tx.query_row(
                "SELECT version FROM account_credential_schema WHERE id=1",
                [],
                |r| r.get::<_, i64>(0)
            )? == 1,
            "unsupported account credential schema"
        );
        tx.commit()?;
        Ok(Self { conn })
    }
    fn tx(&mut self) -> Result<Transaction<'_>> {
        Ok(self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }
    // Fixed bounded durable windows. A later HTTP layer must also apply a
    // trusted ingress/peer limit and a bounded email queue. No forwarded
    // header is taken as authority here.
    fn take_limit(
        tx: &Transaction<'_>,
        bucket: &str,
        subject: &[u8; 32],
        now: i64,
        window: i64,
        cap: i64,
    ) -> Result<bool> {
        tx.execute("DELETE FROM local_account_limits WHERE expires<=?1", [now])?;
        let slot = now / window;
        let count = tx.execute(
            "
            INSERT INTO local_account_limits(bucket,subject,window,n,expires) VALUES(?1,?2,?3,1,?4)
            ON CONFLICT(bucket,subject,window) DO UPDATE SET n=n+1 WHERE n<?5",
            params![bucket, subject.as_slice(), slot, (slot + 1) * window, cap],
        )?;
        Ok(count == 1)
    }
    pub(crate) fn begin_mail(
        &mut self,
        email: &EmailAddress,
        purpose: Purpose,
        now: i64,
    ) -> Result<Option<PendingMail>> {
        valid_time(now)?;
        let tx = self.tx()?;
        let global = digest("rate", "mail-global");
        let mailbox = digest("mail-rate", email.as_str());
        // Consume the global bucket first to bound total new mailbox rows.
        if !Self::take_limit(&tx, "mail-global", &global, now, 3600, 120)?
            || !Self::take_limit(&tx, "mailbox", &mailbox, now, 3600, 3)?
        {
            tx.commit()?;
            return Ok(None);
        }
        tx.execute(
            "DELETE FROM local_account_challenges WHERE expires<=?1",
            [now],
        )?;
        let latest: Option<i64> = tx.query_row(
            "SELECT max(created) FROM local_account_challenges WHERE email=?1 AND purpose=?2",
            params![email.as_str(), purpose.db()],
            |r| r.get(0),
        )?;
        if latest.is_some_and(|last| now < last + 60) {
            tx.commit()?;
            return Ok(None);
        }
        let existing: Option<(String,i64)> = tx.query_row(
            "SELECT m.account_id,a.auth_version FROM local_account_mail m JOIN local_accounts a ON a.id=m.account_id WHERE m.email=?1",
            [email.as_str()], |r| Ok((r.get(0)?,r.get(1)?))).optional()?;
        let (account, version) = match (purpose, existing) {
            (Purpose::Signup, None) => (None, 0),
            (Purpose::Reset, Some((id, version))) => (Some(AccountId::from_db(&id)?), version),
            _ => {
                tx.commit()?;
                return Ok(None);
            }
        };
        if purpose == Purpose::Signup
            && tx.query_row("SELECT count(*) FROM local_accounts", [], |r| {
                r.get::<_, i64>(0)
            })? >= MAX_ACCOUNTS
        {
            tx.commit()?;
            return Ok(None);
        }
        let id = Uuid::new_v4();
        let token = new_secret();
        let hash = digest(purpose.db(), token.as_str());
        let expires = now + purpose.lifetime();
        tx.execute("INSERT INTO local_account_challenges(id,token_hash,purpose,email,account_id,auth_version,created,expires) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![id.to_string(),hash.as_slice(),purpose.db(),email.as_str(),account.map(AccountId::db),version,now,expires])?;
        tx.commit()?;
        Ok(Some(PendingMail {
            id,
            purpose,
            email: email.clone(),
            token,
            expires,
        }))
    }
    // Verify only reads challenge metadata. GET or mail scanners cannot
    // consume it. A later explicit POST must commit the chosen password.
    pub(crate) fn challenge(
        &self,
        purpose: Purpose,
        raw: &str,
        now: i64,
    ) -> Result<Option<ChallengeProof>> {
        valid_time(now)?;
        if !canonical_secret(raw) {
            return Ok(None);
        }
        let hash = digest(purpose.db(), raw);
        let row: Option<(String,Option<String>,i64,i64)> = self.conn.query_row(
            "SELECT email,account_id,auth_version,expires FROM local_account_challenges WHERE token_hash=?1 AND purpose=?2 AND created<=?3 AND expires>?3",
            params![hash.as_slice(),purpose.db(),now], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        row.map(|(email, account, version, expires)| -> Result<_> {
            let parsed = EmailAddress::parse(&email)?;
            ensure!(parsed.as_str() == email, "invalid stored email");
            Ok(ChallengeProof {
                hash,
                purpose,
                email: parsed,
                account: account.as_deref().map(AccountId::from_db).transpose()?,
                version,
                expires,
            })
        })
        .transpose()
    }
    fn consume(tx: &Transaction<'_>, proof: &ChallengeProof, now: i64) -> Result<bool> {
        if now >= proof.expires {
            return Ok(false);
        }
        Ok(tx.execute("DELETE FROM local_account_challenges WHERE token_hash=?1 AND purpose=?2 AND email=?3 AND account_id IS ?4 AND auth_version=?5 AND expires=?6 AND created<=?7 AND expires>?7",
            params![proof.hash.as_slice(),proof.purpose.db(),proof.email.as_str(),proof.account.map(AccountId::db),proof.version,proof.expires,now])? == 1)
    }
    pub(crate) fn finish_signup(
        &mut self,
        proof: ChallengeProof,
        password: PasswordDigest,
        now: i64,
    ) -> Result<Option<AccountId>> {
        valid_time(now)?;
        ensure!(
            proof.purpose == Purpose::Signup && proof.account.is_none() && proof.version == 0,
            "wrong signup proof"
        );
        ensure!(
            bounded_phc(&password.0).is_some(),
            "invalid password digest"
        );
        let tx = self.tx()?;
        if !Self::consume(&tx, &proof, now)? {
            return Ok(None);
        }
        let exists = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_account_mail WHERE email=?1)",
            [proof.email.as_str()],
            |r| r.get::<_, bool>(0),
        )?;
        if exists
            || tx.query_row("SELECT count(*) FROM local_accounts", [], |r| {
                r.get::<_, i64>(0)
            })? >= MAX_ACCOUNTS
        {
            tx.commit()?;
            return Ok(None);
        }
        let id = AccountId::new();
        tx.execute(
            "INSERT INTO local_accounts(id,created,auth_version) VALUES(?1,?2,1)",
            params![id.db(), now],
        )?;
        tx.execute("INSERT INTO local_account_mail(email,account_id,verified,password_phc) VALUES(?1,?2,?3,?4)",params![proof.email.as_str(),id.db(),now,password.0])?;
        tx.execute(
            "DELETE FROM local_account_challenges WHERE email=?1",
            [proof.email.as_str()],
        )?;
        tx.commit()?;
        Ok(Some(id))
    }
    pub(crate) fn finish_reset(
        &mut self,
        proof: ChallengeProof,
        password: PasswordDigest,
        now: i64,
    ) -> Result<bool> {
        Ok(self
            .finish_reset_inner(proof, password, now, false)?
            .is_some())
    }
    pub(crate) fn finish_reset_tenant(
        &mut self,
        proof: ChallengeProof,
        password: PasswordDigest,
        now: i64,
    ) -> Result<Option<AccountId>> {
        self.finish_reset_inner(proof, password, now, true)
    }
    pub(crate) fn verify_login_proof(&self, proof: &LoginProof) -> Result<bool> {
        Ok(self.conn.query_row("SELECT EXISTS(SELECT 1 FROM local_accounts a JOIN local_account_mail m ON m.account_id=a.id WHERE a.id=?1 AND a.auth_version=?2)",params![proof.account.db(),proof.version],|r|r.get(0))?)
    }
    fn finish_reset_inner(
        &mut self,
        proof: ChallengeProof,
        password: PasswordDigest,
        now: i64,
        tenant: bool,
    ) -> Result<Option<AccountId>> {
        valid_time(now)?;
        ensure!(proof.purpose == Purpose::Reset, "wrong reset proof");
        ensure!(
            bounded_phc(&password.0).is_some(),
            "invalid password digest"
        );
        let account = proof.account.context("missing reset account")?;
        let tx = self.tx()?;
        let migrated: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='tenant_auth_migration')", [], |r|r.get(0))?;
        ensure!(migrated == tenant, "reset requires exact tenant authority");
        if !Self::consume(&tx, &proof, now)? {
            return Ok(None);
        }
        let updated=tx.execute("UPDATE local_accounts SET auth_version=auth_version+1 WHERE id=?1 AND auth_version=?2 AND auth_version<9223372036854775807 AND EXISTS(SELECT 1 FROM local_account_mail WHERE account_id=?1 AND email=?3)",
            params![account.db(),proof.version,proof.email.as_str()])?;
        if updated != 1 {
            tx.commit()?;
            return Ok(None);
        }
        ensure!(
            tx.execute(
                "UPDATE local_account_mail SET password_phc=?1 WHERE account_id=?2 AND email=?3",
                params![password.0, account.db(), proof.email.as_str()]
            )? == 1,
            "missing reset credential"
        );
        tx.execute(
            "DELETE FROM local_account_sessions WHERE account_id=?1",
            [account.db()],
        )?;
        tx.execute(
            "DELETE FROM local_account_challenges WHERE account_id=?1 OR email=?2",
            params![account.db(), proof.email.as_str()],
        )?;
        if tenant {
            tx.execute(
                "DELETE FROM browser_sessions WHERE account_id=?1",
                [account.db()],
            )?;
            tx.execute(
                "DELETE FROM auth_tokens WHERE account_id=?1",
                [account.db()],
            )?;
        }
        tx.commit()?;
        Ok(Some(account))
    }
    pub(crate) fn login_attempt(
        &mut self,
        email: &EmailAddress,
        now: i64,
    ) -> Result<Option<LoginAttempt>> {
        valid_time(now)?;
        let tx = self.tx()?;
        if !Self::take_limit(
            &tx,
            "login-global",
            &digest("rate", "login-global"),
            now,
            900,
            120,
        )? || !Self::take_limit(
            &tx,
            "login-mailbox",
            &digest("login-rate", email.as_str()),
            now,
            900,
            10,
        )? {
            tx.commit()?;
            return Ok(None);
        }
        let row:Option<(String,i64,String)>=tx.query_row("SELECT m.account_id,a.auth_version,m.password_phc FROM local_account_mail m JOIN local_accounts a ON a.id=m.account_id WHERE m.email=?1",[email.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        tx.commit()?;
        let credential = row
            .map(|(id, version, phc)| -> Result<_> {
                Ok(Credential {
                    account: AccountId::from_db(&id)?,
                    version,
                    phc,
                })
            })
            .transpose()?;
        Ok(Some(LoginAttempt { credential }))
    }
    pub(crate) fn create_session(
        &mut self,
        proof: LoginProof,
        old_token: Option<&str>,
        now: i64,
    ) -> Result<Option<NewSession>> {
        valid_time(now)?;
        let tx = self.tx()?;
        let valid = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_accounts WHERE id=?1 AND auth_version=?2)",
            params![proof.account.db(), proof.version],
            |r| r.get::<_, bool>(0),
        )?;
        if !valid {
            return Ok(None);
        }
        tx.execute(
            "DELETE FROM local_account_sessions WHERE expires<=?1",
            [now],
        )?;
        if let Some(old) = old_token.filter(|v| canonical_secret(v)) {
            tx.execute(
                "DELETE FROM local_account_sessions WHERE token_hash=?1 AND account_id=?2",
                params![digest("session", old).as_slice(), proof.account.db()],
            )?;
        }
        if tx.query_row("SELECT count(*) FROM local_account_sessions", [], |r| {
            r.get::<_, i64>(0)
        })? >= MAX_SESSIONS
            || tx.query_row(
                "SELECT count(*) FROM local_account_sessions WHERE account_id=?1",
                [proof.account.db()],
                |r| r.get::<_, i64>(0),
            )? >= MAX_ACCOUNT_SESSIONS
        {
            return Ok(None);
        }
        let token = new_secret();
        let csrf = new_secret();
        let expires = now + SESSION_SECONDS;
        tx.execute("INSERT INTO local_account_sessions(token_hash,account_id,auth_version,csrf,created,expires) VALUES(?1,?2,?3,?4,?5,?6)",params![digest("session",token.as_str()).as_slice(),proof.account.db(),proof.version,csrf.as_str(),now,expires])?;
        tx.commit()?;
        Ok(Some(NewSession {
            token,
            csrf,
            account: proof.account,
            expires,
        }))
    }
    pub(crate) fn session(&self, raw: &str, now: i64) -> Result<Option<AccountSession>> {
        valid_time(now)?;
        if !canonical_secret(raw) {
            return Ok(None);
        }
        let row:Option<(String,i64,String,i64)>=self.conn.query_row("SELECT s.account_id,s.auth_version,s.csrf,s.expires FROM local_account_sessions s JOIN local_accounts a ON a.id=s.account_id AND a.auth_version=s.auth_version WHERE s.token_hash=?1 AND s.created<=?2 AND s.expires>?2",
            params![digest("session",raw).as_slice(),now],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        row.map(|(id, version, csrf, expires)| -> Result<_> {
            ensure!(canonical_secret(&csrf), "invalid stored CSRF");
            Ok(AccountSession {
                account: AccountId::from_db(&id)?,
                version,
                csrf,
                expires,
            })
        })
        .transpose()
    }
    pub(crate) fn logout(&mut self, raw: &str, csrf: &str, now: i64) -> Result<bool> {
        let Some(session) = self.session(raw, now)? else {
            return Ok(false);
        };
        if !session.valid_csrf(csrf) {
            return Ok(false);
        }
        Ok(self.conn.execute("DELETE FROM local_account_sessions WHERE token_hash=?1 AND account_id=?2 AND auth_version=?3 AND expires>?4",params![digest("session",raw).as_slice(),session.account.db(),session.version,now])?==1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf, time::Instant};

    const NOW: i64 = 2_000_000_000;
    const A_PASS: &str = "abcdefgh";
    const B_PASS: &str = "正确的长密码还有更多字符以测试安全性";
    const RESET_PASS: &str = "another exact password after reset";

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("aic-account-fixture-{}", Uuid::new_v4()));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    async fn correct_login(
        store: &mut AccountStore<'_>,
        kdf: &PasswordEngine,
        email: &EmailAddress,
        password: &str,
        now: i64,
    ) -> LoginProof {
        let attempt = store.login_attempt(email, now).unwrap().unwrap();
        kdf.authenticate(attempt, password.into())
            .await
            .unwrap()
            .unwrap()
    }
    #[test]
    fn normalized_mail_and_canonical_tokens() {
        assert_eq!(
            EmailAddress::parse(" A+Tag.Test@EXAMPLE.TEST ")
                .unwrap()
                .as_str(),
            "a+tag.test@example.test"
        );
        for value in [
            "a..b@example.test",
            ".a@example.test",
            "a.@example.test",
            "a@example",
            "a@-example.test",
            "a@example..test",
            "a@example.test\nBcc:x@y.z",
            "a@@example.test",
            "a@127.0.0.1",
            "邮箱@example.test",
        ] {
            assert!(EmailAddress::parse(value).is_err(), "{value}");
        }
        let token = new_secret();
        assert!(canonical_secret(&token));
        assert!(!canonical_secret(&(token.to_string() + "=")));
        assert!(!canonical_secret("not-a-token"));
        assert_ne!(digest("signup", &token), digest("reset", &token));
        assert!(!valid_password("1234567"));
        assert!(valid_password("abcdefgh"));
        assert!(valid_password("一二三四五六七八"));
        assert!(!valid_password("一二三四五六七"));
        assert!(!valid_password("abcdefg\0"));
        assert!(!valid_password(&"a".repeat(257)));
        assert!(valid_password(B_PASS));
    }
    #[tokio::test]
    async fn actual_persistent_signup_login_reset_and_two_accounts() {
        let fixture = Temp::new();
        let path = fixture.0.join("account.db");
        let mut conn = Connection::open(&path).unwrap();
        let kdf_start = Instant::now();
        let kdf = PasswordEngine::new().unwrap();
        let initial_kdf_ms = kdf_start.elapsed().as_millis();
        let mut store = AccountStore::open(&mut conn).unwrap();
        let a = EmailAddress::parse("A@example.test").unwrap();
        let b = EmailAddress::parse("b@example.test").unwrap();
        let unknown = EmailAddress::parse("unknown@example.test").unwrap();
        let a_mail = store.begin_mail(&a, Purpose::Signup, NOW).unwrap().unwrap();
        let b_mail = store.begin_mail(&b, Purpose::Signup, NOW).unwrap().unwrap();
        assert!(
            store
                .begin_mail(&a, Purpose::Signup, NOW + 1)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .begin_mail(&unknown, Purpose::Reset, NOW)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .challenge(Purpose::Reset, a_mail.token(), NOW + 1)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .challenge(Purpose::Signup, a_mail.token(), a_mail.expires())
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .challenge(Purpose::Signup, "not-a-token", NOW)
                .unwrap()
                .is_none()
        );
        let proof_a = store
            .challenge(Purpose::Signup, a_mail.token(), NOW + 1)
            .unwrap()
            .unwrap();
        let duplicate_proof = store
            .challenge(Purpose::Signup, a_mail.token(), NOW + 1)
            .unwrap()
            .unwrap();
        let proof_b = store
            .challenge(Purpose::Signup, b_mail.token(), NOW + 1)
            .unwrap()
            .unwrap();
        assert!(
            store
                .login_attempt(&a, NOW + 1)
                .unwrap()
                .unwrap()
                .credential
                .is_none()
        );
        // The database contains only hashed challenge tokens, even before consume.
        assert!(
            !fs::read(&path)
                .unwrap()
                .windows(a_mail.token().len())
                .any(|v| v == a_mail.token().as_bytes())
        );
        let start = Instant::now();
        let pass_a = kdf.hash_new(A_PASS.into()).await.unwrap();
        let pass_b = kdf.hash_new(B_PASS.into()).await.unwrap();
        let duplicate = kdf.hash_new(A_PASS.into()).await.unwrap();
        assert_ne!(pass_a.0, duplicate.0, "independent random salts");
        assert!(bounded_phc(&pass_a.0).is_some());
        assert!(bounded_phc(&pass_a.0.replace("m=65536", "m=4294967295")).is_none());
        let hash_three_ms = start.elapsed().as_millis();
        let a_id = store
            .finish_signup(proof_a, pass_a, NOW + 2)
            .unwrap()
            .unwrap();
        assert_ne!(a_id.as_uuid(), Uuid::nil());
        assert!(
            store
                .finish_signup(duplicate_proof, duplicate, NOW + 2)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .challenge(Purpose::Signup, a_mail.token(), NOW + 2)
                .unwrap()
                .is_none()
        );
        let b_id = store
            .finish_signup(proof_b, pass_b, NOW + 2)
            .unwrap()
            .unwrap();
        assert_ne!(a_id, b_id);
        assert!(
            store
                .begin_mail(&a, Purpose::Signup, NOW + 61)
                .unwrap()
                .is_none()
        );
        let no = store.login_attempt(&unknown, NOW + 3).unwrap().unwrap();
        assert!(kdf.authenticate(no, A_PASS.into()).await.unwrap().is_none());
        let wrong = store.login_attempt(&a, NOW + 3).unwrap().unwrap();
        assert!(
            kdf.authenticate(wrong, B_PASS.into())
                .await
                .unwrap()
                .is_none()
        );
        let a_login = correct_login(&mut store, &kdf, &a, A_PASS, NOW + 4).await;
        let b_login = correct_login(&mut store, &kdf, &b, B_PASS, NOW + 4).await;
        let a_session = store
            .create_session(a_login, None, NOW + 4)
            .unwrap()
            .unwrap();
        let b_session = store
            .create_session(b_login, None, NOW + 4)
            .unwrap()
            .unwrap();
        assert_eq!(a_session.account(), a_id);
        assert_eq!(b_session.account(), b_id);
        let current = store.session(a_session.token(), NOW + 5).unwrap().unwrap();
        assert_eq!(current.account(), a_id);
        assert_eq!(current.expires(), NOW + 4 + SESSION_SECONDS);
        assert_eq!(current.csrf(), a_session.csrf());
        assert!(!current.valid_csrf(b_session.csrf()));
        assert!(current.valid_csrf(a_session.csrf()));
        assert!(
            !store
                .logout(a_session.token(), b_session.csrf(), NOW + 5)
                .unwrap()
        );
        let rotate = correct_login(&mut store, &kdf, &a, A_PASS, NOW + 5).await;
        let new_a = store
            .create_session(rotate, Some(a_session.token()), NOW + 5)
            .unwrap()
            .unwrap();
        assert!(store.session(a_session.token(), NOW + 6).unwrap().is_none());
        assert_eq!(
            store
                .session(new_a.token(), NOW + 6)
                .unwrap()
                .unwrap()
                .account(),
            a_id
        );
        // Capture an old successful password proof before reset. Version CAS
        // must prevent an in-flight stale login from minting a new session.
        let stale_login = correct_login(&mut store, &kdf, &a, A_PASS, NOW + 6).await;
        // The signup attempts shared the durable mail throttle. Use a later
        // window for password reset and keep the 7-day browser sessions alive.
        let later = NOW + 3601;
        let reset = store
            .begin_mail(&a, Purpose::Reset, later)
            .unwrap()
            .unwrap();
        assert!(
            store
                .challenge(Purpose::Signup, reset.token(), later)
                .unwrap()
                .is_none()
        );
        let reset_proof = store
            .challenge(Purpose::Reset, reset.token(), later + 1)
            .unwrap()
            .unwrap();
        let stale_reset = store
            .challenge(Purpose::Reset, reset.token(), later + 1)
            .unwrap()
            .unwrap();
        let replacement = kdf.hash_new(RESET_PASS.into()).await.unwrap();
        let duplicate = kdf.hash_new(RESET_PASS.into()).await.unwrap();
        assert!(
            store
                .finish_reset(reset_proof, replacement, later + 2)
                .unwrap()
        );
        assert!(
            !store
                .finish_reset(stale_reset, duplicate, later + 2)
                .unwrap()
        );
        assert!(
            store
                .create_session(stale_login, None, later + 2)
                .unwrap()
                .is_none()
        );
        assert!(store.session(new_a.token(), later + 2).unwrap().is_none());
        assert_eq!(
            store
                .session(b_session.token(), later + 2)
                .unwrap()
                .unwrap()
                .account(),
            b_id
        );
        let old = store.login_attempt(&a, later + 2).unwrap().unwrap();
        assert!(
            kdf.authenticate(old, A_PASS.into())
                .await
                .unwrap()
                .is_none()
        );
        let new = correct_login(&mut store, &kdf, &a, RESET_PASS, later + 3).await;
        let final_a = store.create_session(new, None, later + 3).unwrap().unwrap();
        drop(store);
        drop(conn);
        let bytes = fs::read(&path).unwrap();
        for raw in [
            A_PASS,
            B_PASS,
            RESET_PASS,
            a_mail.token(),
            b_mail.token(),
            reset.token(),
            final_a.token(),
            b_session.token(),
        ] {
            assert!(
                !bytes.windows(raw.len()).any(|v| v == raw.as_bytes()),
                "raw secret persisted"
            );
        }
        let mut conn = Connection::open(&path).unwrap();
        let mut store = AccountStore::open(&mut conn).unwrap();
        assert_eq!(
            store
                .session(final_a.token(), later + 4)
                .unwrap()
                .unwrap()
                .account(),
            a_id
        );
        assert!(
            store
                .session(final_a.token(), final_a.expires())
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .logout(final_a.token(), final_a.csrf(), later + 4)
                .unwrap()
        );
        assert!(store.session(final_a.token(), later + 4).unwrap().is_none());
        assert!(
            store
                .session(b_session.token(), later + 4)
                .unwrap()
                .is_some()
        );
        println!(
            "ACCOUNT_ACTUAL argon2id_m_kib={PASSWORD_MEMORY_KIB} t={PASSWORD_ITERATIONS} p={PASSWORD_LANES} initial_dummy_ms={initial_kdf_ms} three_hash_ms={hash_three_ms} two_accounts=distinct signup_replay=refused reset_revokes_own_only=true persistent_session=true"
        );
    }
    #[test]
    fn durable_limits_survive_reopen_and_unknown_mailboxes_are_bounded() {
        let fixture = Temp::new();
        let path = fixture.0.join("account.db");
        let email = EmailAddress::parse("rate@example.test").unwrap();
        let mut conn = Connection::open(&path).unwrap();
        let mut store = AccountStore::open(&mut conn).unwrap();
        assert!(
            store
                .begin_mail(&email, Purpose::Signup, NOW)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .begin_mail(&email, Purpose::Signup, NOW + 1)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .begin_mail(&email, Purpose::Signup, NOW + 61)
                .unwrap()
                .is_some()
        );
        drop(store);
        drop(conn);
        let mut conn = Connection::open(&path).unwrap();
        let mut store = AccountStore::open(&mut conn).unwrap();
        assert!(
            store
                .begin_mail(&email, Purpose::Signup, NOW + 122)
                .unwrap()
                .is_none()
        );
        for _ in 0..10 {
            assert!(store.login_attempt(&email, NOW).unwrap().is_some());
        }
        assert!(store.login_attempt(&email, NOW).unwrap().is_none());
        println!("ACCOUNT_ACTUAL persisted mailbox limits, cooldown, bounded unknown login");
    }
}
