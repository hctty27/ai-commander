//! PostgreSQL equivalents for the small set of SQLite-specific statements in
//! Cloud's internal, static SQL. User-controlled values always remain bound
//! parameters, never SQL text.
use anyhow::{Result, ensure};

/// Translate numbered placeholders while respecting SQL string literals.
/// SQL used by the Cloud has no user-supplied identifiers or fragments.
fn bind_markers(sql: &str) -> Result<String> {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    let mut quote = None;
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            out.push(c);
            if c == q {
                if chars.peek() == Some(&q) {
                    out.push(chars.next().unwrap());
                } else {
                    quote = None;
                }
            }
        } else if matches!(c, '\'' | '"') {
            quote = Some(c);
            out.push(c);
        } else if c == '?' {
            ensure!(
                chars.peek().is_some_and(|x| x.is_ascii_digit()),
                "unnumbered SQL parameter"
            );
            out.push('$');
            while chars.peek().is_some_and(|x| x.is_ascii_digit()) {
                out.push(chars.next().unwrap());
            }
        } else {
            out.push(c);
        }
    }
    ensure!(quote.is_none(), "unterminated SQL literal");
    Ok(out)
}

/// Shared application statements. Schema DDL is deliberately maintained as
/// separate native PostgreSQL migrations (including tenant constraints).
pub(super) fn query(sql: &str) -> Result<String> {
    let sql = sql
        .replace("account_id IS ?4", "account_id IS NOT DISTINCT FROM ?4")
        .replace("runtime_contract IS ?8", "runtime_contract IS NOT DISTINCT FROM ?8")
        .replace("json_extract(record_json,'$.device')", "(record_json::jsonb ->> 'device')")
        .replace("FROM sqlite_master WHERE type='table' AND name=", "FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE' AND table_name=")
        .replace("FROM (SELECT token_hash FROM devices GROUP BY token_hash HAVING count(*)>1)", "FROM (SELECT token_hash FROM devices GROUP BY token_hash HAVING count(*)>1) AS duplicates")
        .replace("local_account_limits(bucket,subject,window,n,expires)", "local_account_limits(bucket,subject,\"window\",n,expires)")
        .replace("ON CONFLICT(bucket,subject,window) DO UPDATE SET n=n+1 WHERE n<", "ON CONFLICT(bucket,subject,\"window\") DO UPDATE SET n=local_account_limits.n+1 WHERE local_account_limits.n<");
    bind_markers(&sql)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numbered_binds_and_sql_literals() {
        assert_eq!(
            query("SELECT '?1', '?''3', ?1, ?10, ?1").unwrap(),
            "SELECT '?1', '?''3', $1, $10, $1"
        );
        assert!(query("SELECT ?").is_err());
        assert!(query("SELECT '").is_err());
    }
    #[test]
    fn null_safe_identity_and_metadata() {
        assert_eq!(
            query("SELECT account_id IS ?4, runtime_contract IS ?8").unwrap(),
            "SELECT account_id IS NOT DISTINCT FROM $4, runtime_contract IS NOT DISTINCT FROM $8"
        );
        assert!(
            query("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)")
                .unwrap()
                .contains("table_schema=current_schema()")
        );
    }
}
