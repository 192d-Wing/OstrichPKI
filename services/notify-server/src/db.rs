//! notify-service database access (its own Postgres).

use anyhow::Result;
use ostrich_common::time::{TimeOfDay, UtcDateTime};
use sqlx::Row;
use sqlx::postgres::{PgPoolOptions, PgRow};

use crate::contract::{NotifyMessage, parse_time};

pub type Pool = sqlx::PgPool;

/// Connect and apply the notify-service migrations (advisory-locked, so it is
/// safe for both roles to call concurrently).
pub async fn connect(url: &str) -> Result<Pool> {
    let pool = PgPoolOptions::new().max_connections(5).connect(url).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// A stored, active notification schedule.
pub struct Schedule {
    pub certificate: String,
    pub valid_to: UtcDateTime,
    pub notification_emails: Vec<String>,
    pub frequency: String,
    pub notification_time: TimeOfDay,
    pub notification_days: Vec<String>,
    pub subject: String,
    pub body: String,
    pub notify_days_before: i32,
}

/// Upsert a schedule from a producer message (keyed by certificate).
pub async fn upsert(pool: &Pool, msg: &NotifyMessage) -> Result<()> {
    let time = parse_time(&msg.notification_time);
    sqlx::query(
        r#"
        INSERT INTO schedules
            (certificate, valid_from, valid_to, notification_emails, frequency,
             notification_time, notification_days, subject, body,
             notify_days_before, active, updated_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,true,now())
        ON CONFLICT (certificate) DO UPDATE SET
            valid_from = EXCLUDED.valid_from,
            valid_to = EXCLUDED.valid_to,
            notification_emails = EXCLUDED.notification_emails,
            frequency = EXCLUDED.frequency,
            notification_time = EXCLUDED.notification_time,
            notification_days = EXCLUDED.notification_days,
            subject = EXCLUDED.subject,
            body = EXCLUDED.body,
            notify_days_before = EXCLUDED.notify_days_before,
            active = true,
            updated_at = now()
        "#,
    )
    .bind(&msg.certificate)
    .bind(msg.valid_from)
    .bind(msg.valid_to)
    .bind(&msg.notification_emails)
    .bind(&msg.notification_frequency)
    .bind(time)
    .bind(&msg.notification_days)
    .bind(&msg.notification_subject)
    .bind(&msg.notification_body)
    .bind(msg.notify_days_before_expiration as i32)
    .execute(pool)
    .await?;
    Ok(())
}

/// Mark a certificate's schedule inactive (renewed/revoked tombstone).
pub async fn deactivate(pool: &Pool, certificate: &str) -> Result<()> {
    sqlx::query("UPDATE schedules SET active = false, updated_at = now() WHERE certificate = $1")
        .bind(certificate)
        .execute(pool)
        .await?;
    Ok(())
}

/// All active schedules. A row that cannot be decoded is logged and skipped, so
/// one bad schedule cannot stop expiry notices for every other certificate.
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: SI-10 (stored input validation), SC-5, SI-11 (error handling)
pub async fn list_active(pool: &Pool) -> Result<Vec<Schedule>> {
    let rows = sqlx::query(
        r#"SELECT certificate, valid_to, notification_emails, frequency,
                  notification_time, notification_days, subject, body, notify_days_before
           FROM schedules WHERE active"#,
    )
    .fetch_all(pool)
    .await?;
    Ok(keep_readable(rows.iter().map(|r| {
        let certificate = r.try_get("certificate").unwrap_or_default();
        (certificate, decode_schedule(r))
    })))
}

/// Decode one `schedules` row. Never panics (`Row::get` would).
fn decode_schedule(r: &PgRow) -> sqlx::Result<Schedule> {
    Ok(Schedule {
        certificate: r.try_get("certificate")?,
        valid_to: r.try_get("valid_to")?,
        notification_emails: r.try_get("notification_emails")?,
        frequency: r.try_get("frequency")?,
        notification_time: r.try_get("notification_time")?,
        notification_days: r.try_get("notification_days")?,
        subject: r.try_get("subject")?,
        body: r.try_get("body")?,
        notify_days_before: r.try_get("notify_days_before")?,
    })
}

/// Drop the schedules that failed to decode, logging each with its certificate.
fn keep_readable(rows: impl Iterator<Item = (String, sqlx::Result<Schedule>)>) -> Vec<Schedule> {
    rows.filter_map(|(certificate, decoded)| {
        decoded
            .inspect_err(|error| {
                tracing::error!(
                    %certificate,
                    %error,
                    "schedule row cannot be read; no expiry notices are sent for it"
                );
            })
            .ok()
    })
    .collect()
}

/// Atomically claim a (certificate, window) send slot. Returns true if this
/// caller won the claim (and should publish the email), false if already taken.
pub async fn try_claim_window(pool: &Pool, certificate: &str, window_key: &str) -> Result<bool> {
    let res = sqlx::query(
        "INSERT INTO sent_notifications (certificate, window_key) VALUES ($1,$2)
         ON CONFLICT (certificate, window_key) DO NOTHING",
    )
    .bind(certificate)
    .bind(window_key)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// A claimed-but-undelivered window to re-drive (joined to its still-active
/// schedule so the email job can be rebuilt without re-deriving it).
pub struct UnsentWindow {
    pub certificate: String,
    pub window_key: String,
    pub notification_emails: Vec<String>,
    pub subject: String,
    pub body: String,
}

/// Windows that were claimed but never marked sent — the scheduler crashed
/// between claim and publish, or the sender exhausted its redelivery attempts.
/// Returns only claims older than `min_age_secs` (give the original send a
/// chance first) and newer than `max_age_secs` (don't resurrect an ancient
/// backlog after a long outage). Re-publishing is at-least-once: a duplicate
/// email beats a silently-dropped expiry notice, and `mark_sent` is idempotent.
pub async fn list_stale_unsent(
    pool: &Pool,
    min_age_secs: i64,
    max_age_secs: i64,
) -> Result<Vec<UnsentWindow>> {
    let rows = sqlx::query(
        r#"
        SELECT sn.certificate, sn.window_key,
               s.notification_emails, s.subject, s.body
        FROM sent_notifications sn
        JOIN schedules s ON s.certificate = sn.certificate AND s.active
        WHERE sn.sent_at IS NULL
          AND sn.queued_at <  now() - make_interval(secs => $1)
          AND sn.queued_at >= now() - make_interval(secs => $2)
        "#,
    )
    .bind(min_age_secs as f64)
    .bind(max_age_secs as f64)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| UnsentWindow {
            certificate: r.get("certificate"),
            window_key: r.get("window_key"),
            notification_emails: r.get("notification_emails"),
            subject: r.get("subject"),
            body: r.get("body"),
        })
        .collect())
}

/// Record that a claimed window was actually delivered.
pub async fn mark_sent(pool: &Pool, certificate: &str, window_key: &str) -> Result<()> {
    sqlx::query(
        "UPDATE sent_notifications SET sent_at = now() WHERE certificate = $1 AND window_key = $2",
    )
    .bind(certificate)
    .bind(window_key)
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schedule(certificate: &str) -> Schedule {
        Schedule {
            certificate: certificate.to_string(),
            valid_to: UtcDateTime::UNIX_EPOCH,
            notification_emails: vec![],
            frequency: "daily".to_string(),
            notification_time: parse_time("08:00"),
            notification_days: vec![],
            subject: String::new(),
            body: String::new(),
            notify_days_before: 30,
        }
    }

    /// One undecodable row must not cost the other certificates their notices.
    #[test]
    fn unreadable_schedule_is_skipped() {
        let bad = sqlx::Error::ColumnDecode {
            index: "notification_time".to_string(),
            source: "out of range".into(),
        };
        let rows = vec![
            ("a".to_string(), Ok(schedule("a"))),
            ("b".to_string(), Err(bad)),
            ("c".to_string(), Ok(schedule("c"))),
        ];
        let kept: Vec<_> = keep_readable(rows.into_iter())
            .into_iter()
            .map(|s| s.certificate)
            .collect();
        assert_eq!(kept, ["a", "c"]);
    }
}
