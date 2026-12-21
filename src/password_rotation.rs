//! Keeps the temporary (one-time) connection password valid for a whole day.
//!
//! Stock RustDesk regenerates the temporary password every time a peer finishes
//! authenticating, so the password is good for exactly one login. This module
//! removes that behaviour and regenerates the password once a day instead, at
//! local midnight, so the password a user wrote down keeps working until the
//! next rotation while the peer ID stays fixed.

use hbb_common::{log, password_security};
use std::{
    sync::Once,
    time::Duration,
};

/// Local hour of the day the password changes at (24-hour clock, 0 = midnight).
const ROTATION_HOUR: u32 = 0;

static ROTATOR_STARTED: Once = Once::new();

/// The next wall-clock moment at which the password should be regenerated.
fn next_rotation() -> chrono::DateTime<chrono::Local> {
    use chrono::{Duration as ChronoDuration, Local, NaiveTime, TimeZone};
    let now = Local::now();
    let at = NaiveTime::from_hms_opt(ROTATION_HOUR, 0, 0).unwrap_or(NaiveTime::MIN);
    let today = now.date_naive();
    // Today's rotation point if it is still ahead of us, otherwise the next one that exists.
    // The loop covers a DST jump that makes a wall-clock time not exist on a given day.
    for days_ahead in 0..=2 {
        let date = today + ChronoDuration::days(days_ahead);
        if let Some(target) = Local.from_local_datetime(&date.and_time(at)).earliest() {
            if target > now {
                return target;
            }
        }
    }
    now + ChronoDuration::hours(24)
}

/// Replaces the current temporary password with a freshly generated one.
///
/// This only touches the in-memory password of the process it runs in, which is
/// the process that both checks logins and answers the UI's password queries.
pub fn rotate() {
    password_security::update_temporary_password();
    // The daily connection password changes with the date too, so apply the new one here
    // rather than waiting for the next start.
    crate::daily_password::sync_now("rotation");
    log::info!("temporary password rotated on the 24-hour schedule");
}

/// Starts the background thread that rotates the temporary password once a day.
///
/// Safe to call more than once: only the first call starts a thread.
pub fn spawn_rotator() {
    ROTATOR_STARTED.call_once(|| {
        let result = std::thread::Builder::new()
            .name("temporary-password-rotator".into())
            .spawn(|| loop {
                let target = next_rotation();
                let secs = (target - chrono::Local::now()).num_seconds().max(1) as u64;
                log::info!(
                    "next temporary password rotation at {} (in {}s)",
                    target.format("%Y-%m-%d %H:%M:%S"),
                    secs
                );
                std::thread::sleep(Duration::from_secs(secs));
                rotate();
            });
        if let Err(err) = result {
            log::warn!("failed to start the temporary password rotation thread: {err}");
        }
    });
}
