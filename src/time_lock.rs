//! Activation gate: the build runs for a limited period after its first run, then asks
//! for a new activation password before it will do anything again.
//!
//! On by default. `time-lock=N` turns it off. Three config options drive it:
//!
//! * `time-lock-secret=<string>` is the shared secret. On a machine that has none, the
//!   first run makes one at random and saves it, so every machine has its own and a code
//!   that opens one does not open the others.
//! * `time-lock-hours=<n>` changes the window, 24 by default.
//!
//! The code for a day is derived from the secret and that day's date only, so it can be
//! generated with no server and no network: HMAC-SHA256 over
//! `rustdesk-time-lock-v1:<YYYY-MM-DD>` with the secret as the key, the first eight bytes
//! written in Crockford base32 and cut to ten characters, printed as `XXXXX-XXXXX`.
//!
//! Codes for today and for yesterday are accepted, so entering one just after midnight, or
//! from a phone in a different time zone, still works.
//!
//! Where the gate sits: the window does not start until the program has run once with the
//! option on. After that, when the window has run out, the program refuses to start its
//! server, its window and its tray, and refuses incoming logins, until a valid password is
//! entered with `--activate`. `--activation-status` prints the time left.
//!
//! What it does not cover: it is a time limit for a build handed to someone, not a defence
//! against the person using that machine. Anyone with administrator rights can delete the
//! state file, turn the option off or run an unmodified build. It does not touch the
//! connection password, the ID or anything else about a session.

use hbb_common::{
    config::Config,
    get_time,
    log,
    sodiumoxide::crypto::auth::hmacsha256,
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use std::path::PathBuf;

/// Shown to the far side when a login is refused because the window has run out.
pub const LOGIN_MSG_LOCKED: &str = "Device locked: activation code required";

const DEFAULT_HOURS: i64 = 24;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const CODE_PREFIX: &str = "rustdesk-time-lock-v1:";
/// Crockford base32: no I, L, O or U, so a code read out loud cannot be mistyped.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Default, Serialize, Deserialize)]
struct State {
    /// When the server first ran with the lock on, in milliseconds since the epoch.
    first_run: i64,
    /// End of the last unlocked window, in the same unit. Zero means never unlocked.
    unlocked_until: i64,
}

fn state_path() -> PathBuf {
    Config::path("time_lock.json")
}

fn load() -> State {
    match std::fs::read_to_string(state_path()) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
        Err(_) => State::default(),
    }
}

fn save(state: &State) {
    match serde_json::to_string_pretty(state) {
        Ok(text) => {
            if let Err(err) = std::fs::write(state_path(), text) {
                log::warn!("time lock: failed to write state: {err}");
            }
        }
        Err(err) => log::warn!("time lock: failed to encode state: {err}"),
    }
}

pub fn enabled() -> bool {
    Config::get_bool_option("time-lock")
}

fn secret() -> String {
    let value = Config::get_option("time-lock-secret").trim().to_owned();
    if !value.is_empty() {
        return value;
    }
    // No secret yet: this is the first run on this machine. Make one, keep it, and use it
    // from now on, so a code that opens this machine does not open any other.
    GENERATED_SECRET
        .get_or_init(|| {
            let fresh = new_secret();
            Config::set_option("time-lock-secret".to_owned(), fresh.clone());
            log::info!("time lock: generated a secret for this machine and saved it");
            fresh
        })
        .clone()
}

static GENERATED_SECRET: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Thirty-two hex characters from the system random source.
fn new_secret() -> String {
    use hbb_common::sodiumoxide::randombytes;
    let mut out = String::with_capacity(32);
    for byte in randombytes::randombytes(16) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn window_ms() -> i64 {
    let hours = Config::get_option("time-lock-hours")
        .trim()
        .parse::<i64>()
        .unwrap_or(DEFAULT_HOURS);
    hours.max(1) * 60 * 60 * 1000
}

/// Starts the clock the first time the server runs with the lock on.
pub fn ensure_started() {
    if !enabled() {
        return;
    }
    let mut state = load();
    if state.first_run == 0 {
        state.first_run = get_time();
        save(&state);
        log::info!("time lock: window started");
    }
}

/// Whether the build is outside its activation window and must refuse to work.
pub fn activation_required() -> bool {
    locked()
}

/// Whether incoming logins must be refused right now.
pub fn locked() -> bool {
    if !enabled() {
        return false;
    }
    if secret().is_empty() {
        // Without a secret no code could ever be entered, so a lock would be permanent.
        log::warn!("time lock is on but time-lock-secret is empty; not locking");
        return false;
    }
    let state = load();
    if state.first_run == 0 {
        return false;
    }
    let deadline = (state.first_run + window_ms()).max(state.unlocked_until);
    get_time() >= deadline
}

/// How much of the current window is left, for the CLI and the log.
pub fn status() -> String {
    if !enabled() {
        return "time lock is off".to_owned();
    }
    let state = load();
    if state.first_run == 0 {
        return "time lock: not started yet".to_owned();
    }
    let deadline = (state.first_run + window_ms()).max(state.unlocked_until);
    let left = deadline - get_time();
    if left <= 0 {
        format!(
            "time lock: expired {} ago, an unlock code is needed",
            human(left.abs())
        )
    } else {
        format!("time lock: {} left", human(left))
    }
}

fn human(ms: i64) -> String {
    let minutes = ms / 60000;
    let hours = minutes / 60;
    if hours > 0 {
        format!("{hours}h {:02}m", minutes % 60)
    } else {
        format!("{minutes}m")
    }
}

/// Checks an activation password and, if it is valid, starts a fresh window.
pub fn activate(code: &str) -> ResultType<String> {
    if !enabled() {
        return Ok("the activation gate is off, nothing to activate".to_owned());
    }
    let secret = secret();
    if secret.is_empty() {
        return Err(hbb_common::anyhow::anyhow!(
            "time-lock-secret is empty, so no password can be checked"
        ));
    }
    let wanted = normalize(code);
    if wanted.is_empty() {
        return Err(hbb_common::anyhow::anyhow!("empty activation password"));
    }
    if !codes(&secret).iter().any(|c| normalize(c) == wanted) {
        return Err(hbb_common::anyhow::anyhow!(
            "wrong activation password for today"
        ));
    }
    let mut state = load();
    if state.first_run == 0 {
        state.first_run = get_time();
    }
    state.unlocked_until = get_time() + window_ms();
    save(&state);
    log::info!("activation: activated for {} hours", window_ms() / 3_600_000);
    Ok(format!(
        "activated for {} (until {} ms since the epoch)",
        state.unlocked_until / 1000,
        human(window_ms())
    ))
}

/// The activation password for today, if a secret is configured.
pub fn today_code() -> Option<String> {
    let secret = secret();
    if secret.is_empty() {
        return None;
    }
    Some(code_for(&secret, &chrono::Local::now().format("%Y-%m-%d").to_string()))
}

/// The codes for today and yesterday, in local time.
fn codes(secret: &str) -> Vec<String> {
    let now = chrono::Local::now();
    let mut out = Vec::with_capacity(2);
    for days_ago in 0..=1 {
        let day = (now - chrono::Duration::days(days_ago))
            .format("%Y-%m-%d")
            .to_string();
        out.push(code_for(secret, &day));
    }
    out
}

fn code_for(secret: &str, day: &str) -> String {
    let message = format!("{CODE_PREFIX}{day}");
    // Sodium accepts any non-empty key; an empty one cannot happen here.
    let Some(key) = hmacsha256::Key::from_slice(secret.as_bytes()) else {
        return String::new();
    };
    let tag = hmacsha256::authenticate(message.as_bytes(), &key);
    let encoded = base32(&tag.0[..8]);
    let ten: String = encoded.chars().take(10).collect();
    format!("{}-{}", &ten[..5], &ten[5..])
}

/// Crockford base32, no padding.
fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8 + 4) / 5);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in bytes {
        buffer = (buffer << 8) | *byte as u32;
        bits += 8;
        while bits >= 5 {
            let index = ((buffer >> (bits - 5)) & 0x1f) as usize;
            out.push(ALPHABET[index] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        let index = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHABET[index] as char);
    }
    out
}

/// Upper-cases a code and folds the characters Crockford treats as the same.
fn normalize(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_stable_and_normalized() {
        let code = code_for("hunter2", "2026-12-21");
        assert_eq!(code.len(), 11, "XXXXX-XXXXX");
        assert_eq!(code, code_for("hunter2", "2026-12-21"));
        assert_ne!(code, code_for("hunter2", "2026-12-22"));
        assert_eq!(normalize(&code), normalize(&code.to_lowercase()));
    }
}
