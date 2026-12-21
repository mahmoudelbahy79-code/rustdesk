//! The daily password that opens the app.
//!
//! Every machine keeps a secret of its own. The password for a day is derived from that
//! secret and the date, so it rotates at local midnight with no server and no network, and
//! the same code is what the Telegram notifier sends to the operator.
//!
//! The gate is at app launch and only on Windows: a person who opens the app is asked for
//! today's password in a small dialog. The right one opens the app for the rest of the day;
//! a wrong one, or dismissing the dialog, leaves the app closed. The background service
//! never asks anything, and nothing about incoming connections changes.
//!
//! Derivation: HMAC-SHA256 over `rustdesk-time-lock-v1:<YYYY-MM-DD>` with the machine's
//! secret as the key, the first eight bytes written in Crockford base32 and cut to ten
//! characters, printed as `XXXXX-XXXXX`.
//!
//! The option keys keep their old names so existing configs and commands still apply:
//! `time-lock=N` switches the gate off, `time-lock-secret` is the machine's secret, and
//! `time-lock-hours` is accepted but no longer used.

use hbb_common::{config::Config, log, sodiumoxide::crypto::auth::hmacsha256};
use std::path::PathBuf;

const CODE_PREFIX: &str = "rustdesk-time-lock-v1:";
/// Crockford base32: no I, L, O or U, so a code read out loud cannot be mistyped.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub fn enabled() -> bool {
    Config::get_bool_option("time-lock")
}

/// Reads the stored secret, which is a DPAPI blob on Windows and plain text elsewhere.
#[cfg(windows)]
fn open(stored: &str) -> Option<String> {
    if crate::dpapi::is_sealed(stored) {
        crate::dpapi::unseal(stored)
    } else {
        Some(stored.to_owned())
    }
}

#[cfg(not(windows))]
fn open(stored: &str) -> Option<String> {
    Some(stored.to_owned())
}

/// Saves the secret, sealed with DPAPI on Windows. Falls back to plain text only when
/// Windows refuses to seal it, which would otherwise leave the machine without a secret.
fn store(plain: &str) {
    #[cfg(windows)]
    {
        match crate::dpapi::seal(plain) {
            Some(sealed) => {
                Config::set_option("time-lock-secret".to_owned(), sealed);
                return;
            }
            None => log::warn!("daily password: DPAPI refused, storing the secret in plain text"),
        }
    }
    Config::set_option("time-lock-secret".to_owned(), plain.to_owned());
}

fn secret() -> String {
    let stored = Config::get_option("time-lock-secret").trim().to_owned();
    if !stored.is_empty() {
        if let Some(plain) = open(&stored) {
            // A secret written by an older build, or set by hand, is sealed from now on.
            #[cfg(windows)]
            {
                if !crate::dpapi::is_sealed(&stored) {
                    store(&plain);
                }
            }
            return plain;
        }
        log::warn!("daily password: the stored secret could not be opened on this machine");
    }
    // No secret yet: this is the first run on this machine. Make one, keep it, and use it
    // from now on, so a code that opens this machine does not open any other.
    GENERATED_SECRET
        .get_or_init(|| {
            let fresh = new_secret();
            store(&fresh);
            log::info!("daily password: generated a secret for this machine and saved it");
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

/// The code for today, in local time.
pub fn today_code() -> Option<String> {
    let secret = secret();
    if secret.is_empty() {
        return None;
    }
    Some(code_for(
        &secret,
        &chrono::Local::now().format("%Y-%m-%d").to_string(),
    ))
}

fn today() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

/// What this machine remembers between runs: the day the app was opened, and the code last
/// written into the connection password.
#[derive(Default, serde_derive::Serialize, serde_derive::Deserialize)]
struct State {
    #[serde(default)]
    unlocked_date: String,
    #[serde(default)]
    last_code: String,
}

fn state_path() -> PathBuf {
    Config::path("daily_password.json")
}

fn load_state() -> State {
    std::fs::read_to_string(state_path())
        .ok()
        .and_then(|text| serde_json::from_str::<State>(&text).ok())
        .unwrap_or_default()
}

fn save_state(state: &State) {
    match serde_json::to_string_pretty(state) {
        Ok(body) => {
            if let Err(err) = std::fs::write(state_path(), body) {
                log::warn!("daily password: could not record the state: {err}");
            }
        }
        Err(err) => log::warn!("daily password: could not encode the state: {err}"),
    }
}

fn unlocked_on() -> String {
    load_state().unlocked_date
}

fn mark_unlocked(day: &str) {
    let mut state = load_state();
    state.unlocked_date = day.to_owned();
    save_state(&state);
}

/// Makes today's code the machine's connection password, unless it already is.
///
/// The machine accepts only that password: verification is switched to the permanent
/// password, so the generated one-time password stops being a way in. Called before the
/// server starts accepting, and at every rotation, so a machine that was off at midnight
/// catches up on its next start.
pub fn sync_now(reason: &str) -> bool {
    if !enabled() {
        return false;
    }
    let Some(code) = today_code() else {
        return false;
    };
    if Config::get_option("verification-method") != "use-permanent-password" {
        Config::set_option(
            "verification-method".to_owned(),
            "use-permanent-password".to_owned(),
        );
        log::info!("daily password: only the permanent password is accepted");
    }
    let mut state = load_state();
    if state.last_code == code {
        return true;
    }
    if Config::set_permanent_password(&code) {
        state.last_code = code;
        save_state(&state);
        log::info!("daily password: connection password set to today's code ({reason})");
        true
    } else {
        log::warn!("daily password: could not set today's connection password ({reason})");
        false
    }
}

/// Whether the app may open now. Asks for the password when it has not been given today.
#[cfg(windows)]
pub fn gate_passes() -> bool {
    if !enabled() {
        return true;
    }
    let day = today();
    if unlocked_on() == day {
        return true;
    }
    let Some(code) = today_code() else {
        return true;
    };
    let id = Config::get_id();
    let id_line = if id.is_empty() {
        "Machine ID: not assigned yet".to_owned()
    } else {
        format!("Machine ID: {id}")
    };
    let entered = crate::gate_dialog::ask_password(
        "Enter today's password:",
        &id_line,
        &crate::get_app_name(),
    );
    if !entered.trim().is_empty() && normalize(&entered) == normalize(&code) {
        mark_unlocked(&day);
        log::info!("daily password: the app was opened for {day}");
        true
    } else {
        log::warn!("daily password: wrong or missing password, the app stays closed");
        false
    }
}

/// Other platforms are not gated.
#[cfg(not(windows))]
pub fn gate_passes() -> bool {
    true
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
