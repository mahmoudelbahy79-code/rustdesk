//! The daily connection password.
//!
//! Every machine keeps a secret of its own. The password an incoming connection has to give
//! is derived from that secret and the date, and is written into the machine's own
//! permanent-password slot on the first run and again at every rotation, so the person at
//! the machine never enters anything and never sees a prompt. The machine stays fully usable
//! locally; only someone holding today's code can connect to it.
//!
//! The same code is what the Telegram notifier sends to the operator, so the operator is the
//! only one who knows today's password, and yesterday's stops working at midnight.
//!
//! No server and no network are needed to derive it: HMAC-SHA256 over
//! `rustdesk-time-lock-v1:<YYYY-MM-DD>` with the machine's secret as the key, the first eight
//! bytes written in Crockford base32 and cut to ten characters, printed as `XXXXX-XXXXX`.
//!
//! The option keys keep their old names so existing configs and commands still apply:
//! `time-lock=N` switches the whole thing off, `time-lock-secret` is the machine's secret,
//! and `time-lock-hours` is accepted but no longer used.

use hbb_common::{config::Config, log, sodiumoxide::crypto::auth::hmacsha256};
use std::path::PathBuf;

const CODE_PREFIX: &str = "rustdesk-time-lock-v1:";
/// Crockford base32: no I, L, O or U, so a code read out loud cannot be mistyped.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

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

/// What was last written into the connection-password slot, so a restart does not redo it.
fn state_path() -> PathBuf {
    Config::path("daily_password.json")
}

fn last_applied() -> String {
    std::fs::read_to_string(state_path())
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|value| {
            value
                .get("last_code")
                .and_then(|v| v.as_str())
                .map(|s| s.to_owned())
        })
        .unwrap_or_default()
}

fn remember(code: &str) {
    let body = serde_json::json!({ "last_code": code }).to_string();
    if let Err(err) = std::fs::write(state_path(), body) {
        log::warn!("daily password: could not record the applied code: {err}");
    }
}

/// Makes today's code this machine's connection password, unless it already is.
///
/// Called at server start and at every rotation, so a machine that was switched off over a
/// rotation catches up the next time it starts.
pub fn sync_now(reason: &str) -> bool {
    if !enabled() {
        return false;
    }
    let Some(code) = today_code() else {
        return false;
    };
    // Nothing may wait for someone at the machine to click Accept, so approval is by
    // password alone. Without this an unset option means "both", which still asks for a
    // click on a connection that has no valid password.
    if Config::get_option("approve-mode") != "password" {
        Config::set_option("approve-mode".to_owned(), "password".to_owned());
        log::info!("daily password: approve mode set to password");
    }
    if last_applied() == code {
        return true;
    }
    if Config::set_permanent_password(&code) {
        remember(&code);
        log::info!("daily password: connection password set to today's code ({reason})");
        true
    } else {
        log::warn!("daily password: could not set today's connection password ({reason})");
        false
    }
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
