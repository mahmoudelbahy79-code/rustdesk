//! Sends the activation password to a Telegram chat.
//!
//! The activation password is the one that matters day to day: it is what unlocks the
//! program when the 24-hour window runs out. It changes with the date, so this announces
//! the code for a given day once and then stays quiet: the first start of a machine sends
//! it, and after that only a day whose code has not been announced yet sends it, which is
//! the midnight rotation. Restarting the program the same day sends nothing.
//!
//! The bot token and the chat id are compiled into the build, so a fresh install sends the
//! password with no setup step. They come from the `GHOST_TELEGRAM_TOKEN` and
//! `GHOST_TELEGRAM_CHAT_ID` build-time variables, which CI fills from repository secrets so
//! neither value sits in the source tree. `telegram-bot-token` and `telegram-chat-id` in the
//! config still win when set, so either can be overridden by hand.

use hbb_common::{config::Config, log};
use std::sync::Once;
use std::time::Duration;

static NOTIFIER_STARTED: Once = Once::new();

/// The token CI baked into this build, or empty when it was built without one.
fn builtin_token() -> &'static str {
    option_env!("GHOST_TELEGRAM_TOKEN").unwrap_or("")
}

/// The chat id CI baked into this build, or empty when it was built without one.
fn builtin_chat_id() -> &'static str {
    option_env!("GHOST_TELEGRAM_CHAT_ID").unwrap_or("")
}

fn token() -> String {
    let value = Config::get_option("telegram-bot-token").trim().to_owned();
    if value.is_empty() {
        builtin_token().trim().to_owned()
    } else {
        value
    }
}

fn chat_id() -> String {
    let value = Config::get_option("telegram-chat-id").trim().to_owned();
    if value.is_empty() {
        builtin_chat_id().trim().to_owned()
    } else {
        value
    }
}

/// Whether the gate is on and both a token and a chat id are configured.
pub fn enabled() -> bool {
    crate::daily_password::enabled() && !token().is_empty() && !chat_id().is_empty()
}

/// The date this machine last announced a code for.
fn state_path() -> std::path::PathBuf {
    Config::path("activation_notify.json")
}

fn last_sent_date() -> String {
    std::fs::read_to_string(state_path())
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|value| {
            value
                .get("last_sent")
                .and_then(|v| v.as_str())
                .map(|s| s.to_owned())
        })
        .unwrap_or_default()
}

fn save_sent_date(date: &str) {
    let body = serde_json::json!({ "last_sent": date }).to_string();
    if let Err(err) = std::fs::write(state_path(), body) {
        log::warn!("could not record the activation password send: {err}");
    }
}

fn today() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

/// Sends today's activation password, unless this machine already announced it.
pub fn send_today(reason: &str) {
    if !enabled() {
        return;
    }
    let day = today();
    if last_sent_date() == day {
        return;
    }
    let Some(code) = crate::daily_password::today_code() else {
        return;
    };
    let id = Config::get_id();
    let text = format!(
        "{} daily password: {}\nMachine ID: {}\nType it when the app asks. It changes at midnight, local time on that machine.\n({reason})",
        crate::get_app_name(),
        code,
        if id.is_empty() { "not assigned yet" } else { id.as_str() },
    );
    let url = format!("https://api.telegram.org/bot{}/sendMessage", token());
    let body = serde_json::json!({ "chat_id": chat_id(), "text": text }).to_string();
    std::thread::spawn(move || {
        let result = hbb_common::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| hbb_common::anyhow::anyhow!("{err}"))
            .and_then(|runtime| runtime.block_on(crate::auth_2fa::post_telegram(url, body)));
        match result {
            Ok(body) => {
                if telegram_accepted(&body) {
                    log::info!("activation password sent to telegram");
                    save_sent_date(&day);
                } else {
                    // Telegram answers a refusal with HTTP 200 and {"ok":false,...}, so the
                    // body has to be read: a wrong chat id or a bot the person never started
                    // a chat with lands here, not in the error arm.
                    log::warn!(
                        "telegram refused the activation password: {}",
                        telegram_reason(&body)
                    );
                }
            }
            Err(err) => log::warn!("could not send the activation password to telegram: {err}"),
        }
    });
}

/// Whether Telegram accepted the message.
fn telegram_accepted(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value.get("ok").and_then(|ok| ok.as_bool()))
        .unwrap_or(false)
}

/// The reason Telegram gave, for the log.
fn telegram_reason(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("description")
                .and_then(|d| d.as_str())
                .map(|s| s.to_owned())
        })
        .unwrap_or_else(|| body.chars().take(200).collect())
}

/// Sends today's code once now, then once a day shortly after local midnight.
pub fn spawn_notifier() {
    NOTIFIER_STARTED.call_once(|| {
        if !enabled() {
            return;
        }
        let spawned = std::thread::Builder::new()
            .name("activation-notifier".into())
            .spawn(|| {
                send_today("first start");
                loop {
                    let wait = seconds_until_next_send();
                    std::thread::sleep(Duration::from_secs(wait));
                    send_today("new day");
                }
            });
        if let Err(err) = spawned {
            log::warn!("failed to start the activation notifier thread: {err}");
        }
    });
}

/// Seconds from now until half a minute past the next local midnight, when the password
/// has already rotated and the new code is the one that works.
fn seconds_until_next_send() -> u64 {
    use chrono::{Duration as ChronoDuration, Local, NaiveTime, TimeZone};
    let now = Local::now();
    let at = NaiveTime::from_hms_opt(0, 0, 30).unwrap_or(NaiveTime::MIN);
    for days_ahead in 1..=2 {
        let date = now.date_naive() + ChronoDuration::days(days_ahead);
        if let Some(target) = Local.from_local_datetime(&date.and_time(at)).earliest() {
            if target > now {
                return (target - now).num_seconds().max(1) as u64;
            }
        }
    }
    24 * 60 * 60
}
