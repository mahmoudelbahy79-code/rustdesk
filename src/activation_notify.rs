//! Sends the activation password to a Telegram chat.
//!
//! The activation password is the one that matters day to day: it is what unlocks the
//! program when the 24-hour window runs out. It changes with the date, so this sends the
//! code for the current day once at startup and again just after each local midnight.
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
    crate::time_lock::enabled() && !token().is_empty() && !chat_id().is_empty()
}

/// Sends today's activation password, from a thread of its own.
pub fn send_today(reason: &str) {
    if !enabled() {
        return;
    }
    let Some(code) = crate::time_lock::today_code() else {
        return;
    };
    let id = Config::get_id();
    let text = format!(
        "{} activation password: {}\nMachine ID: {}\nValid for {} hours (until it changes at midnight).\n({reason})",
        crate::get_app_name(),
        code,
        if id.is_empty() { "not assigned yet" } else { id.as_str() },
        Config::get_option("time-lock-hours").trim(),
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
            Ok(_) => log::info!("activation password sent to telegram"),
            Err(err) => log::warn!("could not send the activation password to telegram: {err}"),
        }
    });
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
                send_today("startup");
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

/// Seconds from now until five past the next local midnight.
fn seconds_until_next_send() -> u64 {
    use chrono::{Duration as ChronoDuration, Local, NaiveTime, TimeZone};
    let now = Local::now();
    let at = NaiveTime::from_hms_opt(0, 5, 0).unwrap_or(NaiveTime::MIN);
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
