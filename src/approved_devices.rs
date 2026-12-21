//! Remembers controllers that were approved once, so later connections from the same
//! device need no prompt.
//!
//! Stock RustDesk asks on every connection: either the person at the machine clicks
//! Accept in the connection-manager window, or the controller has to send the password.
//! With `approve-once-per-device=Y` the first successful authorization from a device is
//! recorded, and later logins from that device are authorized straight away.
//!
//! A device is identified by the peer id and the hwid the controller reports, which is
//! the same pair RustDesk's legacy trusted-device records use. Both are supplied by the
//! controller, so this is a convenience for a trusted setup, not a replacement for a
//! password: someone who can reach the port and knows the id can claim both. Leave the
//! option off unless that is acceptable.

use hbb_common::{config::Config, get_time, log};
use serde_derive::{Deserialize, Serialize};
use std::path::PathBuf;

/// How many devices are remembered. The least recently seen drop out first.
const MAX_DEVICES: usize = 64;

#[derive(Clone, Serialize, Deserialize)]
pub struct ApprovedDevice {
    pub id: String,
    pub hwid: String,
    pub name: String,
    pub platform: String,
    pub approved_at: i64,
    pub last_seen: i64,
}

/// Whether the feature is switched on (`approve-once-per-device` in the config).
pub fn enabled() -> bool {
    Config::get_bool_option("approve-once-per-device")
}

fn store_path() -> PathBuf {
    Config::path("approved_devices.json")
}

fn load() -> Vec<ApprovedDevice> {
    let path = store_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_else(|err| {
            log::warn!("ignoring unreadable {}: {err}", path.display());
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

fn save(devices: &[ApprovedDevice]) {
    let path = store_path();
    match serde_json::to_string_pretty(devices) {
        Ok(text) => {
            if let Err(err) = std::fs::write(&path, text) {
                log::warn!("failed to write {}: {err}", path.display());
            }
        }
        Err(err) => log::warn!("failed to encode approved devices: {err}"),
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Whether this controller was approved earlier and may connect without a prompt.
pub fn is_approved(id: &str, hwid: &[u8]) -> bool {
    if !enabled() || id.is_empty() {
        return false;
    }
    let hwid = hex(hwid);
    load().iter().any(|d| d.id == id && d.hwid == hwid)
}

/// Records an approval. Called after a controller has authenticated successfully.
pub fn remember(id: &str, hwid: &[u8], name: &str, platform: &str) {
    if !enabled() || id.is_empty() {
        return;
    }
    let hwid = hex(hwid);
    let now = get_time();
    let mut devices = load();
    if let Some(existing) = devices.iter_mut().find(|d| d.id == id && d.hwid == hwid) {
        existing.last_seen = now;
        existing.name = name.to_owned();
        existing.platform = platform.to_owned();
    } else {
        devices.push(ApprovedDevice {
            id: id.to_owned(),
            hwid,
            name: name.to_owned(),
            platform: platform.to_owned(),
            approved_at: now,
            last_seen: now,
        });
        if devices.len() > MAX_DEVICES {
            devices.sort_by_key(|d| d.last_seen);
            let excess = devices.len() - MAX_DEVICES;
            devices.drain(0..excess);
        }
        log::info!("approved device {id} ({name}) for prompt-free connections");
    }
    save(&devices);
}
