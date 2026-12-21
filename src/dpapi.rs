//! Keeps the per-machine secret encrypted at rest with DPAPI, machine scope.
//!
//! Machine scope is deliberate. The secret can be created by the service process, which may
//! run as a different account than the person who later opens the app, and the two have to
//! derive the same daily code. A user-scoped blob cannot be opened by another account, so it
//! would leave the service and the window disagreeing; a machine-scoped blob can be opened
//! by any account on this machine, and by nobody on another machine.

use winapi::shared::minwindef::DWORD;
use winapi::um::dpapi::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE};
use winapi::um::winbase::LocalFree;
use winapi::um::wincrypt::DATA_BLOB;

/// Marks a stored value as a machine-scoped DPAPI blob.
const PREFIX: &str = "dpapi-machine:";

fn blob_from(data: &[u8]) -> DATA_BLOB {
    DATA_BLOB {
        cbData: data.len() as DWORD,
        pbData: data.as_ptr() as *mut u8,
    }
}

fn empty_blob() -> DATA_BLOB {
    DATA_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    }
}

/// Encrypts a secret for storage, or returns None when DPAPI refuses.
pub fn seal(plain: &str) -> Option<String> {
    let mut input = blob_from(plain.as_bytes());
    let mut output = empty_blob();
    let ok = unsafe {
        CryptProtectData(
            &mut input,
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_LOCAL_MACHINE,
            &mut output,
        )
    };
    if ok == 0 {
        return None;
    }
    let sealed = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
    let encoded = crate::encode64(sealed);
    unsafe {
        LocalFree(output.pbData as *mut _);
    }
    Some(format!("{PREFIX}{encoded}"))
}

/// Whether a stored value is one of our sealed blobs.
pub fn is_sealed(stored: &str) -> bool {
    stored.starts_with(PREFIX)
}

/// Decrypts a sealed secret, or returns None when it was sealed by another machine.
pub fn unseal(stored: &str) -> Option<String> {
    let encoded = stored.strip_prefix(PREFIX)?;
    let bytes = crate::decode64(encoded).ok()?;
    let mut input = blob_from(&bytes);
    let mut output = empty_blob();
    let ok = unsafe {
        CryptUnprotectData(
            &mut input,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            &mut output,
        )
    };
    if ok == 0 {
        return None;
    }
    let plain = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe {
        LocalFree(output.pbData as *mut _);
    }
    String::from_utf8(plain).ok()
}
