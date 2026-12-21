//! The password dialog shown when a person opens the app.
//!
//! Drawn by the Win32 dialog manager from a template built in memory: no resource file, no
//! external process, nothing outside the binary. If the dialog cannot be created the caller
//! gets an empty string and the app stays closed.

use std::cell::RefCell;
use winapi::shared::minwindef::{LPARAM, WPARAM};
use winapi::shared::windef::HWND;
use winapi::um::winuser::*;

const ID_EDIT: i32 = 1001;

thread_local! {
    static ENTERED: RefCell<String> = RefCell::new(String::new());
}

/// Shows the dialog and returns what was typed, or an empty string when it was dismissed.
pub fn ask_password(prompt: &str, machine_id: &str, title: &str) -> String {
    ENTERED.with(|e| e.borrow_mut().clear());
    let template = build_template(prompt, machine_id, title);
    let mut outcome: isize = 0;
    let shown = unsafe {
        DialogBoxIndirectParamW(
            std::ptr::null_mut(),
            template.as_ptr() as *const DLGTEMPLATE,
            std::ptr::null_mut(),
            Some(dialog_proc),
            &mut outcome as *mut isize as LPARAM,
        )
    };
    if shown == 0 || shown == -1 {
        log::warn!("the password dialog could not be shown ({shown})");
        return String::new();
    }
    ENTERED.with(|e| e.borrow().clone())
}

unsafe extern "system" fn dialog_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    _lparam: LPARAM,
) -> isize {
    match msg {
        WM_INITDIALOG => {
            SetForegroundWindow(hwnd);
            SetFocus(GetDlgItem(hwnd, ID_EDIT));
            1
        }
        WM_COMMAND => {
            let id = (wparam & 0xffff) as i32;
            if id == IDOK {
                let mut buffer = [0u16; 128];
                let len = GetDlgItemTextW(hwnd, ID_EDIT, buffer.as_mut_ptr(), buffer.len() as i32);
                let text = String::from_utf16_lossy(&buffer[..len.max(0) as usize]);
                ENTERED.with(|e| *e.borrow_mut() = text);
                EndDialog(hwnd, 1);
                1
            } else if id == IDCANCEL {
                EndDialog(hwnd, 0);
                1
            } else {
                0
            }
        }
        WM_CLOSE => {
            EndDialog(hwnd, 0);
            1
        }
        WM_SYSCOMMAND => {
            if (wparam & 0xfff0) == SC_CLOSE as usize {
                EndDialog(hwnd, 0);
                1
            } else {
                0
            }
        }
        _ => 0,
    }
}

/// Builds a DLGTEMPLATE in memory: two lines of text, one edit field, OK and Cancel.
///
/// Every item has to start on a DWORD boundary and the strings inside an item are
/// null-terminated UTF-16, which is what the alignment helpers below are for.
fn build_template(prompt: &str, machine_id: &str, title: &str) -> Vec<u8> {
    let mut t: Vec<u8> = Vec::with_capacity(512);
    push_u32(
        &mut t,
        (WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME | DS_CENTER | WS_VISIBLE) as u32,
    );
    push_u32(&mut t, 0);
    push_u16(&mut t, 5);
    push_i16(&mut t, 0);
    push_i16(&mut t, 0);
    push_i16(&mut t, 240);
    push_i16(&mut t, 96);
    push_u16(&mut t, 0);
    push_u16(&mut t, 0);
    push_wstr(&mut t, title);

    item(
        &mut t,
        WS_CHILD | WS_VISIBLE | SS_LEFT,
        10,
        10,
        220,
        10,
        -1,
        CLASS_STATIC,
        prompt,
    );
    item(
        &mut t,
        WS_CHILD | WS_VISIBLE | SS_LEFT,
        10,
        24,
        220,
        10,
        -1,
        CLASS_STATIC,
        machine_id,
    );
    item(
        &mut t,
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
        10,
        38,
        220,
        14,
        ID_EDIT,
        CLASS_EDIT,
        "",
    );
    item(
        &mut t,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        110,
        70,
        55,
        16,
        IDOK,
        CLASS_BUTTON,
        "OK",
    );
    item(
        &mut t,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        175,
        70,
        55,
        16,
        IDCANCEL,
        CLASS_BUTTON,
        "Cancel",
    );
    t
}

const CLASS_BUTTON: u16 = 0x0080;
const CLASS_EDIT: u16 = 0x0081;
const CLASS_STATIC: u16 = 0x0082;

#[allow(clippy::too_many_arguments)]
fn item(
    t: &mut Vec<u8>,
    style: u32,
    x: i16,
    y: i16,
    cx: i16,
    cy: i16,
    id: i32,
    class: u16,
    text: &str,
) {
    align4(t);
    push_u32(t, style);
    push_u32(t, 0);
    push_i16(t, x);
    push_i16(t, y);
    push_i16(t, cx);
    push_i16(t, cy);
    push_u16(t, id as u16);
    push_u16(t, 0xffff);
    push_u16(t, class);
    push_wstr(t, text);
    push_u16(t, 0);
}

fn push_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn push_i16(v: &mut Vec<u8>, x: i16) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn push_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn align4(v: &mut Vec<u8>) {
    while v.len() % 4 != 0 {
        v.push(0);
    }
}

fn push_wstr(v: &mut Vec<u8>, s: &str) {
    for unit in s.encode_utf16() {
        v.extend_from_slice(&unit.to_le_bytes());
    }
    v.extend_from_slice(&[0, 0]);
}
