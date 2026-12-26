//! Native Win32 approval gate + append-only JSONL audit logger.
//! Because MessageBoxW renders as a native OS window, browser extensions (including Muse)
//! cannot inspect or click it, creating a physical barrier against indirect prompt injection.

use chrono::Utc;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use term_core::PolicyDecision;

#[derive(Clone)]
pub struct AuditLogger {
    path: PathBuf,
    headless_deny: bool,
}

#[derive(Serialize)]
struct AuditRecord<'a> {
    ts: String,
    session_id: &'a str,
    source: &'a str,
    cwd: &'a str,
    command: &'a str,
    risk: String,
    rule: Option<&'a str>,
    outcome: &'a str,
}

impl AuditLogger {
    pub fn new(state_dir: PathBuf, headless_deny: bool) -> Self {
        let _ = fs::create_dir_all(&state_dir);
        Self {
            path: state_dir.join("audit.jsonl"),
            headless_deny,
        }
    }

    pub fn log(
        &self,
        session_id: &str,
        source: &str,
        cwd: &str,
        command: &str,
        decision: &PolicyDecision,
        outcome: &str,
    ) {
        let rec = AuditRecord {
            ts: Utc::now().to_rfc3339(),
            session_id,
            source,
            cwd,
            command,
            risk: format!("{:?}", decision.level),
            rule: decision.matched_rule.as_deref(),
            outcome,
        };
        if let Ok(line) = serde_json::to_string(&rec) {
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
            {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    /// Pop a native OS confirmation dialog that browser extensions cannot click.
    pub async fn request_native_approval(
        &self,
        session_title: String,
        cwd: String,
        command: String,
        reason: String,
    ) -> bool {
        if self.headless_deny {
            return false;
        }
        tokio::task::spawn_blocking(move || {
            show_native_dialog(&session_title, &cwd, &command, &reason)
        })
        .await
        .unwrap_or(false)
    }
}

#[cfg(windows)]
fn show_native_dialog(session_title: &str, cwd: &str, command: &str, reason: &str) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO,
    };

    let title = "Chrome Win Terminal — Native Security Approval";
    let body = format!(
        "A high-risk command was submitted from Chrome / AI Agent.\n\n\
         Session: {session_title}\n\
         CWD: {cwd}\n\
         Reason: {reason}\n\n\
         Command:\n{command}\n\n\
         Allow execution on local host?"
    );

    let title_w: Vec<u16> = OsStr::new(title).encode_wide().chain(Some(0)).collect();
    let body_w: Vec<u16> = OsStr::new(&body).encode_wide().chain(Some(0)).collect();

    let flags = MB_YESNO | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND | MB_DEFBUTTON2;
    let res = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            body_w.as_ptr(),
            title_w.as_ptr(),
            flags,
        )
    };
    res == IDYES
}

#[cfg(not(windows))]
fn show_native_dialog(_session_title: &str, _cwd: &str, _command: &str, _reason: &str) -> bool {
    false
}
