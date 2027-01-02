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
    dir: PathBuf,
    headless_deny: bool,
    /// Test-only injectable approval: (delay_ms, result). Lets
    /// executions tests exercise cancel/expiry during the approval
    /// wait without a native dialog. Never set in production.
    #[cfg(test)]
    test_approval: Option<(u64, bool)>,
    #[cfg(test)]
    pub(crate) approval_barrier: Option<std::sync::Arc<tokio::sync::Barrier>>,
}

#[derive(Serialize)]
struct AuditRecord<'a> {
    ts: String,
    owner: &'a str,
    session_id: &'a str,
    source: &'a str,
    cwd: &'a str,
    command: &'a str,
    risk: String,
    rule: Option<&'a str>,
    matched_needle: Option<&'a str>,
    matched_span: Option<(usize, usize)>,
    fallback_reason: Option<&'a str>,
    outcome: &'a str,
}

impl AuditLogger {
    pub fn new(state_dir: PathBuf, headless_deny: bool) -> Self {
        let _ = fs::create_dir_all(&state_dir);
        Self {
            dir: state_dir.clone(),
            path: state_dir.join("audit.jsonl"),
            headless_deny,
            #[cfg(test)]
            test_approval: None,
            #[cfg(test)]
            approval_barrier: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log(
        &self,
        owner: &str,
        session_id: &str,
        source: &str,
        cwd: &str,
        command: &str,
        decision: &PolicyDecision,
        outcome: &str,
    ) {
        let rec = AuditRecord {
            ts: Utc::now().to_rfc3339(),
            owner,
            session_id,
            source,
            cwd,
            command,
            risk: format!("{:?}", decision.level),
            rule: decision.matched_rule.as_deref(),
            matched_needle: decision.matched_needle.as_deref(),
            matched_span: decision.matched_span,
            fallback_reason: decision.fallback_reason.as_deref(),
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

    /// Append one executions-lifecycle record (bounded, no credentials,
    /// no command text) to executions.jsonl beside audit.jsonl.
    pub fn log_execution(&self, record: &serde_json::Value) {
        if let Ok(line) = serde_json::to_string(record) {
            if line.len() > 4096 {
                return;
            }
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.dir.join("executions.jsonl"))
            {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    #[cfg(test)]
    pub fn with_test_approval(mut self, delay_ms: u64, result: bool) -> Self {
        self.test_approval = Some((delay_ms, result));
        self
    }

    /// Pop a native OS confirmation dialog that browser extensions cannot click.
    pub async fn request_native_approval(
        &self,
        owner: String,
        session_id: String,
        session_title: String,
        cwd: String,
        command: String,
        reason: String,
    ) -> bool {
        #[cfg(test)]
        if let Some((delay_ms, result)) = self.test_approval {
            if let Some(barrier) = &self.approval_barrier {
                barrier.wait().await;
                barrier.wait().await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            return result;
        }
        if self.headless_deny {
            return false;
        }
        tokio::task::spawn_blocking(move || {
            show_native_dialog(&owner, &session_id, &session_title, &cwd, &command, &reason)
        })
        .await
        .unwrap_or(false)
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn format_approval_dialog_body(
    owner: &str,
    session_id: &str,
    session_title: &str,
    cwd: &str,
    command: &str,
    reason: &str,
) -> String {
    format!(
        "A high-risk command was submitted from Chrome / AI Agent.\n\n\
         Owner: {owner}\n\
         Session ID: {session_id}\n\
         Session: {session_title}\n\
         CWD: {cwd}\n\
         Reason: {reason}\n\n\
         Command:\n{command}\n\n\
         Allow execution on local host?"
    )
}

#[cfg(windows)]
fn show_native_dialog(
    owner: &str,
    session_id: &str,
    session_title: &str,
    cwd: &str,
    command: &str,
    reason: &str,
) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO,
    };

    let title = "Chrome Win Terminal — Native Security Approval";
    let body = format_approval_dialog_body(owner, session_id, session_title, cwd, command, reason);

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
fn show_native_dialog(
    _owner: &str,
    _session_id: &str,
    _session_title: &str,
    _cwd: &str,
    _command: &str,
    _reason: &str,
) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use term_core::RiskLevel;
    use uuid::Uuid;

    #[test]
    fn approval_dialog_body_includes_owner_and_session_id() {
        let body = format_approval_dialog_body(
            "codegraph",
            "a1b2c3d4",
            "[codegraph] PowerShell 7 (a1b2c3d4)",
            "C:\\work",
            "git push origin main",
            "Mutates remote Git history",
        );
        assert!(body.contains("Owner: codegraph"));
        assert!(body.contains("Session ID: a1b2c3d4"));
        assert!(body.contains("Session: [codegraph] PowerShell 7 (a1b2c3d4)"));
        assert!(body.contains("git push origin main"));
    }

    #[test]
    fn audit_log_writes_owner_and_session_id_jsonl() {
        let tmp_dir =
            std::env::temp_dir().join(format!("cwt-audit-owner-{}", Uuid::new_v4().simple()));
        let logger = AuditLogger::new(tmp_dir.clone(), true);
        let decision = PolicyDecision {
            level: RiskLevel::Blocked,
            reason: "Sensitive key".to_string(),
            matched_rule: Some("credential_exfil".to_string()),
            matched_needle: Some("/.ssh".to_string()),
            matched_span: Some((5, 10)),
            fallback_reason: Some("unknown_parameter".to_string()),
        };

        logger.log(
            "codegraph",
            "sess-99",
            "chrome_agent_ui",
            "C:\\repo",
            "cat ~/.ssh/id_rsa",
            &decision,
            "blocked",
        );

        let content = fs::read_to_string(tmp_dir.join("audit.jsonl")).expect("audit.jsonl exists");
        let parsed: serde_json::Value =
            serde_json::from_str(content.trim()).expect("valid JSONL record");
        assert_eq!(parsed["owner"], "codegraph");
        assert_eq!(parsed["session_id"], "sess-99");
        assert_eq!(parsed["outcome"], "blocked");
        assert_eq!(parsed["source"], "chrome_agent_ui");
        assert_eq!(parsed["matched_needle"], "/.ssh");
        assert_eq!(parsed["matched_span"], serde_json::json!([5, 10]));
        assert_eq!(parsed["fallback_reason"], "unknown_parameter");

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
