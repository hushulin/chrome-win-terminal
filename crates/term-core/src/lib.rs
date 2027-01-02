pub mod osc;
pub mod policy;

use serde::{Deserialize, Serialize};

/// Shell profile supported on local Windows host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShellKind {
    #[default]
    GitBash,
    Pwsh,
    Cmd,
}

/// High-level execution state exposed to both humans and the Muse Chrome Extension DOM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CommandState {
    Idle,
    Running,
    AwaitingApproval,
    Exited,
}

/// Risk level evaluated by `policy::evaluate_command`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Safe,
    NeedsApproval,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub level: RiskLevel,
    pub reason: String,
    pub matched_rule: Option<String>,
    /// Exact needle that matched, for audit/approval-dialog diagnosis.
    #[serde(default)]
    pub matched_needle: Option<String>,
    /// Byte range of the match in the normalized command (lowercased,
    /// whitespace-collapsed, pipe-spacing canonicalized), not the raw input.
    #[serde(default)]
    pub matched_span: Option<(usize, usize)>,
    /// Why read-only literal masking declined and the original gate was
    /// kept (e.g. `unknown_parameter`), when a pipe-to-shell needle
    /// matched. `None` when masking applied or was not relevant.
    #[serde(default)]
    pub fallback_reason: Option<String>,
}

/// Default session owner/instance name when none is specified.
pub const DEFAULT_OWNER: &str = "default";

/// Returns the default owner name for serde deserialization defaults.
pub fn default_owner() -> String {
    DEFAULT_OWNER.to_string()
}

/// Normalize an optional owner/instance string, defaulting empty/whitespace to `"default"`.
pub fn normalize_owner(owner: Option<&str>) -> String {
    owner
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_OWNER)
        .to_string()
}

/// Execution status of an agent-submitted command in session command history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandRunStatus {
    Running,
    Finished,
    Failed,
    Blocked,
    Denied,
}

/// Structured record of a command submitted via Run Command (REST or WebSocket).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandHistoryEntry {
    pub id: u64,
    pub command: String,
    pub source: String,
    pub owner: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub status: CommandRunStatus,
    pub exit_code: Option<i32>,
}

/// Structured session snapshot pushed to the browser DOM and returned by REST APIs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub id: String,
    #[serde(default = "default_owner")]
    pub owner: String,
    pub title: String,
    pub shell: ShellKind,
    pub state: CommandState,
    pub cwd: String,
    pub last_command: Option<String>,
    pub last_exit_code: Option<i32>,
    pub running_secs: Option<u64>,
    pub cols: u16,
    pub rows: u16,
    pub agent_input_locked: bool,
    #[serde(default)]
    pub version: u64,
    pub screen_text: String,
    pub recent_output: String,
    /// True when older clean output was dropped from `recent_output` for this run.
    #[serde(default)]
    pub recent_output_truncated: bool,
    /// Total clean-output bytes observed for the current run, including dropped bytes.
    #[serde(default)]
    pub recent_output_total_bytes: u64,
    /// Clean-output bytes currently present in `recent_output`.
    #[serde(default)]
    pub recent_output_shown_bytes: u64,
    #[serde(default)]
    pub command_history: Vec<CommandHistoryEntry>,
}

/// Client -> Server WebSocket JSON control messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    /// Raw terminal input (human typing in xterm.js).
    Input { data: String },
    /// Structured command submission (Muse Chrome Extension Command Input).
    RunCommand {
        command: String,
        #[serde(default)]
        source: String,
    },
    /// Send SIGINT / Ctrl+C to the active ConPTY process group.
    Interrupt,
    /// Resize ConPTY grid.
    Resize { cols: u16, rows: u16 },
    /// Request an immediate snapshot refresh.
    RequestSnapshot,
}

/// Server -> Client WebSocket JSON messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    /// Raw PTY bytes encoded as UTF-8 (lossy) for xterm.js rendering.
    Output { data: String },
    /// Periodic / event-driven structured snapshot for the Muse DOM mirror.
    Snapshot { snapshot: SessionSnapshot },
    /// Policy or approval event notice. The session/owner/kind fields let the
    /// browser discard notices for another session and clear approval notices
    /// once the session leaves `AWAITING_APPROVAL`.
    Notice {
        level: String,
        message: String,
        #[serde(default)]
        session_id: String,
        #[serde(default)]
        owner: String,
        #[serde(default)]
        kind: String,
        #[serde(default)]
        command_id: Option<u64>,
    },
    /// Error response.
    Error { message: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_owner_defaults_blank_and_trims_valid_owner() {
        assert_eq!(normalize_owner(None), DEFAULT_OWNER);
        assert_eq!(normalize_owner(Some("")), DEFAULT_OWNER);
        assert_eq!(normalize_owner(Some("   \t  ")), DEFAULT_OWNER);
        assert_eq!(normalize_owner(Some(" codegraph ")), "codegraph");
    }

    #[test]
    fn session_snapshot_deserializes_default_owner_and_empty_history() {
        let legacy_json = r#"{
            "id": "abc12345",
            "title": "Git Bash (abc12345)",
            "shell": "git_bash",
            "state": "IDLE",
            "cwd": "C:\\work",
            "last_command": null,
            "last_exit_code": null,
            "running_secs": null,
            "cols": 120,
            "rows": 32,
            "agent_input_locked": false,
            "screen_text": "",
            "recent_output": ""
        }"#;
        let snap: SessionSnapshot =
            serde_json::from_str(legacy_json).expect("legacy snapshot JSON should deserialize");
        assert_eq!(snap.owner, DEFAULT_OWNER);
        assert!(snap.command_history.is_empty());
    }

    #[test]
    fn command_run_status_serializes_snake_case() {
        assert_eq!(
            serde_json::to_string(&CommandRunStatus::Running).unwrap(),
            "\"running\""
        );
        assert_eq!(
            serde_json::to_string(&CommandRunStatus::Finished).unwrap(),
            "\"finished\""
        );
        assert_eq!(
            serde_json::to_string(&CommandRunStatus::Failed).unwrap(),
            "\"failed\""
        );
        assert_eq!(
            serde_json::to_string(&CommandRunStatus::Blocked).unwrap(),
            "\"blocked\""
        );
        assert_eq!(
            serde_json::to_string(&CommandRunStatus::Denied).unwrap(),
            "\"denied\""
        );
    }
}
