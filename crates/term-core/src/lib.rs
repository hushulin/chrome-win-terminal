pub mod osc;
pub mod policy;

use serde::{Deserialize, Serialize};

/// Shell profile supported on local Windows host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellKind {
    GitBash,
    Pwsh,
    Cmd,
}

impl Default for ShellKind {
    fn default() -> Self {
        Self::GitBash
    }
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
}

/// Structured session snapshot pushed to the browser DOM and returned by REST APIs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub id: String,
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
    /// Policy or approval event notice.
    Notice {
        level: String,
        message: String,
    },
    /// Error response.
    Error { message: String },
}
