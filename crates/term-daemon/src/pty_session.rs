//! Persistent Windows ConPTY session manager with VT100 screen mirror,
//! OSC 133/9;9 shell integration, and 16ms output coalescing.

use crate::approval::AuditLogger;
use crate::command_policy::classify_submission;
use chrono::Utc;
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use term_core::osc::{AnsiTextCleaner, OscEvent, OscScanner};
use term_core::{
    normalize_owner, CommandHistoryEntry, CommandRunStatus, CommandState, RiskLevel, ServerMessage,
    SessionSnapshot, ShellKind, DEFAULT_OWNER,
};
use tokio::sync::broadcast;
use uuid::Uuid;

const MAX_RAW_REPLAY_BYTES: usize = 64 * 1024;
const MAX_CLEAN_OUTPUT_CHARS: usize = 32 * 1024;
pub(crate) const MAX_COMMAND_HISTORY: usize = 100;
// Snapshot only reads visible screen (`screen().contents()`); browser scrollback is owned
// by xterm.js (5000 lines) and reconnect history by raw_replay (64KB). Keeping 0 avoids
// ~3.8MB/session scrollback retention and per-line VecDeque<Row> churn in vt100::Grid::scroll_up.
const PARSER_SCROLLBACK: usize = 0;
const BROADCAST_CAPACITY: usize = 1024;
const READER_CHANNEL_CAPACITY: usize = 256;
const OUTPUT_COALESCE_INTERVAL: Duration = Duration::from_millis(16);
const OUTPUT_COALESCE_MAX_BYTES: usize = 64 * 1024;

fn push_raw_replay(buf: &mut VecDeque<u8>, chunk: &[u8]) {
    if chunk.len() >= MAX_RAW_REPLAY_BYTES {
        buf.clear();
        buf.extend(&chunk[chunk.len() - MAX_RAW_REPLAY_BYTES..]);
        return;
    }
    let total = buf.len() + chunk.len();
    if total > MAX_RAW_REPLAY_BYTES {
        buf.drain(..(total - MAX_RAW_REPLAY_BYTES));
    }
    buf.extend(chunk);
}

fn push_clean_recent(buf: &mut VecDeque<u8>, clean_chunk: &str) -> bool {
    if clean_chunk.is_empty() {
        return false;
    }
    let bytes = clean_chunk.as_bytes();
    if bytes.len() >= MAX_CLEAN_OUTPUT_CHARS {
        let mut start = bytes.len() - MAX_CLEAN_OUTPUT_CHARS;
        while start < bytes.len() && !clean_chunk.is_char_boundary(start) {
            start += 1;
        }
        buf.clear();
        buf.extend(&bytes[start..]);
        return true;
    }
    let total = buf.len() + bytes.len();
    let truncated = total > MAX_CLEAN_OUTPUT_CHARS;
    if truncated {
        buf.drain(..(total - MAX_CLEAN_OUTPUT_CHARS));
        // Advance past any UTF-8 continuation bytes so buf always starts on a char boundary.
        while buf
            .front()
            .is_some_and(|&b| (b & 0b1100_0000) == 0b1000_0000)
        {
            buf.pop_front();
        }
    }
    buf.extend(bytes);
    truncated
}

fn deque_to_lossy_string(buf: &VecDeque<u8>) -> String {
    if buf.is_empty() {
        return String::new();
    }
    let (s1, s2) = buf.as_slices();
    if s2.is_empty() {
        return String::from_utf8_lossy(s1).into_owned();
    }
    let mut flat = Vec::with_capacity(buf.len());
    flat.extend_from_slice(s1);
    flat.extend_from_slice(s2);
    String::from_utf8_lossy(&flat).into_owned()
}

/// Drain the longest valid UTF-8 prefix from `pending` (keeping up to 3 trailing incomplete
/// multi-byte UTF-8 bytes for the next flush so streamed Output frames never split CJK/emoji).
fn drain_pending_output_utf8(pending: &mut Vec<u8>) -> String {
    if pending.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(pending.len());
    let mut consumed = 0usize;
    while consumed < pending.len() {
        let slice = &pending[consumed..];
        match std::str::from_utf8(slice) {
            Ok(valid) => {
                out.push_str(valid);
                consumed = pending.len();
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0 {
                    if let Ok(valid) = std::str::from_utf8(&slice[..valid_up_to]) {
                        out.push_str(valid);
                    }
                    consumed += valid_up_to;
                }
                if let Some(invalid_len) = err.error_len() {
                    out.push('\u{FFFD}');
                    consumed += invalid_len;
                } else {
                    // Incomplete UTF-8 sequence at buffer tail: retain for next chunk.
                    break;
                }
            }
        }
    }
    if consumed == pending.len() {
        pending.clear();
    } else if consumed > 0 {
        pending.drain(..consumed);
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn command_payload(shell: ShellKind, command: &str) -> String {
    // PSReadLine/readline keystroke handling is not a faithful transport for
    // agent scripts: a bare LF is not Enter (multi-line input collapses), and
    // bracketed paste is not honored through ConPTY in the Windows CI test.
    // Send one ASCII line that decodes and executes the exact submitted text
    // in the current shell scope. History/audit/policy still use the original.
    let encoded = base64_encode(command.as_bytes());
    match shell {
        ShellKind::Pwsh => format!(
            "try {{ $global:LASTEXITCODE=0; . ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}')))); if ($LASTEXITCODE) {{ $global:__cwt_force_exit=$LASTEXITCODE; Get-Item -LiteralPath '__cwt_native_failure__' -ErrorAction SilentlyContinue }} }} catch {{ $global:__cwt_force_exit=1; $global:LASTEXITCODE=1; Write-Error -Message $_.Exception.Message -ErrorAction Continue }}\r"
        ),
        ShellKind::GitBash => {
            format!("eval \"$(printf %s '{encoded}' | base64 -d)\"\r")
        }
        ShellKind::Cmd => {
            let normalized = command.replace("\r\n", "\r").replace('\n', "\r");
            format!("{normalized}\r")
        }
    }
}

fn lock_recover<'a, T>(mutex: &'a Mutex<T>, label: &'static str) -> MutexGuard<'a, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::error!(lock = label, "Mutex poisoned; recovering inner state");
            poisoned.into_inner()
        }
    }
}

fn safe_parser_process(parser: &mut vt100::Parser, rows: u16, cols: u16, chunk: &[u8]) -> bool {
    let res = catch_unwind(AssertUnwindSafe(|| {
        parser.process(chunk);
    }));
    if res.is_err() {
        tracing::error!(
            rows,
            cols,
            chunk_len = chunk.len(),
            "vt100 parser panicked while processing PTY output; rebuilding parser"
        );
        *parser = vt100::Parser::new(rows, cols, PARSER_SCROLLBACK);
        return false;
    }
    true
}

fn safe_parser_resize(parser: &mut vt100::Parser, rows: u16, cols: u16) -> bool {
    let (old_rows, old_cols) = parser.screen().size();
    if cols < old_cols || rows < old_rows {
        // vt100 0.15.2 Row::resize truncates cells without clearing an orphaned trailing
        // wide-character cell at cols - 1 (later panicking in Row::clear_wide at row.rs:89),
        // and Grid::set_size does not clamp saved_pos on shrink. Rebuild at the new size.
        *parser = vt100::Parser::new(rows, cols, PARSER_SCROLLBACK);
        return true;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        parser.set_size(rows, cols);
    }));
    if res.is_err() {
        tracing::error!(
            old_rows,
            old_cols,
            rows,
            cols,
            "vt100 parser panicked while resizing; rebuilding parser"
        );
        *parser = vt100::Parser::new(rows, cols, PARSER_SCROLLBACK);
        return false;
    }
    true
}

pub(crate) fn default_session_title(shell: ShellKind, id: &str, owner: &str) -> String {
    let base = match shell {
        ShellKind::GitBash => format!("Git Bash ({id})"),
        ShellKind::Pwsh => format!("PowerShell 7 ({id})"),
        ShellKind::Cmd => format!("CMD ({id})"),
    };
    if owner == DEFAULT_OWNER {
        base
    } else {
        format!("[{owner}] {base}")
    }
}

struct SessionInner {
    id: String,
    owner: String,
    title: String,
    shell: ShellKind,
    state: CommandState,
    cwd: String,
    last_command: Option<String>,
    last_exit_code: Option<i32>,
    running_since: Option<Instant>,
    cols: u16,
    rows: u16,
    agent_input_locked: bool,
    version: u64,
    parser: vt100::Parser,
    raw_replay: VecDeque<u8>,
    clean_recent: VecDeque<u8>,
    clean_recent_total_bytes: u64,
    clean_recent_truncated: bool,
    /// Execution-scoped output capture: only chunks read while this
    /// run is active, so pre/post-run PTY output never mixes in.
    managed_output: VecDeque<u8>,
    managed_output_total_bytes: u64,
    managed_output_run_id: Option<u64>,
    command_history: VecDeque<CommandHistoryEntry>,
    next_run_id: u64,
    active_run_id: Option<u64>,
    /// Execution that exclusively owns this session via the executions
    /// API. Ownership is per-execution, not per-client: a previous
    /// execution's cancel/interrupt can never touch the next one.
    managed_by: Option<ManagedOwner>,
    /// Execution cancelled after submit claim but before the PTY
    /// payload write; its late prechecked write must be refused.
    managed_cancelled: Option<String>,
    /// Held from legacy preflight until submission completes, closing the
    /// race between legacy checks and managed reservation.
    submit_claim: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedOwner {
    pub client_id: String,
    pub execution_id: String,
}

/// Why a prechecked managed write did not complete. `NotExecuted` is
/// proven before any PTY write; `WriteUnknown` may have partially
/// written and must never be blindly retried.
#[derive(Debug)]
pub enum PrecheckedError {
    NotExecuted(String),
    WriteUnknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotFingerprint {
    state: CommandState,
    cwd: String,
    last_command: Option<String>,
    last_exit_code: Option<i32>,
    cols: u16,
    rows: u16,
    agent_input_locked: bool,
    screen_len: usize,
    screen_hash: u64,
    recent_len: usize,
    recent_hash: u64,
    recent_truncated: bool,
    recent_total_bytes: u64,
    history_len: usize,
    history_hash: u64,
}

fn hash_str(s: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    s.hash(&mut hasher);
    hasher.finish()
}

fn hash_history(entries: &[CommandHistoryEntry]) -> u64 {
    let mut hasher = DefaultHasher::new();
    for entry in entries {
        entry.id.hash(&mut hasher);
        entry.status.hash(&mut hasher);
        entry.exit_code.hash(&mut hasher);
        entry.finished_at.hash(&mut hasher);
    }
    hasher.finish()
}

impl SessionInner {
    fn bump_version(&mut self) -> u64 {
        self.version = self.version.saturating_add(1);
        self.version
    }

    fn record_history_entry(
        &mut self,
        command: String,
        source: String,
        started_at: String,
        finished_at: Option<String>,
        status: CommandRunStatus,
        exit_code: Option<i32>,
    ) -> u64 {
        let id = self.next_run_id;
        self.next_run_id = self.next_run_id.saturating_add(1);
        if self.command_history.len() >= MAX_COMMAND_HISTORY {
            self.command_history.pop_front();
        }
        self.command_history.push_back(CommandHistoryEntry {
            id,
            command,
            source,
            owner: self.owner.clone(),
            started_at,
            finished_at,
            status,
            exit_code,
        });
        id
    }

    fn finish_active_run(&mut self, exit_code: Option<i32>) -> bool {
        let Some(run_id) = self.active_run_id.take() else {
            return false;
        };
        if let Some(entry) = self
            .command_history
            .iter_mut()
            .rev()
            .find(|e| e.id == run_id)
        {
            entry.status = if exit_code == Some(0) {
                CommandRunStatus::Finished
            } else {
                CommandRunStatus::Failed
            };
            entry.finished_at = Some(Utc::now().to_rfc3339());
            entry.exit_code = exit_code;
            return true;
        }
        false
    }

    fn snapshot_fingerprint(snap: &SessionSnapshot) -> SnapshotFingerprint {
        SnapshotFingerprint {
            state: snap.state,
            cwd: snap.cwd.clone(),
            last_command: snap.last_command.clone(),
            last_exit_code: snap.last_exit_code,
            cols: snap.cols,
            rows: snap.rows,
            agent_input_locked: snap.agent_input_locked,
            screen_len: snap.screen_text.len(),
            screen_hash: hash_str(&snap.screen_text),
            recent_len: snap.recent_output.len(),
            recent_hash: hash_str(&snap.recent_output),
            recent_truncated: snap.recent_output_truncated,
            recent_total_bytes: snap.recent_output_total_bytes,
            history_len: snap.command_history.len(),
            history_hash: hash_history(&snap.command_history),
        }
    }

    fn snapshot_if_changed(
        &mut self,
        last_fp: &mut Option<SnapshotFingerprint>,
    ) -> Option<SessionSnapshot> {
        let mut snap = self.snapshot();
        let fp = Self::snapshot_fingerprint(&snap);
        if last_fp.as_ref() == Some(&fp) {
            return None;
        }
        snap.version = self.bump_version();
        *last_fp = Some(fp);
        Some(snap)
    }

    fn snapshot(&self) -> SessionSnapshot {
        let running_secs = if self.state == CommandState::Running {
            self.running_since.map(|t| t.elapsed().as_secs())
        } else {
            None
        };
        let screen_text = catch_unwind(AssertUnwindSafe(|| self.parser.screen().contents()))
            .unwrap_or_else(|_| {
                tracing::error!(
                    session_id = %self.id,
                    "vt100 screen().contents() panicked during snapshot"
                );
                String::new()
            });
        SessionSnapshot {
            id: self.id.clone(),
            owner: self.owner.clone(),
            title: self.title.clone(),
            shell: self.shell,
            state: self.state,
            cwd: self.cwd.clone(),
            last_command: self.last_command.clone(),
            last_exit_code: self.last_exit_code,
            running_secs,
            cols: self.cols,
            rows: self.rows,
            agent_input_locked: self.agent_input_locked,
            version: self.version,
            screen_text,
            recent_output: deque_to_lossy_string(&self.clean_recent),
            recent_output_truncated: self.clean_recent_truncated,
            recent_output_total_bytes: self.clean_recent_total_bytes,
            recent_output_shown_bytes: self.clean_recent.len() as u64,
            command_history: self.command_history.iter().cloned().collect(),
        }
    }
}

trait PtyResizer: Send {
    fn resize_pty(&self, size: PtySize) -> Result<(), String>;
}

impl PtyResizer for Box<dyn MasterPty + Send> {
    fn resize_pty(&self, size: PtySize) -> Result<(), String> {
        self.resize(size).map_err(|e| format!("Resize failed: {e}"))
    }
}

// One-way lifetime of an exact session object. A dedicated PTY pins its
// original anchor at publication. No lookup by name or mutable ownership.
#[derive(Clone, Default)]
struct Generation {
    revoked: Arc<std::sync::atomic::AtomicBool>,
    anchor: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl Generation {
    // Flags are monotonic and never reused. In the SeqCst order a successful
    // check linearizes at its first load: the second flag, if still clear,
    // was necessarily clear then too. Invalidation never waits for a writer.
    fn check(&self) -> Result<(), String> {
        use std::sync::atomic::Ordering::SeqCst;
        if self.revoked.load(SeqCst) || self.anchor.as_ref().is_some_and(|a| a.load(SeqCst)) {
            return Err("Binding generation unavailable".into());
        }
        Ok(())
    }

    fn invalidate(&self) {
        self.revoked
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

pub struct PtySession {
    generation: Generation,
    // Immutable once published, including between managed executions.
    dedicated: bool,
    inner: Arc<Mutex<SessionInner>>,
    master: Arc<Mutex<Box<dyn PtyResizer>>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    /// Serializes every PTY write with managed-ownership transitions
    /// (bind/release/interrupt/prechecked submit) so an ownership
    /// check and its IO are one controlled timing. Lock order:
    /// io_gate -> inner -> writer.
    io_gate: Arc<Mutex<()>>,
    child: Arc<Mutex<Box<dyn portable_pty::Child + Send + Sync>>>,
    tx: broadcast::Sender<ServerMessage>,
    audit: AuditLogger,
}

impl PtySession {
    pub(crate) fn is_dedicated(&self) -> bool {
        self.dedicated
    }

    #[cfg(test)]
    pub(crate) fn dedicate_mock(session: &mut Arc<Self>, anchor: Option<&Arc<Self>>) {
        Arc::get_mut(session)
            .expect("unpublished fixture")
            .generation
            .anchor = anchor.map(|s| s.generation.revoked.clone());
        Arc::get_mut(session)
            .expect("unpublished fixture")
            .dedicated = true;
    }

    pub(crate) fn generation_live(&self) -> bool {
        self.generation.check().is_ok()
    }

    pub(crate) fn revoke_binding(&self) {
        self.generation.invalidate();
    }

    pub fn snapshot(&self) -> SessionSnapshot {
        lock_recover(&self.inner, "session.snapshot").snapshot()
    }

    pub fn command_history(&self) -> Vec<CommandHistoryEntry> {
        lock_recover(&self.inner, "session.command_history")
            .command_history
            .iter()
            .cloned()
            .collect()
    }

    pub fn push_snapshot(&self) {
        let snap = self.snapshot();
        let _ = self.tx.send(ServerMessage::Snapshot { snapshot: snap });
    }

    fn send_notice(&self, level: &str, kind: &str, message: String, command_id: Option<u64>) {
        let (session_id, owner) = {
            let guard = lock_recover(&self.inner, "session.notice.identity");
            (guard.id.clone(), guard.owner.clone())
        };
        let _ = self.tx.send(ServerMessage::Notice {
            level: level.to_string(),
            message,
            session_id,
            owner,
            kind: kind.to_string(),
            command_id,
        });
    }

    pub fn replay_bytes(&self) -> String {
        let guard = lock_recover(&self.inner, "session.replay_bytes");
        deque_to_lossy_string(&guard.raw_replay)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ServerMessage> {
        self.tx.subscribe()
    }

    /// Raw terminal input from human interacting directly with the visual canvas.
    pub fn write_raw(&self, data: &str) -> Result<(), String> {
        let _gate = lock_recover(&self.io_gate, "session.write_raw.gate");
        {
            let guard = lock_recover(&self.inner, "session.write_raw.state");
            if guard.managed_by.is_some() {
                return Err(
                    "Session is managed by an executions client; legacy input is isolated."
                        .to_string(),
                );
            }
            if guard.state == CommandState::Exited {
                return Err("Session has already exited.".to_string());
            }
        }
        let mut writer = lock_recover(&self.writer, "session.write_raw.io");
        writer
            .write_all(data.as_bytes())
            .and_then(|_| writer.flush())
            .map_err(|e| format!("PTY write failed: {e}"))
    }

    /// Send Ctrl+C (0x03) to interrupt the foreground command.
    pub fn interrupt(&self) -> Result<(), String> {
        self.write_raw("\x03")?;
        self.send_notice(
            "info",
            "info",
            "Sent Ctrl+C (SIGINT) to active process.".to_string(),
            None,
        );
        Ok(())
    }

    /// Ctrl+C for the owning execution only; bypasses the legacy
    /// isolation check only, never policy/approval. A stale execution
    /// id is rejected, so cancelling a previous execution cannot
    /// interrupt the next one.
    pub fn interrupt_managed(&self, execution_id: &str) -> Result<(), String> {
        // Ownership check and Ctrl+C write are one gated timing:
        // bind/release/prechecked-submit cannot interleave, so a late
        // interrupt can never land on the next execution.
        let _gate = if self.dedicated {
            // A claimed write may be stalled. Cancellation is already recorded
            // by the registry; its driver handles completion or unknown outcome.
            self.io_gate
                .try_lock()
                .map_err(|_| "Dedicated IO pending".to_string())?
        } else {
            lock_recover(&self.io_gate, "session.interrupt_managed.gate")
        };
        let running = {
            let mut guard = lock_recover(&self.inner, "session.interrupt_managed.state");
            if guard.state == CommandState::Exited {
                return Err("Session has already exited.".to_string());
            }
            match &guard.managed_by {
                Some(owner) if owner.execution_id == execution_id => {}
                _ => return Err("Session is not owned by this execution.".to_string()),
            }
            if guard.state == CommandState::Idle {
                // Claimed but payload not yet written: record the
                // cancellation so the late prechecked write is
                // refused instead of executing after the cancel.
                guard.managed_cancelled = Some(execution_id.to_string());
                false
            } else {
                true
            }
        };
        if !running {
            return Ok(());
        }
        let mut writer = if self.dedicated {
            self.writer
                .try_lock()
                .map_err(|_| "Dedicated write pending".to_string())?
        } else {
            lock_recover(&self.writer, "session.interrupt_managed.io")
        };
        writer
            .write_all(b"\x03")
            .and_then(|_| writer.flush())
            .map_err(|e| format!("PTY write failed: {e}"))
    }

    fn clear_submit_claim(&self) {
        lock_recover(&self.inner, "session.clear_submit_claim").submit_claim = false;
    }

    pub fn managed_by(&self) -> Option<String> {
        lock_recover(&self.inner, "session.managed_by")
            .managed_by
            .as_ref()
            .map(|o| o.client_id.clone())
    }

    pub fn managed_execution_id(&self) -> Option<String> {
        lock_recover(&self.inner, "session.managed_execution_id")
            .managed_by
            .as_ref()
            .map(|o| o.execution_id.clone())
    }

    /// Release managed ownership iff it still belongs to `execution_id`.
    /// The controller's freeze path is `set_agent_lock`; this release is
    /// only invoked by the executions layer at a proven terminal state
    /// (or a submit that never persisted), never by legacy callers.
    pub fn release_managed(&self, execution_id: &str) -> bool {
        let _gate = lock_recover(&self.io_gate, "session.release_managed.gate");
        if self.dedicated && self.writer.try_lock().is_err() {
            return false;
        }
        let mut guard = lock_recover(&self.inner, "session.release_managed");
        match &guard.managed_by {
            Some(owner) if owner.execution_id == execution_id => {
                guard.managed_by = None;
                if guard.managed_cancelled.as_deref() == Some(execution_id) {
                    guard.managed_cancelled = None;
                }
                true
            }
            _ => false,
        }
    }

    /// Atomically bind this session to an executions client and reserve it
    /// for one execution: requires Idle, unlocked, no legacy submission in
    /// flight, and no different managing client.
    pub fn try_bind_managed(
        &self,
        client_id: &str,
        execution_id: &str,
    ) -> Result<SessionSnapshot, String> {
        let _gate = if self.dedicated {
            self.io_gate
                .try_lock()
                .map_err(|_| "Dedicated IO pending".to_string())?
        } else {
            lock_recover(&self.io_gate, "session.try_bind_managed.gate")
        };
        self.generation.check()?;
        let mut guard = lock_recover(&self.inner, "session.try_bind_managed");
        if let Some(owner) = &guard.managed_by {
            if owner.client_id != client_id || owner.execution_id != execution_id {
                return Err("Session is reserved by another execution.".to_string());
            }
            return Ok(guard.snapshot());
        }
        if guard.state == CommandState::Exited {
            return Err("Session has already exited.".to_string());
        }
        if guard.agent_input_locked {
            return Err("Agent input is locked by the user.".to_string());
        }
        if guard.submit_claim {
            return Err("A legacy submission is in flight for this session.".to_string());
        }
        if guard.state != CommandState::Idle {
            return Err("Session is not idle.".to_string());
        }
        guard.managed_cancelled = None;
        guard.managed_by = Some(ManagedOwner {
            client_id: client_id.to_string(),
            execution_id: execution_id.to_string(),
        });
        Ok(guard.snapshot())
    }

    /// Re-validate after approval, immediately before execution.
    pub fn managed_still_valid(&self, client_id: &str, execution_id: &str) -> bool {
        if !self.generation_live() {
            return false;
        }
        let guard = lock_recover(&self.inner, "session.managed_still_valid");
        guard
            .managed_by
            .as_ref()
            .is_some_and(|o| o.client_id == client_id && o.execution_id == execution_id)
            && guard.state == CommandState::Idle
            && !guard.agent_input_locked
            && !guard.submit_claim
    }

    /// Write a command already classified (and, when required, natively
    /// approved) by the executions layer. Atomically requires Idle and
    /// marks Running; returns the history run id for completion tracking.
    pub async fn run_command_prechecked(
        &self,
        command: String,
        source: String,
        client_id: &str,
        execution_id: &str,
        deadline: Instant,
    ) -> Result<u64, PrecheckedError> {
        // Mark-Running and the payload write are one gated timing
        // with interrupt/bind/release: a cancel either records
        // managed_cancelled first (write refused, never executes)
        // or waits for the gate and interrupts the running command.
        let inner = Arc::clone(&self.inner);
        let writer = Arc::clone(&self.writer);
        let gate = Arc::clone(&self.io_gate);
        let client_id = client_id.to_string();
        let execution_id = execution_id.to_string();
        let dedicated = self.dedicated;
        let generation = self.generation.clone();
        let worker = tokio::task::spawn_blocking(move || {
            let _gate = lock_recover(&gate, "session.run_prechecked.gate");
            generation.check().map_err(PrecheckedError::NotExecuted)?;
            // Total deadline is fixed at request receipt; time spent
            // waiting for io_gate counts. Expired here = no new write.
            if Instant::now() >= deadline {
                return Err(PrecheckedError::NotExecuted(
                    "Total deadline exceeded before PTY write; not executed.".to_string(),
                ));
            }
            let trimmed = command.trim().to_string();
            let (payload, run_id, mut output) = {
                let mut guard = lock_recover(&inner, "session.run_prechecked.mark");
                if !guard
                    .managed_by
                    .as_ref()
                    .is_some_and(|o| o.client_id == client_id && o.execution_id == execution_id)
                {
                    return Err(PrecheckedError::NotExecuted(
                        "Session is not owned by this execution.".to_string(),
                    ));
                }
                if guard.managed_cancelled.as_deref() == Some(execution_id.as_str()) {
                    return Err(PrecheckedError::NotExecuted(
                        "Execution was cancelled before PTY write.".to_string(),
                    ));
                }
                if guard.state != CommandState::Idle
                    || guard.agent_input_locked
                    || guard.submit_claim
                {
                    return Err(PrecheckedError::NotExecuted(
                        "Session is not idle/unlocked for managed execution.".to_string(),
                    ));
                }
                let payload = command_payload(guard.shell, &trimmed);
                let output = writer
                    .try_lock()
                    .map_err(|_| PrecheckedError::NotExecuted("Writer unavailable".into()))?;
                if Instant::now() >= deadline {
                    return Err(PrecheckedError::NotExecuted(
                        "Expired before dispatch".into(),
                    ));
                }
                // Irrevocable dispatch claim. Later invalidation cannot retract
                // these bytes, even if the physical write has not returned.
                generation.check().map_err(PrecheckedError::NotExecuted)?;
                guard.last_command = Some(trimmed.clone());
                guard.last_exit_code = None;
                guard.state = CommandState::Running;
                guard.running_since = Some(Instant::now());
                guard.clean_recent.clear();
                guard.clean_recent_total_bytes = 0;
                guard.clean_recent_truncated = false;
                guard.managed_output.clear();
                guard.managed_output_total_bytes = 0;
                guard.managed_output_run_id = None;
                let id = guard.record_history_entry(
                    trimmed.clone(),
                    source,
                    Utc::now().to_rfc3339(),
                    None,
                    CommandRunStatus::Running,
                    None,
                );
                guard.active_run_id = Some(id);
                guard.managed_output_run_id = Some(id);
                guard.bump_version();
                (payload, id, output)
            };
            // Dedicated handles are inaccessible to legacy IO. Only the writer
            // itself remains exclusive; release and interrupt probe it without
            // waiting. Ordinary sessions retain their existing gate ordering.
            if dedicated {
                drop(_gate);
            }
            let write_result = {
                output
                    .write_all(payload.as_bytes())
                    .and_then(|_| output.flush())
                    .map_err(|e| format!("Failed writing command to PTY: {e}"))
            };
            drop(output);
            if let Err(err) = write_result {
                let mut guard = lock_recover(&inner, "session.run_prechecked.write_err");
                if guard.state == CommandState::Running {
                    guard.state = CommandState::Idle;
                    guard.running_since = None;
                }
                if guard.active_run_id == Some(run_id) {
                    guard.finish_active_run(None);
                }
                guard.bump_version();
                // Partial write cannot be ruled out: outcome unknown,
                // caller must not blindly retry; session stays managed
                // (isolated) until the executions layer terminates it.
                return Err(PrecheckedError::WriteUnknown(err));
            }
            Ok(run_id)
        });
        // Dropping a blocking task cannot stop a claimed write. Never release
        // or retry on timeout, even if the worker returns successfully later.
        let result = if self.dedicated {
            tokio::time::timeout_at(deadline.into(), worker)
                .await
                .map_err(|_| {
                    PrecheckedError::WriteUnknown("Dedicated dispatch exceeded its deadline".into())
                })?
        } else {
            worker.await
        }
        .map_err(|e| {
            PrecheckedError::WriteUnknown(format!("Failed writing command to PTY: {e}"))
        })?;
        if result.is_ok() {
            self.push_snapshot();
        }
        result
    }

    #[cfg(test)]
    pub(crate) fn inject_output_for_test(&self, text: &str) {
        let mut guard = lock_recover(&self.inner, "session.inject_output_for_test");
        guard.clean_recent_total_bytes += text.len() as u64;
        push_clean_recent(&mut guard.clean_recent, text);
        if guard.managed_output_run_id.is_some()
            && guard.managed_output_run_id == guard.active_run_id
        {
            guard.managed_output_total_bytes += text.len() as u64;
            push_clean_recent(&mut guard.managed_output, text);
        }
    }

    /// Run-scoped output snapshot; None if `run_id` is not the captured run.
    pub fn managed_output(&self, run_id: u64) -> Option<(String, u64)> {
        let guard = lock_recover(&self.inner, "session.managed_output");
        if guard.managed_output_run_id != Some(run_id) {
            return None;
        }
        Some((
            deque_to_lossy_string(&guard.managed_output),
            guard.managed_output_total_bytes,
        ))
    }

    #[cfg(test)]
    pub(crate) fn finish_run_for_test(&self, exit_code: i32) {
        let mut guard = lock_recover(&self.inner, "session.finish_for_test");
        guard.last_exit_code = Some(exit_code);
        guard.finish_active_run(Some(exit_code));
        guard.state = CommandState::Idle;
        guard.running_since = None;
        guard.bump_version();
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        let cols = cols.clamp(20, 400);
        let rows = rows.clamp(6, 150);
        // Perform blocking ConPTY ResizePseudoConsole outside SessionInner lock
        // so the PTY reader can keep draining stdout without deadlocking.
        {
            let master = lock_recover(&self.master, "session.resize.master");
            master.resize_pty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })?;
        }
        let snap = {
            let mut guard = lock_recover(&self.inner, "session.resize.state");
            guard.cols = cols;
            guard.rows = rows;
            safe_parser_resize(&mut guard.parser, rows, cols);
            guard.bump_version();
            guard.snapshot()
        };
        let _ = self.tx.send(ServerMessage::Snapshot { snapshot: snap });
        Ok(())
    }

    pub fn set_agent_lock(&self, locked: bool) -> SessionSnapshot {
        let mut guard = lock_recover(&self.inner, "session.set_agent_lock");
        guard.agent_input_locked = locked;
        guard.bump_version();
        let snap = guard.snapshot();
        drop(guard);
        let _ = self.tx.send(ServerMessage::Snapshot {
            snapshot: snap.clone(),
        });
        snap
    }

    /// Structured command submission used by Muse Chrome Extension / Agent Control Panel.
    pub async fn run_command(
        &self,
        command: String,
        source: String,
    ) -> Result<SessionSnapshot, String> {
        let trimmed = command.trim().to_string();
        if trimmed.is_empty() {
            return Err("Command is empty.".to_string());
        }

        let (session_id, owner, title, cwd, locked, exited, shell) = {
            let mut guard = lock_recover(&self.inner, "session.run_command.preflight");
            if guard.managed_by.is_some() {
                return Err(
                    "Session is managed by an executions client; legacy submission is isolated."
                        .to_string(),
                );
            }
            if guard.submit_claim {
                return Err("Another submission is in flight for this session.".to_string());
            }
            guard.submit_claim = true;
            (
                guard.id.clone(),
                guard.owner.clone(),
                guard.title.clone(),
                guard.cwd.clone(),
                guard.agent_input_locked,
                guard.state == CommandState::Exited,
                guard.shell,
            )
        };

        if exited {
            self.clear_submit_claim();
            return Err("Session has already exited.".to_string());
        }
        if locked {
            self.clear_submit_claim();
            return Err("Agent input is locked by the user. Unlock Agent Mode first.".to_string());
        }

        let submitted_at = Utc::now().to_rfc3339();
        let decision = classify_submission(&command, shell);
        match decision.level {
            RiskLevel::Blocked => {
                self.audit.log(
                    &owner,
                    &session_id,
                    &source,
                    &cwd,
                    &trimmed,
                    &decision,
                    "blocked",
                );
                let snap = {
                    let mut guard = lock_recover(&self.inner, "session.run_command.blocked");
                    guard.record_history_entry(
                        trimmed.clone(),
                        source.clone(),
                        submitted_at.clone(),
                        Some(submitted_at),
                        CommandRunStatus::Blocked,
                        None,
                    );
                    guard.bump_version();
                    guard.snapshot()
                };
                let rule = decision.matched_rule.as_deref().unwrap_or("policy");
                let msg = format!("Blocked by security policy [{rule}]: {}", decision.reason);
                let _ = self.tx.send(ServerMessage::Snapshot { snapshot: snap });
                self.send_notice("error", "blocked", msg.clone(), None);
                self.clear_submit_claim();
                return Err(msg);
            }
            RiskLevel::NeedsApproval => {
                {
                    let mut guard = lock_recover(&self.inner, "session.run_command.approval");
                    guard.state = CommandState::AwaitingApproval;
                    guard.bump_version();
                    let snap = guard.snapshot();
                    let _ = self.tx.send(ServerMessage::Snapshot { snapshot: snap });
                }
                let rule = decision.matched_rule.as_deref().unwrap_or("policy");
                self.send_notice(
                    "warn",
                    "approval",
                    format!(
                        "Waiting for native Windows approval [{rule}]: {}",
                        decision.reason
                    ),
                    None,
                );

                let approved = self
                    .audit
                    .request_native_approval(
                        owner.clone(),
                        session_id.clone(),
                        title,
                        cwd.clone(),
                        trimmed.clone(),
                        decision.reason.clone(),
                    )
                    .await;

                if !approved {
                    let denied_at = Utc::now().to_rfc3339();
                    let snap = {
                        let mut guard = lock_recover(&self.inner, "session.run_command.denied");
                        guard.state = CommandState::Idle;
                        guard.record_history_entry(
                            trimmed.clone(),
                            source.clone(),
                            submitted_at,
                            Some(denied_at),
                            CommandRunStatus::Denied,
                            None,
                        );
                        guard.bump_version();
                        guard.snapshot()
                    };
                    self.audit.log(
                        &owner,
                        &session_id,
                        &source,
                        &cwd,
                        &trimmed,
                        &decision,
                        "denied",
                    );
                    let _ = self.tx.send(ServerMessage::Snapshot { snapshot: snap });
                    self.send_notice(
                        "warn",
                        "denied",
                        "High-risk command denied in native approval dialog.".to_string(),
                        None,
                    );
                    self.clear_submit_claim();
                    return Err("Command denied by native Windows approval dialog.".to_string());
                }

                self.audit.log(
                    &owner,
                    &session_id,
                    &source,
                    &cwd,
                    &trimmed,
                    &decision,
                    "approved",
                );
            }
            RiskLevel::Safe => {
                self.audit.log(
                    &owner,
                    &session_id,
                    &source,
                    &cwd,
                    &trimmed,
                    &decision,
                    "allowed",
                );
            }
        }

        let started_at = Utc::now().to_rfc3339();
        let run_id = {
            let mut guard = lock_recover(&self.inner, "session.run_command.mark_running");
            guard.last_command = Some(trimmed.clone());
            guard.last_exit_code = None;
            guard.state = CommandState::Running;
            guard.running_since = Some(Instant::now());
            guard.clean_recent.clear();
            guard.clean_recent_total_bytes = 0;
            guard.clean_recent_truncated = false;
            guard.managed_output.clear();
            guard.managed_output_total_bytes = 0;
            guard.managed_output_run_id = None;
            let id = guard.record_history_entry(
                trimmed.clone(),
                source,
                started_at,
                None,
                CommandRunStatus::Running,
                None,
            );
            guard.active_run_id = Some(id);
            guard.bump_version();
            id
        };

        // Encoded single-line payload (Pwsh/Git Bash) preserves internal
        // newlines and the first character; raw LF is not Enter in PSReadLine
        // and used to collapse multi-line scripts. Write outside the lock.
        let payload = command_payload(shell, &trimmed);
        let writer = Arc::clone(&self.writer);
        let gate = Arc::clone(&self.io_gate);
        let write_result = tokio::task::spawn_blocking(move || {
            let _gate = lock_recover(&gate, "session.run_command.gate");
            let mut guard = lock_recover(&writer, "session.run_command.write");
            guard
                .write_all(payload.as_bytes())
                .and_then(|_| guard.flush())
                .map_err(|e| format!("Failed writing command to PTY: {e}"))
        })
        .await
        .map_err(|e| format!("Failed writing command to PTY: {e}"))
        .and_then(|res| res);

        if let Err(err) = write_result {
            let snap = {
                let mut guard = lock_recover(&self.inner, "session.run_command.write_err");
                if guard.state == CommandState::Running {
                    guard.state = CommandState::Idle;
                    guard.running_since = None;
                }
                if guard.active_run_id == Some(run_id) {
                    guard.finish_active_run(None);
                }
                guard.bump_version();
                guard.snapshot()
            };
            let _ = self.tx.send(ServerMessage::Snapshot { snapshot: snap });
            self.clear_submit_claim();
            return Err(err);
        }
        self.clear_submit_claim();

        let snap = self.snapshot();
        let _ = self.tx.send(ServerMessage::Snapshot {
            snapshot: snap.clone(),
        });
        Ok(snap)
    }

    pub fn kill(&self) {
        self.revoke_binding();
        {
            let mut child = lock_recover(&self.child, "session.kill.child");
            let _ = child.kill();
        }
        let mut guard = lock_recover(&self.inner, "session.kill.state");
        guard.finish_active_run(None);
        guard.state = CommandState::Exited;
        guard.bump_version();
    }
}

#[derive(Clone)]
pub struct SessionManager {
    sessions: Arc<Mutex<HashMap<String, Arc<PtySession>>>>,
    state_dir: PathBuf,
    default_cwd: PathBuf,
    audit: AuditLogger,
}

impl SessionManager {
    pub fn new(state_dir: PathBuf, default_cwd: PathBuf, audit: AuditLogger) -> Self {
        let _ = fs::create_dir_all(&state_dir);
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            state_dir,
            default_cwd,
            audit,
        }
    }

    #[cfg(test)]
    pub fn list(&self) -> Vec<SessionSnapshot> {
        self.list_by_owner(None)
    }

    pub fn list_by_owner(&self, owner: Option<&str>) -> Vec<SessionSnapshot> {
        let owner_filter = owner.map(str::trim).filter(|s| !s.is_empty());
        let sessions: Vec<Arc<PtySession>> = {
            let guard = lock_recover(&self.sessions, "session_manager.list");
            guard
                .values()
                .filter(|s| !s.is_dedicated())
                .cloned()
                .collect()
        };
        let mut items: Vec<SessionSnapshot> = sessions
            .iter()
            .map(|s| s.snapshot())
            .filter(|snap| owner_filter.is_none_or(|o| snap.owner == o))
            .collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        items
    }

    #[cfg(test)]
    pub(crate) fn insert_for_test(&self, id: String, session: Arc<PtySession>) {
        if let Some(old) = self.get_for_execution(&id) {
            old.revoke_binding();
        }
        lock_recover(&self.sessions, "session_manager.insert_for_test").insert(id, session);
    }

    /// Publish only a preallocated dedicated session. The map lock serializes
    /// fresh-name reservation with ordinary session insertion and removal.
    pub(crate) fn publish_dedicated(
        &self,
        session: &Arc<PtySession>,
        anchor: Option<&Arc<PtySession>>,
    ) -> bool {
        if session.generation.check().is_err() {
            return false;
        };
        match (&session.generation.anchor, anchor) {
            (None, None) => {}
            (Some(pin), Some(s)) if Arc::ptr_eq(pin, &s.generation.revoked) => {}
            _ => return false,
        }
        let target = session.snapshot();
        let mut map = lock_recover(&self.sessions, "session_manager.publish_dedicated");
        if !session.is_dedicated()
            || map.contains_key(&target.id)
            || target.state != CommandState::Idle
            || target.agent_input_locked
        {
            return false;
        }
        if let Some(existing) = anchor {
            let snap = existing.snapshot();
            if existing.is_dedicated()
                || snap.owner != target.owner
                || snap.state == CommandState::Exited
                || !map
                    .get(&snap.id)
                    .is_some_and(|live| Arc::ptr_eq(existing, live))
            {
                return false;
            }
        } else if map.values().any(|s| s.snapshot().owner == target.owner) {
            return false;
        }
        map.insert(target.id, Arc::clone(session));
        true
    }

    /// Legacy REST and WS must not acquire a dedicated handle, even when idle.
    pub fn get(&self, id: &str) -> Option<Arc<PtySession>> {
        self.get_for_execution(id).filter(|s| !s.is_dedicated())
    }

    pub(crate) fn get_for_execution(&self, id: &str) -> Option<Arc<PtySession>> {
        lock_recover(&self.sessions, "session_manager.get")
            .get(id)
            .cloned()
    }

    pub fn remove(&self, id: &str) -> bool {
        let Some(original) = self.get(id) else {
            return false;
        };
        // Wait only on this generation, without holding the map lock.
        original.revoke_binding();
        let removed = {
            let mut map = lock_recover(&self.sessions, "session_manager.remove");
            if !map.get(id).is_some_and(|s| Arc::ptr_eq(&original, s)) {
                return false;
            }
            map.remove(id)
        };
        if let Some(sess) = removed {
            sess.kill();
            true
        } else {
            false
        }
    }

    pub fn create(
        &self,
        shell: ShellKind,
        title: Option<String>,
        cwd: Option<String>,
        owner: Option<String>,
        cols: u16,
        rows: u16,
    ) -> Result<Arc<PtySession>, String> {
        let cols = cols.clamp(40, 300);
        let rows = rows.clamp(10, 120);
        let owner = normalize_owner(owner.as_deref());
        let cwd_path = cwd
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .unwrap_or_else(|| self.default_cwd.clone());

        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| format!("openpty failed: {e}"))?;

        let cmd = build_shell_command(shell, &cwd_path, &self.state_dir)?;
        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| format!("spawn shell failed: {e}"))?;
        drop(pair.slave);

        let reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| format!("clone pty reader failed: {e}"))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| format!("take pty writer failed: {e}"))?;

        let id = Uuid::new_v4().simple().to_string()[..8].to_string();
        let title = title
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| default_session_title(shell, &id, &owner));

        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let inner = Arc::new(Mutex::new(SessionInner {
            id: id.clone(),
            owner,
            title,
            shell,
            state: CommandState::Idle,
            cwd: cwd_path.to_string_lossy().into_owned(),
            last_command: None,
            last_exit_code: None,
            running_since: None,
            cols,
            rows,
            agent_input_locked: false,
            version: 1,
            parser: vt100::Parser::new(rows, cols, PARSER_SCROLLBACK),
            raw_replay: VecDeque::with_capacity(8192),
            clean_recent: VecDeque::with_capacity(8192),
            clean_recent_total_bytes: 0,
            clean_recent_truncated: false,
            managed_output: VecDeque::new(),
            managed_output_total_bytes: 0,
            managed_output_run_id: None,
            command_history: VecDeque::new(),
            next_run_id: 1,
            active_run_id: None,
            managed_by: None,
            managed_cancelled: None,
            submit_claim: false,
        }));

        let generation = Generation::default();
        spawn_pty_reader(reader, Arc::clone(&inner), tx.clone(), generation.clone());

        let session = Arc::new(PtySession {
            generation,
            dedicated: false,
            inner,
            master: Arc::new(Mutex::new(Box::new(pair.master))),
            writer: Arc::new(Mutex::new(writer)),
            io_gate: Arc::new(Mutex::new(())),
            child: Arc::new(Mutex::new(child)),
            tx,
            audit: self.audit.clone(),
        });
        let mut map = lock_recover(&self.sessions, "session_manager.create");
        if map.contains_key(&id) {
            drop(map);
            session.kill();
            return Err("Session id collision".into());
        }
        map.insert(id, Arc::clone(&session));
        Ok(session)
    }
}

fn spawn_pty_reader(
    mut reader: Box<dyn Read + Send>,
    inner: Arc<Mutex<SessionInner>>,
    tx: broadcast::Sender<ServerMessage>,
    generation: Generation,
) {
    // Stage 1: dedicated blocking reader thread drains ConPTY stdout without
    // acquiring SessionInner, forwarding raw chunks into a bounded sync_channel.
    let (chunk_tx, chunk_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(READER_CHANNEL_CAPACITY);
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if chunk_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
        generation.invalidate();
    });

    // Stage 2: coalescer thread processes chunks and flushes pending_out on a
    // 16ms timeout when buffered (sleeping via blocking recv() when idle).
    std::thread::spawn(move || {
        let mut scanner = OscScanner::new();
        let mut text_cleaner = AnsiTextCleaner::new();
        let mut pending_out: Vec<u8> = Vec::with_capacity(8192);
        let mut pending_since: Option<Instant> = None;
        let mut last_snapshot_push = Instant::now();
        let mut last_snapshot_fp: Option<SnapshotFingerprint> = None;

        loop {
            let recv_result = match pending_since {
                None => chunk_rx
                    .recv()
                    .map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected),
                Some(since) => {
                    let remaining = OUTPUT_COALESCE_INTERVAL.saturating_sub(since.elapsed());
                    chunk_rx.recv_timeout(remaining)
                }
            };

            match recv_result {
                Ok(chunk_vec) => {
                    let chunk = chunk_vec.as_slice();
                    let events = scanner.feed(chunk);
                    let clean_chunk = text_cleaner.feed(chunk);
                    let mut important_event = false;

                    {
                        let mut guard = lock_recover(&inner, "pty_reader.chunk");
                        let (rows, cols) = (guard.rows, guard.cols);
                        safe_parser_process(&mut guard.parser, rows, cols, chunk);
                        push_raw_replay(&mut guard.raw_replay, chunk);
                        guard.clean_recent_total_bytes = guard
                            .clean_recent_total_bytes
                            .saturating_add(clean_chunk.len() as u64);
                        if push_clean_recent(&mut guard.clean_recent, &clean_chunk) {
                            guard.clean_recent_truncated = true;
                        }
                        if guard.state == CommandState::Running
                            && guard.managed_output_run_id.is_some()
                            && guard.managed_output_run_id == guard.active_run_id
                        {
                            guard.managed_output_total_bytes = guard
                                .managed_output_total_bytes
                                .saturating_add(clean_chunk.len() as u64);
                            push_clean_recent(&mut guard.managed_output, &clean_chunk);
                        }

                        for ev in events {
                            match ev {
                                OscEvent::PromptStart => {
                                    if guard.state != CommandState::AwaitingApproval {
                                        guard.state = CommandState::Idle;
                                        guard.running_since = None;
                                    }
                                    important_event = true;
                                }
                                OscEvent::CommandStart => {}
                                OscEvent::CommandExecuted => {
                                    guard.state = CommandState::Running;
                                    guard.running_since = Some(Instant::now());
                                    important_event = true;
                                }
                                OscEvent::CommandFinished(code) => {
                                    guard.last_exit_code = code;
                                    guard.finish_active_run(code);
                                    if guard.state != CommandState::AwaitingApproval {
                                        guard.state = CommandState::Idle;
                                        guard.running_since = None;
                                    }
                                    important_event = true;
                                }
                                OscEvent::CwdChanged(new_cwd) => {
                                    guard.cwd = new_cwd;
                                    important_event = true;
                                }
                            }
                        }
                    }

                    if pending_out.is_empty() {
                        pending_since = Some(Instant::now());
                    }
                    pending_out.extend_from_slice(chunk);

                    // Coalesce bursts up to 64KB or 16ms so multi-MB output does not
                    // flood the broadcast channel; flush immediately on OSC events.
                    let should_flush = pending_out.len() >= OUTPUT_COALESCE_MAX_BYTES
                        || important_event
                        || pending_since
                            .map(|s| s.elapsed() >= OUTPUT_COALESCE_INTERVAL)
                            .unwrap_or(false);
                    if should_flush {
                        let data = drain_pending_output_utf8(&mut pending_out);
                        pending_since = if pending_out.is_empty() {
                            None
                        } else {
                            Some(Instant::now())
                        };
                        if !data.is_empty() {
                            let _ = tx.send(ServerMessage::Output { data });
                        }
                    }

                    if important_event || last_snapshot_push.elapsed() >= Duration::from_millis(250)
                    {
                        let maybe_snap = lock_recover(&inner, "pty_reader.snapshot")
                            .snapshot_if_changed(&mut last_snapshot_fp);
                        last_snapshot_push = Instant::now();
                        if let Some(snap) = maybe_snap {
                            let _ = tx.send(ServerMessage::Snapshot { snapshot: snap });
                        }
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if !pending_out.is_empty() {
                        let data = drain_pending_output_utf8(&mut pending_out);
                        if !data.is_empty() {
                            let _ = tx.send(ServerMessage::Output { data });
                        }
                    }
                    pending_since = None;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    let trailing_clean = text_cleaner.flush();
                    if !pending_out.is_empty() {
                        let data = String::from_utf8_lossy(&pending_out).into_owned();
                        pending_out.clear();
                        let _ = tx.send(ServerMessage::Output { data });
                    }
                    let snap = {
                        let mut guard = lock_recover(&inner, "pty_reader.eof");
                        guard.clean_recent_total_bytes = guard
                            .clean_recent_total_bytes
                            .saturating_add(trailing_clean.len() as u64);
                        if push_clean_recent(&mut guard.clean_recent, &trailing_clean) {
                            guard.clean_recent_truncated = true;
                        }
                        guard.finish_active_run(None);
                        guard.state = CommandState::Exited;
                        guard.bump_version();
                        guard.snapshot()
                    };
                    let _ = tx.send(ServerMessage::Snapshot { snapshot: snap });
                    break;
                }
            }
        }
    });
}

fn build_shell_command(
    shell: ShellKind,
    cwd: &Path,
    state_dir: &Path,
) -> Result<CommandBuilder, String> {
    let mut cmd = match shell {
        ShellKind::GitBash => {
            let bash_exe = resolve_git_bash().ok_or_else(|| {
                "Git Bash (bash.exe) not found on this Windows machine.".to_string()
            })?;
            let rc_path = write_bash_integration_rc(state_dir)?;
            let mut c = CommandBuilder::new(bash_exe);
            c.arg("--rcfile");
            c.arg(rc_path.to_string_lossy().replace('\\', "/"));
            c.arg("-i");
            c
        }
        ShellKind::Pwsh => {
            let pwsh_exe = resolve_pwsh();
            let bootstrap = r#"[Console]::InputEncoding=[System.Text.UTF8Encoding]::new($false);[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);$global:__cwt_orig_prompt=$function:prompt;function global:prompt{$ok=$?;$lec=$LASTEXITCODE;$force=$global:__cwt_force_exit;$global:__cwt_force_exit=$null;$ec=if($force){$force}elseif($ok){0}elseif($lec){$lec}else{1};$e=[char]27;$b=[char]7;$p=(Get-Location).ProviderPath;[Console]::Write("$e]133;D;$ec$b$e]9;9;$p$b$e]133;A$b");"PS $p> "}"#;
            let mut c = CommandBuilder::new(pwsh_exe);
            c.arg("-NoLogo");
            c.arg("-NoExit");
            c.arg("-Command");
            c.arg(bootstrap);
            c
        }
        ShellKind::Cmd => {
            let mut c = CommandBuilder::new("cmd.exe");
            // Process-local PROMPT injection (no registry/profile changes):
            // emits OSC 133;D (command finished; native cmd PROMPT has no %ERRORLEVEL% code),
            // OSC 9;9;<cwd> via $P, and OSC 133;A via ST ($E\).
            c.env("PROMPT", "$E]133;D$E\\$E]9;9;$P$E\\$E]133;A$E\\$P$G");
            c.arg("/K");
            c.arg("chcp 65001 >nul");
            c
        }
    };

    cmd.cwd(cwd);
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    cmd.env("LANG", "en_US.UTF-8");
    cmd.env("PYTHONUTF8", "1");
    Ok(cmd)
}

fn resolve_git_bash() -> Option<String> {
    let candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
    ];
    for p in candidates {
        if Path::new(p).exists() {
            return Some(p.to_string());
        }
    }
    None
}

fn resolve_pwsh() -> String {
    let candidates = [
        r"C:\Program Files\PowerShell\7\pwsh.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    ];
    for p in candidates {
        if Path::new(p).exists() {
            return p.to_string();
        }
    }
    "pwsh.exe".to_string()
}

fn write_bash_integration_rc(state_dir: &Path) -> Result<PathBuf, String> {
    let rc_path = state_dir.join("bash-integration.rc");
    let script = r#"# Auto-generated by chrome-win-terminal for OSC 133 + OSC 9;9 integration
if [ -f "$HOME/.bashrc" ]; then
    source "$HOME/.bashrc"
fi

__cwt_precmd() {
    local exit_code=$?
    local win_cwd
    win_cwd="$(pwd -W 2>/dev/null || pwd)"
    printf '\033]133;D;%s\007\033]9;9;%s\007\033]133;A\007' "$exit_code" "$win_cwd"
}

PS0='\033]133;C\007'
if [ -n "$PROMPT_COMMAND" ]; then
    PROMPT_COMMAND="__cwt_precmd; $PROMPT_COMMAND"
else
    PROMPT_COMMAND="__cwt_precmd"
fi
export PS1='\[\033[32m\]\u@\h \[\033[33m\]\w\[\033[0m\]\n$ '
"#;
    fs::write(&rc_path, script).map_err(|e| format!("Failed writing bash rc: {e}"))?;
    Ok(rc_path)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use portable_pty::{Child, ChildKiller, ExitStatus};
    use std::io::Cursor;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Clone)]
    struct SharedVecWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedVecWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[derive(Debug, Clone)]
    struct MockChild {
        killed: Arc<AtomicBool>,
    }

    impl ChildKiller for MockChild {
        fn kill(&mut self) -> std::io::Result<()> {
            self.killed.store(true, Ordering::SeqCst);
            Ok(())
        }

        fn clone_killer(&self) -> Box<dyn ChildKiller + Send + Sync> {
            Box::new(self.clone())
        }
    }

    impl Child for MockChild {
        fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
            if self.killed.load(Ordering::SeqCst) {
                Ok(Some(ExitStatus::with_exit_code(1)))
            } else {
                Ok(None)
            }
        }

        fn wait(&mut self) -> std::io::Result<ExitStatus> {
            Ok(ExitStatus::with_exit_code(0))
        }

        fn process_id(&self) -> Option<u32> {
            None
        }

        #[cfg(windows)]
        fn as_raw_handle(&self) -> Option<std::os::windows::io::RawHandle> {
            None
        }
    }

    struct MockMaster;

    impl PtyResizer for MockMaster {
        fn resize_pty(&self, _size: PtySize) -> Result<(), String> {
            Ok(())
        }
    }

    pub(crate) fn build_mock_session_with_owner(
        id: &str,
        owner: Option<&str>,
        shell: ShellKind,
        audit: AuditLogger,
    ) -> (Arc<PtySession>, Arc<Mutex<Vec<u8>>>, Arc<AtomicBool>) {
        let owner = normalize_owner(owner);
        let written = Arc::new(Mutex::new(Vec::new()));
        let killed = Arc::new(AtomicBool::new(false));
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let inner = Arc::new(Mutex::new(SessionInner {
            id: id.to_string(),
            title: default_session_title(shell, id, &owner),
            owner,
            shell,
            state: CommandState::Idle,
            cwd: ".".to_string(),
            last_command: None,
            last_exit_code: None,
            running_since: None,
            cols: 120,
            rows: 24,
            agent_input_locked: false,
            version: 1,
            parser: vt100::Parser::new(24, 120, PARSER_SCROLLBACK),
            raw_replay: VecDeque::new(),
            clean_recent: VecDeque::new(),
            clean_recent_total_bytes: 0,
            clean_recent_truncated: false,
            managed_output: VecDeque::new(),
            managed_output_total_bytes: 0,
            managed_output_run_id: None,
            command_history: VecDeque::new(),
            next_run_id: 1,
            active_run_id: None,
            managed_by: None,
            managed_cancelled: None,
            submit_claim: false,
        }));

        let session = Arc::new(PtySession {
            generation: Generation::default(),
            dedicated: false,
            inner,
            master: Arc::new(Mutex::new(Box::new(MockMaster))),
            writer: Arc::new(Mutex::new(Box::new(SharedVecWriter(Arc::clone(&written))))),
            io_gate: Arc::new(Mutex::new(())),
            child: Arc::new(Mutex::new(Box::new(MockChild {
                killed: Arc::clone(&killed),
            }))),
            tx,
            audit,
        });
        (session, written, killed)
    }

    pub(crate) fn simulate_eof(sess: &PtySession) {
        spawn_pty_reader(
            Box::new(std::io::empty()),
            sess.inner.clone(),
            sess.tx.clone(),
            sess.generation.clone(),
        );
    }

    pub(crate) fn block_writer(
        sess: &PtySession,
        sink: Arc<Mutex<Vec<u8>>>,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        struct Stalled {
            entered: Option<tokio::sync::oneshot::Sender<()>>,
            release: std::sync::mpsc::Receiver<()>,
            sink: Arc<Mutex<Vec<u8>>>,
        }
        impl Write for Stalled {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if let Some(tx) = self.entered.take() {
                    let _ = tx.send(());
                    self.release
                        .recv_timeout(Duration::from_secs(8))
                        .map_err(std::io::Error::other)?;
                }
                self.sink.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (tx, entered) = tokio::sync::oneshot::channel();
        let (release, rx) = std::sync::mpsc::channel();
        *sess.writer.lock().unwrap() = Box::new(Stalled {
            entered: Some(tx),
            release: rx,
            sink,
        });
        (entered, release)
    }

    fn build_mock_session(
        id: &str,
        audit: AuditLogger,
    ) -> (Arc<PtySession>, Arc<Mutex<Vec<u8>>>, Arc<AtomicBool>) {
        build_mock_session_with_owner(id, None, ShellKind::GitBash, audit)
    }

    #[test]
    fn vt100_shrink_cols_with_wide_char_at_boundary_does_not_panic() {
        let mut parser = vt100::Parser::new(32, 120, PARSER_SCROLLBACK);
        // 65 ASCII bytes occupy cols 0..=64; '中' occupies cols 65..=66.
        let mut line = vec![b'a'; 65];
        line.extend_from_slice("中".as_bytes());
        assert!(safe_parser_process(&mut parser, 32, 120, &line));

        // Shrink to 66 cols (the exact width where col 65 previously held an orphaned wide cell).
        assert!(safe_parser_resize(&mut parser, 24, 66));
        assert_eq!(parser.screen().size(), (24, 66));

        // Feed erase/delete/overwrite sequences targeting col 65 and full screen.
        for seq in [
            b"\x1b[1;66H\x1b[K".as_slice(),
            b"\x1b[1;1H\x1b[2J".as_slice(),
            b"\x1b[1;66H\x1b[X".as_slice(),
            b"\x1b[1;66H\x1b[P".as_slice(),
            b"\x1b[1;66Ha".as_slice(),
        ] {
            assert!(safe_parser_process(&mut parser, 24, 66, seq));
        }

        // Also verify saved_pos out-of-bounds after shrinking both rows and cols.
        let mut saved_parser = vt100::Parser::new(32, 120, PARSER_SCROLLBACK);
        assert!(safe_parser_process(
            &mut saved_parser,
            32,
            120,
            b"\x1b[30;100H\x1b7"
        ));
        assert!(safe_parser_resize(&mut saved_parser, 20, 66));
        assert!(safe_parser_process(
            &mut saved_parser,
            20,
            66,
            b"\x1b8\x1b[P\x1b[Kok"
        ));
    }

    #[test]
    fn safe_parser_process_catches_raw_vt100_oob_panic_and_rebuilds() {
        let mut parser = vt100::Parser::new(24, 120, PARSER_SCROLLBACK);
        let mut line = vec![b'a'; 65];
        line.extend_from_slice("中".as_bytes());
        parser.process(&line);
        // Intentionally call raw vt100::Parser::set_size to recreate the row.rs:89:28 trigger.
        parser.set_size(24, 66);

        // safe_parser_process must catch the panic and rebuild cleanly instead of unwinding.
        let ok = safe_parser_process(&mut parser, 24, 66, b"\x1b[1;66H\x1b[K");
        assert!(!ok, "expected raw vt100 0.15.2 panic to be caught");

        assert!(safe_parser_process(&mut parser, 24, 66, b"recovered"));
        assert!(parser.screen().contents().contains("recovered"));
    }

    #[test]
    fn lock_recover_recovers_poisoned_mutex() {
        let m = Arc::new(Mutex::new(41usize));
        let m_clone = Arc::clone(&m);
        let res = std::thread::spawn(move || {
            let mut g = m_clone.lock().unwrap();
            *g = 42;
            panic!("intentional poison");
        })
        .join();
        assert!(res.is_err());

        let guard = lock_recover(&m, "test.poison");
        assert_eq!(*guard, 42);
    }

    #[tokio::test]
    async fn poisoned_session_recovers_and_preserves_manager_and_sibling() {
        let tmp_dir = std::env::temp_dir().join(format!("cwt-p0-test-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let manager = SessionManager::new(tmp_dir.clone(), tmp_dir.clone(), audit.clone());

        let (sess_a, written_a, killed_a) = build_mock_session("sess-a", audit.clone());
        let (sess_b, written_b, _killed_b) = build_mock_session("sess-b", audit);
        {
            let mut map = lock_recover(&manager.sessions, "test.insert");
            map.insert("sess-a".to_string(), Arc::clone(&sess_a));
            map.insert("sess-b".to_string(), Arc::clone(&sess_b));
        }

        // Poison sess_a.inner in a background thread.
        let inner_a = Arc::clone(&sess_a.inner);
        let join_res = std::thread::spawn(move || {
            let _guard = inner_a.lock().unwrap();
            panic!("simulated panic while holding SessionInner mutex");
        })
        .join();
        assert!(join_res.is_err());
        assert!(sess_a.inner.is_poisoned());

        // All session operations recover cleanly without panicking.
        assert_eq!(sess_a.snapshot().id, "sess-a");
        assert!(sess_a.replay_bytes().is_empty());
        assert!(sess_a.write_raw("echo ok\r").is_ok());
        assert!(sess_a.resize(66, 24).is_ok());
        let run_snap = sess_a
            .run_command("echo hi".to_string(), "unit_test".to_string())
            .await
            .expect("run_command should recover from poisoned mutex");
        assert_eq!(run_snap.state, CommandState::Running);
        assert_eq!(
            String::from_utf8_lossy(&written_a.lock().unwrap()),
            "echo ok\reval \"$(printf %s 'ZWNobyBoaQ==' | base64 -d)\"\r"
        );

        // Manager listing and sibling session remain healthy.
        let list = manager.list();
        assert_eq!(list.len(), 2);
        assert!(!manager.sessions.is_poisoned());
        assert!(sess_b.write_raw("cd\r").is_ok());
        assert_eq!(String::from_utf8_lossy(&written_b.lock().unwrap()), "cd\r");

        // Removing a poisoned session still kills its child process.
        assert!(manager.remove("sess-a"));
        assert!(killed_a.load(Ordering::SeqCst));
        assert_eq!(sess_a.snapshot().state, CommandState::Exited);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn session_manager_list_releases_global_lock_before_snapshot() {
        let tmp_dir = std::env::temp_dir().join(format!("cwt-p0-lock-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let manager = SessionManager::new(tmp_dir.clone(), tmp_dir.clone(), audit.clone());

        let (sess_a, _, _) = build_mock_session("sess-a", audit.clone());
        let (sess_b, _, _) = build_mock_session("sess-b", audit);
        {
            let mut map = lock_recover(&manager.sessions, "test.insert");
            map.insert("sess-a".to_string(), Arc::clone(&sess_a));
            map.insert("sess-b".to_string(), Arc::clone(&sess_b));
        }

        // Hold sess_a.inner so manager.list() blocks on sess_a.snapshot().
        let hold_a = lock_recover(&sess_a.inner, "test.hold_a");
        let manager_clone = manager.clone();
        let list_handle = std::thread::spawn(move || manager_clone.list());

        // Give the thread time to clone sessions, drop manager.sessions, and block on sess_a.
        std::thread::sleep(Duration::from_millis(40));

        // Global sessions lock must NOT be held while list() is waiting on sess_a.snapshot().
        assert!(
            manager.sessions.try_lock().is_ok(),
            "SessionManager::list must release global sessions lock before calling snapshot()"
        );
        assert!(manager.get("sess-b").is_some());

        drop(hold_a);
        let snaps = list_handle.join().expect("list thread should succeed");
        assert_eq!(snaps.len(), 2);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn pty_reader_survives_vt100_panic_and_continues_streaming() {
        let tmp_dir =
            std::env::temp_dir().join(format!("cwt-p0-reader-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, _, _) = build_mock_session("sess-reader", audit);

        // Pre-seed the raw vt100 0.15.2 corrupted wide-char state at col 65 (len 66).
        {
            let mut guard = lock_recover(&sess.inner, "test.seed");
            let mut line = vec![b'a'; 65];
            line.extend_from_slice("中".as_bytes());
            guard.parser.process(&line);
            guard.cols = 66;
            guard.rows = 24;
            guard.parser.set_size(24, 66);
        }

        // Feed a chunk that triggers row.rs:89:28 followed by normal text.
        struct TwoChunkReader {
            chunks: Vec<Vec<u8>>,
            idx: usize,
        }
        impl Read for TwoChunkReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.idx >= self.chunks.len() {
                    return Ok(0);
                }
                let data = &self.chunks[self.idx];
                self.idx += 1;
                let mut cur = Cursor::new(data);
                cur.read(buf)
            }
        }

        let reader = Box::new(TwoChunkReader {
            chunks: vec![b"\x1b[1;66H\x1b[K".to_vec(), b"still-alive\r\n".to_vec()],
            idx: 0,
        });
        spawn_pty_reader(
            reader,
            Arc::clone(&sess.inner),
            sess.tx.clone(),
            sess.generation.clone(),
        );

        // Wait until EOF marks the session Exited (proving reader did NOT die on chunk 1).
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if sess.snapshot().state == CommandState::Exited {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        assert!(!sess.inner.is_poisoned());
        let snap = sess.snapshot();
        assert_eq!(snap.state, CommandState::Exited);
        assert!(snap.screen_text.contains("still-alive"));
        assert!(snap.recent_output.contains("still-alive"));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn pending_out_timed_flush_emits_small_tail_without_follow_up() {
        let tmp_dir =
            std::env::temp_dir().join(format!("cwt-p1-flush-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, _, _) = build_mock_session("sess-flush", audit);
        let mut rx = sess.subscribe();

        struct ChannelReader(std::sync::mpsc::Receiver<Vec<u8>>);
        impl Read for ChannelReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.0.recv() {
                    Ok(data) => {
                        let mut cur = Cursor::new(data);
                        cur.read(buf)
                    }
                    Err(_) => Ok(0),
                }
            }
        }

        let (pipe_tx, pipe_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        spawn_pty_reader(
            Box::new(ChannelReader(pipe_rx)),
            Arc::clone(&sess.inner),
            sess.tx.clone(),
            sess.generation.clone(),
        );

        let sent_at = Instant::now();
        pipe_tx.send(b"x".to_vec()).expect("send single char");

        // Reader remains blocked with no subsequent data or EOF; 16ms timer must flush "x".
        let msg = tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .expect("small tail should flush within 200ms")
            .expect("broadcast message");
        let elapsed = sent_at.elapsed();

        match msg {
            ServerMessage::Output { data } => assert_eq!(data, "x"),
            other => panic!("expected Output(\"x\"), got {other:?}"),
        }
        assert!(
            elapsed < Duration::from_millis(150),
            "expected ~16ms timed flush, took {elapsed:?}"
        );

        drop(pipe_tx);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn large_output_backpressure_coalesces_and_delivers_tail_and_command_finished() {
        let tmp_dir =
            std::env::temp_dir().join(format!("cwt-p1-burst-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, _, _) = build_mock_session("sess-burst", audit);
        let mut rx = sess.subscribe();

        // 600 x 4KB chunks (> old 512-slot broadcast capacity) + final tail + OSC 133;D;0.
        struct BurstReader {
            remaining_chunks: usize,
            tail_sent: bool,
        }
        impl Read for BurstReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.remaining_chunks > 0 {
                    self.remaining_chunks -= 1;
                    let chunk = vec![b'A'; 4096];
                    let mut cur = Cursor::new(chunk);
                    return cur.read(buf);
                }
                if !self.tail_sent {
                    self.tail_sent = true;
                    let tail = b"FINAL_TAIL\n\x1b]133;D;0\x07\x1b]133;A\x07";
                    let mut cur = Cursor::new(tail);
                    return cur.read(buf);
                }
                Ok(0)
            }
        }

        spawn_pty_reader(
            Box::new(BurstReader {
                remaining_chunks: 600,
                tail_sent: false,
            }),
            Arc::clone(&sess.inner),
            sess.tx.clone(),
            sess.generation.clone(),
        );

        let mut output_frames = 0usize;
        let mut saw_tail = false;
        let mut saw_finished_zero = false;
        let mut saw_exited = false;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
                Ok(Ok(ServerMessage::Output { data })) => {
                    output_frames += 1;
                    if data.contains("FINAL_TAIL") {
                        saw_tail = true;
                    }
                }
                Ok(Ok(ServerMessage::Snapshot { snapshot })) => {
                    if snapshot.last_exit_code == Some(0) && snapshot.state == CommandState::Idle {
                        saw_finished_zero = true;
                    }
                    if snapshot.state == CommandState::Exited {
                        saw_exited = true;
                        break;
                    }
                }
                Ok(Ok(_)) => {}
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    let snap = sess.snapshot();
                    if snap.last_exit_code == Some(0) {
                        saw_finished_zero = true;
                    }
                    if snap.recent_output.contains("FINAL_TAIL") {
                        saw_tail = true;
                    }
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                Err(_) => break,
            }
        }

        assert!(saw_exited, "reader should reach EOF cleanly");
        assert!(
            output_frames < 300,
            "600 x 4KB chunks should coalesce well below 600 frames, got {output_frames}"
        );
        assert!(saw_tail, "final tail output must not be dropped");
        assert!(
            saw_finished_zero,
            "CommandFinished(0) snapshot must arrive after large burst"
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn blocking_pty_write_does_not_block_inner_or_resize_under_large_output() {
        let tmp_dir = std::env::temp_dir().join(format!("cwt-p1-conc-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, _, _) = build_mock_session("sess-conc", audit);

        // Part 1: Replace writer with a blocking writer and confirm inner + resize stay unblocked.
        struct BlockingWriter {
            entered_tx: Option<std::sync::mpsc::Sender<()>>,
            release_rx: std::sync::mpsc::Receiver<()>,
        }
        impl Write for BlockingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if let Some(tx) = self.entered_tx.take() {
                    let _ = tx.send(());
                }
                let _ = self.release_rx.recv();
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        {
            let mut w = lock_recover(&sess.writer, "test.swap_writer");
            *w = Box::new(BlockingWriter {
                entered_tx: Some(entered_tx),
                release_rx,
            });
        }

        let sess_for_write = Arc::clone(&sess);
        let write_handle = std::thread::spawn(move || sess_for_write.write_raw("blocked-input"));

        entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("writer should enter blocking write()");

        // While PTY write is blocked, SessionInner and master resize must remain completely free.
        assert!(
            sess.inner.try_lock().is_ok(),
            "SessionInner lock must not be held during blocking PTY write"
        );
        assert_eq!(sess.snapshot().id, "sess-conc");
        assert!(
            sess.resize(80, 24).is_ok(),
            "resize must not block on writer lock"
        );

        let _ = release_tx.send(());
        write_handle
            .join()
            .expect("write thread join")
            .expect("write_raw should succeed after release");

        // Part 2: Restore fast writer and run concurrent write/resize/run_command during output burst.
        let written = Arc::new(Mutex::new(Vec::new()));
        {
            let mut w = lock_recover(&sess.writer, "test.restore_writer");
            *w = Box::new(SharedVecWriter(Arc::clone(&written)));
        }

        struct SteadyBurstReader(usize);
        impl Read for SteadyBurstReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0 == 0 {
                    return Ok(0);
                }
                self.0 -= 1;
                let chunk = vec![b'B'; 4096];
                let mut cur = Cursor::new(chunk);
                cur.read(buf)
            }
        }

        spawn_pty_reader(
            Box::new(SteadyBurstReader(200)),
            Arc::clone(&sess.inner),
            sess.tx.clone(),
            sess.generation.clone(),
        );

        let mut tasks = Vec::new();
        for i in 0..10u16 {
            let s = Arc::clone(&sess);
            tasks.push(tokio::spawn(async move {
                let s_write = Arc::clone(&s);
                let _ = tokio::task::spawn_blocking(move || s_write.write_raw("k")).await;
                let s_resize = Arc::clone(&s);
                let _ = tokio::task::spawn_blocking(move || s_resize.resize(66 + i, 24)).await;
            }));
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            for t in tasks {
                let _ = t.await;
            }
        })
        .await
        .expect("concurrent write/resize during large output must not deadlock");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn raw_replay_ring_buffer_preserves_order_and_64kb_cap() {
        let mut replay = VecDeque::with_capacity(8192);
        let mut expected = Vec::new();
        for i in 0..2000usize {
            let line = format!("line-{i:04}-payload-abcdefghijklmnopqrstuvwxyz-0123456789\n");
            push_raw_replay(&mut replay, line.as_bytes());
            expected.extend_from_slice(line.as_bytes());
        }

        assert_eq!(replay.len(), MAX_RAW_REPLAY_BYTES);
        let expected_tail = &expected[expected.len() - MAX_RAW_REPLAY_BYTES..];
        assert_eq!(
            deque_to_lossy_string(&replay),
            String::from_utf8_lossy(expected_tail)
        );

        // Also test single chunk exceeding 64KB.
        let oversized: Vec<u8> = (0..(MAX_RAW_REPLAY_BYTES + 1234))
            .map(|i| b'a' + (i % 26) as u8)
            .collect();
        push_raw_replay(&mut replay, &oversized);
        assert_eq!(replay.len(), MAX_RAW_REPLAY_BYTES);
        assert_eq!(
            deque_to_lossy_string(&replay),
            String::from_utf8_lossy(&oversized[1234..])
        );
    }

    #[test]
    fn clean_recent_truncation_keeps_32kb_cap_on_utf8_boundary() {
        let mut recent = VecDeque::with_capacity(8192);
        let unit = "中文测试路径🚀0123456789\n";
        for _ in 0..3000 {
            push_clean_recent(&mut recent, unit);
        }

        assert!(recent.len() <= MAX_CLEAN_OUTPUT_CHARS);
        assert!(recent.len() > MAX_CLEAN_OUTPUT_CHARS - 16);
        let out = deque_to_lossy_string(&recent);
        assert!(!out.contains('\u{FFFD}'));
        assert!(out.ends_with(unit));

        // Single oversized multibyte chunk must also slice cleanly on UTF-8 boundary.
        let big = "汉".repeat(MAX_CLEAN_OUTPUT_CHARS);
        push_clean_recent(&mut recent, &big);
        assert!(recent.len() <= MAX_CLEAN_OUTPUT_CHARS);
        let out_big = deque_to_lossy_string(&recent);
        assert!(!out_big.contains('\u{FFFD}'));
        assert!(out_big.chars().all(|c| c == '汉'));
    }

    #[tokio::test]
    async fn clean_recent_cross_chunk_utf8_and_ansi_has_no_replacement_or_leaks() {
        let tmp_dir = std::env::temp_dir().join(format!("cwt-p2-utf8-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, _, _) = build_mock_session("sess-utf8", audit);
        let mut rx = sess.subscribe();

        // Split right inside CSI, inside multi-byte UTF-8 Chinese/emoji, and inside OSC.
        let full = "\x1b[32m目录扫描：中文🎉\x1b[0m\x1b]9;9;C:\\测试\\目录\x07完成\r\n";
        let chunks: Vec<Vec<u8>> = full.as_bytes().chunks(2).map(|c| c.to_vec()).collect();

        struct SplitChunkReader {
            chunks: Vec<Vec<u8>>,
            idx: usize,
        }
        impl Read for SplitChunkReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.idx >= self.chunks.len() {
                    return Ok(0);
                }
                let data = &self.chunks[self.idx];
                self.idx += 1;
                let mut cur = Cursor::new(data);
                cur.read(buf)
            }
        }

        spawn_pty_reader(
            Box::new(SplitChunkReader { chunks, idx: 0 }),
            Arc::clone(&sess.inner),
            sess.tx.clone(),
            sess.generation.clone(),
        );

        let mut streamed_out = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
                Ok(Ok(ServerMessage::Output { data })) => streamed_out.push_str(&data),
                Ok(Ok(ServerMessage::Snapshot { snapshot }))
                    if snapshot.state == CommandState::Exited =>
                {
                    break;
                }
                Ok(Ok(_)) => {}
                _ => break,
            }
        }

        let snap = sess.snapshot();
        assert_eq!(snap.state, CommandState::Exited);
        assert_eq!(snap.recent_output, "目录扫描：中文🎉完成\n");
        assert!(!snap.recent_output.contains('\u{FFFD}'));
        assert!(!snap.recent_output.contains('\x1b'));
        assert!(!streamed_out.contains('\u{FFFD}'));
        assert!(streamed_out.contains("目录扫描：中文🎉"));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn push_snapshot_broadcasts_latest_snapshot() {
        let tmp_dir = std::env::temp_dir().join(format!("cwt-p2-snap-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, _, _) = build_mock_session("sess-snap", audit);
        let mut rx = sess.subscribe();

        sess.push_snapshot();
        let msg = tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .expect("push_snapshot should emit within 200ms")
            .expect("snapshot message");
        match msg {
            ServerMessage::Snapshot { snapshot } => {
                assert_eq!(snapshot.id, "sess-snap");
                assert!(snapshot.version >= 1);
            }
            other => panic!("expected Snapshot, got {other:?}"),
        }

        // Calling push_snapshot again with unchanged state must still emit full snapshot
        // (RequestSnapshot is never suppressed by periodic dedup).
        sess.push_snapshot();
        let msg2 = tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .expect("second push_snapshot should also emit")
            .expect("second snapshot message");
        match msg2 {
            ServerMessage::Snapshot { snapshot } => assert_eq!(snapshot.id, "sess-snap"),
            other => panic!("expected Snapshot, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn snapshot_version_increments_and_skips_unchanged_full_snapshots() {
        let tmp_dir = std::env::temp_dir().join(format!("cwt-p3-ver-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, _, _) = build_mock_session("sess-ver", audit);

        let mut last_fp: Option<SnapshotFingerprint> = None;

        // First call establishes baseline and bumps version.
        let s1 = {
            let mut guard = lock_recover(&sess.inner, "test.ver1");
            guard
                .snapshot_if_changed(&mut last_fp)
                .expect("first snapshot should emit")
        };
        assert_eq!(s1.version, 2);

        // Second call with no state/content change must skip emitting full 32KB snapshot.
        let s_dup = {
            let mut guard = lock_recover(&sess.inner, "test.ver_dup");
            guard.snapshot_if_changed(&mut last_fp)
        };
        assert!(s_dup.is_none(), "unchanged snapshot must be skipped");
        assert_eq!(sess.snapshot().version, 2);

        // No-op ANSI reset does not alter visible screen or recent_output -> still skipped.
        let s_noop = {
            let mut guard = lock_recover(&sess.inner, "test.ver_noop");
            let (r, c) = (guard.rows, guard.cols);
            safe_parser_process(&mut guard.parser, r, c, b"\x1b[0m");
            guard.snapshot_if_changed(&mut last_fp)
        };
        assert!(
            s_noop.is_none(),
            "no-op escape must not emit duplicate snapshot"
        );

        // Actual content change bumps version monotonically and emits full snapshot.
        let s2 = {
            let mut guard = lock_recover(&sess.inner, "test.ver2");
            push_clean_recent(&mut guard.clean_recent, "hello\n");
            guard
                .snapshot_if_changed(&mut last_fp)
                .expect("changed content must emit")
        };
        assert_eq!(s2.version, 3);
        assert_eq!(s2.recent_output, "hello\n");

        // Status/cwd/exit_code change also bumps version and emits.
        let s3 = {
            let mut guard = lock_recover(&sess.inner, "test.ver3");
            guard.last_exit_code = Some(0);
            guard.cwd = "C:\\work".to_string();
            guard
                .snapshot_if_changed(&mut last_fp)
                .expect("changed metadata must emit")
        };
        assert_eq!(s3.version, 4);
        assert_eq!(s3.last_exit_code, Some(0));
        assert_eq!(s3.cwd, "C:\\work");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn reader_skips_unchanged_250ms_snapshot_and_emits_on_change() {
        let tmp_dir =
            std::env::temp_dir().join(format!("cwt-p3-dedup-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, _, _) = build_mock_session("sess-dedup", audit);
        let mut rx = sess.subscribe();

        struct TimedReader(std::sync::mpsc::Receiver<Vec<u8>>);
        impl Read for TimedReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.0.recv() {
                    Ok(data) => Cursor::new(data).read(buf),
                    Err(_) => Ok(0),
                }
            }
        }

        let (pipe_tx, pipe_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        spawn_pty_reader(
            Box::new(TimedReader(pipe_rx)),
            Arc::clone(&sess.inner),
            sess.tx.clone(),
            sess.generation.clone(),
        );

        // Wait past initial 250ms window, then send chunk 1 ("first\n") -> emits snapshot v2.
        tokio::time::sleep(Duration::from_millis(270)).await;
        pipe_tx.send(b"first\n".to_vec()).unwrap();

        let snap1 = loop {
            match tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .expect("snap1 timeout")
                .expect("snap1 recv")
            {
                ServerMessage::Snapshot { snapshot } => break snapshot,
                _ => continue,
            }
        };
        assert!(snap1.recent_output.contains("first"));
        let v1 = snap1.version;

        // Wait >250ms, then send a pure no-op ANSI chunk -> must NOT broadcast a snapshot.
        tokio::time::sleep(Duration::from_millis(270)).await;
        pipe_tx.send(b"\x1b[0m".to_vec()).unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut unexpected_snap = false;
        while let Ok(msg) = rx.try_recv() {
            if matches!(msg, ServerMessage::Snapshot { .. }) {
                unexpected_snap = true;
            }
        }
        assert!(
            !unexpected_snap,
            "unchanged 250ms poll should not broadcast a redundant full snapshot"
        );

        // Wait >250ms, send real output ("second\n") -> must emit snapshot with version > v1.
        tokio::time::sleep(Duration::from_millis(270)).await;
        pipe_tx.send(b"second\n".to_vec()).unwrap();

        let snap2 = loop {
            match tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .expect("snap2 timeout")
                .expect("snap2 recv")
            {
                ServerMessage::Snapshot { snapshot } => break snapshot,
                _ => continue,
            }
        };
        assert!(snap2.version > v1);
        assert!(snap2.recent_output.contains("second"));

        drop(pipe_tx);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn owner_default_title_prefix_and_manager_filter_and_snapshot() {
        assert_eq!(
            default_session_title(ShellKind::Pwsh, "1234abcd", DEFAULT_OWNER),
            "PowerShell 7 (1234abcd)"
        );
        assert_eq!(
            default_session_title(ShellKind::Pwsh, "1234abcd", "codegraph"),
            "[codegraph] PowerShell 7 (1234abcd)"
        );
        assert_eq!(
            default_session_title(ShellKind::GitBash, "1234abcd", "work"),
            "[work] Git Bash (1234abcd)"
        );

        let tmp_dir =
            std::env::temp_dir().join(format!("cwt-owner-filter-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let manager = SessionManager::new(tmp_dir.clone(), tmp_dir.clone(), audit.clone());

        let (sess_default, _, _) =
            build_mock_session_with_owner("s1", None, ShellKind::GitBash, audit.clone());
        let (sess_cg, _, _) =
            build_mock_session_with_owner("s2", Some("codegraph"), ShellKind::Pwsh, audit.clone());
        let (sess_cg2, _, _) =
            build_mock_session_with_owner("s3", Some(" codegraph "), ShellKind::Pwsh, audit);

        manager.insert_for_test("s1".to_string(), sess_default);
        manager.insert_for_test("s2".to_string(), sess_cg);
        manager.insert_for_test("s3".to_string(), sess_cg2);

        let all = manager.list_by_owner(None);
        assert_eq!(all.len(), 3);

        let blank_filter = manager.list_by_owner(Some("   "));
        assert_eq!(blank_filter.len(), 3);

        let only_default = manager.list_by_owner(Some("default"));
        assert_eq!(only_default.len(), 1);
        assert_eq!(only_default[0].id, "s1");
        assert_eq!(only_default[0].owner, "default");
        assert_eq!(only_default[0].title, "Git Bash (s1)");

        let only_cg = manager.list_by_owner(Some("codegraph"));
        assert_eq!(only_cg.len(), 2);
        assert!(only_cg.iter().all(|s| s.owner == "codegraph"));
        assert_eq!(only_cg[0].title, "[codegraph] PowerShell 7 (s2)");
        assert_eq!(only_cg[1].title, "[codegraph] PowerShell 7 (s3)");

        assert!(manager.list_by_owner(Some("unknown")).is_empty());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn command_history_caps_at_100_and_tracks_completion_exit_code() {
        let tmp_dir =
            std::env::temp_dir().join(format!("cwt-history-cap-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, _, _) =
            build_mock_session_with_owner("sess-hist", Some("codegraph"), ShellKind::Pwsh, audit);

        for i in 0..105 {
            sess.run_command(format!("echo cmd-{i}"), "agent_test".to_string())
                .await
                .expect("safe command should succeed");
        }

        let snap = sess.snapshot();
        assert_eq!(snap.command_history.len(), MAX_COMMAND_HISTORY);
        assert_eq!(snap.command_history.first().unwrap().command, "echo cmd-5");
        assert_eq!(snap.command_history.last().unwrap().command, "echo cmd-104");
        assert_eq!(snap.command_history.last().unwrap().owner, "codegraph");
        assert_eq!(snap.command_history.last().unwrap().source, "agent_test");
        assert_eq!(
            snap.command_history.last().unwrap().status,
            CommandRunStatus::Running
        );
        assert!(snap.command_history.last().unwrap().finished_at.is_none());
        assert_eq!(snap.command_history.last().unwrap().exit_code, None);

        // Simulate shell emitting OSC 133;D;0 to finish the active run.
        struct FinishReader(bool);
        impl Read for FinishReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0 {
                    return Ok(0);
                }
                self.0 = true;
                let data = b"cmd-104\r\n\x1b]133;D;0\x07\x1b]133;A\x07";
                Cursor::new(data).read(buf)
            }
        }

        spawn_pty_reader(
            Box::new(FinishReader(false)),
            Arc::clone(&sess.inner),
            sess.tx.clone(),
            sess.generation.clone(),
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if sess.snapshot().state == CommandState::Exited {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let history = sess.command_history();
        assert_eq!(history.len(), MAX_COMMAND_HISTORY);
        let last = history.last().unwrap();
        assert_eq!(last.command, "echo cmd-104");
        assert_eq!(last.status, CommandRunStatus::Finished);
        assert!(last.finished_at.is_some());
        assert_eq!(last.exit_code, Some(0));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn blocked_and_denied_commands_record_history_and_audit_owner_session_id() {
        let tmp_dir =
            std::env::temp_dir().join(format!("cwt-hist-policy-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, _, _) =
            build_mock_session_with_owner("sess-pol", Some("sec-tab"), ShellKind::Pwsh, audit);
        let mut rx = sess.subscribe();

        let blocked_err = sess
            .run_command(
                "cat ~/.ssh/id_ed25519".to_string(),
                "chrome_agent_ui".to_string(),
            )
            .await
            .expect_err("ssh key exfil must be blocked");
        assert!(blocked_err.contains("Blocked"));

        let denied_err = sess
            .run_command(
                "git push origin main".to_string(),
                "chrome_agent_ui".to_string(),
            )
            .await
            .expect_err("headless_deny must deny approval-required command");
        assert!(denied_err.contains("denied"));

        let snap = sess.snapshot();
        assert_eq!(snap.command_history.len(), 2);

        let h0 = &snap.command_history[0];
        assert_eq!(h0.command, "cat ~/.ssh/id_ed25519");
        assert_eq!(h0.owner, "sec-tab");
        assert_eq!(h0.source, "chrome_agent_ui");
        assert_eq!(h0.status, CommandRunStatus::Blocked);
        assert!(h0.finished_at.is_some());
        assert_eq!(h0.exit_code, None);

        let h1 = &snap.command_history[1];
        assert_eq!(h1.command, "git push origin main");
        assert_eq!(h1.owner, "sec-tab");
        assert_eq!(h1.source, "chrome_agent_ui");
        assert_eq!(h1.status, CommandRunStatus::Denied);
        assert!(h1.finished_at.is_some());
        assert_eq!(h1.exit_code, None);

        // Verify snapshots with blocked/denied history were broadcast to connected WS clients.
        let mut saw_denied_snapshot = false;
        while let Ok(msg) = rx.try_recv() {
            if let ServerMessage::Snapshot { snapshot } = msg {
                if snapshot
                    .command_history
                    .iter()
                    .any(|e| e.status == CommandRunStatus::Denied)
                {
                    saw_denied_snapshot = true;
                }
            }
        }
        assert!(
            saw_denied_snapshot,
            "WS subscribers should receive updated snapshot containing blocked/denied history"
        );

        // Verify audit.jsonl recorded owner + session_id for both outcomes.
        let audit_text = fs::read_to_string(tmp_dir.join("audit.jsonl")).expect("audit.jsonl");
        let lines: Vec<serde_json::Value> = audit_text
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid audit json"))
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["owner"], "sec-tab");
        assert_eq!(lines[0]["session_id"], "sess-pol");
        assert_eq!(lines[0]["outcome"], "blocked");
        assert_eq!(lines[1]["owner"], "sec-tab");
        assert_eq!(lines[1]["session_id"], "sess-pol");
        assert_eq!(lines[1]["outcome"], "denied");

        let _ = fs::remove_dir_all(&tmp_dir);
    }
    #[test]
    fn command_payload_preserves_multiline_and_leading_dollar() {
        let cmd = "$x=41\n$x+1";
        assert_eq!(
            command_payload(ShellKind::Pwsh, cmd),
            "try { $global:LASTEXITCODE=0; . ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('JHg9NDEKJHgrMQ==')))); if ($LASTEXITCODE) { $global:__cwt_force_exit=$LASTEXITCODE; Get-Item -LiteralPath '__cwt_native_failure__' -ErrorAction SilentlyContinue } } catch { $global:__cwt_force_exit=1; $global:LASTEXITCODE=1; Write-Error -Message $_.Exception.Message -ErrorAction Continue }\r"
        );
        assert!(
            !command_payload(ShellKind::Pwsh, cmd).starts_with('$'),
            "payload must not start with $: local PSReadLine can swallow it"
        );
        assert_eq!(
            command_payload(ShellKind::GitBash, cmd),
            "eval \"$(printf %s 'JHg9NDEKJHgrMQ==' | base64 -d)\"\r"
        );
        assert_eq!(
            command_payload(ShellKind::Cmd, "echo a\necho b"),
            "echo a\recho b\r"
        );
    }

    #[test]
    fn clean_recent_reports_truncation() {
        let mut recent = VecDeque::new();
        assert!(!push_clean_recent(&mut recent, "hello\n"));
        let big = "x".repeat(MAX_CLEAN_OUTPUT_CHARS + 10);
        assert!(push_clean_recent(&mut recent, &big));
        assert!(recent.len() <= MAX_CLEAN_OUTPUT_CHARS);
    }

    #[cfg(windows)]
    async fn wait_for_pwsh_history(
        sess: &Arc<PtySession>,
        expected_len: usize,
    ) -> term_core::CommandHistoryEntry {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let snap = sess.snapshot();
            if snap.command_history.len() >= expected_len {
                let entry = snap.command_history[expected_len - 1].clone();
                if entry.status != CommandRunStatus::Running && snap.state == CommandState::Idle {
                    return entry;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for pwsh history #{expected_len}; snapshot={snap:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn pwsh_agent_commands_preserve_text_and_report_failures() {
        let tmp_dir =
            std::env::temp_dir().join(format!("cwt-issue9-pwsh-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let manager = SessionManager::new(tmp_dir.clone(), tmp_dir.clone(), audit);
        let sess = manager
            .create(
                ShellKind::Pwsh,
                None,
                Some(tmp_dir.to_string_lossy().into_owned()),
                Some("issue9".to_string()),
                120,
                32,
            )
            .expect("create pwsh session");
        let session_id = sess.snapshot().id;

        // Wait for the first prompt/OSC integration before submitting.
        let deadline = Instant::now() + Duration::from_secs(15);
        while !sess.snapshot().recent_output.contains("PS ") {
            assert!(Instant::now() < deadline, "pwsh prompt did not appear");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        sess.run_command("$x=41\n$x+1".to_string(), "issue9_test".to_string())
            .await
            .expect("leading-dollar multiline command");
        let entry = wait_for_pwsh_history(&sess, 1).await;
        assert_eq!(entry.command, "$x=41\n$x+1");
        assert_eq!(entry.status, CommandRunStatus::Finished);
        assert_eq!(entry.exit_code, Some(0));
        assert!(
            sess.snapshot().recent_output.contains("42"),
            "expected 42 in output: {:?}",
            sess.snapshot().recent_output
        );

        sess.run_command(
            "foreach ($i in 1..2) {\n  Write-Output \"item-$i\"\n}".to_string(),
            "issue9_test".to_string(),
        )
        .await
        .expect("multiline foreach command");
        let entry = wait_for_pwsh_history(&sess, 2).await;
        assert_eq!(entry.status, CommandRunStatus::Finished);
        assert_eq!(entry.exit_code, Some(0));
        let out = sess.snapshot().recent_output;
        assert!(
            out.contains("item-1") && out.contains("item-2"),
            "output: {out:?}"
        );

        sess.run_command("$ = 1".to_string(), "issue9_test".to_string())
            .await
            .expect("parser-error command submission");
        let entry = wait_for_pwsh_history(&sess, 3).await;
        assert_eq!(entry.status, CommandRunStatus::Failed);
        assert_ne!(entry.exit_code, Some(0));

        sess.run_command(
            "__cwt_missing_cmdlet__".to_string(),
            "issue9_test".to_string(),
        )
        .await
        .expect("unknown-cmdlet command submission");
        let entry = wait_for_pwsh_history(&sess, 4).await;
        assert_eq!(entry.status, CommandRunStatus::Failed);
        assert_ne!(entry.exit_code, Some(0));

        sess.run_command("cmd /c exit 3".to_string(), "issue9_test".to_string())
            .await
            .expect("native exit command");
        let entry = wait_for_pwsh_history(&sess, 5).await;
        assert_eq!(entry.status, CommandRunStatus::Failed);
        assert_eq!(entry.exit_code, Some(3));

        assert!(manager.remove(&session_id));
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    #[tokio::test]
    async fn prechecked_expired_deadline_never_writes() {
        let tmp_dir = std::env::temp_dir().join(format!("cwt-gate-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, written, _) =
            build_mock_session_with_owner("s-gate3", None, ShellKind::Pwsh, audit);
        sess.try_bind_managed("pb", "exec-1").unwrap();
        // Deadline already passed while waiting for io_gate/approval:
        // checked inside the gate, no new PTY write.
        let err = sess
            .run_command_prechecked(
                "echo hi".into(),
                "executions:pb".into(),
                "pb",
                "exec-1",
                Instant::now() - Duration::from_millis(1),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, PrecheckedError::NotExecuted(_)));
        assert!(written.lock().unwrap().is_empty());
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn managed_cancel_before_write_refuses_late_prechecked_submit() {
        let tmp_dir = std::env::temp_dir().join(format!("cwt-gate-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, written, _) =
            build_mock_session_with_owner("s-gate", None, ShellKind::Pwsh, audit);
        sess.try_bind_managed("pb", "exec-1").unwrap();
        // Cancel lands after claim, before any payload write.
        sess.interrupt_managed("exec-1").unwrap();
        let err = sess
            .run_command_prechecked(
                "echo hi".into(),
                "executions:pb".into(),
                "pb",
                "exec-1",
                Instant::now() + Duration::from_secs(60),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, PrecheckedError::NotExecuted(_)));
        assert!(
            written.lock().unwrap().is_empty(),
            "cancelled execution must never write"
        );
        assert!(sess.release_managed("exec-1"));
        // Next execution is unaffected by the previous cancellation.
        sess.try_bind_managed("pb", "exec-2").unwrap();
        sess.run_command_prechecked(
            "echo hi".into(),
            "executions:pb".into(),
            "pb",
            "exec-2",
            Instant::now() + Duration::from_secs(60),
        )
        .await
        .unwrap();
        assert!(!written.lock().unwrap().is_empty());
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn interrupt_and_next_bind_wait_for_blocked_payload_write() {
        // Keep deterministic coverage of both outcomes as well as real contention.
        check_blocked_payload(None).await;
        check_blocked_payload(Some(true)).await;
        check_blocked_payload(Some(false)).await;
    }

    async fn check_blocked_payload(interrupt_first: Option<bool>) {
        let tmp_dir = std::env::temp_dir().join(format!("cwt-gate-{}", Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp_dir.clone(), true);
        let (sess, written, _) =
            build_mock_session_with_owner("s-gate2", None, ShellKind::Pwsh, audit);
        struct BarrierWriter {
            sink: Arc<Mutex<Vec<u8>>>,
            entered_tx: Option<std::sync::mpsc::Sender<()>>,
            release_rx: Option<std::sync::mpsc::Receiver<()>>,
        }
        impl Write for BarrierWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if let Some(tx) = self.entered_tx.take() {
                    let _ = tx.send(());
                    if let Some(rx) = self.release_rx.take() {
                        let _ = rx.recv();
                    }
                }
                self.sink.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        {
            let mut w = lock_recover(&sess.writer, "test.barrier_writer");
            *w = Box::new(BarrierWriter {
                sink: Arc::clone(&written),
                entered_tx: Some(entered_tx),
                release_rx: Some(release_rx),
            });
        }
        sess.try_bind_managed("pb", "exec-1").unwrap();
        let s1 = Arc::clone(&sess);
        let submit = tokio::spawn(async move {
            s1.run_command_prechecked(
                "echo hi".into(),
                "executions:pb".into(),
                "pb",
                "exec-1",
                Instant::now() + Duration::from_secs(60),
            )
            .await
        });
        // Poll without blocking the single-threaded test runtime.
        let mut entered = false;
        for _ in 0..200 {
            if entered_rx.try_recv().is_ok() {
                entered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(entered, "payload write should enter barrier");
        // While the payload write is blocked holding the gate, both
        // the interrupt and a next-execution bind must wait; neither
        // may overtake the write or steal ownership mid-write.
        // Each thread must observe the held gate before the writer can resume.
        // A bounded handshake also lets a failed probe drop the writer's sender.
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let probe = move |session: &PtySession| {
            assert!(matches!(
                session.io_gate.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
            ready_tx.send(()).unwrap();
        };
        let (first_tx, first_rx) = std::sync::mpsc::channel();
        let interrupt_probe = probe.clone();
        let interrupt_session = Arc::clone(&sess);
        let (interrupt_tx, interrupt_rx) = std::sync::mpsc::channel();
        let interrupt = std::thread::spawn(move || {
            interrupt_probe(&interrupt_session);
            if interrupt_first == Some(false) {
                first_rx.recv().unwrap();
            }
            let result = interrupt_session.interrupt_managed("exec-1");
            if interrupt_first == Some(true) {
                interrupt_tx.send(()).unwrap();
            }
            result
        });
        let release_session = Arc::clone(&sess);
        let sink = Arc::clone(&written);
        let bind_next = std::thread::spawn(move || {
            probe(&release_session);
            if interrupt_first == Some(true) {
                interrupt_rx.recv().unwrap();
            }
            let released = release_session.release_managed("exec-1");
            let at_release = sink.lock().unwrap().clone();
            if interrupt_first == Some(false) {
                first_tx.send(()).unwrap();
            }
            let bind = release_session.try_bind_managed("pb", "exec-2");
            (released, at_release, bind)
        });
        for _ in 0..2 {
            ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        assert!(!interrupt.is_finished() && !bind_next.is_finished());
        assert_eq!(sess.managed_execution_id().as_deref(), Some("exec-1"));
        assert!(written.lock().unwrap().is_empty());
        release_tx.send(()).unwrap();
        submit.await.unwrap().unwrap();
        let result = interrupt.join().unwrap();
        let (released, at_release, bind_result) = bind_next.join().unwrap();
        assert!(released);
        assert_eq!(bind_result.err().as_deref(), Some("Session is not idle."));
        if let Some(first) = interrupt_first {
            assert_eq!(result.is_ok(), first);
        }
        let mut expected = command_payload(ShellKind::Pwsh, "echo hi").into_bytes();
        match result {
            Ok(()) => expected.push(0x03),
            Err(reason) => assert_eq!(reason, "Session is not owned by this execution."),
        }
        // The complete payload precedes any interrupt. No byte may arrive late.
        assert_eq!(at_release, expected);
        assert_eq!(*written.lock().unwrap(), expected);
        sess.finish_run_for_test(130);
        sess.try_bind_managed("pb", "exec-2").unwrap();
        assert_eq!(
            sess.interrupt_managed("exec-1").unwrap_err(),
            "Session is not owned by this execution."
        );
        assert_eq!(sess.managed_execution_id().as_deref(), Some("exec-2"));
        assert_eq!(*written.lock().unwrap(), expected);
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
