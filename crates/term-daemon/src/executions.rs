//! Controlled machine executions API (MVP-1, Issue #16).
//!
//! Default-closed: production construction has no clients, so every
//! endpoint returns 503 until a separately approved provisioning step
//! exists. Tests use synthetic credentials only. This layer never
//! weakens policy classification or native approval: Blocked stays
//! blocked, NeedsApproval still requires the native dialog, and a
//! cancelled/expired approval never executes.

use crate::approval::AuditLogger;
use crate::pty_session::{PtySession, SessionManager};
use axum::http::{HeaderMap, StatusCode};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use term_core::policy::evaluate_command_in_shell;
use term_core::RiskLevel;

pub const MAX_COMMAND_BYTES: usize = 8192;
const MAX_DETAIL_CHARS: usize = 512;
const MAX_OUTPUT_CHARS: usize = 8192;

#[derive(Clone)]
pub struct ClientGrant {
    pub client_id: String,
    /// Synthetic in tests; production provisioning is a separate approval.
    pub token: String,
    /// Sessions this client may bind. No wildcard in MVP-1.
    pub sessions: HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    Submitted,
    Classifying,
    AwaitingApproval,
    Running,
    Exited,
    Blocked,
    Denied,
    Cancelled,
    Expired,
    DeadlineExceeded,
    OutcomeUnknown,
    Failed,
}

impl ExecutionState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Exited
                | Self::Blocked
                | Self::Denied
                | Self::Cancelled
                | Self::Expired
                | Self::DeadlineExceeded
                | Self::OutcomeUnknown
                | Self::Failed
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecutionEvent {
    pub seq: u64,
    pub kind: String,
    pub state: ExecutionState,
    pub exit_code: Option<i32>,
    pub detail: Option<String>,
    pub ts: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecutionView {
    pub execution_id: String,
    pub client_id: String,
    pub session_id: String,
    pub turn_ref: Option<String>,
    pub state: ExecutionState,
    pub exit_code: Option<i32>,
    pub rule: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

struct Execution {
    id: String,
    client_id: String,
    session_id: String,
    idempotency_key: String,
    payload_hash: String,
    turn_ref: Option<String>,
    state: ExecutionState,
    exit_code: Option<i32>,
    rule: Option<String>,
    created_at: String,
    updated_at: String,
    events: VecDeque<ExecutionEvent>,
    next_seq: u64,
    cancel_requested: bool,
    deadline_exceeded: bool,
}

impl Execution {
    fn view(&self) -> ExecutionView {
        ExecutionView {
            execution_id: self.id.clone(),
            client_id: self.client_id.clone(),
            session_id: self.session_id.clone(),
            turn_ref: self.turn_ref.clone(),
            state: self.state,
            exit_code: self.exit_code,
            rule: self.rule.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
        }
    }
}

#[derive(Deserialize)]
pub struct SubmitReq {
    pub idempotency_key: String,
    pub session_id: String,
    pub command: String,
    #[serde(default)]
    pub turn_ref: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub approval_expiry_secs: Option<u64>,
}

struct Inner {
    executions: HashMap<String, Execution>,
    idempotency: HashMap<(String, String), String>,
}

#[derive(Clone)]
pub struct ExecutionRegistry {
    clients: Arc<Vec<ClientGrant>>,
    inner: Arc<Mutex<Inner>>,
    audit: AuditLogger,
    journal_path: Option<PathBuf>,
    cancel_grace: Duration,
    event_cap: usize,
}

fn payload_hash(parts: &[&str]) -> String {
    // FNV-1a: conflict detection only, not a security digest.
    let mut h: u64 = 0xcbf29ce484222325;
    for part in parts {
        for b in part.bytes().chain(std::iter::once(0u8)) {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    format!("{h:016x}")
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn bounded(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

impl ExecutionRegistry {
    /// Production default: no clients, interface closed.
    pub fn disabled(audit: AuditLogger) -> Self {
        Self {
            clients: Arc::new(Vec::new()),
            inner: Arc::new(Mutex::new(Inner {
                executions: HashMap::new(),
                idempotency: HashMap::new(),
            })),
            audit,
            journal_path: None,
            cancel_grace: Duration::from_secs(5),
            event_cap: 256,
        }
    }

    /// Provisioning entry point: intentionally unused in production
    /// until a separate approval wires real clients.
    #[allow(dead_code)]
    pub fn with_clients(
        clients: Vec<ClientGrant>,
        audit: AuditLogger,
        journal_path: Option<PathBuf>,
    ) -> Self {
        let reg = Self {
            clients: Arc::new(clients),
            inner: Arc::new(Mutex::new(Inner {
                executions: HashMap::new(),
                idempotency: HashMap::new(),
            })),
            audit,
            journal_path,
            cancel_grace: Duration::from_secs(5),
            event_cap: 256,
        };
        reg.load_journal();
        reg
    }

    #[cfg(test)]
    fn with_test_options(mut self, grace: Duration, event_cap: usize) -> Self {
        self.cancel_grace = grace;
        self.event_cap = event_cap;
        self
    }

    pub fn is_enabled(&self) -> bool {
        !self.clients.is_empty()
    }

    /// Derive client identity from the credential, never from the body.
    pub fn authenticate(&self, headers: &HeaderMap) -> Option<String> {
        let value = headers.get("authorization")?.to_str().ok()?;
        let token = value.strip_prefix("Bearer ")?;
        let mut matched = None;
        for client in self.clients.iter() {
            if constant_time_eq(token.as_bytes(), client.token.as_bytes()) {
                matched = Some(client.client_id.clone());
            }
        }
        matched
    }

    fn grant(&self, client_id: &str) -> Option<&ClientGrant> {
        self.clients.iter().find(|c| c.client_id == client_id)
    }

    fn journal_append(&self, exec: &Execution) {
        let Some(path) = &self.journal_path else {
            return;
        };
        let rec = serde_json::json!({
            "execution_id": exec.id,
            "client_id": exec.client_id,
            "session_id": exec.session_id,
            "idempotency_key": exec.idempotency_key,
            "payload_hash": exec.payload_hash,
            "state": exec.state,
            "exit_code": exec.exit_code,
            "rule": exec.rule,
            "created_at": exec.created_at,
            "updated_at": exec.updated_at,
        });
        if let Ok(line) = serde_json::to_string(&rec) {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                let _ = writeln!(f, "{line}");
            }
        }
        self.audit.log_execution(&rec);
    }

    #[allow(dead_code)]
    fn load_journal(&self) {
        let Some(path) = &self.journal_path else {
            return;
        };
        let Ok(content) = std::fs::read_to_string(path) else {
            return;
        };
        let mut recovered: Vec<Execution> = Vec::new();
        {
            let mut inner = self.inner.lock().unwrap();
            for line in content.lines() {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                let (Some(id), Some(client), Some(session), Some(key), Some(hash)) = (
                    v["execution_id"].as_str(),
                    v["client_id"].as_str(),
                    v["session_id"].as_str(),
                    v["idempotency_key"].as_str(),
                    v["payload_hash"].as_str(),
                ) else {
                    continue;
                };
                let state: ExecutionState =
                    serde_json::from_value(v["state"].clone()).unwrap_or(ExecutionState::Failed);
                let exec = inner
                    .executions
                    .entry(id.to_string())
                    .or_insert_with(|| Execution {
                        id: id.to_string(),
                        client_id: client.to_string(),
                        session_id: session.to_string(),
                        idempotency_key: key.to_string(),
                        payload_hash: hash.to_string(),
                        turn_ref: None,
                        state,
                        exit_code: None,
                        rule: None,
                        created_at: v["created_at"].as_str().unwrap_or_default().to_string(),
                        updated_at: v["updated_at"].as_str().unwrap_or_default().to_string(),
                        events: VecDeque::new(),
                        next_seq: 1,
                        cancel_requested: false,
                        deadline_exceeded: false,
                    });
                exec.state = state;
                exec.exit_code = v["exit_code"].as_i64().map(|c| c as i32);
                exec.rule = v["rule"].as_str().map(str::to_string);
                exec.updated_at = v["updated_at"].as_str().unwrap_or_default().to_string();
                inner
                    .idempotency
                    .insert((client.to_string(), key.to_string()), id.to_string());
            }
            // Restart: non-terminal executions are outcome_unknown and are
            // never replayed; idempotency still returns the original.
            for exec in inner.executions.values_mut() {
                if !exec.state.is_terminal() {
                    exec.state = ExecutionState::OutcomeUnknown;
                    exec.updated_at = Utc::now().to_rfc3339();
                    push_event(exec, self.event_cap, "recovered_outcome_unknown", None);
                    recovered.push(clone_execution_meta(exec));
                }
            }
        }
        for exec in &recovered {
            self.journal_append(exec);
        }
    }

    fn transition(
        &self,
        id: &str,
        state: ExecutionState,
        exit_code: Option<i32>,
        rule: Option<String>,
        detail: Option<String>,
    ) -> bool {
        let snapshot = {
            let mut inner = self.inner.lock().unwrap();
            let Some(exec) = inner.executions.get_mut(id) else {
                return false;
            };
            if exec.state.is_terminal() {
                return false; // terminal written exactly once
            }
            exec.state = state;
            if exit_code.is_some() {
                exec.exit_code = exit_code;
            }
            if rule.is_some() {
                exec.rule = rule;
            }
            exec.updated_at = Utc::now().to_rfc3339();
            push_event(
                exec,
                self.event_cap,
                "state",
                detail.map(|d| bounded(&d, MAX_DETAIL_CHARS)),
            );
            clone_execution_meta(exec)
        };
        self.journal_append(&snapshot);
        true
    }

    fn push_detail_event(&self, id: &str, kind: &str, detail: String) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(exec) = inner.executions.get_mut(id) {
            if !exec.state.is_terminal() || kind == "output" {
                push_event(
                    exec,
                    self.event_cap,
                    kind,
                    Some(bounded(&detail, MAX_OUTPUT_CHARS)),
                );
            }
        }
    }

    fn flags(&self, id: &str) -> (bool, bool, bool) {
        let inner = self.inner.lock().unwrap();
        match inner.executions.get(id) {
            Some(e) => (
                e.state.is_terminal(),
                e.cancel_requested,
                e.deadline_exceeded,
            ),
            None => (true, false, false),
        }
    }

    pub fn submit(
        &self,
        client_id: &str,
        req: SubmitReq,
        sessions: &SessionManager,
    ) -> Result<(ExecutionView, bool), (StatusCode, String)> {
        if req.command.trim().is_empty() || req.command.len() > MAX_COMMAND_BYTES {
            return Err((StatusCode::BAD_REQUEST, "command empty or too large".into()));
        }
        if req.idempotency_key.is_empty() || req.idempotency_key.len() > 128 {
            return Err((StatusCode::BAD_REQUEST, "invalid idempotency_key".into()));
        }
        let timeout_secs = req.timeout_secs.unwrap_or(300).clamp(1, 3600);
        let approval_expiry_secs = req.approval_expiry_secs.unwrap_or(300).clamp(1, 3600);
        let hash = payload_hash(&[
            &req.session_id,
            &req.command,
            req.turn_ref.as_deref().unwrap_or(""),
            &timeout_secs.to_string(),
        ]);

        // Idempotency first: replay returns the original, never re-executes.
        {
            let inner = self.inner.lock().unwrap();
            if let Some(existing_id) = inner
                .idempotency
                .get(&(client_id.to_string(), req.idempotency_key.clone()))
            {
                let exec = &inner.executions[existing_id];
                if exec.payload_hash != hash {
                    return Err((
                        StatusCode::CONFLICT,
                        "idempotency_key already used with a different payload".into(),
                    ));
                }
                return Ok((exec.view(), false));
            }
            if inner
                .executions
                .values()
                .any(|e| e.session_id == req.session_id && !e.state.is_terminal())
            {
                return Err((
                    StatusCode::CONFLICT,
                    "session has an active execution".into(),
                ));
            }
        }

        let grant = self
            .grant(client_id)
            .ok_or((StatusCode::UNAUTHORIZED, "unknown client".into()))?;
        if !grant.sessions.contains(&req.session_id) {
            return Err((
                StatusCode::FORBIDDEN,
                "session not granted to this client".into(),
            ));
        }
        let session = sessions
            .get(&req.session_id)
            .ok_or((StatusCode::NOT_FOUND, "session not found".into()))?;
        // Atomic bind+reserve at the session layer.
        session
            .try_bind_managed(client_id)
            .map_err(|e| (StatusCode::CONFLICT, e))?;

        let now = Utc::now().to_rfc3339();
        let exec = Execution {
            id: uuid::Uuid::new_v4().simple().to_string(),
            client_id: client_id.to_string(),
            session_id: req.session_id.clone(),
            idempotency_key: req.idempotency_key.clone(),
            payload_hash: hash,
            turn_ref: req.turn_ref.clone(),
            state: ExecutionState::Submitted,
            exit_code: None,
            rule: None,
            created_at: now.clone(),
            updated_at: now,
            events: VecDeque::new(),
            next_seq: 1,
            cancel_requested: false,
            deadline_exceeded: false,
        };
        let mut exec = exec;
        push_event(&mut exec, self.event_cap, "submitted", None);
        let view = exec.view();
        let id = exec.id.clone();
        {
            let mut inner = self.inner.lock().unwrap();
            // Re-check under lock: a concurrent submit may have won.
            if let Some(existing_id) = inner
                .idempotency
                .get(&(client_id.to_string(), req.idempotency_key.clone()))
            {
                let existing = &inner.executions[existing_id];
                if existing.payload_hash != exec.payload_hash {
                    return Err((
                        StatusCode::CONFLICT,
                        "idempotency_key already used with a different payload".into(),
                    ));
                }
                return Ok((existing.view(), false));
            }
            inner.idempotency.insert(
                (client_id.to_string(), req.idempotency_key.clone()),
                id.clone(),
            );
            inner.executions.insert(id.clone(), exec);
        }
        {
            let inner = self.inner.lock().unwrap();
            if let Some(e) = inner.executions.get(&id) {
                self.journal_append(e);
            }
        }
        let reg = self.clone();
        let command = req.command.clone();
        tokio::spawn(async move {
            reg.drive(id, session, command, timeout_secs, approval_expiry_secs)
                .await;
        });
        Ok((view, true))
    }

    async fn drive(
        &self,
        id: String,
        session: Arc<PtySession>,
        command: String,
        timeout_secs: u64,
        approval_expiry_secs: u64,
    ) {
        let snap = session.snapshot();
        let (client_id, session_id) = {
            let inner = self.inner.lock().unwrap();
            let e = &inner.executions[&id];
            (e.client_id.clone(), e.session_id.clone())
        };
        let source = format!("executions:{client_id}");
        self.transition(&id, ExecutionState::Classifying, None, None, None);
        let decision = evaluate_command_in_shell(command.trim(), Some(snap.shell));
        let rule = decision.matched_rule.clone();
        match decision.level {
            RiskLevel::Blocked => {
                self.audit.log(
                    &snap.owner,
                    &session_id,
                    &source,
                    &snap.cwd,
                    command.trim(),
                    &decision,
                    "blocked",
                );
                self.transition(
                    &id,
                    ExecutionState::Blocked,
                    None,
                    rule,
                    Some(decision.reason.clone()),
                );
                return;
            }
            RiskLevel::NeedsApproval => {
                self.transition(
                    &id,
                    ExecutionState::AwaitingApproval,
                    None,
                    rule.clone(),
                    Some(decision.reason.clone()),
                );
                let approval = self.audit.request_native_approval(
                    snap.owner.clone(),
                    session_id.clone(),
                    snap.title.clone(),
                    snap.cwd.clone(),
                    command.trim().to_string(),
                    decision.reason.clone(),
                );
                match tokio::time::timeout(Duration::from_secs(approval_expiry_secs), approval)
                    .await
                {
                    Err(_) => {
                        self.audit.log(
                            &snap.owner,
                            &session_id,
                            &source,
                            &snap.cwd,
                            command.trim(),
                            &decision,
                            "expired",
                        );
                        self.transition(&id, ExecutionState::Expired, None, rule, None);
                        return;
                    }
                    Ok(false) => {
                        self.audit.log(
                            &snap.owner,
                            &session_id,
                            &source,
                            &snap.cwd,
                            command.trim(),
                            &decision,
                            "denied",
                        );
                        self.transition(&id, ExecutionState::Denied, None, rule, None);
                        return;
                    }
                    Ok(true) => {
                        self.audit.log(
                            &snap.owner,
                            &session_id,
                            &source,
                            &snap.cwd,
                            command.trim(),
                            &decision,
                            "approved",
                        );
                    }
                }
            }
            RiskLevel::Safe => {
                self.audit.log(
                    &snap.owner,
                    &session_id,
                    &source,
                    &snap.cwd,
                    command.trim(),
                    &decision,
                    "allowed",
                );
            }
        }

        // Re-validate after approval: cancelled/expired/locked/busy never runs.
        let (terminal, cancel_requested, _) = self.flags(&id);
        if terminal {
            return;
        }
        if cancel_requested {
            self.transition(&id, ExecutionState::Cancelled, None, rule, None);
            return;
        }
        if !session.managed_still_valid(&client_id) {
            self.transition(
                &id,
                ExecutionState::Failed,
                None,
                rule,
                Some("session no longer valid after approval".into()),
            );
            return;
        }

        let run_id = match session
            .run_command_prechecked(command.clone(), source, &client_id)
            .await
        {
            Ok(run_id) => run_id,
            Err(e) => {
                self.transition(&id, ExecutionState::Failed, None, rule, Some(e));
                return;
            }
        };
        self.transition(&id, ExecutionState::Running, None, rule.clone(), None);

        let started = Instant::now();
        let mut interrupt_sent_at: Option<Instant> = None;
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let snap = session.snapshot();
            let finished = snap
                .command_history
                .iter()
                .find(|e| e.id == run_id && e.finished_at.is_some());
            let (terminal, cancel_requested, _) = self.flags(&id);
            if terminal {
                return;
            }
            if let Some(entry) = finished {
                let output = bounded(&snap.recent_output, MAX_OUTPUT_CHARS);
                if !output.is_empty() {
                    self.push_detail_event(&id, "output", output);
                }
                let state = if interrupt_sent_at.is_some() && cancel_requested {
                    ExecutionState::Cancelled
                } else if interrupt_sent_at.is_some() {
                    ExecutionState::DeadlineExceeded
                } else {
                    ExecutionState::Exited
                };
                self.transition(&id, state, entry.exit_code, rule, None);
                return;
            }
            if snap.state == term_core::CommandState::Exited {
                self.transition(
                    &id,
                    ExecutionState::OutcomeUnknown,
                    None,
                    rule,
                    Some("session exited before completion was proven".into()),
                );
                return;
            }
            let deadline_hit = started.elapsed() >= Duration::from_secs(timeout_secs);
            if (cancel_requested || deadline_hit) && interrupt_sent_at.is_none() {
                if deadline_hit && !cancel_requested {
                    let mut inner = self.inner.lock().unwrap();
                    if let Some(e) = inner.executions.get_mut(&id) {
                        e.deadline_exceeded = true;
                    }
                }
                let _ = session.interrupt_managed();
                interrupt_sent_at = Some(Instant::now());
                self.push_detail_event(
                    &id,
                    "interrupt_sent",
                    "Ctrl+C sent; termination not yet proven".into(),
                );
            }
            if let Some(sent) = interrupt_sent_at {
                if sent.elapsed() >= self.cancel_grace {
                    // Interrupt is not proof of process-tree exit.
                    self.transition(
                        &id,
                        ExecutionState::OutcomeUnknown,
                        None,
                        rule,
                        Some("termination not proven within grace period".into()),
                    );
                    return;
                }
            }
        }
    }

    pub fn get(&self, client_id: &str, id: &str) -> Option<ExecutionView> {
        let inner = self.inner.lock().unwrap();
        inner
            .executions
            .get(id)
            .filter(|e| e.client_id == client_id)
            .map(|e| e.view())
    }

    pub fn events(
        &self,
        client_id: &str,
        id: &str,
        after: u64,
    ) -> Option<(Vec<ExecutionEvent>, bool)> {
        let inner = self.inner.lock().unwrap();
        let exec = inner
            .executions
            .get(id)
            .filter(|e| e.client_id == client_id)?;
        let gap = exec
            .events
            .front()
            .map(|first| after + 1 < first.seq)
            .unwrap_or(false);
        let events = exec
            .events
            .iter()
            .filter(|e| e.seq > after)
            .cloned()
            .collect();
        Some((events, gap))
    }

    pub fn cancel(
        &self,
        client_id: &str,
        id: &str,
        sessions: &SessionManager,
    ) -> Option<ExecutionView> {
        let (state, session_id) = {
            let mut inner = self.inner.lock().unwrap();
            let exec = inner
                .executions
                .get_mut(id)
                .filter(|e| e.client_id == client_id)?;
            if exec.state.is_terminal() {
                return Some(exec.view());
            }
            exec.cancel_requested = true;
            (exec.state, exec.session_id.clone())
        };
        if state != ExecutionState::Running {
            // Pre-running: terminal now; an in-flight approval re-validates
            // and will not execute even if later approved.
            self.transition(id, ExecutionState::Cancelled, None, None, None);
        } else if let Some(session) = sessions.get(&session_id) {
            let _ = session.interrupt_managed();
            self.push_detail_event(
                id,
                "cancel_requested",
                "interrupt sent; awaiting proof of termination".into(),
            );
        }
        self.get(client_id, id)
    }
}

fn push_event(exec: &mut Execution, cap: usize, kind: &str, detail: Option<String>) {
    let seq = exec.next_seq;
    exec.next_seq += 1;
    exec.events.push_back(ExecutionEvent {
        seq,
        kind: kind.to_string(),
        state: exec.state,
        exit_code: exec.exit_code,
        detail,
        ts: Utc::now().to_rfc3339(),
    });
    while exec.events.len() > cap {
        exec.events.pop_front();
    }
}

fn clone_execution_meta(exec: &Execution) -> Execution {
    Execution {
        id: exec.id.clone(),
        client_id: exec.client_id.clone(),
        session_id: exec.session_id.clone(),
        idempotency_key: exec.idempotency_key.clone(),
        payload_hash: exec.payload_hash.clone(),
        turn_ref: exec.turn_ref.clone(),
        state: exec.state,
        exit_code: exec.exit_code,
        rule: exec.rule.clone(),
        created_at: exec.created_at.clone(),
        updated_at: exec.updated_at.clone(),
        events: VecDeque::new(),
        next_seq: exec.next_seq,
        cancel_requested: exec.cancel_requested,
        deadline_exceeded: exec.deadline_exceeded,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use term_core::ShellKind;

    #[allow(clippy::type_complexity)]
    fn setup(
        clients: Vec<ClientGrant>,
        journal: Option<PathBuf>,
    ) -> (
        ExecutionRegistry,
        SessionManager,
        PathBuf,
        Arc<PtySession>,
        Arc<Mutex<Vec<u8>>>,
    ) {
        let tmp = std::env::temp_dir().join(format!("cwt-exec-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let audit = AuditLogger::new(tmp.clone(), true); // headless deny
        let sessions = SessionManager::new(tmp.clone(), tmp.clone(), audit.clone());
        let (sess, written, _) = crate::pty_session::tests::build_mock_session_with_owner(
            "s1",
            None,
            ShellKind::Pwsh,
            audit.clone(),
        );
        sessions.insert_for_test("s1".to_string(), Arc::clone(&sess));
        let reg = ExecutionRegistry::with_clients(clients, audit, journal)
            .with_test_options(Duration::from_millis(300), 3);
        (reg, sessions, tmp, sess, written)
    }

    fn client(id: &str, token: &str, sessions: &[&str]) -> ClientGrant {
        ClientGrant {
            client_id: id.into(),
            token: token.into(),
            sessions: sessions.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn req(key: &str, command: &str) -> SubmitReq {
        SubmitReq {
            idempotency_key: key.into(),
            session_id: "s1".into(),
            command: command.into(),
            turn_ref: Some("turn-1".into()),
            timeout_secs: Some(30),
            approval_expiry_secs: Some(30),
        }
    }

    async fn wait_state(
        reg: &ExecutionRegistry,
        client: &str,
        id: &str,
        want: ExecutionState,
    ) -> ExecutionView {
        for _ in 0..100 {
            let view = reg.get(client, id).unwrap();
            if view.state == want {
                return view;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "state never became {want:?}, last {:?}",
            reg.get(client, id)
        );
    }

    #[tokio::test]
    async fn disabled_and_auth_and_grant_boundaries() {
        let tmp = std::env::temp_dir().join(format!("cwt-exec-{}", uuid::Uuid::new_v4().simple()));
        let audit = AuditLogger::new(tmp.clone(), true);
        assert!(!ExecutionRegistry::disabled(audit).is_enabled());

        let (reg, sessions, tmp, _, _) = setup(
            vec![
                client("pb", "synthetic-token", &["s1"]),
                client("other", "tok2", &[]),
            ],
            None,
        );
        let mut headers = HeaderMap::new();
        assert!(reg.authenticate(&headers).is_none());
        headers.insert("authorization", "Bearer wrong".parse().unwrap());
        assert!(reg.authenticate(&headers).is_none());
        headers.insert("authorization", "Bearer synthetic-token".parse().unwrap());
        assert_eq!(reg.authenticate(&headers).as_deref(), Some("pb"));
        // No session grant -> forbidden, nothing executed.
        let err = reg
            .submit("other", req("k1", "echo hi"), &sessions)
            .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        let _ = std::fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn safe_execution_idempotency_conflict_and_legacy_isolation() {
        let (reg, sessions, tmp, sess, written) =
            setup(vec![client("pb", "synthetic-token", &["s1"])], None);
        let (view, created) = reg
            .submit("pb", req("k1", "echo hello"), &sessions)
            .unwrap();
        assert!(created);
        wait_state(&reg, "pb", &view.execution_id, ExecutionState::Running).await;
        // Legacy entry is isolated from the managed session.
        assert!(sess
            .run_command("echo legacy".into(), "web_agent".into())
            .await
            .is_err());
        assert!(sess.write_raw("x").is_err());
        sess.finish_run_for_test(0);
        let done = wait_state(&reg, "pb", &view.execution_id, ExecutionState::Exited).await;
        assert_eq!(done.exit_code, Some(0));
        // Replay same key+payload returns original, no second execution.
        let before = written.lock().unwrap().len();
        let (replay, created) = reg
            .submit("pb", req("k1", "echo hello"), &sessions)
            .unwrap();
        assert!(!created);
        assert_eq!(replay.execution_id, view.execution_id);
        assert_eq!(written.lock().unwrap().len(), before);
        // Same key, different payload -> conflict.
        let err = reg
            .submit("pb", req("k1", "echo other"), &sessions)
            .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        // Cross-client visibility denied.
        assert!(reg.get("other", &view.execution_id).is_none());
        let _ = std::fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn blocked_and_approval_denied_never_execute() {
        let (reg, sessions, tmp, _, written) =
            setup(vec![client("pb", "synthetic-token", &["s1"])], None);
        let (blocked, _) = reg
            .submit("pb", req("kb", "cat ~/.ssh/id_rsa"), &sessions)
            .unwrap();
        wait_state(&reg, "pb", &blocked.execution_id, ExecutionState::Blocked).await;
        assert!(written.lock().unwrap().is_empty());
        let (denied, _) = reg
            .submit("pb", req("kd", "git push origin main"), &sessions)
            .unwrap();
        wait_state(&reg, "pb", &denied.execution_id, ExecutionState::Denied).await;
        assert!(written.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn cancel_running_unproven_is_outcome_unknown() {
        let (reg, sessions, tmp, _, _) =
            setup(vec![client("pb", "synthetic-token", &["s1"])], None);
        let (view, _) = reg
            .submit("pb", req("kc", "echo hello"), &sessions)
            .unwrap();
        wait_state(&reg, "pb", &view.execution_id, ExecutionState::Running).await;
        reg.cancel("pb", &view.execution_id, &sessions).unwrap();
        // Mock never finishes: interrupt is not proof -> outcome_unknown.
        wait_state(
            &reg,
            "pb",
            &view.execution_id,
            ExecutionState::OutcomeUnknown,
        )
        .await;
        let _ = std::fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn restart_recovers_nonterminal_as_outcome_unknown_without_replay() {
        let tmp = std::env::temp_dir().join(format!("cwt-exec-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let journal = tmp.join("executions-journal.jsonl");
        let hash = payload_hash(&["s1", "echo hello", "turn-1", "30"]);
        std::fs::write(
            &journal,
            format!(
                "{{\"execution_id\":\"e1\",\"client_id\":\"pb\",\"session_id\":\"s1\",\"idempotency_key\":\"k1\",\"payload_hash\":\"{hash}\",\"state\":\"running\",\"exit_code\":null,\"rule\":null,\"created_at\":\"t\",\"updated_at\":\"t\"}}\n"
            ),
        )
        .unwrap();
        let (reg, sessions, tmp2, _, written) = setup(
            vec![client("pb", "synthetic-token", &["s1"])],
            Some(journal),
        );
        let view = reg.get("pb", "e1").unwrap();
        assert_eq!(view.state, ExecutionState::OutcomeUnknown);
        let (replay, created) = reg
            .submit("pb", req("k1", "echo hello"), &sessions)
            .unwrap();
        assert!(!created);
        assert_eq!(replay.state, ExecutionState::OutcomeUnknown);
        assert!(written.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(tmp);
        let _ = std::fs::remove_dir_all(tmp2);
    }

    #[tokio::test]
    async fn events_are_bounded_with_gap_signal() {
        let (reg, sessions, tmp, sess, _) =
            setup(vec![client("pb", "synthetic-token", &["s1"])], None);
        let (view, _) = reg
            .submit("pb", req("ke", "echo hello"), &sessions)
            .unwrap();
        wait_state(&reg, "pb", &view.execution_id, ExecutionState::Running).await;
        sess.finish_run_for_test(0);
        wait_state(&reg, "pb", &view.execution_id, ExecutionState::Exited).await;
        let (events, gap) = reg.events("pb", &view.execution_id, 0).unwrap();
        assert!(events.len() <= 3);
        assert!(gap, "evicted early events must signal a gap");
        assert!(events.iter().all(|e| e.seq > 0));
        let _ = std::fs::remove_dir_all(tmp);
    }
}
