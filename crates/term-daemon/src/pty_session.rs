//! Persistent Windows ConPTY session manager with VT100 screen mirror,
//! OSC 133/9;9 shell integration, and 16ms output coalescing.

use crate::approval::AuditLogger;
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use term_core::osc::{strip_ansi, OscEvent, OscScanner};
use term_core::policy::evaluate_command;
use term_core::{CommandState, RiskLevel, ServerMessage, SessionSnapshot, ShellKind};
use tokio::sync::broadcast;
use uuid::Uuid;

const MAX_RAW_REPLAY_BYTES: usize = 64 * 1024;
const MAX_CLEAN_OUTPUT_CHARS: usize = 32 * 1024;

struct SessionInner {
    id: String,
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
    parser: vt100::Parser,
    raw_replay: Vec<u8>,
    clean_recent: String,
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
}

impl SessionInner {
    fn snapshot(&self) -> SessionSnapshot {
        let running_secs = if self.state == CommandState::Running {
            self.running_since.map(|t| t.elapsed().as_secs())
        } else {
            None
        };
        SessionSnapshot {
            id: self.id.clone(),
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
            screen_text: self.parser.screen().contents(),
            recent_output: self.clean_recent.clone(),
        }
    }
}

pub struct PtySession {
    inner: Arc<Mutex<SessionInner>>,
    tx: broadcast::Sender<ServerMessage>,
    audit: AuditLogger,
}

impl PtySession {
    pub fn snapshot(&self) -> SessionSnapshot {
        self.inner.lock().unwrap().snapshot()
    }

    pub fn replay_bytes(&self) -> String {
        let guard = self.inner.lock().unwrap();
        String::from_utf8_lossy(&guard.raw_replay).into_owned()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ServerMessage> {
        self.tx.subscribe()
    }

    /// Raw terminal input from human interacting directly with the visual canvas.
    pub fn write_raw(&self, data: &str) -> Result<(), String> {
        let mut guard = self.inner.lock().unwrap();
        if guard.state == CommandState::Exited {
            return Err("Session has already exited.".to_string());
        }
        guard
            .writer
            .write_all(data.as_bytes())
            .and_then(|_| guard.writer.flush())
            .map_err(|e| format!("PTY write failed: {e}"))
    }

    /// Send Ctrl+C (0x03) to interrupt the foreground command.
    pub fn interrupt(&self) -> Result<(), String> {
        self.write_raw("\x03")?;
        let _ = self.tx.send(ServerMessage::Notice {
            level: "info".to_string(),
            message: "Sent Ctrl+C (SIGINT) to active process.".to_string(),
        });
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        let cols = cols.clamp(20, 400);
        let rows = rows.clamp(6, 150);
        let mut guard = self.inner.lock().unwrap();
        guard
            .master
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| format!("Resize failed: {e}"))?;
        guard.cols = cols;
        guard.rows = rows;
        guard.parser.set_size(rows, cols);
        let snap = guard.snapshot();
        drop(guard);
        let _ = self.tx.send(ServerMessage::Snapshot { snapshot: snap });
        Ok(())
    }

    pub fn set_agent_lock(&self, locked: bool) -> SessionSnapshot {
        let mut guard = self.inner.lock().unwrap();
        guard.agent_input_locked = locked;
        let snap = guard.snapshot();
        drop(guard);
        let _ = self.tx.send(ServerMessage::Snapshot {
            snapshot: snap.clone(),
        });
        snap
    }

    /// Structured command submission used by Muse Chrome Extension / Agent Control Panel.
    pub async fn run_command(&self, command: String, source: String) -> Result<SessionSnapshot, String> {
        let trimmed = command.trim().to_string();
        if trimmed.is_empty() {
            return Err("Command is empty.".to_string());
        }

        let (session_id, title, cwd, locked, exited) = {
            let guard = self.inner.lock().unwrap();
            (
                guard.id.clone(),
                guard.title.clone(),
                guard.cwd.clone(),
                guard.agent_input_locked,
                guard.state == CommandState::Exited,
            )
        };

        if exited {
            return Err("Session has already exited.".to_string());
        }
        if locked {
            return Err("Agent input is locked by the user. Unlock Agent Mode first.".to_string());
        }

        let decision = evaluate_command(&trimmed);
        match decision.level {
            RiskLevel::Blocked => {
                self.audit
                    .log(&session_id, &source, &cwd, &trimmed, &decision, "blocked");
                let msg = format!("Blocked by security policy: {}", decision.reason);
                let _ = self.tx.send(ServerMessage::Notice {
                    level: "error".to_string(),
                    message: msg.clone(),
                });
                return Err(msg);
            }
            RiskLevel::NeedsApproval => {
                {
                    let mut guard = self.inner.lock().unwrap();
                    guard.state = CommandState::AwaitingApproval;
                    let snap = guard.snapshot();
                    let _ = self.tx.send(ServerMessage::Snapshot { snapshot: snap });
                }
                let _ = self.tx.send(ServerMessage::Notice {
                    level: "warn".to_string(),
                    message: format!("Waiting for native Windows approval: {}", decision.reason),
                });

                let approved = self
                    .audit
                    .request_native_approval(title, cwd.clone(), trimmed.clone(), decision.reason.clone())
                    .await;

                if !approved {
                    let snap = {
                        let mut guard = self.inner.lock().unwrap();
                        guard.state = CommandState::Idle;
                        guard.snapshot()
                    };
                    self.audit
                        .log(&session_id, &source, &cwd, &trimmed, &decision, "denied");
                    let _ = self.tx.send(ServerMessage::Snapshot { snapshot: snap });
                    let _ = self.tx.send(ServerMessage::Notice {
                        level: "warn".to_string(),
                        message: "High-risk command denied in native approval dialog.".to_string(),
                    });
                    return Err("Command denied by native Windows approval dialog.".to_string());
                }

                self.audit
                    .log(&session_id, &source, &cwd, &trimmed, &decision, "approved");
            }
            RiskLevel::Safe => {
                self.audit
                    .log(&session_id, &source, &cwd, &trimmed, &decision, "allowed");
            }
        }

        let snap = {
            let mut guard = self.inner.lock().unwrap();
            guard.last_command = Some(trimmed.clone());
            guard.state = CommandState::Running;
            guard.running_since = Some(Instant::now());
            guard.clean_recent.clear();
            // Send command terminated with CR for Windows ConPTY shells.
            let payload = format!("{trimmed}\r");
            guard
                .writer
                .write_all(payload.as_bytes())
                .and_then(|_| guard.writer.flush())
                .map_err(|e| format!("Failed writing command to PTY: {e}"))?;
            guard.snapshot()
        };
        let _ = self.tx.send(ServerMessage::Snapshot {
            snapshot: snap.clone(),
        });
        Ok(snap)
    }

    pub fn kill(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            let _ = guard.child.kill();
            guard.state = CommandState::Exited;
        }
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

    pub fn list(&self) -> Vec<SessionSnapshot> {
        let guard = self.sessions.lock().unwrap();
        let mut items: Vec<SessionSnapshot> = guard.values().map(|s| s.snapshot()).collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        items
    }

    pub fn get(&self, id: &str) -> Option<Arc<PtySession>> {
        self.sessions.lock().unwrap().get(id).cloned()
    }

    pub fn remove(&self, id: &str) -> bool {
        if let Some(sess) = self.sessions.lock().unwrap().remove(id) {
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
        cols: u16,
        rows: u16,
    ) -> Result<Arc<PtySession>, String> {
        let cols = cols.clamp(40, 300);
        let rows = rows.clamp(10, 120);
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
        let title = title.unwrap_or_else(|| match shell {
            ShellKind::GitBash => format!("Git Bash ({id})"),
            ShellKind::Pwsh => format!("PowerShell 7 ({id})"),
            ShellKind::Cmd => format!("CMD ({id})"),
        });

        let (tx, _) = broadcast::channel(512);
        let inner = Arc::new(Mutex::new(SessionInner {
            id: id.clone(),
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
            parser: vt100::Parser::new(rows, cols, 1000),
            raw_replay: Vec::with_capacity(8192),
            clean_recent: String::new(),
            master: pair.master,
            writer,
            child,
        }));

        spawn_pty_reader(reader, Arc::clone(&inner), tx.clone());

        let session = Arc::new(PtySession {
            inner,
            tx,
            audit: self.audit.clone(),
        });
        self.sessions.lock().unwrap().insert(id, Arc::clone(&session));
        Ok(session)
    }
}

fn spawn_pty_reader(
    mut reader: Box<dyn Read + Send>,
    inner: Arc<Mutex<SessionInner>>,
    tx: broadcast::Sender<ServerMessage>,
) {
    std::thread::spawn(move || {
        let mut scanner = OscScanner::new();
        let mut buf = [0u8; 8192];
        let mut pending_out: Vec<u8> = Vec::with_capacity(8192);
        let mut last_flush = Instant::now();
        let mut last_snapshot_push = Instant::now();

        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    let snap = {
                        let mut guard = inner.lock().unwrap();
                        guard.state = CommandState::Exited;
                        guard.snapshot()
                    };
                    let _ = tx.send(ServerMessage::Snapshot { snapshot: snap });
                    break;
                }
                Ok(n) => {
                    let chunk = &buf[..n];
                    let events = scanner.feed(chunk);
                    let mut important_event = false;

                    {
                        let mut guard = inner.lock().unwrap();
                        guard.parser.process(chunk);

                        guard.raw_replay.extend_from_slice(chunk);
                        if guard.raw_replay.len() > MAX_RAW_REPLAY_BYTES {
                            let excess = guard.raw_replay.len() - MAX_RAW_REPLAY_BYTES;
                            guard.raw_replay.drain(..excess);
                        }

                        let clean_chunk = strip_ansi(&String::from_utf8_lossy(chunk));
                        if !clean_chunk.is_empty() {
                            guard.clean_recent.push_str(&clean_chunk);
                            if guard.clean_recent.len() > MAX_CLEAN_OUTPUT_CHARS {
                                let cut = guard.clean_recent.len() - MAX_CLEAN_OUTPUT_CHARS;
                                let safe_cut = guard
                                    .clean_recent
                                    .char_indices()
                                    .find(|(idx, _)| *idx >= cut)
                                    .map(|(idx, _)| idx)
                                    .unwrap_or(0);
                                guard.clean_recent.drain(..safe_cut);
                            }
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

                    pending_out.extend_from_slice(chunk);
                    // 16ms frame coalescing prevents high-frequency TUI redraws from flooding Chrome.
                    if pending_out.len() >= 4096
                        || important_event
                        || last_flush.elapsed() >= Duration::from_millis(16)
                    {
                        let data = String::from_utf8_lossy(&pending_out).into_owned();
                        pending_out.clear();
                        last_flush = Instant::now();
                        let _ = tx.send(ServerMessage::Output { data });
                    }

                    if important_event || last_snapshot_push.elapsed() >= Duration::from_millis(250) {
                        let snap = inner.lock().unwrap().snapshot();
                        last_snapshot_push = Instant::now();
                        let _ = tx.send(ServerMessage::Snapshot { snapshot: snap });
                    }
                }
                Err(_) => {
                    let snap = {
                        let mut guard = inner.lock().unwrap();
                        guard.state = CommandState::Exited;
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
            let bash_exe = resolve_git_bash()
                .ok_or_else(|| "Git Bash (bash.exe) not found on this Windows machine.".to_string())?;
            let rc_path = write_bash_integration_rc(state_dir)?;
            let mut c = CommandBuilder::new(bash_exe);
            c.arg("--rcfile");
            c.arg(rc_path.to_string_lossy().replace('\\', "/"));
            c.arg("-i");
            c
        }
        ShellKind::Pwsh => {
            let pwsh_exe = resolve_pwsh();
            let bootstrap = r#"[Console]::InputEncoding=[System.Text.UTF8Encoding]::new($false);[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);$global:__cwt_orig_prompt=$function:prompt;function global:prompt{$ec=if($?){0}elseif($LASTEXITCODE){$LASTEXITCODE}else{1};$e=[char]27;$b=[char]7;$p=(Get-Location).ProviderPath;[Console]::Write("$e]133;D;$ec$b$e]9;9;$p$b$e]133;A$b");"PS $p> "}"#;
            let mut c = CommandBuilder::new(pwsh_exe);
            c.arg("-NoLogo");
            c.arg("-NoExit");
            c.arg("-Command");
            c.arg(bootstrap);
            c
        }
        ShellKind::Cmd => {
            let mut c = CommandBuilder::new("cmd.exe");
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
