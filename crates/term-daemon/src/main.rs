mod approval;
mod auth;
mod command_policy;
mod executions;
mod pty_session;
mod routes;

use crate::approval::AuditLogger;
use crate::auth::AuthConfig;
use crate::executions::ExecutionRegistry;
use crate::pty_session::SessionManager;
use crate::routes::AppState;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use term_core::ShellKind;

struct CliArgs {
    port: u16,
    web_dir: PathBuf,
    default_cwd: PathBuf,
    default_shell: ShellKind,
    headless_deny: bool,
}

fn parse_args() -> CliArgs {
    let mut port = 17890u16;
    let mut web_dir = PathBuf::from("web");
    let mut default_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut default_shell = ShellKind::GitBash;
    let mut headless_deny = false;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                if let Ok(p) = args[i + 1].parse::<u16>() {
                    port = p;
                }
                i += 2;
            }
            "--web-dir" if i + 1 < args.len() => {
                web_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--cwd" if i + 1 < args.len() => {
                default_cwd = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--shell" if i + 1 < args.len() => {
                default_shell = match args[i + 1].as_str() {
                    "pwsh" => ShellKind::Pwsh,
                    "cmd" => ShellKind::Cmd,
                    _ => ShellKind::GitBash,
                };
                i += 2;
            }
            "--headless-deny" => {
                headless_deny = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    CliArgs {
        port,
        web_dir,
        default_cwd,
        default_shell,
        headless_deny,
    }
}

fn state_dir() -> PathBuf {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".chrome-win-terminal")
}

#[cfg(windows)]
fn describe_conpty_backend() -> String {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    if let Some(dir) = exe_dir {
        let dll = dir.join("conpty.dll");
        let host = dir.join("OpenConsole.exe");
        if dll.exists() {
            if host.exists() {
                return format!(
                    "side-loaded conpty.dll + OpenConsole.exe ({})",
                    dir.display()
                );
            }
            return format!(
                "side-loaded conpty.dll at {} (WARNING: OpenConsole.exe missing alongside it)",
                dir.display()
            );
        }
    }
    "inbox Windows kernel32.dll ConPTY (optional: place official conpty.dll + OpenConsole.exe beside term-daemon.exe)".to_string()
}

#[cfg(not(windows))]
fn describe_conpty_backend() -> String {
    "native Unix PTY".to_string()
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "term_daemon=info".into()),
        )
        .init();

    let args = parse_args();
    let dir = state_dir();
    let _ = fs::create_dir_all(&dir);

    // No auth token: loopback bind + Origin/Host guard (see auth.rs).
    // Remove the legacy token file from pre-no-token versions.
    let _ = fs::remove_file(dir.join("token"));

    let audit = AuditLogger::new(dir.clone(), args.headless_deny);
    // Executions API is default-closed in production: no clients are
    // provisioned here. Enabling it requires a separate approval.
    let executions = ExecutionRegistry::disabled(audit.clone());
    let sessions = SessionManager::new(dir.clone(), args.default_cwd.clone(), audit);

    // Bootstrap one persistent initial session so the Chrome UI opens directly into a live shell.
    if let Err(e) = sessions.create(args.default_shell, None, None, None, 120, 32) {
        eprintln!("Primary shell failed ({e}); falling back to PowerShell.");
        let _ = sessions.create(ShellKind::Pwsh, None, None, None, 120, 32);
    }

    let state = Arc::new(AppState {
        auth: AuthConfig,
        sessions,
        web_dir: args.web_dir,
        executions,
    });

    let app = routes::router(state);
    let addr = SocketAddr::from(([127, 0, 0, 1], args.port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Failed to bind 127.0.0.1");

    let conpty_backend = describe_conpty_backend();
    tracing::info!(backend = %conpty_backend, "ConPTY backend detected");

    println!("============================================================");
    println!(
        "Chrome Win Terminal Daemon listening on http://127.0.0.1:{}",
        args.port
    );
    println!("Open URL: http://127.0.0.1:{}/", args.port);
    println!("Audit log:  {}", dir.join("audit.jsonl").display());
    println!("ConPTY:     {}", conpty_backend);
    println!("============================================================");

    axum::serve(listener, app)
        .await
        .expect("Axum server crashed");
}
