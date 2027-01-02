//! PowerShell parser contract for fixed, synthetic data. No PTY or runspace
//! invocation of the input. Keep fixtures small enough to fit the output pipe.
use super::*;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn parse(raw: &str, budget: Duration) -> Option<Pipeline> {
    if raw.len() > 512 || !raw_input_is_single_trusted_line(raw) {
        return None;
    }
    let deadline = Instant::now() + budget;
    #[cfg(windows)]
    let executable = r"C:\Program Files\PowerShell\7\pwsh.exe";
    #[cfg(target_os = "linux")]
    let executable = "pwsh";
    let mut child = Command::new(executable)
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
        .arg(include_str!("parse.ps1"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let sent = child.stdin.take()?.write_all(raw.as_bytes()).is_ok();
    while sent && Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                let output = child.wait_with_output().ok()?;
                return serde_json::from_slice(&output.stdout).ok();
            }
            Ok(Some(_)) => return None,
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "requires PowerShell 7 on PATH")]
fn parser_contract_and_fallback() {
    let budget = Duration::from_secs(10);
    for raw in [
        QUERY,
        r"Get-ChildItem -LiteralPath 'C:\docs' | Select-Object -First 2",
        r#"Select-String -Pattern "a|sh" -LiteralPath 'C:\docs\a.txt'"#,
    ] {
        let (decision, observation) = rehearse(raw, parse(raw, budget));
        assert_eq!(observation, Observation::IdentityUnverified, "{raw}");
        assert_eq!(
            decision,
            evaluate_command_in_shell(raw, Some(ShellKind::Pwsh))
        );
    }
    for raw in [
        "Select-String -Pattern 'unterminated",
        "Select-String -Pattern $pattern",
        "Select-String -Pattern $(1)",
        "& 'Select-String' -Pattern 'a|sh'",
        "Get-Content -LiteralPath 'C:\\docs' > output",
    ] {
        assert!(parse(raw, budget).is_none(), "{raw}");
    }
    let (decision, observation) = rehearse(QUERY, parse(QUERY, Duration::ZERO));
    assert_eq!(observation, Observation::Unmodeled);
    assert_eq!(decision.level, RiskLevel::NeedsApproval);
}
