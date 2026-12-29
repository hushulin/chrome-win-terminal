---
name: chrome-win-terminal-muse
description: Operate the local Windows Terminal web interface (Chrome Win Terminal) from Meta Muse Chrome Extension or any browser/CLI AI agent. Use whenever you need to run local Git Bash or PowerShell commands, inspect local Windows files, manage terminal tabs, read clean command outputs/exit codes, or handle native Windows security approval prompts without using terminal keyboard shortcuts.
---

# Chrome Win Terminal — Muse Operating Skill

Use this skill whenever you need to run commands on the user's local Windows machine through the **Local Windows Terminal (Chrome + Muse)** browser tab (`http://127.0.0.1:17890`).

## Golden Rules (Never Violate)

1. **Prefer the explicit Muse Agent Control Surface** DOM controls on the right side of the page. Type into the visual `<canvas>` terminal only when interactive input needs it and the user authorized it; never guess keyboard shortcuts (`Ctrl+W`, `Ctrl+T`, `Ctrl+Shift+V`, `Alt+...`) — use the `Send Ctrl+C` button to interrupt.
2. **NEVER rely on screenshot OCR to read terminal output.** Always read the clean plain-text `<pre aria-label="Terminal Output">` (`#agent-output-mirror`), which is already stripped of ANSI escape codes by the Rust daemon.
3. **ALWAYS check session status before acting:**
   - `Status: IDLE` -> Ready to accept a command.
   - `Status: RUNNING (...)` -> A command is still executing; wait or click `Refresh Output` before reading final output. Do NOT submit overlapping commands into the same tab.
   - `Status: AWAITING_APPROVAL` -> The local Rust daemon popped a **native Windows dialog** for the human user. **Stop and tell the user to check their Windows desktop/taskbar and click Yes or No.** You cannot click OS-native dialogs.
   - `Agent Mode: LOCKED` -> The user intentionally paused Agent command execution. Stop and ask the user to unlock it.
4. **Never attempt to bypass or circumvent blocked commands.** If `Security Notice` (`#agent-notice-banner`) reports a policy block or denial, report the exact reason to the user immediately.

## Standard Command Execution Loop

Follow this exact 5-step loop for every local command:

1. **Locate & activate the terminal tab**: Switch to the browser tab titled `Local Windows Terminal (Chrome + Muse)`. Verify `WS: Connected` and `Status: IDLE`.
2. **Verify working directory & shell**:
   - Check `#agent-cwd` (`aria-label="Current Working Directory"`).
   - If you need a separate shell (for example, leaving a dev server running in Tab 1 while running tests in Tab 2), click `+ Git Bash` (`#agent-new-bash-btn`) or `+ PowerShell 7` (`#agent-new-pwsh-btn`).
3. **Submit the command**:
   - Focus `#agent-command-input` (`textarea[aria-label="Command Input"]`).
   - Enter the exact command (prefer single-purpose, deterministic, non-interactive commands; pass `-y` / `--non-interactive` flags when appropriate).
   - Click `Run Command` (`#agent-run-btn`).
4. **Prove submission, then wait for completion**:
   - Immediately after submitting, read `#agent-output-mirror` and `#agent-status-badge`: new output or `RUNNING` within about 10 seconds proves the command actually started. No output in 10 seconds means unsubmitted/unfocused input — check focus, press Enter, and re-read before waiting; never wait silently on typed-but-unsubmitted text, and never resend blindly (the same command must not run twice).
   - Watch `#agent-status-badge` (`aria-label="Session Status"`) until it transitions from `RUNNING` back to `IDLE`. While an interactive agent (agy, Hermes) runs, report progress stages to the user as they happen.
   - If the command runs longer than expected without progress, click `Refresh Output` (`#agent-refresh-btn`) to inspect live output.
   - If it hangs on an interactive prompt or infinite server loop, click `Send Ctrl+C` (`#agent-interrupt-btn`).
5. **Read output & exit code**:
   - Read `#agent-exit-code` (`aria-label="Last Exit Code"`). `0` means success; non-zero means failure.
   - Read `#agent-output-mirror` (`pre[aria-label="Terminal Output"]`).
   - By default, `Recent Output` shows output since your last command. Click `Screen Snapshot` (`#view-mode-screen-btn`) if you need full-screen TUI context (e.g., interactive tools or earlier prompts).

## Handling Pitfalls & Edge Cases

- **Git Bash vs PowerShell syntax**: Check the active tab title (`Git Bash (...)` vs `PowerShell 7 (...)`). Do not run PowerShell cmdlets (`Get-ChildItem`) inside Git Bash or bash syntax (`export FOO=1; grep ...`) inside PowerShell.
- **Interactive / TUI commands (`vim`, `less`, `top`, `git log` pager)**: Avoid invoking pagers or full-screen editors from `Command Input`. Always disable pagers (`git --no-pager log -n 20`, `cat`, `head`, `tail`, `rg`).
- **Large outputs**: Prefer targeted commands (`rg`, `head -n 80`, `tail -n 80`) instead of dumping thousands of lines into the terminal mirror.
- **Windows paths in Git Bash**: Both `C:/Users/...` and `/c/Users/...` work in Git Bash; prefer forward slashes (`C:/...`) to avoid backslash escaping surprises.
- **Native Approval Pause**: Commands matching destructive deletion (`rm -rf`), remote script execution (`curl ... | bash`), Git push/reset, outbound uploads, or Windows admin commands trigger `Status: AWAITING_APPROVAL`. Immediately inform the user which command is awaiting their native Windows click and wait.

## Optional Direct REST API (For Local CLI / MCP Agents)

When running a local CLI agent (such as `muse` CLI) on the same Windows host, it can also talk directly to the daemon instead of clicking the browser:

- No auth token: loopback bind plus Host/Origin guard. Send no `Origin` header (or a loopback one) and keep `Host: 127.0.0.1:17890`.
- `GET http://127.0.0.1:17890/api/sessions`
- `POST http://127.0.0.1:17890/api/sessions/<id>/run` with `{"command":"...","source":"muse_cli"}`
- `GET http://127.0.0.1:17890/api/sessions/<id>` -> read `state`, `last_exit_code`, `cwd`, `recent_output`, `screen_text`
- `POST http://127.0.0.1:17890/api/sessions/<id>/interrupt`

## Multi-Instance & Command History (v0.1.3+)

- A tab URL may carry `?instance=<name>`: that tab only sees sessions owned by that instance. Different chats/agents should use different instance names so locks, output, approvals, and history never collide. A tab without the parameter uses instance `default`.
- If your instance has no session yet, the UI auto-creates a PowerShell 7 session — do not reuse another instance's session.
- The **History** section lists the current session's latest agent commands (status + exit code, including failed/blocked/denied; a truncated-output marker means older output was dropped from the mirror). Check it to see what already ran before resubmitting anything; clicking an entry only fills the input, it does not execute.

## Reference Files

- Exact DOM selectors, ARIA labels, and state transitions: [references/dom-contract.md](references/dom-contract.md)
- Security policy rules, blocked patterns, and anti-prompt-injection boundaries: [references/safety-policy.md](references/safety-policy.md)
- Ready-to-paste system prompt snippet for Meta Muse Chrome Extension: [prompts/muse-system-snippet.md](prompts/muse-system-snippet.md)
