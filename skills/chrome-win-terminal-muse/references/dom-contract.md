# DOM & Accessibility Contract (Muse Chrome Extension)

The Chrome UI at `http://127.0.0.1:17890` exposes a stable semantic DOM contract so browser agents never need to OCR the terminal canvas or synthesize raw terminal hotkeys.

## Key Elements

| Purpose | Selector | ARIA Label / Role | Expected Values / Behavior |
| :--- | :--- | :--- | :--- |
| Session status | `#agent-status-badge` | `aria-label="Session Status"` | `Status: IDLE`, `Status: RUNNING (Ns)`, `Status: AWAITING_APPROVAL`, `Status: EXITED`; also exposes `data-state` |
| Last exit code | `#agent-exit-code` | `aria-label="Last Exit Code"` | `Exit Code: 0`, `Exit Code: 1`, or `Exit Code: -` |
| Current working dir | `#agent-cwd` | `aria-label="Current Working Directory"` | `CWD: C:\path\to\dir` (live-updated via OSC 9;9) |
| Daemon connection | `#ws-connection-badge` | `aria-label="Daemon Connection"` | `WS: Connected` or `WS: Disconnected (reconnecting...)` |
| Security notice | `#agent-notice-banner` | `role="alert"`, `aria-label="Security Notice"` | Visible whenever a command is blocked, awaiting approval, or errors |
| Command input box | `#agent-command-input` | `aria-label="Command Input"` | Standard `<textarea>`; supports single-line or multi-line input |
| Submit command | `#agent-run-btn` | `aria-label="Run Command"` | Submits text from `#agent-command-input` through policy gate to ConPTY |
| Interrupt (Ctrl+C) | `#agent-interrupt-btn` | `aria-label="Send Ctrl+C Interrupt"` | Sends `0x03` (`SIGINT`) to the active foreground process |
| Refresh snapshot | `#agent-refresh-btn` | `aria-label="Refresh Terminal Output"` | Pulls latest snapshot from daemon |
| Clean output log | `#agent-output-mirror` | `role="log"`, `aria-label="Terminal Output"` | ANSI-stripped plain text of recent command output or full VT screen |
| Recent output mode | `#view-mode-recent-btn` | `aria-label="Show Recent Command Output"` | Shows clean output captured since the last submitted command |
| Screen snapshot mode | `#view-mode-screen-btn` | `aria-label="Show Full Screen Snapshot"` | Shows full rendered `vt100` screen text (for TUI apps) |
| New Git Bash tab | `#agent-new-bash-btn` | `aria-label="New Git Bash Tab"` | Spawns a new persistent Windows ConPTY Git Bash session |
| New PowerShell tab | `#agent-new-pwsh-btn` | `aria-label="New PowerShell Tab"` | Spawns a new persistent Windows ConPTY PowerShell 7 session |
| Agent lock toggle | `#agent-lock-btn` | `aria-label="Toggle Agent Input Lock"` | `Agent Mode: UNLOCKED` vs `Agent Mode: LOCKED` (human-controlled safety switch) |

## State Transitions

```text
IDLE --(Run Command: Safe)--> RUNNING --(OSC 133;D / Prompt)--> IDLE (Exit Code updated)
IDLE --(Run Command: High Risk)--> AWAITING_APPROVAL --(User clicks Yes in Win32 dialog)--> RUNNING
IDLE --(Run Command: High Risk)--> AWAITING_APPROVAL --(User clicks No in Win32 dialog)--> IDLE (Notice shown)
RUNNING --(Send Ctrl+C)--> IDLE (Exit Code usually 130 or 1)
```
