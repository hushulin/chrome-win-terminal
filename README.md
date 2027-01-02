# Chrome Win Terminal (MVP)

Local **Windows ConPTY** terminal hosted inside Google Chrome, designed specifically for **human + Meta Muse Chrome Extension** co-operation.

## Architecture

- **`crates/term-core`**: Shared pure-Rust protocol types, OSC 133 / OSC 9;9 shell integration parser, ANSI stripper, and high-risk command policy classifier (native + `wasm32` compatible).
- **`crates/term-wasm`**: `wasm-bindgen` entry exposing `term-core` helpers to the browser (`wasm-pack build crates/term-wasm --target web --out-dir ../../web/wasm-pkg`).
- **`crates/term-daemon`**: Native Windows Rust daemon binding `127.0.0.1` only:
  - Spawns real **Git Bash**, **PowerShell 7 (`pwsh`)**, or **CMD** over **Windows ConPTY** (`portable-pty`), sharing 100% of your local Windows filesystem, PATH, and native CLI tools (`muse`, `git`, `cargo`, `go`, `python`, etc.).
  - Injects OSC 133 + OSC 9;9 shell integration so the UI and Muse Extension always know exact `IDLE` / `RUNNING` state, `Exit Code`, and `CWD`.
  - Maintains persistent PTY sessions (closing/refreshing Chrome never kills running shells) and a clean `vt100` screen mirror.
  - **Security Barrier**: Evaluates commands submitted through the web/agent interface; blocks credential exfiltration patterns and pops a **native Win32 `MessageBoxW` approval dialog** for destructive/remote-exec/git-push operations (browser extensions physically cannot click OS-native dialogs). All submissions are logged to `~/.chrome-win-terminal/audit.jsonl`. The classifier's read-only literal exemption is narrow: it applies only to confirmed-shell (PowerShell/Git Bash), single-line, known read-only query commands with known parameters (e.g. a quoted regex pipe in `Select-String -Pattern 'ACP|sh'`); unconfirmed shell, multiline/control-character input, unknown commands/parameters, or compound syntax keep the original approval gate. In PowerShell, plain Windows path arguments (including quoted paths with spaces) are recognized as literal data for those read-only queries; UNC paths and dynamic content still gate, and audit records carry `matched_needle`/`matched_span` plus a `fallback_reason` when masking declines. It is a classification for confirmed read-only semantics, not a general shell-safety proof.
- **`web/`**: Dual-surface Chrome UI:
  - Left: Windows Terminal visual interface (`xterm.js` if vendored in `web/vendor/`, with automatic plain-text fallback).
  - Right: **Muse Agent Control Surface** with explicit ARIA controls (`Command Input`, `Run Command`, `Send Ctrl+C`, `Status`, `Exit Code`, `CWD`, `Terminal Output`).
- **`skills/chrome-win-terminal-muse/`**: Ready-to-use skill package and copy-paste system prompt snippet for Meta Muse Chrome Extension and terminal agents.

## Quickstart

```pwsh
cd chrome-win-terminal
.\start.ps1
```

Options:
- `.\start.ps1` — downloads and launches the latest GitHub Release `term-daemon.exe` (cached per tag under `target/releases/<tag>/`)
- `.\start.ps1 -LocalBuild [-Release]` — build and launch from local Cargo sources instead of GitHub Release
- `.\start.ps1 -Shell pwsh` — start with PowerShell 7 instead of Git Bash
- `.\start.ps1 -Port 17890 -Cwd C:\path\to\workspace` — custom port or starting directory
- `.\start.ps1 -NoBrowser` — start daemon only and print the URL
- `.\start.ps1 -Instance <name>` — open a tab scoped to instance `<name>` (see Multi-Instance below); if the daemon is already running this only opens a tab, it never restarts it

## Multi-Instance (v0.1.3+)

One daemon, many isolated instances. Each browser tab can carry an instance name via `?instance=<name>`; sessions belong to an instance (`owner`) and a tab only sees its own instance's sessions, lock state, output mirror, approval banner, and command history — so several agents/chats can share one daemon without stepping on each other.

- Open `http://127.0.0.1:17890/?instance=work` or run `.\start.ps1 -Instance work`.
- An instance with no sessions auto-creates a PowerShell 7 session; it never grabs another instance's session.
- Page title and the native approval dialog show the instance name, so you know which agent is asking.
- Opening without `?instance=` keeps the legacy behavior (instance `default`).
- REST: `GET /api/sessions?owner=<name>` filters by instance; session creation accepts an `owner` field.

## Run Command History (v0.1.3+)

The Agent Control Surface shows a **History** section for the current session: the latest 100 agent-submitted commands with source, instance, start/finish time, status (`running` / `finished` / `failed` / `blocked` / `denied`), and exit code — blocked and denied commands are recorded too. Newest first; clicking an entry fills the command input without executing it. Agent commands are submitted as an encoded single-line script block in PowerShell/Git Bash so multi-line scripts and leading `$` assignments are preserved. When clean output exceeds the mirror cap, the snapshot sets `recent_output_truncated` with total/shown byte counts and the UI shows a truncation marker. History lives in daemon memory (survives page refresh, not daemon restart); the full audit trail remains in `~/.chrome-win-terminal/audit.jsonl`.

## Daemon Lifecycle

`term-daemon.exe` is a resident user-session process (not a Windows service, no autostart, no keepalive). It starts only when you run `start.ps1`; closing Chrome tabs does not stop it; after a reboot or crash, run `start.ps1` again. To upgrade: stop the `term-daemon` process, then run `start.ps1` — it downloads and SHA256-verifies the latest Release binary.

## Security Notes

- Daemon binds strictly to `127.0.0.1` and has no auth token: it runs on a controlled local machine, and plain URLs make tab sharing trivial.
- Every REST and WebSocket request must carry a loopback `Host` (`127.0.0.1` / `localhost`, blocks DNS rebinding) and, when present, a loopback `http://` `Origin` (blocks drive-by web pages from POSTing to the daemon). Non-browser local clients without an `Origin` are allowed.
- Toggle **Agent Mode: LOCKED** in the top bar whenever you want to temporarily freeze web/agent command submissions while keeping manual terminal typing active.

## Executions API (MVP-1, default closed)

Controlled machine interface for a future PB shell backend (Issue #16).
**Production builds provision no clients, so all `/api/executions*`
endpoints return `503` until a separately approved provisioning step.**
Tests use synthetic credentials only; no long-term credential is created
or stored by this code.

Contract (when provisioned): `POST /api/executions` with a per-client
Bearer credential (identity derived from the credential, never from the
body), `{idempotency_key, session_id, command, turn_ref?, timeout_secs?,
approval_expiry_secs?}`; `GET /api/executions/:id`;
`GET /api/executions/:id/events?after=<seq>` (bounded, `gap: true` when
early events were evicted); `POST /api/executions/:id/cancel`.
States: `submitted → classifying → (blocked | awaiting_approval →
denied/expired) → running → (exited | cancelled | deadline_exceeded |
outcome_unknown | failed)`. Terminal states are written once.

Guarantees: policy classification and native approval are unchanged
(Blocked never runs; NeedsApproval still needs the native dialog;
cancelled/expired approvals never execute, re-validated after approval);
a bound session is isolated from legacy UI/WS writes; same idempotency
key + same payload returns the original execution, different payload
conflicts; daemon restart recovers non-terminal executions as
`outcome_unknown` and never replays them; interrupt without proof of
termination is `outcome_unknown`, never a fake kill. The journal is the
execution fact source: every state is published only after a single
sequential commit (append + sync, with bounded compaction) succeeds;
a corrupt/out-of-order/unreadable journal or a failed commit stops new
work explicitly (`503` / `journal_error`) instead of treating the
ledger as empty. Session ownership is bound to one execution id, so a
previous execution's cancel can never interrupt the next. All PTY
writes and ownership transitions (bind/release/interrupt/prechecked
submit) share one IO gate, so an ownership check and its write are a
single timing: a cancel after submit claim but before the payload
write refuses the late write, and a late interrupt cannot land on
the next execution. Controller freeze/release (`/lock`) is available
only while a session is unmanaged; while managed it returns `409`
by design and remains an activation gate. Lifecycle audit
(no credentials, no command text) goes to `executions.jsonl` beside
`audit.jsonl`.

### Named execution bindings (contract fixture only)

`POST /api/execution-bindings` uses the executions client authentication gate.
Production has no clients or dedicated slots. Only tests provision mock PTYs.
A concrete, exclusive session grant and a matching preallocated slot are both
required. A browser owner label never grants access.

- `{"mode":"attach","instance_name":"Eric","startup_key":"run-1"}` selects a
  slot pinned to an existing live anchor. It never borrows the anchor PTY.
- `{"mode":"create","startup_key":"run-2"}` publishes a fresh, preallocated
  mock session with a generated owner. A name collision fails without insertion.
- `{"mode":"resume","binding_id":"…","instance_id":"…","session_id":"…"}`
  validates the receipt against the original session objects and client.

Names and startup keys are case-sensitive ASCII identifiers (1–64 characters,
alphanumeric first, then alphanumeric, hyphen or underscore). The instance
name `default` is reserved in any case. Identical client/startup requests
return the same receipt. Changing the request under a used key returns 409.
Receipts contain the three resume fields plus `instance_name` and `client_id`.
Use the returned `binding_id` alongside `session_id` on execution submission.
Existing unbound grants retain their original protocol and approval checks.

Bindings last only for the current registry lifetime. Missing PTY, replaced
anchor or lost receipt requires explicit recovery (410). Never retry resume as
create. Dedicated PTYs are hidden from legacy list, lookup, WS and deletion even
between executions. The original UI anchor remains visible. Durable recovery,
real allocation and credential provisioning require separate review before activation.

### Synthetic search contract (disabled in production)

The executions endpoint accepts either the existing command or a versioned
operation. For example, the test fixture supplies a concrete client, dedicated
session, binding and one pre-opened synthetic file under the logical root
`docs`. The operation field can contain

```json
{"version":1,"kind":"search_text","root_id":"docs","relative_path":"示例 file.txt","pattern":"ACP|sh","match_mode":"regex","first":2}
```

The terminal state event carries a JSON detail with one-based line numbers,
the returned count and a `more` flag. Zero matches is a successful search.
Literal mode uses case-sensitive substring matching. Regex mode supports
only up to eight alternatives of letters, numbers, spaces, underscores and
hyphens. Bounds are 256 pattern bytes, 1–32 returned lines, 1 MiB of UTF-8
input, 16 KiB per line and a 15-second maximum deadline. Use opaque, nonsecret
idempotency and turn identifiers as these are journaled. No file contents,
raw patterns or file names are included in search results or audit summaries.

The name selects an exact granted file. No request path is opened or resolved.
Tests create a new file, retain its handle and reject multiple links and
Windows reparse attributes. No shell fallback or PTY input is available for
this operation. Timeouts bound reporting; an in-flight OS read may outlast
cancellation. Production root provisioning, directory traversal, filesystem
trust and disclosure review remain out of scope. Even counts reveal information.
