(() => {
  const DEFAULT_INSTANCE = "default";
  const BASE_DOCUMENT_TITLE = document.title || "Local Windows Terminal (Chrome + Muse)";

  function resolveInstance() {
    const params = new URLSearchParams(window.location.search || "");
    const raw = params.get("instance");
    const trimmed = raw ? raw.trim() : "";
    if (!trimmed) {
      return { owner: DEFAULT_INSTANCE, isExplicit: false };
    }
    return { owner: trimmed, isExplicit: true };
  }

  const instanceCtx = resolveInstance();
  const instanceOwner = instanceCtx.owner;

  const els = {
    tabList: document.getElementById("tab-list"),
    newBashBtn: document.getElementById("agent-new-bash-btn"),
    newPwshBtn: document.getElementById("agent-new-pwsh-btn"),
    lockBtn: document.getElementById("agent-lock-btn"),
    togglePanelBtn: document.getElementById("toggle-agent-panel-btn"),
    agentPanel: document.getElementById("agent-panel"),
    statusBadge: document.getElementById("agent-status-badge"),
    exitCode: document.getElementById("agent-exit-code"),
    cwd: document.getElementById("agent-cwd"),
    wsBadge: document.getElementById("ws-connection-badge"),
    noticeBanner: document.getElementById("agent-notice-banner"),
    xtermContainer: document.getElementById("xterm-container"),
    fallbackTerminal: document.getElementById("fallback-terminal"),
    cmdInput: document.getElementById("agent-command-input"),
    runBtn: document.getElementById("agent-run-btn"),
    interruptBtn: document.getElementById("agent-interrupt-btn"),
    refreshBtn: document.getElementById("agent-refresh-btn"),
    historyList: document.getElementById("agent-history-list"),
    historyCount: document.getElementById("agent-history-count"),
    outputMirror: document.getElementById("agent-output-mirror"),
    viewRecentBtn: document.getElementById("view-mode-recent-btn"),
    viewScreenBtn: document.getElementById("view-mode-screen-btn"),
    copyOutputBtn: document.getElementById("copy-output-btn"),
  };

  let sessions = [];
  let activeSessionId = null;
  let activeSnapshot = null;
  let ws = null;
  let reconnectTimer = null;
  let term = null;
  let fitAddon = null;
  let viewMode = "recent"; // "recent" | "screen"
  let resizeDebounce = null;
  let lastTabsSignature = null;
  let lastHistorySignature = null;
  let lastStatusState = null;
  let lastStatusText = null;
  let lastExitCodeText = null;
  let lastCwdText = null;
  let lastLocked = null;
  let lastMirrorText = null;
  let hasRenderedMirror = false;
  let lastFallbackText = null;
  let hasRenderedFallback = false;
  let lastAppliedSessionId = null;
  let lastAppliedVersion = 0;
  let pendingSnapshot = null;
  let activeNotice = null; // { sessionId, owner, kind } for lifecycle checks
  let snapshotRafId = null;

  function updateDocumentTitle() {
    if (instanceOwner !== DEFAULT_INSTANCE) {
      document.title = `[${instanceOwner}] ${BASE_DOCUMENT_TITLE}`;
    } else {
      document.title = BASE_DOCUMENT_TITLE;
    }
  }

  function defaultBootstrapShell() {
    return instanceCtx.isExplicit ? "pwsh" : "git_bash";
  }

  async function api(path, options = {}) {
    const headers = Object.assign(
      { "Content-Type": "application/json" },
      options.headers || {}
    );
    const resp = await fetch(path, { ...options, headers });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function showNotice(message, level = "warn", meta = null) {
    activeNotice = meta
      ? {
          sessionId: meta.session_id || activeSessionId,
          owner: meta.owner || instanceOwner,
          kind: meta.kind || "info",
        }
      : { sessionId: activeSessionId, owner: instanceOwner, kind: "local" };
    els.noticeBanner.textContent = message;
    els.noticeBanner.classList.remove("hidden", "error");
    if (level === "error") {
      els.noticeBanner.classList.add("error");
    }
  }

  function clearNotice() {
    activeNotice = null;
    els.noticeBanner.classList.add("hidden");
    els.noticeBanner.textContent = "";
  }

  function initVisualTerminal() {
    if (typeof window.Terminal === "function") {
      term = new window.Terminal({
        cursorBlink: true,
        fontFamily: '"Cascadia Code", "Cascadia Mono", Consolas, monospace',
        fontSize: 14,
        scrollback: 5000,
        theme: {
          background: "#0c0c0c",
          foreground: "#cccccc",
          cursor: "#ffffff",
          black: "#0c0c0c",
          red: "#c50f1f",
          green: "#13a10e",
          yellow: "#c19c00",
          blue: "#0037da",
          magenta: "#881798",
          cyan: "#3a96dd",
          white: "#cccccc",
          brightBlack: "#767676",
          brightRed: "#e74856",
          brightGreen: "#16c60c",
          brightYellow: "#f9f1a5",
          brightBlue: "#3b78ff",
          brightMagenta: "#b4009e",
          brightCyan: "#61d6d6",
          brightWhite: "#f2f2f2",
        },
      });
      if (window.FitAddon && typeof window.FitAddon.FitAddon === "function") {
        fitAddon = new window.FitAddon.FitAddon();
        term.loadAddon(fitAddon);
      }
      term.open(els.xtermContainer);
      if (fitAddon) {
        fitAddon.fit();
      }
      term.onData((data) => {
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "input", data }));
        }
      });
      window.addEventListener("resize", () => {
        clearTimeout(resizeDebounce);
        resizeDebounce = setTimeout(syncResize, 80);
      });
    } else {
      els.xtermContainer.classList.add("hidden");
      els.fallbackTerminal.classList.remove("hidden");
    }
  }

  function syncResize() {
    if (!term || !fitAddon || !activeSessionId) return;
    fitAddon.fit();
    const cols = term.cols;
    const rows = term.rows;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: "resize", cols, rows }));
    }
  }

  function isNearBottom(el, threshold = 32) {
    return el.scrollHeight - el.scrollTop - el.clientHeight <= threshold;
  }

  function renderTabs(force = false) {
    const signature =
      `${activeSessionId || ""}|` +
      sessions.map((s) => `${s.id}:${s.title}:${s.state}`).join("|");
    if (!force && signature === lastTabsSignature) {
      return;
    }
    lastTabsSignature = signature;

    els.tabList.innerHTML = "";
    sessions.forEach((s) => {
      const tab = document.createElement("div");
      tab.className = "wt-tab" + (s.id === activeSessionId ? " active" : "");
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-selected", s.id === activeSessionId ? "true" : "false");
      tab.dataset.sessionId = s.id;

      const label = document.createElement("span");
      label.textContent = `${s.title} [${s.state}]`;
      tab.appendChild(label);

      const closeBtn = document.createElement("button");
      closeBtn.className = "wt-tab-close";
      closeBtn.textContent = "×";
      closeBtn.setAttribute("aria-label", `Close ${s.title}`);
      closeBtn.onclick = async (e) => {
        e.stopPropagation();
        await closeSession(s.id);
      };
      tab.appendChild(closeBtn);

      tab.onclick = () => selectSession(s.id);
      els.tabList.appendChild(tab);
    });
  }

  function formatHistoryTime(isoString) {
    if (!isoString) return "--:--:--";
    const dt = new Date(isoString);
    if (Number.isNaN(dt.getTime())) {
      return isoString;
    }
    return dt.toLocaleTimeString([], {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function formatHistoryStatus(entry) {
    const status = (entry && entry.status) || "running";
    if (status === "running") {
      return { label: "RUNNING", cls: "history-status-running" };
    }
    if (status === "blocked") {
      return { label: "BLOCKED", cls: "history-status-blocked" };
    }
    if (status === "denied") {
      return { label: "DENIED", cls: "history-status-denied" };
    }
    if (status === "failed") {
      return {
        label: entry && entry.exit_code != null ? `EXIT ${entry.exit_code}` : "FAILED",
        cls: "history-status-fail",
      };
    }
    if (entry && entry.exit_code != null) {
      if (entry.exit_code === 0) {
        return { label: "OK 0", cls: "history-status-ok" };
      }
      return { label: `EXIT ${entry.exit_code}`, cls: "history-status-fail" };
    }
    return { label: "FINISHED ?", cls: "history-status-fail" };
  }

  function renderHistory(snap, force = false) {
    if (!els.historyList) return;
    const history = Array.isArray(snap && snap.command_history)
      ? snap.command_history
      : [];
    const signature =
      `${(snap && snap.id) || ""}|${history.length}|` +
      history
        .map((h) => `${h.id}:${h.status}:${h.exit_code ?? ""}:${h.finished_at ?? ""}`)
        .join("|");
    if (!force && signature === lastHistorySignature) {
      return;
    }
    lastHistorySignature = signature;

    if (els.historyCount) {
      els.historyCount.textContent = String(history.length);
    }

    els.historyList.innerHTML = "";
    if (history.length === 0) {
      const empty = document.createElement("div");
      empty.className = "history-empty";
      empty.textContent = "No agent commands run in this session yet.";
      els.historyList.appendChild(empty);
      return;
    }

    for (let i = history.length - 1; i >= 0; i -= 1) {
      const entry = history[i];
      const item = document.createElement("button");
      item.type = "button";
      item.className = "history-item";
      item.setAttribute("role", "listitem");
      item.title = entry.command || "";

      const timeEl = document.createElement("span");
      timeEl.className = "history-time";
      timeEl.textContent = formatHistoryTime(entry.started_at);

      const badgeInfo = formatHistoryStatus(entry);
      const statusEl = document.createElement("span");
      statusEl.className = `history-status ${badgeInfo.cls}`;
      statusEl.textContent = badgeInfo.label;

      const cmdEl = document.createElement("span");
      cmdEl.className = "history-cmd";
      cmdEl.textContent = (entry.command || "").replace(/\r?\n/g, " ↵ ");
      cmdEl.title = entry.command || "";

      item.appendChild(timeEl);
      item.appendChild(statusEl);
      item.appendChild(cmdEl);

      item.onclick = () => {
        els.cmdInput.value = entry.command || "";
        els.cmdInput.focus();
      };

      els.historyList.appendChild(item);
    }
  }

  function scheduleApplySnapshot(snap) {
    // Version-based deduplication for WS snapshots (backward compatible when version is absent/0).
    if (
      snap &&
      snap.id === lastAppliedSessionId &&
      typeof snap.version === "number" &&
      snap.version > 0 &&
      snap.version <= lastAppliedVersion
    ) {
      return;
    }
    pendingSnapshot = snap;
    if (typeof window.requestAnimationFrame !== "function") {
      const next = pendingSnapshot;
      pendingSnapshot = null;
      applySnapshot(next);
      return;
    }
    if (snapshotRafId !== null) {
      return;
    }
    snapshotRafId = window.requestAnimationFrame(() => {
      snapshotRafId = null;
      if (pendingSnapshot) {
        const next = pendingSnapshot;
        pendingSnapshot = null;
        applySnapshot(next);
      }
    });
  }

  function applySnapshot(snap, force = false) {
    // Discard any queued WS snapshot older than an explicit immediate apply.
    pendingSnapshot = null;
    if (snapshotRafId !== null && typeof window.cancelAnimationFrame === "function") {
      window.cancelAnimationFrame(snapshotRafId);
      snapshotRafId = null;
    }

    const incomingVersion =
      typeof snap.version === "number" && snap.version > 0 ? snap.version : 0;
    if (
      !force &&
      snap.id === lastAppliedSessionId &&
      incomingVersion > 0 &&
      incomingVersion <= lastAppliedVersion
    ) {
      return;
    }

    // Approval notices are only valid while this session awaits approval.
    if (
      activeNotice &&
      activeNotice.kind === "approval" &&
      activeNotice.sessionId === snap.id &&
      snap.state !== "AWAITING_APPROVAL"
    ) {
      clearNotice();
    }

    activeSnapshot = snap;
    lastAppliedSessionId = snap.id;
    lastAppliedVersion = incomingVersion;
    const idx = sessions.findIndex((s) => s.id === snap.id);
    if (idx >= 0) {
      sessions[idx] = snap;
    } else if (!snap.owner || snap.owner === instanceOwner) {
      sessions.push(snap);
    }
    renderTabs();
    renderHistory(snap, force);

    // Update semantic DOM status badge only when state/text changes
    const state = snap.state || "IDLE";
    let statusClass = "badge badge-idle";
    let statusText = "Status: IDLE";
    if (state === "RUNNING") {
      statusClass = "badge badge-running";
      const sec = snap.running_secs != null ? ` (${snap.running_secs}s)` : "";
      statusText = `Status: RUNNING${sec}`;
    } else if (state === "AWAITING_APPROVAL") {
      statusClass = "badge badge-approval";
      statusText = "Status: AWAITING_APPROVAL";
    } else if (state === "EXITED") {
      statusClass = "badge badge-exited";
      statusText = "Status: EXITED";
    }
    if (state !== lastStatusState) {
      els.statusBadge.dataset.state = state;
      els.statusBadge.className = statusClass;
      lastStatusState = state;
    }
    if (statusText !== lastStatusText) {
      els.statusBadge.textContent = statusText;
      lastStatusText = statusText;
    }

    const exitText =
      snap.last_exit_code != null ? `Exit Code: ${snap.last_exit_code}` : "Exit Code: -";
    if (exitText !== lastExitCodeText) {
      els.exitCode.textContent = exitText;
      lastExitCodeText = exitText;
    }

    const cwdText = `CWD: ${snap.cwd || "-"}`;
    if (cwdText !== lastCwdText) {
      els.cwd.textContent = cwdText;
      lastCwdText = cwdText;
    }

    // Lock state
    const locked = !!snap.agent_input_locked;
    if (locked !== lastLocked) {
      els.lockBtn.classList.toggle("locked", locked);
      els.lockBtn.textContent = locked ? "Agent Mode: LOCKED" : "Agent Mode: UNLOCKED";
      els.cmdInput.disabled = locked;
      els.runBtn.disabled = locked;
      lastLocked = locked;
    }

    // Clean plain-text DOM mirror for Muse Chrome Extension:
    // skip rewrite when unchanged, and only auto-scroll when user is near bottom.
    let text =
      viewMode === "recent" && snap.recent_output && snap.recent_output.trim().length > 0
        ? snap.recent_output
        : snap.screen_text || "(empty screen)";
    if (viewMode === "recent" && snap.recent_output_truncated) {
      const shown = snap.recent_output_shown_bytes ?? snap.recent_output.length;
      const total = snap.recent_output_total_bytes ?? shown;
      text = `[Output truncated: showing last ${shown} of ${total} bytes]\n${text}`;
    }
    if (text !== lastMirrorText) {
      const stickToBottom = !hasRenderedMirror || isNearBottom(els.outputMirror);
      const prevScrollTop = els.outputMirror.scrollTop;
      els.outputMirror.textContent = text;
      if (stickToBottom) {
        els.outputMirror.scrollTop = els.outputMirror.scrollHeight;
      } else {
        els.outputMirror.scrollTop = prevScrollTop;
      }
      lastMirrorText = text;
      hasRenderedMirror = true;
    }

    if (!term) {
      const fallbackText = snap.screen_text || "";
      if (fallbackText !== lastFallbackText) {
        const stickToBottom = !hasRenderedFallback || isNearBottom(els.fallbackTerminal);
        const prevScrollTop = els.fallbackTerminal.scrollTop;
        els.fallbackTerminal.textContent = fallbackText;
        if (stickToBottom) {
          els.fallbackTerminal.scrollTop = els.fallbackTerminal.scrollHeight;
        } else {
          els.fallbackTerminal.scrollTop = prevScrollTop;
        }
        lastFallbackText = fallbackText;
        hasRenderedFallback = true;
      }
    }
  }

  function connectWs(sessionId) {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (ws) {
      ws.onclose = null;
      ws.close();
      ws = null;
    }
    if (term) {
      term.reset();
    }

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${window.location.host}/ws/sessions/${encodeURIComponent(
      sessionId
    )}`;

    els.wsBadge.textContent = "WS: Connecting...";
    ws = new WebSocket(url);

    ws.onopen = () => {
      els.wsBadge.textContent = "WS: Connected";
      syncResize();
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === "output" && term) {
          term.write(msg.data);
        } else if (msg.type === "snapshot" && msg.snapshot) {
          scheduleApplySnapshot(msg.snapshot);
        } else if (msg.type === "notice") {
          // Ignore notices for another session/instance; approval notices are
          // cleared by applySnapshot once the state leaves AWAITING_APPROVAL.
          if (msg.session_id && msg.session_id !== sessionId) return;
          if (msg.owner && msg.owner !== instanceOwner) return;
          showNotice(msg.message, msg.level, msg);
        } else if (msg.type === "error") {
          showNotice(msg.message, "error");
        }
      } catch (err) {
        console.error("WS parse error", err);
      }
    };

    ws.onclose = () => {
      els.wsBadge.textContent = "WS: Disconnected (reconnecting...)";
      reconnectTimer = setTimeout(() => {
        if (activeSessionId === sessionId) {
          connectWs(sessionId);
        }
      }, 1500);
    };
  }

  async function selectSession(id) {
    activeSessionId = id;
    lastAppliedSessionId = null;
    lastAppliedVersion = 0;
    lastHistorySignature = null;
    lastMirrorText = null;
    hasRenderedMirror = false;
    lastFallbackText = null;
    hasRenderedFallback = false;
    clearNotice();
    connectWs(id);
    try {
      const snap = await api(`/api/sessions/${encodeURIComponent(id)}`);
      applySnapshot(snap, true);
    } catch (e) {
      showNotice(e.message, "error");
    }
  }

  async function createSession(shell) {
    clearNotice();
    try {
      const cols = term ? term.cols : 120;
      const rows = term ? term.rows : 32;
      const snap = await api("/api/sessions", {
        method: "POST",
        body: JSON.stringify({ shell, owner: instanceOwner, cols, rows }),
      });
      sessions.push(snap);
      await selectSession(snap.id);
    } catch (e) {
      showNotice(`Create session failed: ${e.message}`, "error");
    }
  }

  async function closeSession(id) {
    try {
      await api(`/api/sessions/${encodeURIComponent(id)}`, { method: "DELETE" });
      sessions = sessions.filter((s) => s.id !== id);
      if (activeSessionId === id) {
        if (sessions.length > 0) {
          await selectSession(sessions[0].id);
        } else {
          await createSession(defaultBootstrapShell());
        }
      } else {
        renderTabs();
      }
    } catch (e) {
      showNotice(`Close failed: ${e.message}`, "error");
    }
  }

  async function runAgentCommand() {
    if (!activeSessionId) return;
    const command = els.cmdInput.value.trim();
    if (!command) return;
    clearNotice();
    try {
      const snap = await api(`/api/sessions/${encodeURIComponent(activeSessionId)}/run`, {
        method: "POST",
        body: JSON.stringify({ command, source: "chrome_agent_ui" }),
      });
      els.cmdInput.value = "";
      applySnapshot(snap);
    } catch (e) {
      showNotice(e.message, "error");
      if (!ws || ws.readyState !== WebSocket.OPEN) {
        refreshSnapshot();
      }
    }
  }

  async function sendInterrupt() {
    if (!activeSessionId) return;
    try {
      const snap = await api(`/api/sessions/${encodeURIComponent(activeSessionId)}/interrupt`, {
        method: "POST",
      });
      applySnapshot(snap);
    } catch (e) {
      showNotice(e.message, "error");
    }
  }

  async function refreshSnapshot() {
    if (!activeSessionId) return;
    try {
      const snap = await api(`/api/sessions/${encodeURIComponent(activeSessionId)}`);
      applySnapshot(snap, true);
    } catch (e) {
      showNotice(e.message, "error");
    }
  }

  async function toggleLock() {
    if (!activeSessionId || !activeSnapshot) return;
    try {
      const snap = await api(`/api/sessions/${encodeURIComponent(activeSessionId)}/lock`, {
        method: "POST",
        body: JSON.stringify({ locked: !activeSnapshot.agent_input_locked }),
      });
      applySnapshot(snap);
    } catch (e) {
      showNotice(e.message, "error");
    }
  }

  async function bootstrap() {
    updateDocumentTitle();
    try {
      sessions = await api(`/api/sessions?owner=${encodeURIComponent(instanceOwner)}`);
      if (sessions.length === 0) {
        await createSession(defaultBootstrapShell());
      } else {
        await selectSession(sessions[0].id);
      }
    } catch (e) {
      showNotice(`Connection failed: ${e.message}`, "error");
    }
  }

  // Event bindings
  els.newBashBtn.onclick = () => createSession("git_bash");
  els.newPwshBtn.onclick = () => createSession("pwsh");
  els.lockBtn.onclick = toggleLock;
  els.runBtn.onclick = runAgentCommand;
  els.interruptBtn.onclick = sendInterrupt;
  els.refreshBtn.onclick = refreshSnapshot;

  els.togglePanelBtn.onclick = () => {
    const hidden = els.agentPanel.classList.toggle("hidden");
    els.togglePanelBtn.textContent = hidden ? "Show Agent Panel" : "Hide Agent Panel";
    setTimeout(syncResize, 50);
  };

  els.cmdInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      runAgentCommand();
    }
  });

  els.viewRecentBtn.onclick = () => {
    viewMode = "recent";
    els.viewRecentBtn.classList.add("wt-btn-active");
    els.viewScreenBtn.classList.remove("wt-btn-active");
    lastMirrorText = null;
    hasRenderedMirror = false;
    if (activeSnapshot) applySnapshot(activeSnapshot, true);
  };

  els.viewScreenBtn.onclick = () => {
    viewMode = "screen";
    els.viewScreenBtn.classList.add("wt-btn-active");
    els.viewRecentBtn.classList.remove("wt-btn-active");
    lastMirrorText = null;
    hasRenderedMirror = false;
    if (activeSnapshot) applySnapshot(activeSnapshot, true);
  };

  els.copyOutputBtn.onclick = async () => {
    try {
      await navigator.clipboard.writeText(els.outputMirror.textContent || "");
      showNotice("Copied terminal output to clipboard.", "info");
    } catch {
      showNotice("Clipboard write denied by browser.", "warn");
    }
  };

  // Prevent accidental Ctrl+W tab closure while sessions are active.
  window.addEventListener("beforeunload", (e) => {
    if (sessions.length > 0) {
      e.preventDefault();
      e.returnValue = "";
    }
  });

  // Expose structured helper on window for debugging / local inspection.
  window.__cwt = {
    getInstance: () => instanceOwner,
    getSnapshot: () => activeSnapshot,
    refresh: refreshSnapshot,
  };

  updateDocumentTitle();
  initVisualTerminal();
  bootstrap();
})();
