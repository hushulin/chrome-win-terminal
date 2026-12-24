(() => {
  const TOKEN_KEY = "cwt_daemon_token";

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
    outputMirror: document.getElementById("agent-output-mirror"),
    viewRecentBtn: document.getElementById("view-mode-recent-btn"),
    viewScreenBtn: document.getElementById("view-mode-screen-btn"),
    copyOutputBtn: document.getElementById("copy-output-btn"),
    authModal: document.getElementById("auth-modal"),
    authInput: document.getElementById("auth-token-input"),
    authSubmit: document.getElementById("auth-submit-btn"),
  };

  let token = extractToken();
  let sessions = [];
  let activeSessionId = null;
  let activeSnapshot = null;
  let ws = null;
  let reconnectTimer = null;
  let term = null;
  let fitAddon = null;
  let viewMode = "recent"; // "recent" | "screen"
  let resizeDebounce = null;

  function extractToken() {
    const hash = window.location.hash || "";
    const m = hash.match(/token=([a-zA-Z0-9_-]+)/);
    if (m && m[1]) {
      sessionStorage.setItem(TOKEN_KEY, m[1]);
      history.replaceState(null, "", window.location.pathname + window.location.search);
      return m[1];
    }
    return sessionStorage.getItem(TOKEN_KEY) || "";
  }

  async function api(path, options = {}) {
    const headers = Object.assign(
      { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      options.headers || {}
    );
    const resp = await fetch(path, { ...options, headers });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      if (resp.status === 401) {
        showAuthModal();
      }
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function showAuthModal() {
    els.authModal.classList.remove("hidden");
    els.authInput.focus();
  }

  function hideAuthModal() {
    els.authModal.classList.add("hidden");
  }

  function showNotice(message, level = "warn") {
    els.noticeBanner.textContent = message;
    els.noticeBanner.classList.remove("hidden", "error");
    if (level === "error") {
      els.noticeBanner.classList.add("error");
    }
  }

  function clearNotice() {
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

  function renderTabs() {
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

  function applySnapshot(snap) {
    activeSnapshot = snap;
    const idx = sessions.findIndex((s) => s.id === snap.id);
    if (idx >= 0) {
      sessions[idx] = snap;
    } else {
      sessions.push(snap);
    }
    renderTabs();

    // Update semantic DOM status badge
    const state = snap.state || "IDLE";
    els.statusBadge.dataset.state = state;
    els.statusBadge.className = "badge";
    if (state === "RUNNING") {
      els.statusBadge.classList.add("badge-running");
      const sec = snap.running_secs != null ? ` (${snap.running_secs}s)` : "";
      els.statusBadge.textContent = `Status: RUNNING${sec}`;
    } else if (state === "AWAITING_APPROVAL") {
      els.statusBadge.classList.add("badge-approval");
      els.statusBadge.textContent = "Status: AWAITING_APPROVAL";
    } else if (state === "EXITED") {
      els.statusBadge.classList.add("badge-exited");
      els.statusBadge.textContent = "Status: EXITED";
    } else {
      els.statusBadge.classList.add("badge-idle");
      els.statusBadge.textContent = "Status: IDLE";
    }

    els.exitCode.textContent =
      snap.last_exit_code != null ? `Exit Code: ${snap.last_exit_code}` : "Exit Code: -";
    els.cwd.textContent = `CWD: ${snap.cwd || "-"}`;

    // Lock state
    els.lockBtn.classList.toggle("locked", !!snap.agent_input_locked);
    els.lockBtn.textContent = snap.agent_input_locked
      ? "Agent Mode: LOCKED"
      : "Agent Mode: UNLOCKED";
    els.cmdInput.disabled = !!snap.agent_input_locked;
    els.runBtn.disabled = !!snap.agent_input_locked;

    // Clean plain-text DOM mirror for Muse Chrome Extension
    const text =
      viewMode === "recent" && snap.recent_output && snap.recent_output.trim().length > 0
        ? snap.recent_output
        : snap.screen_text || "(empty screen)";
    els.outputMirror.textContent = text;
    els.outputMirror.scrollTop = els.outputMirror.scrollHeight;

    if (!term) {
      els.fallbackTerminal.textContent = snap.screen_text || "";
      els.fallbackTerminal.scrollTop = els.fallbackTerminal.scrollHeight;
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
    )}?token=${encodeURIComponent(token)}`;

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
          applySnapshot(msg.snapshot);
        } else if (msg.type === "notice") {
          showNotice(msg.message, msg.level);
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
    clearNotice();
    connectWs(id);
    try {
      const snap = await api(`/api/sessions/${encodeURIComponent(id)}`);
      applySnapshot(snap);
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
        body: JSON.stringify({ shell, cols, rows }),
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
          await createSession("git_bash");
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
      applySnapshot(snap);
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
    if (!token) {
      showAuthModal();
      return;
    }
    hideAuthModal();
    try {
      sessions = await api("/api/sessions");
      if (sessions.length === 0) {
        await createSession("git_bash");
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
    if (activeSnapshot) applySnapshot(activeSnapshot);
  };

  els.viewScreenBtn.onclick = () => {
    viewMode = "screen";
    els.viewScreenBtn.classList.add("wt-btn-active");
    els.viewRecentBtn.classList.remove("wt-btn-active");
    if (activeSnapshot) applySnapshot(activeSnapshot);
  };

  els.copyOutputBtn.onclick = async () => {
    try {
      await navigator.clipboard.writeText(els.outputMirror.textContent || "");
      showNotice("Copied terminal output to clipboard.", "info");
    } catch {
      showNotice("Clipboard write denied by browser.", "warn");
    }
  };

  els.authSubmit.onclick = () => {
    token = els.authInput.value.trim();
    if (token) {
      sessionStorage.setItem(TOKEN_KEY, token);
      bootstrap();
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
    getSnapshot: () => activeSnapshot,
    refresh: refreshSnapshot,
  };

  initVisualTerminal();
  bootstrap();
})();
