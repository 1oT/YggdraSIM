// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.


  // -- Token management ----------------------------------------------------
  //
  // Desktop mode: pywebview navigates to "/?t=<token>". We lift that
  // token into sessionStorage and strip the query string so subsequent
  // loads don't carry it in the URL bar.
  // Web-server mode: no token-in-URL; operator logs in out-of-band.
  // sessionStorage is the single source of truth for `fetch` headers.

  var TOKEN_KEY = "ygg-gui-token";
  var THEME_KEY = "ygg-gui-theme";
  // VALID_THEMES sourced from window.YGG_VALID_THEMES (set by theme-init.js
  // before first paint). Single source of truth -- add new themes there.
  var VALID_THEMES = window.YGG_VALID_THEMES || {
    "nord-dark": 1, "nord-light": 1,
    "oneot-dark": 1, "oneot-light": 1,
    "matrix": 1, "gruv-dark": 1, "ink-light": 1,
    "ocean-dark": 1, "solarized-dark": 1, "solarized-light": 1,
    "tokyo-night": 1, "catppuccin-mocha": 1, "catppuccin-latte": 1,
    "catppuccin-frappe": 1, "catppuccin-macchiato": 1,
    "dracula": 1, "github-dark": 1, "github-light": 1,
    "islands-light": 1, "graphite-light": 1,
    "bench-dark": 1, "bench-light": 1,
  };
  var SKIN_KEY = "ygg-gui-skin";
  // VALID_SKINS sourced from window.YGG_VALID_SKINS (theme-init.js), like
  // the themes above; add new skins there.
  var VALID_SKINS = window.YGG_VALID_SKINS || { "bench": 1, "classic": 1 };

  function captureTokenFromUrl() {
    try {
      var params = new URLSearchParams(window.location.search);
      var t = params.get("t");
      if (t && t.length > 0) {
        window.sessionStorage.setItem(TOKEN_KEY, t);
        params.delete("t");
        var cleaned = window.location.pathname + (params.toString() ? "?" + params.toString() : "");
        window.history.replaceState({}, "", cleaned);
      }
    } catch (err) {
      // sessionStorage may be unavailable in restricted WebViews; fall through.
    }
  }

  function getToken() {
    try {
      return window.sessionStorage.getItem(TOKEN_KEY) || "";
    } catch (err) {
      return "";
    }
  }

  function setToken(value) {
    try {
      window.sessionStorage.setItem(TOKEN_KEY, value || "");
    } catch (err) {
      // no-op
    }
  }

  // -- Theme management ----------------------------------------------------
  //
  // `theme-init.js` sets the initial attribute before first paint. Here we
  // only sync the <select> to the current value and persist follow-up
  // changes. localStorage (not sessionStorage) so the choice survives
  // process restarts of the pywebview launcher.

  function getCurrentTheme() {
    var attr = document.documentElement.getAttribute("data-theme") || "nord-dark";
    return VALID_THEMES[attr] ? attr : "nord-dark";
  }

  function applyTheme(name) {
    var resolved = VALID_THEMES[name] ? name : "nord-dark";
    document.documentElement.setAttribute("data-theme", resolved);
    try {
      window.localStorage.setItem(THEME_KEY, resolved);
    } catch (err) {
      // localStorage may be unavailable in restricted WebViews; fall through.
    }
    return resolved;
  }

  function getCurrentSkin() {
    var attr = document.documentElement.getAttribute("data-skin") || "bench";
    return VALID_SKINS[attr] ? attr : "bench";
  }

  function applySkin(name) {
    var resolved = VALID_SKINS[name] ? name : "bench";
    document.documentElement.setAttribute("data-skin", resolved);
    try {
      window.localStorage.setItem(SKIN_KEY, resolved);
    } catch (err) {
      // localStorage may be unavailable in restricted WebViews; fall through.
    }
    return resolved;
  }

  async function apiErrorDetail(response) {
    var text = "";
    try {
      text = await response.text();
    } catch (_err) {
      return "";
    }
    if (!text) return "";
    try {
      var payload = JSON.parse(text);
      if (payload && typeof payload.detail === "string") return payload.detail;
      if (payload && typeof payload.error === "string") return payload.error;
      if (payload && Array.isArray(payload.detail)) {
        return payload.detail.map(function (entry) {
          if (!entry) return "";
          if (typeof entry === "string") return entry;
          var loc = Array.isArray(entry.loc) ? entry.loc.join(".") : "";
          var msg = entry.msg || entry.message || "";
          return [loc, msg].filter(Boolean).join(": ");
        }).filter(Boolean).join("; ");
      }
    } catch (_err) {
      return text.length > 240 ? text.slice(0, 240) + "..." : text;
    }
    return text.length > 240 ? text.slice(0, 240) + "..." : text;
  }

  async function apiFetch(path, options) {
    var opts = options || {};
    var headers = Object.assign({}, opts.headers || {});
    var token = getToken();
    if (token && token.length > 0) {
      headers["Authorization"] = "Bearer " + token;
    }
    // Header names are case-insensitive: a caller's "content-type" beside a
    // "Content-Type" added here reaches the server as one doubled value,
    // which it does not read as JSON.
    var hasContentType = Object.keys(headers).some(function (name) {
      return name.toLowerCase() === "content-type";
    });
    if (opts.body && !hasContentType) {
      headers["Content-Type"] = "application/json";
    }
    var response = await fetch(path, Object.assign({}, opts, { headers: headers, credentials: "same-origin" }));
    if (response.status === 401) {
      setApiBadge("fail", "unauthorised");
      setStatusError("API rejected bearer token. Reload the launcher to refresh it.");
      throw new Error("unauthorised (" + path + ")");
    }
    if (response.status === 429) {
      setApiBadge("warn", "rate-limited");
      setStatusError("Rate-limited by auth backoff. Wait and retry.");
      throw new Error("rate-limited (" + path + ")");
    }
    if (!response.ok) {
      setApiBadge("warn", "error " + response.status);
      var message = "HTTP " + response.status + " for " + path;
      var detail = await apiErrorDetail(response);
      if (detail) message += ": " + detail;
      throw new Error(message);
    }
    return response.json();
  }

  // -- DOM helpers ---------------------------------------------------------

  function $(id) {
    return document.getElementById(id);
  }

  function setText(id, value) {
    var node = $(id);
    if (node) {
      node.textContent = value;
    }
  }

  function setApiBadge(state, text) {
    var badge = $("badge-api");
    if (badge) {
      badge.setAttribute("data-state", state);
    }
    setText("badge-api-text", text);
  }

  function setStatusAction(value) {
    setText("status-action", value);
  }

  function setStatusError(value) {
    setText("status-error", value || "");
  }

  function clearError() {
    setStatusError("");
  }

  function setStatusReaders(value) {
    setText("status-readers", value);
  }

  function setStatusSessions(value) {
    setText("status-sessions", value);
  }

  function setStatusActivity(value) {
    setText("status-activity", value);
  }

  function formatUptime(seconds) {
    var total = Math.max(0, Math.floor(seconds || 0));
    var hours = Math.floor(total / 3600);
    var mins = Math.floor((total % 3600) / 60);
    var secs = total % 60;
    if (hours > 0) {
      return hours + "h " + mins + "m " + secs + "s";
    }
    if (mins > 0) {
      return mins + "m " + secs + "s";
    }
    return secs + "s";
  }

  // -- Routing -------------------------------------------------------------

  var state = {
    activeView: "overview",
    activeSubsystem: null,
    subsystems: [],
  };

  function showView(name, options) {
    var views = document.querySelectorAll("section.view");
    views.forEach(function (view) {
      if (view.getAttribute("data-view") === name) {
        view.classList.add("view-active");
      } else {
        view.classList.remove("view-active");
      }
    });
    state.activeView = name;
    var mainEl = document.querySelector(".main");
    if (name !== "command_center" && mainEl) {
      mainEl.classList.remove("main--module-workbench");
      mainEl.classList.remove("main--saip-workbench");
      mainEl.classList.remove("main--hil-workbench");
    }
    // The plugin console fills the main area and scrolls inside its panes.
    if (mainEl) mainEl.classList.toggle("main--plugin-console", name === "plugin_console");
    if (name === "about" && typeof loadGuidesForAboutPanel === "function") {
      loadGuidesForAboutPanel();
    }
    var crumbLabel = {
      overview: "Overview",
      registry: "Registry browser",
      backend: "Card backend",
      env_flags: "Configuration",
      about: "About",
      terminal: "Advanced · Shell",
      host_shell: "Advanced · Host shell",
      live_readers: "Inspect · PC/SC readers",
      card_bridge: "APDU Streaming · Remote Bridge",
      remote_lab: "APDU Streaming · Remote Lab",
      plugin_console: "Plugin consoles",
      command_center: (options && options.crumb) || "Command Center",
    }[name] || "Overview";
    setText("crumb-subsystem", crumbLabel);
    // The status line names the view by the crumb's words, so it follows
    // every switch (a module leaf, a standalone view, Meta).
    setStatusAction("viewing: " + crumbLabel);
    if (window.YggdraSimPanes && typeof window.YggdraSimPanes.sync === "function") {
      window.YggdraSimPanes.sync();
    }
    highlightSidebar(name);
  }

  function highlightSidebar(viewName) {
    document.querySelectorAll(".subsystem-entry").forEach(function (entry) {
      entry.classList.remove("active");
    });
    var tool = document.querySelector('.tool-list .subsystem-entry[data-view="' + viewName + '"]');
    if (tool) {
      tool.classList.add("active");
    }
  }

  // -- Data loaders --------------------------------------------------------

  async function loadHealth() {
    try {
      var data = await apiFetch("/api/health");
      setText("topbar-suite-version", "v" + String(data.version || "..."));
      setText("topbar-suite-active", "active " + formatUptime(data.uptime_seconds));
      setApiBadge("ok", "online");
      clearError();
    } catch (err) {
      setApiBadge("fail", "offline");
    }
  }

  async function loadBackend() {
    try {
      var data = await apiFetch("/api/backend/state");
      setText("overview-backend-value", data.backend);
      setText("overview-backend-source", data.source);
      setText("backend-current", data.backend);
      setText("backend-source", data.source);
      setText("backend-simulated", data.is_simulated ? "yes" : "no");
      syncBackendOptions(data.available || []);
      syncBackendSwitch(data.backend);
    } catch (err) {
      // keep prior state; overview header already reports API state
    }
  }

  // Card backends a loaded plugin adds get a button of their own beside
  // Reader and SIM, made from the state answer; one that is no longer
  // offered loses its button.
  function syncBackendOptions(available) {
    var group = document.querySelector(".topbar-backend-switch");
    if (!group) return;
    var offered = {};
    available.forEach(function (row) {
      if (!row || !row.plugin) return;
      var name = String(row.name || "").toLowerCase();
      if (!name) return;
      offered[name] = true;
      var existing = group.querySelector('.topbar-backend-option[data-backend-plugin="' + name + '"]');
      if (existing) {
        existing.textContent = String(row.label || name);
        return;
      }
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "topbar-backend-option";
      btn.setAttribute("data-backend", name);
      btn.setAttribute("data-backend-plugin", name);
      btn.setAttribute("aria-pressed", "false");
      btn.title = "Card backend added by a plugin";
      btn.textContent = String(row.label || name);
      btn.addEventListener("click", function () {
        setBackend(name);
      });
      group.appendChild(btn);
    });
    group.querySelectorAll(".topbar-backend-option[data-backend-plugin]").forEach(function (btn) {
      if (!offered[String(btn.getAttribute("data-backend-plugin") || "")]) {
        btn.remove();
      }
    });
  }

  function syncBackendSwitch(backend) {
    var active = String(backend || "").toLowerCase();
    document.querySelectorAll(".topbar-backend-option[data-backend]").forEach(function (btn) {
      var value = String(btn.getAttribute("data-backend") || "").toLowerCase();
      var selected = value === active;
      btn.classList.toggle("is-active", selected);
      btn.setAttribute("aria-pressed", selected ? "true" : "false");
    });
  }

  async function setBackend(backend) {
    setStatusAction("switching backend → " + backend + "...");
    try {
      await apiFetch("/api/backend/card", {
        method: "POST",
        body: JSON.stringify({ backend: backend }),
      });
      await loadBackend();
      // The reader list follows the backend: the SIM backend lists the
      // simulator alone. Ask now rather than on the next reader poll.
      if (typeof readerBarRefresh === "function") readerBarRefresh({ manual: true });
      setStatusAction("backend now: " + backend);
    } catch (err) {
      setStatusError("failed to switch backend: " + err.message);
    }
  }

  var registrySearchTimer = null;

  async function loadRegistry(query) {
    var tbody = $("registry-rows");
    if (!tbody) return;
    tbody.innerHTML = "<tr><td colspan=\"3\" class=\"loading\">loading...</td></tr>";
    try {
      var path = "/api/registry/search" + (query ? "?query=" + encodeURIComponent(query) : "");
      var data = await apiFetch(path);
      var rows = data.matches || [];
      if (rows.length === 0) {
        tbody.innerHTML = "<tr><td colspan=\"3\" class=\"loading\">no matches</td></tr>";
        return;
      }
      tbody.innerHTML = "";
      rows.forEach(function (row) {
        var tr = document.createElement("tr");
        var td1 = document.createElement("td");
        td1.textContent = row.key;
        var td2 = document.createElement("td");
        td2.textContent = row.module;
        var td3 = document.createElement("td");
        td3.textContent = row.attribute;
        tr.appendChild(td1);
        tr.appendChild(td2);
        tr.appendChild(td3);
        tbody.appendChild(tr);
      });
    } catch (err) {
      tbody.innerHTML = "<tr><td colspan=\"3\" class=\"loading\">failed: " + escapeHtml(err.message) + "</td></tr>";
    }
  }

  function setEnvFlagToolbarStatus(message) {
    var el = $("env-flag-toolbar-status");
    if (!el) return;
    el.textContent = message || "";
  }

  function setEnvFlagStats(flags) {
    flags = Array.isArray(flags) ? flags : [];
    var setCount = flags.filter(function (flag) { return !!flag.is_set; }).length;
    var sensitiveCount = flags.filter(function (flag) { return !!flag.sensitive; }).length;
    setText("env-flag-count", "flags: " + flags.length);
    setText("env-flag-set-count", "set: " + setCount);
    setText("env-flag-sensitive-count", "sensitive: " + sensitiveCount);
  }

  async function resetPersistedEnvFlags() {
    setEnvFlagToolbarStatus("resetting...");
    try {
      var result = await apiFetch("/api/env_flags/reset", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      var cleared = Number(result && result.removed || 0);
      setEnvFlagToolbarStatus("reset " + cleared + " persisted override" + (cleared === 1 ? "" : "s"));
      await loadEnvFlags();
    } catch (err) {
      setEnvFlagToolbarStatus("reset failed: " + (err && err.message ? err.message : String(err)));
    }
  }

  async function loadEnvFlags() {
    var root = $("env-flag-categories");
    if (!root) return;
    root.innerHTML = "<p class=\"loading\">loading...</p>";
    try {
      var data = await apiFetch("/api/env_flags/list");
      var categories = data.categories || [];
      var flags = data.flags || [];
      setEnvFlagStats(flags);
      root.innerHTML = "";
      categories.forEach(function (cat) {
        var catFlags = flags.filter(function (f) { return f.category === cat; });
        if (catFlags.length === 0) return;
        var section = document.createElement("details");
        section.className = "env-flag-category";
        var summary = document.createElement("summary");
        summary.className = "env-flag-category-summary";
        var title = document.createElement("span");
        title.className = "env-flag-category-title";
        title.textContent = cat;
        var count = document.createElement("span");
        count.className = "env-flag-category-count";
        count.textContent = catFlags.length + " flag" + (catFlags.length === 1 ? "" : "s");
        var body = document.createElement("div");
        body.className = "env-flag-category-body";
        summary.appendChild(title);
        summary.appendChild(count);
        section.appendChild(summary);
        catFlags.forEach(function (flag) {
          body.appendChild(renderEnvFlag(flag));
        });
        section.appendChild(body);
        root.appendChild(section);
      });
      if (root.children.length === 0) {
        root.innerHTML = "<p class=\"loading\">no flags registered</p>";
      }
    } catch (err) {
      setEnvFlagStats([]);
      root.innerHTML = "<p class=\"loading\">failed: " + escapeHtml(err.message) + "</p>";
    }
  }

  async function loadPlugins() {
    var root = $("env-plugin-root");
    if (!root) return;
    var statusChip = $("env-plugin-status");
    root.innerHTML = "<p class=\"loading\">loading...</p>";
    try {
      var data = await apiFetch("/api/env_flags/plugins");
      renderPlugins(root, statusChip, data);
    } catch (err) {
      if (statusChip) statusChip.textContent = "plugins: failed";
      root.innerHTML = "<p class=\"loading\">failed: "
        + escapeHtml(err && err.message ? err.message : String(err)) + "</p>";
    }
  }

  function makePluginRow(primary, chipText, detail) {
    var row = document.createElement("div");
    row.className = "env-flag";
    var meta = document.createElement("div");
    meta.className = "env-flag-meta";
    var nameEl = document.createElement("div");
    nameEl.className = "env-flag-name";
    var nameText = document.createElement("code");
    nameText.className = "env-flag-name-text";
    nameText.textContent = primary;
    nameEl.appendChild(nameText);
    if (chipText) {
      var chip = document.createElement("span");
      chip.className = "env-flag-chip";
      chip.textContent = chipText;
      nameEl.appendChild(chip);
    }
    meta.appendChild(nameEl);
    if (detail) {
      var summary = document.createElement("div");
      summary.className = "env-flag-summary";
      summary.textContent = detail;
      meta.appendChild(summary);
    }
    row.appendChild(meta);
    return row;
  }

  function renderPlugins(root, statusChip, data) {
    data = data || {};
    var plugins = data.plugins || [];
    var caps = data.capabilities || [];
    var errors = data.errors || {};
    var health = data.health_errors || {};
    var allowed = !!data.allowed;

    if (statusChip) {
      statusChip.textContent = allowed
        ? "plugins: " + plugins.length + " loaded"
        : "plugins: disabled";
    }

    root.innerHTML = "";

    if (data.requires_restart) {
      var restart = document.createElement("p");
      restart.className = "loading";
      restart.textContent =
        "Plugin gate changed -- restart YggdraSIM to apply "
        + "(loading is evaluated once at startup).";
      root.appendChild(restart);
    }
    if (!allowed && data.block_reason) {
      var reason = document.createElement("p");
      reason.className = "loading";
      reason.textContent = data.block_reason;
      root.appendChild(reason);
    }
    if (data.namespace_error) {
      root.appendChild(makePluginRow("namespace", "error", data.namespace_error));
    }

    if (plugins.length === 0) {
      var empty = document.createElement("p");
      empty.className = "loading";
      empty.textContent = allowed ? "no plugins loaded" : "none loaded";
      root.appendChild(empty);
    } else {
      plugins.forEach(function (p) {
        root.appendChild(makePluginRow(p.label || p.name, p.path || "", ""));
      });
    }

    if (caps.length > 0) {
      var strip = document.createElement("div");
      strip.className = "env-flag-status-strip";
      var capChip = document.createElement("span");
      capChip.className = "cc-chip";
      capChip.textContent = "capabilities: " + caps.join(", ");
      strip.appendChild(capChip);
      root.appendChild(strip);
    }

    Object.keys(errors).forEach(function (key) {
      root.appendChild(makePluginRow(key, "load error", String(errors[key])));
    });
    Object.keys(health).forEach(function (key) {
      root.appendChild(makePluginRow(key, "health", String(health[key])));
    });
  }

  function renderEnvFlag(flag) {
    var row = document.createElement("div");
    row.className = "env-flag" + (flag.is_set ? " env-flag--set" : " env-flag--unset");
    if (flag.sensitive) {
      row.className += " env-flag--sensitive";
    }

    var meta = document.createElement("div");
    meta.className = "env-flag-meta";
    var nameEl = document.createElement("div");
    nameEl.className = "env-flag-name";
    var nameText = document.createElement("code");
    nameText.className = "env-flag-name-text";
    nameText.textContent = flag.name;
    nameEl.appendChild(nameText);
    var kind = document.createElement("span");
    kind.className = "env-flag-chip env-flag-chip--kind";
    kind.textContent = flag.kind;
    nameEl.appendChild(kind);
    if (flag.sensitive) {
      var sens = document.createElement("span");
      sens.className = "env-flag-chip env-flag-chip--sensitive";
      sens.textContent = "sensitive";
      nameEl.appendChild(sens);
    }
    var scope = document.createElement("span");
    scope.className = "env-flag-chip env-flag-chip--scope";
    scope.textContent = flag.persist_scope || "persist";
    nameEl.appendChild(scope);
    var summary = document.createElement("div");
    summary.className = "env-flag-summary";
    summary.textContent = flag.summary;
    meta.appendChild(nameEl);
    meta.appendChild(summary);

    var value = document.createElement("div");
    value.className = "env-flag-value";
    if (flag.is_set) {
      value.textContent = "= " + flag.current_value;
    } else {
      value.classList.add("not-set");
      value.textContent = flag.default_hint || "(unset)";
    }
    // Values are paths and hints cut at the column edge; keep the whole
    // value one hover away.
    value.title = value.textContent;

    var editor = document.createElement("div");
    editor.className = "env-flag-editor";

    var input;
    if (Array.isArray(flag.choices) && flag.choices.length > 0) {
      input = document.createElement("select");
      var blankOpt = document.createElement("option");
      blankOpt.value = "";
      blankOpt.textContent = "(unset)";
      input.appendChild(blankOpt);
      flag.choices.forEach(function (choice) {
        var opt = document.createElement("option");
        opt.value = choice;
        opt.textContent = choice;
        input.appendChild(opt);
      });
      input.value = flag.is_set ? String(flag.current_value) : "";
    } else {
      input = document.createElement("input");
      // Only a credential is typed blind. A sensitive flag is confirmed
      // instead, and what is confirmed has to be readable.
      input.type = flag.secret ? "password" : "text";
      input.placeholder = flag.default_hint || "";
      input.value = flag.is_set ? String(flag.current_value) : "";
    }
    input.className = "env-flag-input";
    // The flag name beside the field is plain text; name the field after it.
    input.setAttribute("aria-label", String(flag.name || ""));

    var persistLabel = document.createElement("label");
    persistLabel.className = "env-flag-persist";
    var persistBox = document.createElement("input");
    persistBox.type = "checkbox";
    // The registry's session scope ("session") is never written to a file.
    persistBox.checked = flag.persist_scope !== "session";
    persistBox.disabled = flag.persist_scope === "session";
    persistLabel.appendChild(persistBox);
    persistLabel.appendChild(document.createTextNode(" persist"));

    var setBtn = document.createElement("button");
    setBtn.type = "button";
    setBtn.className = "btn btn-primary env-flag-action";
    setBtn.textContent = "Set";
    // A sensitive flag is written in two steps, as the launcher's flag menu
    // asks before it takes the value: Set shows the confirmation, Confirm
    // writes what the field and the persist box held at that moment, and a
    // change to either withdraws it. Clearing a flag is not asked about on
    // either surface, and an empty field clears.
    var confirmStrip = null;
    function withdrawConfirmation() {
      if (confirmStrip && confirmStrip.parentNode) {
        confirmStrip.parentNode.removeChild(confirmStrip);
      }
      confirmStrip = null;
    }
    setBtn.addEventListener("click", function () {
      var typed = input.value;
      var persist = persistBox.checked;
      if (!flag.sensitive || String(typed || "").trim().length === 0) {
        withdrawConfirmation();
        applyEnvFlag(flag.name, typed, persist, setBtn);
        return;
      }
      if (confirmStrip) {
        return;
      }
      confirmStrip = envFlagConfirmStrip(flag, function () {
        withdrawConfirmation();
        applyEnvFlag(flag.name, typed, persist, setBtn);
      }, withdrawConfirmation);
      row.appendChild(confirmStrip);
    });
    input.addEventListener("input", withdrawConfirmation);
    input.addEventListener("change", withdrawConfirmation);
    persistBox.addEventListener("change", withdrawConfirmation);

    var clearBtn = document.createElement("button");
    clearBtn.type = "button";
    clearBtn.className = "btn env-flag-action env-flag-action--clear";
    clearBtn.textContent = "Clear";
    clearBtn.addEventListener("click", function () {
      withdrawConfirmation();
      applyEnvFlag(flag.name, "", persistBox.checked, clearBtn);
    });

    editor.appendChild(input);
    editor.appendChild(persistLabel);
    editor.appendChild(setBtn);
    editor.appendChild(clearBtn);

    row.appendChild(meta);
    row.appendChild(value);
    row.appendChild(editor);
    return row;
  }

  // The confirmation of a sensitive flag: its name and the registry's note,
  // never the value typed, since the same row serves the API token.
  function envFlagConfirmStrip(flag, onConfirm, onCancel) {
    var strip = document.createElement("div");
    strip.className = "env-flag-confirm";
    strip.setAttribute("role", "alert");
    var text = document.createElement("div");
    text.className = "env-flag-confirm-text";
    var lead = document.createElement("strong");
    lead.textContent = String(flag.name || "") + " is security-sensitive.";
    text.appendChild(lead);
    if (flag.notes) {
      text.appendChild(document.createTextNode(" " + String(flag.notes)));
    }
    var confirmBtn = document.createElement("button");
    confirmBtn.type = "button";
    confirmBtn.className = "btn btn-primary env-flag-action env-flag-confirm-yes";
    confirmBtn.textContent = "Confirm";
    confirmBtn.addEventListener("click", onConfirm);
    var cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn env-flag-action env-flag-confirm-no";
    cancelBtn.textContent = "Cancel";
    cancelBtn.addEventListener("click", onCancel);
    strip.appendChild(text);
    strip.appendChild(confirmBtn);
    strip.appendChild(cancelBtn);
    return strip;
  }

  async function applyEnvFlag(name, value, persist, btn) {
    if (btn) {
      btn.disabled = true;
    }
    setEnvFlagToolbarStatus("applying " + name + "...");
    try {
      var cleaned = String(value || "").trim();
      var result;
      if (cleaned.length === 0) {
        result = await apiFetch("/api/env_flags/" + encodeURIComponent(name) + "/clear", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ persist: !!persist }),
        });
      } else {
        result = await apiFetch("/api/env_flags/" + encodeURIComponent(name) + "/set", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ value: cleaned, persist: !!persist }),
        });
      }
      setEnvFlagToolbarStatus((result && result.note) || "updated " + name);
      clearError();
      await loadEnvFlags();
    } catch (err) {
      var message = "env flag mutation failed: " + (err && err.message ? err.message : String(err));
      setEnvFlagToolbarStatus(message);
      setStatusError(message);
    } finally {
      if (btn) {
        btn.disabled = false;
      }
    }
  }

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, function (ch) {
      return ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      })[ch];
    });
  }

  // -- Event wiring --------------------------------------------------------

  function wireTopbar() {
    document.querySelectorAll(".tool-list .subsystem-entry").forEach(function (entry) {
      entry.addEventListener("click", function () {
        var view = entry.getAttribute("data-view");
        showView(view);
        if (view === "registry") {
          loadRegistry("");
        } else if (view === "backend") {
          loadBackend();
        } else if (view === "env_flags") {
          loadEnvFlags();
          loadPlugins();
        } else if (view === "overview") {
          loadHealth();
          loadBackend();
          ccRefreshOverviewModuleStates();
        } else if (view === "terminal") {
          loadTerminalModules();
          var activeTab = getActiveTerminalTab();
          if (activeTab && activeTab.fitAddon) {
            setTimeout(function () {
              try { activeTab.fitAddon.fit(); } catch (_err) { /* pane not measured */ }
              sendTerminalResize(activeTab);
            }, 50);
          }
        } else if (view === "host_shell") {
          loadHostShellCapabilities();
          loadHostShellDevices();
        } else if (view === "live_readers") {
          loadLiveReaders();
        } else if (view === "card_bridge") {
          loadCardBridge();
        } else if (view === "remote_lab") {
          loadRemoteLab();
        }
        // Pause the Card Bridge auto-refresh whenever the operator
        // navigates away so we never poll in the background.
        if (view !== "card_bridge") {
          cbStopAutoRefresh();
        }
        pcStopPolling();
      });
    });

    var envRefreshBtn = $("env-flag-refresh");
    if (envRefreshBtn) {
      envRefreshBtn.addEventListener("click", function () {
        setEnvFlagToolbarStatus("");
        loadEnvFlags();
        loadPlugins();
      });
    }

    var envResetBtn = $("env-flag-reset-persisted");
    if (envResetBtn) {
      envResetBtn.addEventListener("click", function () {
        if (!window.confirm(
          "Reset ALL persisted environment-flag overrides?\n\n" +
          "This clears home-scope and file-scope writes; process-only " +
          "values are left alone."
        )) {
          return;
        }
        resetPersistedEnvFlags();
      });
    }

    document.querySelectorAll("[data-backend]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var backend = btn.getAttribute("data-backend");
        if (backend) {
          setBackend(backend);
        }
      });
    });

    var searchInput = $("registry-search");
    if (searchInput) {
      searchInput.addEventListener("input", function () {
        var value = searchInput.value.trim();
        if (registrySearchTimer) {
          clearTimeout(registrySearchTimer);
        }
        registrySearchTimer = setTimeout(function () {
          loadRegistry(value);
        }, 200);
      });
    }

    var themeSelect = $("theme-select");
    if (themeSelect) {
      themeSelect.value = getCurrentTheme();
      themeSelect.addEventListener("change", function () {
        var chosen = applyTheme(themeSelect.value);
        themeSelect.value = chosen;
        setStatusAction("theme: " + chosen);
      });
    }

    var skinSelect = $("skin-select");
    if (skinSelect) {
      skinSelect.value = getCurrentSkin();
      skinSelect.addEventListener("change", function () {
        var chosen = applySkin(skinSelect.value);
        skinSelect.value = chosen;
        setStatusAction("skin: " + chosen);
      });
    }
  }

  // -- Terminal (B-2, per-tab) --------------------------------------------
  //
  // Each terminal tab owns a fresh xterm.js ``Terminal`` + ``FitAddon`` +
  // ``WebSocket`` living under an individual ``.terminal-pane`` inside the
  // shared ``#terminal-host`` container. ``activeTerminalTabId`` points at
  // the visible pane; other panes hide behind ``.hidden``. ``pendingInit``
  // is per-tab so sub-shell handoffs (C-6) only auto-type into the tab
  // that was just spawned.

  var terminalTabs = {};
  var activeTerminalTabId = null;

  // When ``scp03LaunchSubShell`` fires, we stash the auto-type payload
  // here and hand it to the next freshly-spawned tab. Using a top-level
  // bootstrap (rather than piggy-backing on the active tab) keeps the
  // sub-shell handoff deterministic even when an unrelated terminal tab
  // happens to be focused at the time of the ribbon click.
  var terminalPendingBootstrap = null;

  // Legacy alias kept so existing call sites (scp03 sub-shell handoff)
  // that reach into ``terminalState.pendingInit`` still work. All writes
  // route through ``terminalPendingBootstrap`` so the NEXT created tab
  // picks them up regardless of which tab is currently active.
  var terminalState = {
    get pendingInit() {
      return terminalPendingBootstrap;
    },
    set pendingInit(value) {
      terminalPendingBootstrap = value || null;
    },
  };

  function getActiveTerminalTab() {
    return activeTerminalTabId ? terminalTabs[activeTerminalTabId] : null;
  }

  async function loadTerminalModules() {
    var sel = $("terminal-module");
    if (!sel) return;
    if (sel.options.length > 0) return;
    try {
      var data = await apiFetch("/api/terminal/modules");
      data.modules.forEach(function (name) {
        var opt = document.createElement("option");
        opt.value = name;
        opt.textContent = "python -m " + name;
        sel.appendChild(opt);
      });
      if (!data.supported) {
        setText("terminal-status", "PTY bridge not supported on this platform.");
        var startBtn = $("terminal-start");
        if (startBtn) startBtn.disabled = true;
      }
    } catch (err) {
      setText("terminal-status", "failed to list modules: " + err.message);
    }
  }

  function wireTerminalPanel() {
    var startBtn = $("terminal-start");
    var stopBtn = $("terminal-stop");
    if (!startBtn) return;
    startBtn.addEventListener("click", startTerminal);
    if (stopBtn) stopBtn.addEventListener("click", stopTerminal);
    var strip = $("terminal-tabs");
    if (strip) {
      strip.addEventListener("click", function (event) {
        var closeBtn = event.target.closest("[data-tab-close]");
        if (closeBtn) {
          event.stopPropagation();
          closeTerminalTab(closeBtn.getAttribute("data-tab-close"));
          return;
        }
        var tab = event.target.closest(".terminal-tab");
        if (tab) {
          selectTerminalTab(tab.getAttribute("data-tab-id"));
        }
      });
    }
    addCoalescedResizeListener(function () {
      Object.keys(terminalTabs).forEach(function (tabId) {
        var tab = terminalTabs[tabId];
        if (!tab || tab.id !== activeTerminalTabId) return;
        if (tab.fitAddon) {
          try { tab.fitAddon.fit(); } catch (_err) { /* xterm not ready */ }
        }
        sendTerminalResize(tab);
      });
    });
  }

  function createTerminalTab(moduleName) {
    if (typeof window.Terminal !== "function") {
      setText("terminal-status", "xterm.js failed to load.");
      return null;
    }
    var hostRoot = $("terminal-host");
    if (!hostRoot) return null;

    var tabId = "t" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 6);
    var pane = document.createElement("div");
    pane.className = "terminal-pane hidden";
    pane.setAttribute("data-tab-id", tabId);
    hostRoot.appendChild(pane);

    var term = new window.Terminal({
      convertEol: true,
      cursorBlink: true,
      fontFamily: "var(--font-mono)",
      fontSize: 13,
      theme: { background: "transparent" },
      // Pin scrollback explicitly. xterm.js defaults to 1000 lines; a
      // long-running deep-scan dumps roughly that in a single run, so
      // 1500 covers it without piling up a multi-MB buffer for every
      // tab kept open in the background.
      scrollback: 1500,
    });
    var FitAddonCtor = window.FitAddon && window.FitAddon.FitAddon;
    var fitAddon = FitAddonCtor ? new FitAddonCtor() : null;
    if (fitAddon) term.loadAddon(fitAddon);
    term.open(pane);

    var tab = {
      id: tabId,
      module: moduleName,
      term: term,
      fitAddon: fitAddon,
      socket: null,
      host: pane,
      pid: null,
      status: "idle",
      pendingInit: terminalPendingBootstrap,
    };
    terminalPendingBootstrap = null;
    terminalTabs[tabId] = tab;

    term.onData(function (data) {
      if (tab.socket && tab.socket.readyState === 1) {
        tab.socket.send(JSON.stringify({ type: "stdin", data: data }));
      }
    });

    selectTerminalTab(tabId);
    return tab;
  }

  function selectTerminalTab(tabId) {
    if (!terminalTabs[tabId]) return;
    activeTerminalTabId = tabId;
    Object.keys(terminalTabs).forEach(function (key) {
      var tab = terminalTabs[key];
      if (tab && tab.host) {
        if (key === tabId) {
          tab.host.classList.remove("hidden");
        } else {
          tab.host.classList.add("hidden");
        }
      }
    });
    var active = terminalTabs[tabId];
    if (active && active.fitAddon) {
      try { active.fitAddon.fit(); } catch (_err) { /* pane not measured yet */ }
    }
    sendTerminalResize(active);
    setText("terminal-status", active ? active.status : "idle");
    updateTerminalButtons();
    renderTerminalTabStrip();
  }

  function closeTerminalTab(tabId) {
    var tab = terminalTabs[tabId];
    if (!tab) return;
    if (tab.socket && tab.socket.readyState <= 1) {
      try { tab.socket.close(); } catch (_err) { /* already gone */ }
    }
    if (tab.term && typeof tab.term.dispose === "function") {
      try { tab.term.dispose(); } catch (_err) { /* already gone */ }
    }
    if (tab.host && tab.host.parentNode) {
      tab.host.parentNode.removeChild(tab.host);
    }
    delete terminalTabs[tabId];
    if (activeTerminalTabId === tabId) {
      activeTerminalTabId = null;
      var remaining = Object.keys(terminalTabs);
      if (remaining.length > 0) {
        selectTerminalTab(remaining[remaining.length - 1]);
        return;
      }
    }
    renderTerminalTabStrip();
    updateTerminalButtons();
    if (Object.keys(terminalTabs).length === 0) {
      setText("terminal-status", "idle");
    }
  }

  function renderTerminalTabStrip() {
    var strip = $("terminal-tabs");
    if (!strip) return;
    strip.innerHTML = "";
    Object.keys(terminalTabs).forEach(function (key) {
      var tab = terminalTabs[key];
      if (!tab) return;
      var btn = document.createElement("div");
      btn.className = "terminal-tab"
        + (key === activeTerminalTabId ? " active" : "")
        + (tab.status === "exited" || tab.status === "closed" ? " exited" : "");
      btn.setAttribute("data-tab-id", key);
      btn.setAttribute("role", "tab");
      var label = '<span class="tt-label">' + escapeHtml(tab.module) + '</span>';
      if (tab.pid) {
        label += '<span class="tt-pid">pid ' + escapeHtml(String(tab.pid)) + '</span>';
      } else if (tab.status && tab.status !== "running") {
        label += '<span class="tt-pid">' + escapeHtml(tab.status) + '</span>';
      }
      label += '<button class="tt-close" type="button" data-tab-close="'
        + escapeHtml(key) + '" aria-label="Close tab">&times;</button>';
      btn.innerHTML = label;
      strip.appendChild(btn);
    });
  }

  function updateTerminalButtons() {
    var startBtn = $("terminal-start");
    var stopBtn = $("terminal-stop");
    var active = getActiveTerminalTab();
    if (stopBtn) {
      stopBtn.disabled = !active
        || !active.socket
        || active.socket.readyState !== 1;
    }
    if (startBtn) {
      // Keep "Open tab" enabled so a second module can spawn even while
      // another tab is live. It is only disabled if the PTY bridge is
      // unsupported (that path is handled inside loadTerminalModules).
      startBtn.disabled = false;
    }
  }

  function sendTerminalResize(tab) {
    if (!tab || !tab.term || !tab.socket) return;
    if (tab.socket.readyState !== 1) return;
    tab.socket.send(JSON.stringify({
      type: "resize",
      rows: tab.term.rows,
      cols: tab.term.cols,
    }));
  }

  function startTerminal() {
    var sel = $("terminal-module");
    var moduleName = sel ? sel.value : "";
    if (!moduleName) {
      setText("terminal-status", "pick a module first.");
      return;
    }
    var tab = createTerminalTab(moduleName);
    if (!tab) return;
    var term = tab.term;
    term.clear();
    term.writeln("[yggdrasim-gui] launching python -m " + moduleName + " ...");

    var token = getStoredToken();
    if (!token) {
      tab.status = "no-token";
      setText("terminal-status", "missing token -- reload the GUI.");
      renderTerminalTabStrip();
      return;
    }

    var scheme = window.location.protocol === "https:" ? "wss" : "ws";
    var rows = term.rows || 30;
    var cols = term.cols || 120;
    // Reader-as-session: when the operator has an active top-bar pill,
    // forward its name so the PTY route can export YGGDRASIM_READER
    // into the spawned shell's environment. The CLI-side resolver in
    // ``card_backend.create_card_connection`` then maps that name to
    // a PC/SC reader index, so every module launched while a pill is
    // active operates against that reader instead of the default
    // first-enumerated one.
    var activeReader = "";
    try {
      if (commandState && commandState.readerBar) {
        activeReader = String(commandState.readerBar.activeReader || "");
      }
    } catch (_err) { /* commandState may not exist on bootstrap */ }
    var url = scheme + "://" + window.location.host + "/api/terminal/" + encodeURIComponent(moduleName)
      + "?rows=" + rows + "&cols=" + cols;
    if (activeReader.length > 0) {
      url += "&reader=" + encodeURIComponent(activeReader);
    }
    var sock = new WebSocket(url, ["yggdrasim", "bearer." + token]);
    sock.binaryType = "arraybuffer";
    tab.socket = sock;
    tab.status = "connecting";
    setText("terminal-status", "connecting...");
    renderTerminalTabStrip();
    updateTerminalButtons();

    sock.onopen = function () {
      tab.status = "running";
      setText("terminal-status", "running · " + moduleName);
      sendTerminalResize(tab);
      updateTerminalButtons();
      renderTerminalTabStrip();
    };
    sock.onmessage = function (event) {
      if (typeof event.data === "string") {
        try {
          var msg = JSON.parse(event.data);
          if (msg && msg.event === "spawned") {
            tab.pid = msg.pid;
            tab.status = "running";
            setText("terminal-status", "running · " + moduleName + " · pid=" + msg.pid);
            renderTerminalTabStrip();
            if (tab.pendingInit) {
              var initBytes = String(tab.pendingInit);
              tab.pendingInit = null;
              // Give the child shell a moment to print its prompt before
              // we inject the auto-typed sub-shell command.
              setTimeout(function () {
                if (sock.readyState === 1) {
                  sock.send(JSON.stringify({ type: "stdin", data: initBytes }));
                }
              }, 350);
            }
            return;
          }
          if (msg && msg.event === "exit") {
            term.writeln("\r\n[yggdrasim-gui] child exited.");
            tab.status = "exited";
            setText("terminal-status", "exited");
            renderTerminalTabStrip();
            updateTerminalButtons();
            return;
          }
          if (msg && msg.event === "error") {
            term.writeln("\r\n[yggdrasim-gui] error: " + msg.message);
            tab.status = "error";
            setText("terminal-status", "error: " + msg.message);
            renderTerminalTabStrip();
            return;
          }
        } catch (_err) {
          term.write(event.data);
        }
        return;
      }
      var bytes = new Uint8Array(event.data);
      term.write(bytes);
    };
    sock.onclose = function () {
      tab.socket = null;
      if (tab.status !== "exited" && tab.status !== "error") {
        tab.status = "closed";
      }
      if (activeTerminalTabId === tab.id) {
        setText("terminal-status", tab.status);
      }
      updateTerminalButtons();
      renderTerminalTabStrip();
      // Drop closures so the GC can collect the WebSocket + buffered
      // frames promptly. Without this, repeated terminal start/stop
      // cycles pin a chain of dead sockets through their handlers.
      sock.onmessage = null;
      sock.onopen = null;
      sock.onerror = null;
      sock.onclose = null;
    };
    sock.onerror = function () {
      tab.status = "socket-error";
      if (activeTerminalTabId === tab.id) {
        setText("terminal-status", "socket error");
      }
      renderTerminalTabStrip();
    };
  }

  function stopTerminal() {
    var tab = getActiveTerminalTab();
    if (tab && tab.socket) {
      try { tab.socket.close(); } catch (_err) { /* already gone */ }
    }
  }

  function getStoredToken() {
    try {
      return window.sessionStorage.getItem(TOKEN_KEY) || window.localStorage.getItem(TOKEN_KEY) || "";
    } catch (_err) {
      return "";
    }
  }

  // -- Live readers (B-3) --------------------------------------------------

  async function loadLiveReaders() {
    var body = $("live-readers-body");
    if (body) body.innerHTML = "<tr><td colspan=\"3\" class=\"loading\">probing...</td></tr>";
    setText("live-readers-status", "probing...");
    try {
      var data = await apiFetch("/api/live/readers");
      renderLiveReaders(data);
      populateFlowReaders(data.readers || []);
    } catch (err) {
      if (body) body.innerHTML = "<tr><td colspan=\"3\" class=\"loading\">failed: " + escapeHtml(err.message) + "</td></tr>";
      setText("live-readers-status", "error: " + err.message);
    }
  }

  function renderLiveReaders(data) {
    var body = $("live-readers-body");
    if (!body) return;
    var rows = data.readers || [];
    setText("live-readers-status", "found " + rows.length + " reader(s)");
    body.innerHTML = "";
    if (rows.length === 0) {
      body.innerHTML = "<tr><td colspan=\"3\" class=\"loading\">no readers detected.</td></tr>";
      return;
    }
    rows.forEach(function (row) {
      var tr = document.createElement("tr");
      [row.name, row.atr_hex || "(no card)", row.status].forEach(function (cell) {
        var td = document.createElement("td");
        td.textContent = cell != null ? String(cell) : "";
        tr.appendChild(td);
      });
      body.appendChild(tr);
    });
  }

  // The legacy dedicated "Download profile" panel was superseded by the
  // Command Center's download action. We still expose the
  // reader cache so action forms of kind "reader" can pull the latest list.
  function populateFlowReaders(_readers) {
    /* intentionally empty -- kept for back-compat; readers render inside
       Command Center action forms now. */
  }

  function wireLiveReadersPanel() {
    var btn = $("live-readers-refresh");
    if (btn) btn.addEventListener("click", loadLiveReaders);
  }

  // -- Remote Lab dashboard -------------------------------------------------

  var remoteLabState = {
    devices: [],
    statuses: {},
    activeSessions: [],
    activeSessionCount: 0,
    sessionPollTimer: null,
    loading: false,
    connectInFlight: "",
    disconnectInFlight: "",
    editing: "",
    editError: "",
    editInFlight: false,
    loadAgain: false,
  };

  function wireRemoteLabPanel() {
    var refresh = $("remote-lab-refresh");
    if (refresh) {
      refresh.addEventListener("click", function () {
        loadRemoteLab();
      });
    }
    var importBtn = $("remote-lab-import");
    var panel = $("remote-lab-import-panel");
    if (importBtn && panel) {
      importBtn.setAttribute("aria-controls", panel.id);
      importBtn.setAttribute("aria-expanded", panel.hidden ? "false" : "true");
      importBtn.addEventListener("click", function () {
        remoteLabSetImportPanel(panel.hidden, {
          focus: true,
          restoreFocus: false,
        });
      });
    }
    var cancel = $("remote-lab-import-cancel");
    if (cancel && panel) {
      cancel.addEventListener("click", function () {
        remoteLabSetImportPanel(false, {
          focus: false,
          restoreFocus: true,
        });
      });
    }
    var submit = $("remote-lab-import-submit");
    if (submit) {
      submit.addEventListener("click", remoteLabSubmitImport);
    }
    var files = $("remote-lab-import-files");
    if (files) {
      files.addEventListener("change", remoteLabLoadInviteFiles);
    }
    var state = $("remote-lab-state");
    if (state) {
      state.setAttribute("role", "status");
      state.setAttribute("aria-live", "polite");
      state.setAttribute("aria-atomic", "true");
    }
  }

  function remoteLabSetImportPanel(open, options) {
    var panel = $("remote-lab-import-panel");
    var trigger = $("remote-lab-import");
    if (!panel) return;
    var shouldOpen = Boolean(open);
    panel.hidden = !shouldOpen;
    if (trigger) trigger.setAttribute("aria-expanded", shouldOpen ? "true" : "false");
    var opts = options || {};
    if (shouldOpen && opts.focus !== false) {
      var json = $("remote-lab-import-json");
      var files = $("remote-lab-import-files");
      var target = json && String(json.value || "").trim() ? json : (files || json);
      if (target && target.focus) target.focus();
    } else if (!shouldOpen && opts.restoreFocus && trigger && trigger.focus) {
      trigger.focus();
    }
  }

  function remoteLabSetImportError(message) {
    var panel = $("remote-lab-import-panel");
    if (!panel) return;
    var error = $("remote-lab-import-error");
    if (!error) {
      error = document.createElement("div");
      error.id = "remote-lab-import-error";
      error.className = "remote-lab-import-error cc-error";
      error.setAttribute("role", "alert");
      error.setAttribute("aria-live", "assertive");
      var actions = panel.querySelector(".remote-lab-import-actions");
      panel.insertBefore(error, actions || null);
    }
    error.textContent = String(message || "");
    error.hidden = !message;
  }

  function remoteLabSetState(text) {
    var state = $("remote-lab-state");
    if (!state) return;
    var label = String(text || "idle");
    var lower = label.toLowerCase();
    var semantic = /error|fail|unavailable/.test(lower)
      ? "error"
      : (/loading|connecting|working/.test(lower) ? "busy"
        : (/ready|connected|imported|loaded|removed|exported/.test(lower)
          ? "success" : "idle"));
    state.textContent = label;
    state.dataset.state = semantic;
  }

  function remoteLabLocalActiveSessions() {
    var sessions = [];
    var wb = commandState && commandState.scp03Workbench;
    var tabs = wb && Array.isArray(wb.tabs) ? wb.tabs : [];
    tabs.forEach(function (tab) {
      if (!tab || !tab.sessionId) return;
      var scan = tab.scanData || {};
      var meta = scan.remote_lab || {};
      if (!meta || !meta.remote_session_id) return;
      sessions.push({
        session_id: tab.sessionId,
        device_id: meta.device_id || "",
        rig_id: meta.rig_id || "",
        remote_session_id: meta.remote_session_id || "",
        agent: meta.agent || "",
        reader_name: tab.readerName || "",
      });
    });
    return sessions;
  }

  // Server-side session state, not the workbench tabs. A Remote Lab
  // session outlives the tab that adopted it -- the agent keeps the rig
  // locked until the GUI session is closed -- so a tab lost to a reload
  // leaves a rig no local surface can release. ``/api/remote-lab/sessions``
  // is the authority that makes Disconnect work in that case.
  function remoteLabSessionForDevice(id) {
    var deviceId = String(id || "");
    if (!deviceId) return null;
    var rows = Array.isArray(remoteLabState.activeSessions)
      ? remoteLabState.activeSessions
      : [];
    for (var i = 0; i < rows.length; i++) {
      if (rows[i] && String(rows[i].device_id || "") === deviceId) return rows[i];
    }
    return null;
  }

  // Drop the workbench tab's claim on a session the release route is
  // about to close. Deliberately does not call the close API: the
  // release route already closes it, and a second close would race.
  // Drop every workbench tab bound to a link the release route is about to
  // close. Tabs hold module session ids (an scp03 scan, say), never the
  // link's, so the match is on the reader name the link published. The
  // route closes the module sessions themselves; this only clears the
  // client-side claim and the persisted tree + FCP cache under that name,
  // which the operator otherwise had to clear by hand.
  function remoteLabDetachLocalSession(sessionRow) {
    var row = sessionRow && typeof sessionRow === "object" ? sessionRow : {};
    var target = String(row.session_id || "");
    var readerName = String(row.reader_name || "");
    if (!target && !readerName) return;
    var canonical = typeof readerBarCanonicalName === "function"
      ? readerBarCanonicalName(readerName)
      : readerName;
    var wb = commandState && commandState.scp03Workbench;
    var tabs = wb && Array.isArray(wb.tabs) ? wb.tabs : [];
    tabs.forEach(function (tab) {
      if (!tab) return;
      var boundName = typeof readerBarBoundName === "function"
        ? readerBarBoundName(tab)
        : String(tab.readerName || tab.pendingReader || "");
      var matchesName = canonical && boundName === canonical;
      var matchesSession = target && String(tab.sessionId || "") === target;
      if (!matchesName && !matchesSession) return;
      var previousReader = tab.readerName || tab.pendingReader || "";
      tab.sessionId = null;
      tab.readerName = "";
      tab.pendingReader = "";
      tab.atrHex = "";
      tab.scanData = null;
      tab.selectedPath = null;
      tab.previewCache = null;
      tab.fcpCache = {};
      tab.treeCollapsed = {};
      tab.persistedAt = 0;
      tab.status = "idle";
      tab.error = null;
      tab.errorKind = "";
      if (previousReader && typeof scp03PurgePersisted === "function") {
        scp03PurgePersisted(previousReader);
      }
    });
    if (commandState) {
      var bar = commandState.readerBar;
      if (bar && canonical && readerBarCanonicalName(bar.activeReader || "") === canonical) {
        bar.activeReader = "";
      }
      commandState.scp03Session = null;
    }
    var tabBar = document.querySelector(".cc-wb-tabs.scp03-topbar");
    var tabBody = document.querySelector(".cc-wb-body");
    if (tabBar && tabBody && typeof renderScp03Tabs === "function") {
      renderScp03Tabs(tabBar, tabBody);
    }
  }

  function remoteLabSetActiveSessions(sessions) {
    var rows = Array.isArray(sessions) ? sessions.filter(function (item) {
      return item && (item.session_id || item.remote_session_id);
    }) : [];
    var previous = (remoteLabState.activeSessions || []).map(function (item) {
      return String(item.device_id || "") + ":" + String(item.session_id || "");
    }).sort().join("|");
    var current = rows.map(function (item) {
      return String(item.device_id || "") + ":" + String(item.session_id || "");
    }).sort().join("|");
    remoteLabState.activeSessions = rows;
    remoteLabState.activeSessionCount = rows.length;
    remoteLabRenderGlobalSessionIndicators();
    // Disconnect's enabled state is derived from this set, and the 10 s
    // poll is the only thing that notices a session opened or expired
    // elsewhere. Without this repaint the button stays stale until the
    // operator clicks Refresh.
    if (current !== previous && remoteLabState.devices.length > 0) {
      renderRemoteLab();
    }
  }

  function remoteLabRenderGlobalSessionIndicators() {
    var count = remoteLabState.activeSessionCount || 0;
    var state = count > 0 ? "running" : "idle";
    var label = count > 0 ? "running" : "stopped";
    document.querySelectorAll('#command-center-nav [data-cc-leaf-id="leaf-adv-remote-lab"]').forEach(function (entry) {
      entry.setAttribute("data-cb-state", state);
      entry.classList.toggle("is-cb-active", state === "running");
      var marker = entry.querySelector(".cc-nav-card-bridge-state");
      if (marker) marker.textContent = state === "running" ? "running" : "";
    });
    document.querySelectorAll('.overview-module-card[data-cc-view="remote_lab"]').forEach(function (card) {
      card.setAttribute("data-cb-state", state);
      card.classList.toggle("is-cb-active", state === "running");
      var badge = card.querySelector('[data-cb-role="overview-status"]');
      if (badge) badge.textContent = label;
    });
  }

  async function remoteLabRefreshSessionState() {
    try {
      var data = await apiFetch("/api/remote-lab/sessions");
      remoteLabSetActiveSessions((data && Array.isArray(data.sessions)) ? data.sessions : []);
    } catch (_err) {
      remoteLabSetActiveSessions(remoteLabLocalActiveSessions());
    }
  }

  function remoteLabStartSessionPoll() {
    if (remoteLabState.sessionPollTimer != null) return;
    remoteLabState.sessionPollTimer = window.setInterval(function () {
      if (!backgroundPollDue("remote-lab-sessions")) return;
      remoteLabRefreshSessionState();
    }, 10000);
  }

  async function loadRemoteLab() {
    if (remoteLabState.loading) {
      remoteLabState.loadAgain = true;
      return;
    }
    remoteLabState.loading = true;
    remoteLabSetState("loading");
    try {
      var data = await apiFetch("/api/remote-lab/devices");
      remoteLabState.devices = (data && Array.isArray(data.devices)) ? data.devices : [];
      var statusData = await apiFetch("/api/remote-lab/status").catch(function () {
        return { devices: [] };
      });
      remoteLabState.statuses = {};
      ((statusData && statusData.devices) || []).forEach(function (status) {
        if (status && status.id) remoteLabState.statuses[String(status.id)] = status;
      });
      await remoteLabRefreshSessionState();
      renderRemoteLab();
      remoteLabSetState("ready");
    } catch (err) {
      remoteLabSetState("error");
      var host = $("remote-lab-devices");
      if (host) {
        host.innerHTML = '<p class="loading">Remote Lab unavailable: '
          + escapeHtml(String(err && err.message || err)) + "</p>";
      }
    } finally {
      remoteLabState.loading = false;
      if (remoteLabState.loadAgain) {
        remoteLabState.loadAgain = false;
        loadRemoteLab();
      }
    }
  }

  function renderRemoteLab() {
    setText("remote-lab-count", "devices: " + String(remoteLabState.devices.length));
    var host = $("remote-lab-devices");
    if (!host) return;
    host.innerHTML = "";
    if (remoteLabState.devices.length === 0) {
      var empty = document.createElement("p");
      empty.className = "loading";
      empty.textContent = "No Remote Lab devices imported.";
      host.appendChild(empty);
      return;
    }
    remoteLabState.devices.forEach(function (device) {
      host.appendChild(remoteLabBuildCard(device));
    });
  }

  function remoteLabBuildCard(device) {
    var id = String(device && device.id || "");
    var status = remoteLabState.statuses[id] || {};
    var card = document.createElement("article");
    card.className = "remote-lab-card";
    card.setAttribute("data-device-id", id);

    var head = document.createElement("div");
    head.className = "remote-lab-card-head";
    var title = document.createElement("div");
    title.className = "remote-lab-title";
    title.textContent = String(device.name || id || "Remote Lab device");
    head.appendChild(title);
    var badge = document.createElement("span");
    var state = String(status.status || "offline");
    var hostInfo = status.host && typeof status.host === "object" ? status.host : null;
    var hostBusy = !!(hostInfo && String(hostInfo.hil_rig || "none") === "running");
    // The pill reports the unit, not just its card. A card can be free
    // while the bench it sits on runs someone else's rig, and the pill is
    // what an operator reads; the line below it carries the detail. The
    // rig's own state still drives what is allowed, so this changes what
    // is shown and never what can be done.
    var displayState = (hostBusy && state === "available") ? "host-busy" : state;
    badge.className = "remote-lab-status remote-lab-status--" + displayState;
    badge.textContent = displayState === "host-busy" ? "host busy" : displayState;
    badge.setAttribute("role", "status");
    badge.setAttribute("aria-label", "Device status: " + badge.textContent);
    head.appendChild(badge);
    card.appendChild(head);

    var meta = document.createElement("div");
    meta.className = "remote-lab-meta";
    var location = String(device.location || status.location || "");
    var tags = Array.isArray(device.tags) ? device.tags : [];
    meta.textContent = [
      location || "no location",
      tags.length ? tags.join(", ") : "no tags",
    ].join(" · ");
    card.appendChild(meta);

    var detail = document.createElement("div");
    detail.className = "remote-lab-detail";
    var agent = device.agent || {};
    var agentHost = String(agent.host || "");
    if (agentHost.indexOf(":") !== -1 && agentHost.charAt(0) !== "[") {
      agentHost = "[" + agentHost + "]";
    }
    detail.textContent = String(agentHost + ":" + (agent.control_port || ""));
    if (status.stream_port) {
      detail.textContent += " · stream " + String(status.stream_port);
    }
    if (status.locked_by) {
      detail.textContent += " · busy by " + String(status.locked_by);
    }
    if (status.error) {
      detail.textContent += " · " + String(status.error);
    }
    card.appendChild(detail);

    // A rig's own card can be free while the bench around it is not: a
    // HIL rig may be driving the modem from a card on another desk. The
    // rig stays available because it genuinely is, so the host says so
    // separately rather than the pill lying in either direction.
    if (hostBusy) {
      var hostLine = document.createElement("div");
      hostLine.className = "remote-lab-detail";
      var source = String(hostInfo.hil_card_url || hostInfo.hil_card_source || "");
      hostLine.textContent =
        "a HIL rig is running on this host" + (source ? " against " + source : "");
      if (String(hostInfo.hil_card_lease || "") === "held") {
        hostLine.textContent += " \u00b7 holds that card's lease";
      }
      hostLine.textContent += ". This card is still free to take.";
      card.appendChild(hostLine);
    }

    var actions = document.createElement("div");
    actions.className = "remote-lab-actions";
    var connect = document.createElement("button");
    connect.type = "button";
    connect.className = "btn btn-primary";
    connect.textContent = remoteLabState.connectInFlight === id ? "Connecting..." : "Connect";
    connect.disabled = remoteLabState.connectInFlight === id
      || state === "busy"
      || state === "reserved"
      // Recorded for SSH alone: there is no agent to reserve a rig from.
      || state === "ssh-only";
    connect.addEventListener("click", function () { remoteLabConnect(id); });
    actions.appendChild(connect);

    var activeSession = remoteLabSessionForDevice(id);
    var disconnect = document.createElement("button");
    disconnect.type = "button";
    disconnect.className = "btn";
    disconnect.textContent = remoteLabState.disconnectInFlight === id
      ? "Disconnecting..."
      : "Disconnect";
    disconnect.disabled = remoteLabState.disconnectInFlight === id || !activeSession;
    disconnect.title = activeSession
      ? "Release this rig and close the card session held by this GUI"
      : "No session held by this GUI for this device";
    disconnect.addEventListener("click", function () { remoteLabDisconnect(id); });
    actions.appendChild(disconnect);

    var refresh = document.createElement("button");
    refresh.type = "button";
    refresh.className = "btn";
    refresh.textContent = "Refresh";
    refresh.addEventListener("click", function () { remoteLabRefreshOne(id); });
    actions.appendChild(refresh);

    var exportBtn = document.createElement("button");
    exportBtn.type = "button";
    exportBtn.className = "btn";
    exportBtn.textContent = "Export";
    exportBtn.addEventListener("click", function () { remoteLabExport(id); });
    actions.appendChild(exportBtn);

    var editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn";
    editBtn.textContent = "Edit";
    // A rename or a repoint while a link is live would strand the
    // remote-reader binding, the session metadata reader_name and the
    // per-reader persisted tab, all of which carry the name this device had
    // when the link opened. Releasing first is the one safe order.
    editBtn.disabled = !!activeSession;
    editBtn.title = activeSession
      ? "Disconnect before editing: a live session is bound to this device's current name and address"
      : "Change this device's name, location, tags or agent address";
    editBtn.addEventListener("click", function () {
      remoteLabState.editing = remoteLabState.editing === id ? "" : id;
      remoteLabState.editError = "";
      renderRemoteLab();
    });
    actions.appendChild(editBtn);

    var remove = document.createElement("button");
    remove.type = "button";
    remove.className = "btn btn-danger";
    remove.textContent = "Remove";
    remove.addEventListener("click", function () { remoteLabRemove(id); });
    actions.appendChild(remove);

    card.appendChild(actions);
    if (remoteLabState.editing === id) {
      card.classList.add("remote-lab-card--editing");
      card.appendChild(remoteLabBuildEditForm(device));
    }
    return card;
  }

  // Editable device fields, mirroring EDITABLE_DEVICE_FIELDS in
  // yggdrasim_common/remote_lab/registry.py. ``id`` and the token file are
  // identity and credential plumbing; ``rig_id`` is the id the agent matches
  // and is baked into live session state, so all three are changed by
  // re-importing the invite rather than here.
  var REMOTE_LAB_EDIT_FIELDS = [
    { key: "name", label: "Name", hint: "Shown on this card and used for the reader name" },
    { key: "agent_host", label: "Agent host", hint: "Hostname or IP the GUI connects to" },
    { key: "agent_control_port", label: "Control port", hint: "", numeric: true },
    { key: "location", label: "Location", hint: "" },
    { key: "owner", label: "Owner", hint: "" },
    { key: "tags", label: "Tags", hint: "Comma or space separated" },
    { key: "notes", label: "Notes", hint: "" },
    // The SSH half of a host card. Only Remote Bridge uses it, and it
    // never travels in an invite: a colleague gets the agent and a
    // token, not this operator's login or private key path.
    { key: "ssh_target", label: "SSH target", hint: "user@host, for preparing this rig over SSH" },
    { key: "ssh_identity_file", label: "SSH key", hint: "Optional private key path" },
    { key: "remote_workdir", label: "Remote checkout", hint: "Where YggdraSIM lives on that host" },
    { key: "remote_python", label: "Remote Python", hint: "Interpreter that runs its services" },
    { key: "hil_service_name", label: "HIL service", hint: "systemd unit managing its HIL supervisor" },
    { key: "card_reachability", label: "Card path", hint: "tunnel or direct" },
    { key: "card_url", label: "Card URL", hint: "Required for direct: a bridge that host can route to" }
  ];

  var REMOTE_LAB_ACCESS_KEYS = {
    ssh_target: "ssh_target",
    ssh_identity_file: "identity_file",
    remote_workdir: "remote_workdir",
    remote_python: "remote_python",
    hil_service_name: "hil_service_name",
    card_reachability: "card_reachability",
    card_url: "card_url"
  };

  function remoteLabEditValueFor(device, key) {
    var agent = device.agent || {};
    if (key === "agent_host") return String(agent.host || "");
    if (key === "agent_control_port") return String(agent.control_port || "");
    if (key === "tags") {
      return (Array.isArray(device.tags) ? device.tags : []).join(", ");
    }
    if (Object.prototype.hasOwnProperty.call(REMOTE_LAB_ACCESS_KEYS, key)) {
      var access = device.access || {};
      return String(access[REMOTE_LAB_ACCESS_KEYS[key]] || "");
    }
    return String(device[key] || "");
  }

  function remoteLabBuildEditForm(device) {
    var id = String(device && device.id || "");
    var form = document.createElement("form");
    form.className = "remote-lab-edit-panel";
    form.setAttribute("data-device-id", id);

    var grid = document.createElement("div");
    grid.className = "remote-lab-edit-grid";
    var inputs = {};

    REMOTE_LAB_EDIT_FIELDS.forEach(function (field) {
      var wrap = document.createElement("div");
      wrap.className = "remote-lab-edit-field";
      var inputId = "remote-lab-edit-" + id + "-" + field.key;
      var label = document.createElement("label");
      label.setAttribute("for", inputId);
      label.textContent = field.label;
      wrap.appendChild(label);
      var input = document.createElement("input");
      input.type = field.numeric ? "number" : "text";
      input.id = inputId;
      input.className = "remote-lab-edit-input";
      input.value = remoteLabEditValueFor(device, field.key);
      if (field.numeric) {
        input.min = "1";
        input.max = "65535";
      }
      if (field.hint) {
        input.title = field.hint;
      }
      wrap.appendChild(input);
      inputs[field.key] = input;
      grid.appendChild(wrap);
    });

    var schemeWrap = document.createElement("div");
    schemeWrap.className = "remote-lab-edit-field";
    var schemeId = "remote-lab-edit-" + id + "-agent_scheme";
    var schemeLabel = document.createElement("label");
    schemeLabel.setAttribute("for", schemeId);
    schemeLabel.textContent = "Scheme";
    schemeWrap.appendChild(schemeLabel);
    var scheme = document.createElement("select");
    scheme.id = schemeId;
    scheme.className = "remote-lab-edit-input";
    ["http", "https"].forEach(function (value) {
      var option = document.createElement("option");
      option.value = value;
      option.textContent = value;
      scheme.appendChild(option);
    });
    scheme.value = String((device.agent || {}).scheme || "http");
    schemeWrap.appendChild(scheme);
    inputs.agent_scheme = scheme;
    grid.appendChild(schemeWrap);
    form.appendChild(grid);

    if (remoteLabState.editError) {
      var error = document.createElement("p");
      error.className = "remote-lab-edit-error";
      error.textContent = remoteLabState.editError;
      error.setAttribute("role", "alert");
      form.appendChild(error);
    }

    var row = document.createElement("div");
    row.className = "remote-lab-edit-actions";
    var save = document.createElement("button");
    save.type = "submit";
    save.className = "btn btn-primary";
    save.textContent = remoteLabState.editInFlight ? "Saving..." : "Save";
    save.disabled = remoteLabState.editInFlight;
    row.appendChild(save);
    var cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn";
    cancel.textContent = "Cancel";
    cancel.addEventListener("click", function () {
      remoteLabState.editing = "";
      remoteLabState.editError = "";
      renderRemoteLab();
    });
    row.appendChild(cancel);
    form.appendChild(row);

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      remoteLabSaveEdit(id, inputs);
    });
    return form;
  }

  async function remoteLabSaveEdit(id, inputs) {
    if (remoteLabState.editInFlight) return;
    // Only the fields this form owns are sent. The route applies exactly the
    // keys it receives, so anything absent here (capabilities, rig_id) keeps
    // its stored value instead of being blanked.
    var payload = {
      name: String(inputs.name.value || "").trim(),
      agent_host: String(inputs.agent_host.value || "").trim(),
      agent_scheme: String(inputs.agent_scheme.value || "http"),
      location: String(inputs.location.value || "").trim(),
      owner: String(inputs.owner.value || "").trim(),
      tags: String(inputs.tags.value || "").trim(),
      notes: String(inputs.notes.value || "").trim(),
    };
    // The SSH half travels only to the local registry. Blank is a real
    // answer here: it means this host has no SSH door, so the keys are
    // always sent rather than omitted when empty.
    Object.keys(REMOTE_LAB_ACCESS_KEYS).forEach(function (key) {
      if (!inputs[key]) return;
      payload[key] = String(inputs[key].value || "").trim();
    });
    var port = parseInt(inputs.agent_control_port.value, 10);
    if (!isNaN(port)) {
      payload.agent_control_port = port;
    }
    remoteLabState.editInFlight = true;
    remoteLabState.editError = "";
    renderRemoteLab();
    try {
      await apiFetch("/api/remote-lab/devices/" + encodeURIComponent(id) + "/update", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      remoteLabState.editing = "";
      logBus.emit({
        level: "info",
        source: "remote-lab",
        message: "updated device " + id,
      });
    } catch (err) {
      remoteLabState.editError = String(err && err.message || err);
    } finally {
      remoteLabState.editInFlight = false;
      await loadRemoteLab();
      // loadRemoteLab repaints, but a failed save must keep the form open with
      // its message, and the reader pill may now resolve a different name.
      renderRemoteLab();
      if (typeof readerBarRefresh === "function") {
        readerBarRefresh({ manual: false });
      }
    }
  }

  async function remoteLabRefreshOne(id) {
    try {
      var status = await apiFetch("/api/remote-lab/devices/" + encodeURIComponent(id) + "/status");
      remoteLabState.statuses[id] = status || {};
      renderRemoteLab();
    } catch (err) {
      remoteLabState.statuses[id] = { id: id, status: "offline", error: String(err && err.message || err) };
      renderRemoteLab();
    }
  }

  async function remoteLabConnect(id) {
    if (!id) return;
    remoteLabState.connectInFlight = id;
    remoteLabSetState("connecting " + id);
    renderRemoteLab();
    try {
      var resp = await apiFetch("/api/remote-lab/devices/" + encodeURIComponent(id) + "/connect", {
        method: "POST",
        body: JSON.stringify({ user: "", requested_ttl_seconds: 3600 }),
      });
      var data = resp && resp.data ? resp.data : {};
      remoteLabBindReader(data);
      remoteLabSetState("connected");
      logBus.emit({
        level: "info",
        source: "remote-lab",
        message: "connected " + id + " as session " + String(data.session_id || "").substring(0, 8),
      });
    } catch (err) {
      remoteLabSetState("connect failed");
      logBus.emit({
        level: "error",
        source: "remote-lab",
        message: "connect failed for " + id + ": " + String(err && err.message || err),
      });
    } finally {
      remoteLabState.connectInFlight = "";
      // Repaint from the state already in hand before asking the server
      // again: loadRemoteLab declines to run while another load is in
      // flight, and a poll landing at the wrong moment left the card
      // showing the pre-connect state until the operator clicked something.
      renderRemoteLab();
      await loadRemoteLab();
    }
  }

  async function remoteLabDisconnect(id) {
    if (!id || remoteLabState.disconnectInFlight) return;
    // Re-read server state first: the cached row may predate an expiry,
    // and releasing a session id the agent has already reaped reports a
    // failure for work that is already done.
    await remoteLabRefreshSessionState();
    var session = remoteLabSessionForDevice(id);
    if (!session) {
      remoteLabSetState("no session for " + id);
      renderRemoteLab();
      return;
    }
    var sessionId = String(session.session_id || "");
    remoteLabState.disconnectInFlight = id;
    remoteLabSetState("disconnecting " + id);
    renderRemoteLab();
    try {
      remoteLabDetachLocalSession(session);
      await apiFetch("/api/remote-lab/devices/" + encodeURIComponent(id) + "/release", {
        method: "POST",
        body: JSON.stringify({ session_id: sessionId }),
      });
      remoteLabSetState("disconnected " + id);
      logBus.emit({
        level: "info",
        source: "remote-lab",
        message: "released " + id + " session " + sessionId.substring(0, 8),
      });
    } catch (err) {
      remoteLabSetState("disconnect failed");
      logBus.emit({
        level: "error",
        source: "remote-lab",
        message: "disconnect failed for " + id + ": " + String(err && err.message || err),
      });
    } finally {
      remoteLabState.disconnectInFlight = "";
      await loadRemoteLab();
    }
  }

  // The remote counterpart of clicking a local reader pill. The connect
  // route reserved the rig and published its reader name; nothing has been
  // scanned. Bind the SCP03 tab to that name exactly as
  // readerBarSyncToScp03Tab does for a local reader -- hydrate what was
  // persisted, promote the tab, mark the pill -- and stay on this view. The
  // tab is simply there when the operator opens a workbench, and each module
  // opens its own card channel through the name when it needs one.
  function remoteLabBindReader(data) {
    if (!data || !data.reader_name) return;
    var readerName = String(data.reader_name || "");
    if (typeof readerBarSyncToScp03Tab === "function") {
      readerBarSyncToScp03Tab(readerName);
    }
    readerBarSetActiveReaderOnly(readerName);
    remoteLabRefreshSessionState();
    // The reader row appears through /api/live/readers; ask for it now so
    // the pill turns green on this click rather than on the next 5 s poll.
    if (typeof readerBarRefresh === "function") {
      readerBarRefresh({ manual: false });
    }
    if (typeof readerBarNotifySessionChanged === "function") {
      readerBarNotifySessionChanged();
    }
  }

  async function remoteLabLoadInviteFiles(event) {
    var files = Array.prototype.slice.call((event && event.target && event.target.files) || []);
    var input = $("remote-lab-import-json");
    if (!input || files.length === 0) return;
    remoteLabSetImportError("");
    try {
      var payloads = [];
      for (var index = 0; index < files.length; index++) {
        payloads.push(JSON.parse(await files[index].text()));
      }
      input.value = JSON.stringify(payloads.length === 1 ? payloads[0] : payloads, null, 2);
      remoteLabSetState("loaded " + String(files.length) + " invite file(s)");
    } catch (err) {
      remoteLabSetState("invite file error");
      remoteLabSetImportError(
        "Could not parse the selected invite file: "
          + String(err && err.message || err)
      );
      logBus.emit({
        level: "error",
        source: "remote-lab",
        message: "invite file could not be parsed: " + String(err && err.message || err),
      });
    }
  }

  async function remoteLabSubmitImport() {
    var input = $("remote-lab-import-json");
    if (!input) return;
    remoteLabSetImportError("");
    try {
      var invite = JSON.parse(String(input.value || ""));
      var response = await apiFetch("/api/remote-lab/import", {
        method: "POST",
        body: JSON.stringify({ invite: invite, replace: true }),
      });
      input.value = "";
      var files = $("remote-lab-import-files");
      if (files) files.value = "";
      var panel = $("remote-lab-import-panel");
      if (panel) {
        remoteLabSetImportPanel(false, {
          focus: false,
          restoreFocus: true,
        });
      }
      await loadRemoteLab();
      remoteLabSetState("imported " + String((response && response.count) || 1));
    } catch (err) {
      remoteLabSetState("import failed");
      remoteLabSetImportError(
        "Import failed: " + String(err && err.message || err)
      );
      input.focus();
      logBus.emit({
        level: "error",
        source: "remote-lab",
        message: "import failed: " + String(err && err.message || err),
      });
    }
  }

  async function remoteLabExport(id) {
    try {
      var invite = await apiFetch("/api/remote-lab/devices/" + encodeURIComponent(id) + "/export");
      var input = $("remote-lab-import-json");
      if (input) input.value = JSON.stringify(invite, null, 2);
      remoteLabSetImportPanel(true, {
        focus: true,
        restoreFocus: false,
      });
      remoteLabSetState("exported " + id);
    } catch (err) {
      remoteLabSetState("export failed");
    }
  }

  async function remoteLabRemove(id) {
    if (!window.confirm("Remove Remote Lab device '" + id + "' from this GUI?")) return;
    try {
      await apiFetch(
        "/api/remote-lab/devices/" + encodeURIComponent(id) + "?remove_token_file=true",
        { method: "DELETE" }
      );
      await loadRemoteLab();
      remoteLabSetState("removed " + id);
    } catch (err) {
      remoteLabSetState("remove failed");
    }
  }

  // -- Card Bridge panel (CB-4 frontend) -----------------------------------
  //
  // Wraps the read-only ``card_bridge.status`` / ``card_bridge.probe``
  // actions in a focused diagnostics surface. Polls status every 5 s
  // while the view is active so operators see auth posture + latency
  // shifts without manual refresh; pauses when the view is hidden so
  // we don't spam the server in the background.
  //
  // Latency history is a rolling 60-sample buffer per probe stream
  // (ping + status); failures stamp a red dot at the bottom of the
  // SVG so a wedged tunnel is visible at a glance.

  var CB_HISTORY_MAX = 60;
	  var cbState = {
	    history: [],
	    autoRefreshTimer: null,
	    autoRefreshIntervalMs: 5000,
	    lastStatus: null,
	    // Whether this machine's own Card Bridge subprocess is up, as the
	    // rig poll last saw it. null means that poll has not run.
	    lastRigBridgeRunning: null,
	    // The same answer for the bridge on the rig itself, so a surface
	    // outside this module can tell a running stream from a stopped
	    // one without paying for an SSH round trip of its own.
	    lastRemoteBridgeRunning: null,
	    globalState: "idle",
	    globalLabel: "stopped",
	    globalRendered: false,
	  };

	  function cbBridgeStatusFromPayload(data) {
	    if (!data || !data.configured) return { state: "idle", label: "stopped" };
	    if (data.url_source === "marker") return { state: "running", label: "running" };
	    return { state: "configured", label: "configured" };
	  }

	  function cbBridgeDisplayLabel(state, label) {
	    var nextState = String(state || "idle");
	    var nextLabel = String(label || "").trim();
	    if (nextLabel.length > 0 && nextLabel !== "idle") return nextLabel;
	    if (nextState === "idle") return "stopped";
	    return nextState;
	  }

	  function cbResolveGlobalBridgeStatus() {
	    // Two pollers report on this badge and they answer different
	    // questions: the rig poll knows whether the local Card Bridge
	    // subprocess is up, the relay poll knows how the card relay is
	    // configured. Each used to write the badge itself, so a running
	    // rig and a merely configured relay took turns and the badge
	    // blinked once per tick. They both feed this instead.
	    if (cbState.lastRigBridgeRunning === true) {
	      return { state: "running", label: "running" };
	    }
	    var fromRelay = cbBridgeStatusFromPayload(cbState.lastStatus);
	    if (cbState.lastRigBridgeRunning === false && fromRelay.state === "running") {
	      return { state: "idle", label: "stopped" };
	    }
	    return fromRelay;
	  }

	  function cbRefreshGlobalBridgeStatus() {
	    var resolved = cbResolveGlobalBridgeStatus();
	    cbSetGlobalBridgeStatus(resolved.state, resolved.label);
	  }

	  function cbSetGlobalBridgeStatus(state, label) {
	    var nextState = state || "idle";
	    var nextLabel = cbBridgeDisplayLabel(nextState, label);
	    if (
	      cbState.globalRendered === true
	      && cbState.globalState === nextState
	      && cbState.globalLabel === nextLabel
	    ) {
	      return;
	    }
	    cbState.globalRendered = true;
	    cbState.globalState = nextState;
	    cbState.globalLabel = nextLabel;
    var pill = $("topbar-card-bridge");
    if (pill) {
      pill.setAttribute("data-state", nextState);
      pill.title = "Remote APDU streaming: " + nextLabel
        + "; opens whichever remote module is in use";
      pill.setAttribute("aria-label", pill.title);
    }
    setText("topbar-card-bridge-value", nextLabel);
    cbSyncCommandCenterBridgeIndicators();
  }

  function cbSetSemanticStatus(elementId, text, accessibleLabel) {
    var element = $(elementId);
    if (!element) return;
    var value = String(text == null ? "\u2013" : text);
    var lower = value.toLowerCase();
    var semantic = /error|missing|unreachable|failed|rejected/.test(lower)
      ? "error"
      : (/running|present|connected|online|accepted|enabled/.test(lower)
        ? "success"
        : (/waiting|configured|disabled/.test(lower) ? "warning" : "idle"));
    element.textContent = value;
    element.dataset.state = semantic;
    element.setAttribute("role", "status");
    element.setAttribute("aria-live", "polite");
    element.setAttribute(
      "aria-label",
      String(accessibleLabel || elementId) + ": " + value
    );
  }

  function cbSyncCommandCenterBridgeIndicators() {
    var state = cbState.globalState || "idle";
    var label = cbState.globalLabel || cbBridgeDisplayLabel(state, "");
    document.querySelectorAll('#command-center-nav [data-cc-leaf-id="leaf-adv-card-bridge"]').forEach(function (entry) {
      entry.setAttribute("data-cb-state", state);
      entry.classList.toggle("is-cb-active", state === "running");
      var marker = entry.querySelector(".cc-nav-card-bridge-state");
      if (marker) marker.textContent = state === "running" ? "running" : "";
    });
    document.querySelectorAll('.overview-module-card[data-cc-view="card_bridge"]').forEach(function (card) {
      card.setAttribute("data-cb-state", state);
      card.classList.toggle("is-cb-active", state === "running");
      var badge = card.querySelector('[data-cb-role="overview-status"]');
      if (badge) badge.textContent = label;
    });
  }

  function cbSetBadge(elId, posture) {
    var el = $(elId);
    if (!el) return;
    var classes = ["cb-badge"];
    var label = posture || "unknown";
    var variant = "cb-badge-unknown";
    var displayLabel = label;
    switch (posture) {
      case "token-accepted":
      case "no-token-required":
        variant = "cb-badge-ok";
        displayLabel = posture === "token-accepted" ? "auth ok" : "no token (loopback)";
        break;
      case "token-rejected":
      case "token-required-but-missing":
        variant = "cb-badge-fail";
        displayLabel = posture === "token-rejected" ? "token rejected" : "token missing";
        break;
      case "auth-disabled-non-loopback":
        variant = "cb-badge-warn";
        displayLabel = "non-loopback w/o auth";
        break;
      case "ok":
        variant = "cb-badge-ok";
        displayLabel = "online";
        break;
      case "configured-online":
        variant = "cb-badge-ok";
        displayLabel = "online";
        break;
      case "configured":
        variant = "cb-badge-info";
        displayLabel = "configured";
        break;
      case "not-configured":
        variant = "cb-badge-unknown";
        displayLabel = "not configured";
        break;
      case "unreachable":
        variant = "cb-badge-fail";
        displayLabel = "unreachable";
        break;
      case "error":
        variant = "cb-badge-fail";
        displayLabel = "error";
        break;
      default:
        variant = "cb-badge-unknown";
        displayLabel = label || "unknown";
    }
    classes.push(variant);
    el.className = classes.join(" ");
    el.textContent = displayLabel;
  }

  function cbFormatLatencyMs(value) {
    if (typeof value !== "number" || !isFinite(value) || value < 0) return "-";
    if (value >= 1000) return (value / 1000).toFixed(2) + " s";
    if (value >= 100) return value.toFixed(0) + " ms";
    return value.toFixed(1) + " ms";
  }

  function cbFormatTokenSource(source) {
    switch (source) {
      case "env-raw":
        return "YGGDRASIM_CARD_RELAY_TOKEN env";
      case "env-file":
        return "YGGDRASIM_CARD_RELAY_TOKEN_FILE env";
      case "marker":
        return "runtime marker (auto-discovered)";
      default:
        return "(none)";
    }
  }

  async function loadCardBridgeStatus() {
    var summary = $("cb-status-summary");
    try {
      var resp = await apiFetch("/api/actions/card_bridge.status/run", {
        method: "POST",
        body: JSON.stringify({ inputs: {} }),
      });
      if (!resp.ok) {
        cbSetBadge("cb-status-badge", "error");
        cbSetGlobalBridgeStatus("error", "error");
        if (summary) {
          summary.textContent = "Status action failed: " + (resp.error || "unknown error");
          summary.dataset.state = "error";
        }
        return;
      }
      cbState.lastStatus = resp.data || {};
      renderCardBridgeStatus(cbState.lastStatus);
    } catch (err) {
      cbSetBadge("cb-status-badge", "error");
      cbSetGlobalBridgeStatus("error", "error");
      if (summary) {
        summary.textContent = "Status request failed: " + (err && err.message || String(err));
        summary.dataset.state = "error";
      }
    }
  }

  function renderCardBridgeStatus(data) {
    if (!data) return;
    var configured = !!data.configured;
    cbSetBadge("cb-status-badge", configured ? "configured" : "not-configured");
    cbRefreshGlobalBridgeStatus();
    cbSetUrlText("cb-status-url", data.url || "-");
    setText("cb-status-source", data.url_source || "-");
    var fp = data.token_fingerprint || "";
    setText(
      "cb-status-token",
      data.has_token ? ("present (fp: " + (fp || "n/a") + ")") : "(none)"
    );
    setText("cb-status-token-source", cbFormatTokenSource(data.token_source));

    var copyBtn = $("cb-copy-url");
    if (copyBtn) {
      if (data.url) {
        copyBtn.removeAttribute("disabled");
      } else {
        copyBtn.setAttribute("disabled", "true");
      }
    }

    var summary = $("cb-status-summary");
    if (summary) {
      summary.dataset.state = configured ? "success" : "warning";
      if (configured) {
        summary.innerHTML =
          "Resolved <code>" + escapeHtml(data.url || "") + "</code>" +
          " (via " + escapeHtml(data.url_source || "?") + "). " +
          (data.has_token
            ? "Bearer token wired up -- fingerprint <code>" + escapeHtml(fp || "n/a") + "</code>."
            : "No bearer token configured -- only loopback bridges will accept the request.");
      } else {
        summary.innerHTML =
          "Not configured -- set <code>YGGDRASIM_CARD_RELAY_URL</code> or pass " +
          "<code>--remote-card-url</code> to talk to a Card Bridge stream.";
      }
    }

    // Probe-card defaults inherit the status snapshot so a fresh page
    // load shows something sensible before the first probe runs.
    setText("cb-probe-token-fp", fp || "-");
  }

  async function runCardBridgeProbe() {
    var urlInput = $("cb-probe-url");
    var tokenInput = $("cb-probe-token");
    var fallbackInput = $("cb-probe-fallback");
    var inputs = {
      url: urlInput ? urlInput.value.trim() : "",
      token: tokenInput ? tokenInput.value : "",
      use_configured: fallbackInput ? !!fallbackInput.checked : true,
    };
    var btn = $("cb-run-probe");
    if (btn) {
      btn.setAttribute("disabled", "true");
      btn.textContent = "probing...";
    }
    try {
      var resp = await apiFetch("/api/actions/card_bridge.probe/run", {
        method: "POST",
        body: JSON.stringify({ inputs: inputs }),
      });
      if (!resp.ok) {
        renderCardBridgeProbe({
          ok: false,
          reason: resp.error || "probe action failed",
        });
        return;
      }
      renderCardBridgeProbe(resp.data || {});
    } catch (err) {
      renderCardBridgeProbe({
        ok: false,
        reason: (err && err.message) || String(err),
      });
    } finally {
      if (btn) {
        btn.removeAttribute("disabled");
        btn.textContent = "Probe now";
      }
    }
  }

  function renderCardBridgeProbe(data) {
    var resultRoot = $("cb-probe-result");
    if (resultRoot) {
      resultRoot.hidden = false;
      resultRoot.setAttribute("role", "region");
      resultRoot.setAttribute("aria-label", "Remote Bridge probe result");
      resultRoot.setAttribute("aria-live", "polite");
      resultRoot.dataset.state = data && data.ok ? "success" : "error";
    }

    var posture = data && data.auth_posture ? data.auth_posture : (data && data.ok ? "ok" : "unreachable");
    cbSetBadge("cb-probe-posture", posture);

    setText(
      "cb-probe-ping-latency",
      data && typeof data.ping_latency_ms === "number"
        ? cbFormatLatencyMs(data.ping_latency_ms)
        : "-"
    );
    setText(
      "cb-probe-status-latency",
      data && typeof data.status_latency_ms === "number"
        ? cbFormatLatencyMs(data.status_latency_ms)
        : "-"
    );
    setText("cb-probe-reader", (data && data.reader) || "-");
    setText("cb-probe-atr", (data && data.atr_hex) || "-");

    var auditEl = $("cb-probe-audit");
    if (auditEl) {
      if (data && data.audit_enabled === true) {
        auditEl.textContent = "enabled";
      } else if (data && data.audit_enabled === false) {
        auditEl.textContent = "disabled";
      } else {
        auditEl.textContent = "-";
      }
    }

    setText("cb-probe-token-fp", (data && data.token_fingerprint) || "-");
    var bridgeFp = (data && data.bridge_token_fingerprint) || "";
    var bridgeFpEl = $("cb-probe-bridge-fp");
    if (bridgeFpEl) {
      bridgeFpEl.textContent = bridgeFp || "-";
      bridgeFpEl.classList.remove("cb-probe-bridge-fp--match", "cb-probe-bridge-fp--mismatch");
      // When we know both fingerprints, hint mismatch via colour.
      if (data && data.token_fingerprint && bridgeFp) {
        bridgeFpEl.classList.add(
          data.fingerprint_match
            ? "cb-probe-bridge-fp--match"
            : "cb-probe-bridge-fp--mismatch"
        );
      }
    }
    setText("cb-probe-bind-host", (data && data.bind_host) || "-");

    var reasonEl = $("cb-probe-reason");
    if (reasonEl) {
      if (data && data.ok === false && data.reason) {
        reasonEl.textContent = data.reason;
        reasonEl.hidden = false;
        reasonEl.setAttribute("role", "alert");
      } else {
        reasonEl.textContent = "";
        reasonEl.hidden = true;
      }
    }

    setText("cb-status-last-probe", new Date().toLocaleTimeString());
    cbPushHistorySample(data);
  }

  function cbPushHistorySample(data) {
    var sample = {
      timestamp: Date.now(),
      ok: !!(data && data.ok),
      pingMs:
        data && typeof data.ping_latency_ms === "number"
          ? data.ping_latency_ms
          : null,
      statusMs:
        data && typeof data.status_latency_ms === "number"
          ? data.status_latency_ms
          : null,
    };
    cbState.history.push(sample);
    if (cbState.history.length > CB_HISTORY_MAX) {
      cbState.history.splice(0, cbState.history.length - CB_HISTORY_MAX);
    }
    cbRenderHistoryChart();
  }

  function cbRenderHistoryChart() {
    var svg = $("cb-history-chart");
    var meta = $("cb-history-meta");
    if (!svg) return;

    var samples = cbState.history;
    if (samples.length === 0) {
      svg.innerHTML = "";
      if (meta) meta.textContent = "no probes yet";
      return;
    }

    var widthVB = 600;
    var heightVB = 120;
    var paddingTop = 8;
    var paddingBottom = 16;
    var plotHeight = heightVB - paddingTop - paddingBottom;

    // Compute upper bound for the y-axis. Cap at >=20 ms so a healthy
    // bridge with 1-2 ms latency still gets a non-degenerate plot.
    var maxLatency = 20;
    samples.forEach(function (s) {
      if (s.pingMs != null && s.pingMs > maxLatency) maxLatency = s.pingMs;
      if (s.statusMs != null && s.statusMs > maxLatency) maxLatency = s.statusMs;
    });
    // Round up to a friendlier scale.
    var ceilCandidates = [50, 100, 250, 500, 1000, 2500, 5000, 10000];
    for (var i = 0; i < ceilCandidates.length; i += 1) {
      if (maxLatency <= ceilCandidates[i]) {
        maxLatency = ceilCandidates[i];
        break;
      }
    }

    var stepX = samples.length > 1 ? widthVB / (samples.length - 1) : widthVB;

    function pointFor(value, idx) {
      var x = idx * stepX;
      var clamped = Math.max(0, Math.min(value, maxLatency));
      var y = heightVB - paddingBottom - (clamped / maxLatency) * plotHeight;
      return x.toFixed(2) + "," + y.toFixed(2);
    }

    var pingPoints = [];
    var statusPoints = [];
    var failDots = [];
    samples.forEach(function (sample, idx) {
      if (sample.pingMs != null) pingPoints.push(pointFor(sample.pingMs, idx));
      if (sample.statusMs != null) statusPoints.push(pointFor(sample.statusMs, idx));
      if (!sample.ok) {
        var x = idx * stepX;
        failDots.push(
          '<circle class="cb-history-point-fail" cx="' +
            x.toFixed(2) +
            '" cy="' +
            (heightVB - 4).toFixed(2) +
            '" r="2.5"></circle>'
        );
      }
    });

    var pieces = [];
    // Faint horizontal axis at zero for visual reference.
    var zeroY = heightVB - paddingBottom;
    pieces.push(
      '<line class="cb-history-axis" x1="0" y1="' +
        zeroY +
        '" x2="' +
        widthVB +
        '" y2="' +
        zeroY +
        '"></line>'
    );
    pieces.push(
      '<text class="cb-history-label" x="4" y="12">' +
        maxLatency.toFixed(0) +
        " ms</text>"
    );
    pieces.push(
      '<text class="cb-history-label" x="4" y="' +
        (zeroY - 2).toFixed(2) +
        '">0</text>'
    );
    if (pingPoints.length > 1) {
      pieces.push(
        '<polyline class="cb-history-line-ping" points="' +
          pingPoints.join(" ") +
          '"></polyline>'
      );
    }
    if (statusPoints.length > 1) {
      pieces.push(
        '<polyline class="cb-history-line-status" points="' +
          statusPoints.join(" ") +
          '"></polyline>'
      );
    }
    pieces.push(failDots.join(""));

    svg.innerHTML = pieces.join("");

    if (meta) {
      var lastSample = samples[samples.length - 1];
      var lastPing = lastSample.pingMs != null ? cbFormatLatencyMs(lastSample.pingMs) : "--";
      var lastStatus = lastSample.statusMs != null ? cbFormatLatencyMs(lastSample.statusMs) : "--";
      meta.textContent =
        samples.length +
        " sample(s) • last ping " +
        lastPing +
        " • last status " +
        lastStatus;
    }
  }

  function cbClearHistory() {
    cbState.history = [];
    cbRenderHistoryChart();
  }

  function cbStartAutoRefresh() {
    cbStopAutoRefresh();
    cbState.autoRefreshTimer = window.setInterval(function () {
      // Only refresh while the panel is the active view -- otherwise
      // we'd hammer the server when the operator is elsewhere.
      var view = document.querySelector('section[data-view="card_bridge"]');
      if (!view || !view.classList.contains("view-active")) return;
      loadCardBridgeStatus();
    }, cbState.autoRefreshIntervalMs);
  }

  function cbStopAutoRefresh() {
    if (cbState.autoRefreshTimer != null) {
      window.clearInterval(cbState.autoRefreshTimer);
      cbState.autoRefreshTimer = null;
    }
  }

  function cbCopyText(text) {
    if (!text) return Promise.resolve(false);
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard
        .writeText(text)
        .then(function () { return true; })
        .catch(function () { return false; });
    }
    // Fallback for older browsers / restrictive contexts: textarea + execCommand.
    return new Promise(function (resolve) {
      try {
        var ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "absolute";
        ta.style.left = "-9999px";
        document.body.appendChild(ta);
        ta.select();
        var ok = document.execCommand("copy");
        document.body.removeChild(ta);
        resolve(ok);
      } catch (e) {
        resolve(false);
      }
    });
  }

  var CB_RIG_STORAGE_KEY = "yggdrasim.card_bridge.remote_rig";
  var CB_RIG_PROFILES_STORAGE_KEY = "yggdrasim.card_bridge.remote_rig.profiles";
  var CB_RIG_DEFAULT_CARD_PORT = 8642;
  var CB_RIG_DEFAULT_GUI_PORT = 27854;
  var CB_RIG_DEFAULT_HIL_PORT = 9997;
  var CB_RIG_FIELD_IDS = [
    "cb-rig-ssh-target",
    "cb-rig-identity-file",
    "cb-rig-ssh-path",
    "cb-rig-reader-index",
    "cb-rig-reader-name",
    "cb-rig-card-port",
    "cb-rig-gui-port",
    "cb-rig-service-name",
    "cb-rig-remote-workdir",
    "cb-rig-remote-python",
    "cb-rig-remote-token",
    "cb-rig-remsim-binary",
    "cb-rig-usb-vidpid",
    "cb-rig-hil-port",
  ];
  var cbRigApplyingProfile = false;
  // Which stored host the form is currently describing. The action reads
  // every host field from the card when this is set, so the fields below
  // become overrides rather than the only way to say where the rig is.
  var cbRigSelectedHostId = "";

  function cbRigSetField(id, value) {
    var field = $(id);
    if (!field) return;
    field.value = String(value || "");
  }

  async function cbRigStoreHostAccess(id, changes) {
    try {
      var resp = await apiFetch("/api/remote-lab/devices/" + encodeURIComponent(id) + "/update", {
        method: "POST",
        body: JSON.stringify(changes),
      });
      return !!(resp && resp.ok);
    } catch (error) {
      return false;
    }
  }

  async function cbRigApplyHost(device) {
    var access = (device && device.access) || {};
    var id = String((device && device.id) || "");
    cbRigSelectedHostId = id;

    var stored = String(access.ssh_target || "").trim();
    if (stored) {
      cbRigSetField("cb-rig-ssh-target", stored);
      cbRigSetField("cb-rig-identity-file", access.identity_file);
      if (access.remote_workdir) {
        cbRigSetField("cb-rig-remote-workdir", access.remote_workdir);
      }
      if (access.remote_python) {
        cbRigSetField("cb-rig-remote-python", access.remote_python);
      }
      if (access.hil_service_name) {
        cbRigSetField("cb-rig-service-name", access.hil_service_name);
      }
    } else {
      // The card is the host; an empty SSH target is a gap to fill, not a
      // reason to refuse the choice. Whatever is already typed belongs to
      // the host just picked, so it is written back rather than asking the
      // operator to retype it in another module.
      var typed = String(cbRigReadField("cb-rig-ssh-target") || "").trim();
      if (typed) {
        await cbRigStoreHostAccess(id, {
          ssh_target: typed,
          ssh_identity_file: String(cbRigReadField("cb-rig-identity-file") || "").trim(),
          remote_workdir: String(cbRigReadField("cb-rig-remote-workdir") || "").trim(),
          remote_python: String(cbRigReadField("cb-rig-remote-python") || "").trim(),
          hil_service_name: String(cbRigReadField("cb-rig-service-name") || "").trim(),
        });
        await cbRigLoadHosts();
      }
    }
    cbRigSaveSettings();
    cbRigRenderHosts();
    cbRigRefreshStatus(null);
  }

  function cbRigBuildHostCard(device, status) {
    var id = String((device && device.id) || "");
    var access = (device && device.access) || {};
    var sshTarget = String(access.ssh_target || "");
    var card = document.createElement("article");
    card.className = "remote-lab-card";
    card.setAttribute("data-device-id", id);

    var head = document.createElement("div");
    head.className = "remote-lab-card-head";
    var title = document.createElement("div");
    title.className = "remote-lab-title";
    title.textContent = String((device && device.name) || id || "Host");
    head.appendChild(title);

    var host = (status && status.host) || null;
    var busy = host && String(host.hil_rig || "none") === "running";
    var state = busy ? "busy" : (sshTarget ? "ready" : "needs ssh");
    var badge = document.createElement("span");
    badge.className = "remote-lab-status remote-lab-status--" + (busy ? "busy" : "available");
    badge.textContent = state;
    badge.setAttribute("role", "status");
    badge.setAttribute("aria-label", "Host state: " + state);
    head.appendChild(badge);
    card.appendChild(head);

    var meta = document.createElement("div");
    meta.className = "remote-lab-meta";
    var tags = Array.isArray(device && device.tags) ? device.tags : [];
    meta.textContent = [
      String((device && device.location) || "no location"),
      tags.length ? tags.join(", ") : "no tags",
      String(access.card_reachability || "tunnel") + " card path",
    ].join(" \u00b7 ");
    card.appendChild(meta);

    var detail = document.createElement("div");
    detail.className = "remote-lab-detail";
    detail.textContent = sshTarget
      || "no SSH target stored; choosing this host saves the one below";
    card.appendChild(detail);

    if (busy) {
      var busyLine = document.createElement("div");
      busyLine.className = "remote-lab-detail";
      var source = String(host.hil_card_url || host.hil_card_source || "");
      busyLine.textContent =
        "a HIL rig is already running here" + (source ? " against " + source : "");
      card.appendChild(busyLine);
    }

    var actions = document.createElement("div");
    actions.className = "remote-lab-actions";
    var use = document.createElement("button");
    use.type = "button";
    use.className = cbRigSelectedHostId === id ? "btn btn-primary" : "btn";
    use.textContent = cbRigSelectedHostId === id
      ? "Selected"
      : (sshTarget ? "Use this host" : "Use this host and save SSH target");
    use.addEventListener("click", function () {
      cbRigApplyHost(device);
    });
    actions.appendChild(use);
    card.appendChild(actions);
    return card;
  }

  function cbRigSelectedHostName() {
    if (!cbRigSelectedHostId) return "";
    var devices = Array.isArray(cbRigHostState.devices) ? cbRigHostState.devices : [];
    for (var index = 0; index < devices.length; index += 1) {
      if (String(devices[index].id || "") === cbRigSelectedHostId) {
        return String(devices[index].name || cbRigSelectedHostId);
      }
    }
    return cbRigSelectedHostId;
  }

  function cbRigRenderHosts() {
    var container = $("cb-rig-hosts");
    if (!container) return;
    container.innerHTML = "";
    var devices = Array.isArray(cbRigHostState.devices) ? cbRigHostState.devices : [];
    if (devices.length === 0) {
      var empty = document.createElement("p");
      empty.className = "loading";
      empty.textContent =
        "No stored hosts. Import one under Remote Lab, or fill the fields below.";
      container.appendChild(empty);
      return;
    }
    devices.forEach(function (device) {
      var status = cbRigHostState.statuses[String(device.id || "")] || {};
      container.appendChild(cbRigBuildHostCard(device, status));
    });
  }

  var cbRigHostState = { devices: [], statuses: {} };

  function cbRigHostIdFromName(name) {
    var slug = String(name || "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");
    return slug;
  }

  async function cbRigAddHost() {
    var note = $("cb-rig-add-host-note");
    function say(text) {
      if (note) note.textContent = String(text || "");
    }
    var name = String(cbRigReadField("cb-rig-new-host-name") || "").trim();
    var target = String(cbRigReadField("cb-rig-ssh-target") || "").trim();
    if (!name) {
      say("Give the host a name first.");
      return;
    }
    if (!target) {
      say("Fill the SSH target below before storing this host.");
      return;
    }
    var id = cbRigHostIdFromName(name);
    if (!id) {
      say("That name has no letters or digits to build an id from.");
      return;
    }
    say("Storing " + name + "...");
    try {
      var resp = await apiFetch("/api/remote-lab/hosts", {
        method: "POST",
        body: JSON.stringify({
          id: id,
          name: name,
          ssh_target: target,
          ssh_identity_file: String(cbRigReadField("cb-rig-identity-file") || "").trim(),
          remote_workdir: String(cbRigReadField("cb-rig-remote-workdir") || "").trim(),
          remote_python: String(cbRigReadField("cb-rig-remote-python") || "").trim(),
          hil_service_name: String(cbRigReadField("cb-rig-service-name") || "").trim(),
        }),
      });
      if (!resp || resp.ok === false) {
        say(String((resp && resp.error) || "Could not store this host."));
        return;
      }
      cbRigSelectedHostId = id;
      cbRigSetField("cb-rig-new-host-name", "");
      say("Stored " + name + ". It is available in Remote Lab too.");
      cbRigSaveSettings();
      await cbRigLoadHosts();
    } catch (error) {
      say(String((error && error.message) || error));
    }
  }

  async function cbRigLoadHosts() {
    try {
      var resp = await apiFetch("/api/remote-lab/devices");
      cbRigHostState.devices = (resp && resp.devices) || [];
    } catch (error) {
      cbRigHostState.devices = [];
    }
    try {
      var statusResp = await apiFetch("/api/remote-lab/status");
      var rows = (statusResp && statusResp.devices) || [];
      var byId = {};
      rows.forEach(function (row) {
        byId[String(row.id || "")] = row;
      });
      cbRigHostState.statuses = byId;
    } catch (error) {
      cbRigHostState.statuses = {};
    }
    cbRigRenderHosts();
  }

  function cbRigReadField(id) {
    var el = $(id);
    return el ? String(el.value || "").trim() : "";
  }

	  function cbRigWriteField(id, value) {
	    var el = $(id);
	    if (!el || value == null) return;
	    el.value = String(value);
	  }

  function cbRigDefaultTokenFileForPort(port) {
    return "~/.config/yggdrasim/hil/remote-card-" + String(port || CB_RIG_DEFAULT_CARD_PORT) + ".token";
  }

  function cbRigIsDefaultTokenFile(value) {
    var text = String(value || "").trim();
    if (!text) return true;
    if (/^~\/\.config\/yggdrasim\/hil\/remote-card-[0-9]+\.token$/.test(text)) return true;
    // The former default wrote into the namespace a Card Bridge uses for
    // its own token. It stays a default here so a stored host card
    // follows the port onto the current path instead of pinning the old
    // one; the backend rewrites whatever still reaches it.
    return /^~\/\.config\/yggdrasim\/card_bridge\/[0-9]+\.token$/.test(text);
  }

  function cbRigHashTarget(target) {
    var text = String(target || "").trim();
    var hash = 2166136261;
    for (var i = 0; i < text.length; i++) {
      hash ^= text.charCodeAt(i);
      hash = Math.imul(hash, 16777619) >>> 0;
    }
    return hash >>> 0;
  }

  function cbRigSuggestedPortsForTarget(target) {
    var normalized = String(target || "").trim();
    if (!normalized) {
      return {
        card: CB_RIG_DEFAULT_CARD_PORT,
        gui: CB_RIG_DEFAULT_GUI_PORT,
        hil: CB_RIG_DEFAULT_HIL_PORT,
      };
    }
    var slot = cbRigHashTarget(normalized) % 160;
    return {
      card: 8600 + (slot * 4),
      gui: 27000 + (slot * 4),
      hil: 9900 + slot,
    };
  }

  function cbRigFieldIsAutoOrDefault(id, defaultValue) {
    var el = $(id);
    if (!el) return false;
    var value = String(el.value || "").trim();
    return !value || value === String(defaultValue) || el.dataset.autoPort === "true";
  }

  function cbRigWriteAutoPort(id, value) {
    var el = $(id);
    if (!el) return;
    el.value = String(value);
    el.dataset.autoPort = "true";
  }

  function cbRigClearAutoPortFlag(id) {
    var el = $(id);
    if (el) el.dataset.autoPort = "false";
  }

  function cbRigSyncTokenFileToCardPort(options) {
    var token = $("cb-rig-remote-token");
    if (!token) return;
    var force = !!(options && options.force);
    if (!force && token.dataset.autoPort !== "true" && !cbRigIsDefaultTokenFile(token.value)) {
      return;
    }
    token.value = cbRigDefaultTokenFileForPort(cbRigNumber("cb-rig-card-port", CB_RIG_DEFAULT_CARD_PORT));
    token.dataset.autoPort = "true";
  }

  function cbRigApplySuggestedPortsForTarget(target) {
    var normalized = String(target || "").trim();
    if (!normalized) return false;
    var ports = cbRigSuggestedPortsForTarget(normalized);
    var changed = false;
    if (cbRigFieldIsAutoOrDefault("cb-rig-card-port", CB_RIG_DEFAULT_CARD_PORT)) {
      cbRigWriteAutoPort("cb-rig-card-port", ports.card);
      changed = true;
    }
    if (cbRigFieldIsAutoOrDefault("cb-rig-gui-port", CB_RIG_DEFAULT_GUI_PORT)) {
      cbRigWriteAutoPort("cb-rig-gui-port", ports.gui);
      changed = true;
    }
    if (cbRigFieldIsAutoOrDefault("cb-rig-hil-port", CB_RIG_DEFAULT_HIL_PORT)) {
      cbRigWriteAutoPort("cb-rig-hil-port", ports.hil);
      changed = true;
    }
    if (changed) {
      cbRigSyncTokenFileToCardPort();
    }
    cbRigUpdatePortPlan();
    return changed;
  }

	  function cbRigSyncReaderFieldsToActiveReader() {
	    var activeReader = ccActiveReaderName();
	    var readerIndex = $("cb-rig-reader-index");
	    var readerName = $("cb-rig-reader-name");
	    if (readerIndex) {
	      readerIndex.value = "";
	      readerIndex.disabled = true;
	      readerIndex.placeholder = "top-bar reader";
	    }
	    if (readerName) {
	      readerName.value = activeReader;
	      readerName.disabled = true;
	      readerName.placeholder = "select a reader in the top bar";
	    }
	    ["cb-rig-reader-index", "cb-rig-reader-name"].forEach(function (id) {
	      var el = $(id);
	      var row = el && el.closest ? el.closest(".cb-rig-field") : null;
	      if (row) row.hidden = true;
	    });
	  }

	  function cbRigReadSettingsPayload() {
	    var payload = {};
	    CB_RIG_FIELD_IDS.forEach(function (id) { payload[id] = cbRigReadField(id); });
	    return payload;
  }

  function cbRigLoadProfiles() {
    var profiles = {};
    try {
      profiles = JSON.parse(window.localStorage.getItem(CB_RIG_PROFILES_STORAGE_KEY) || "{}") || {};
    } catch (_err) {
      profiles = {};
    }
    return profiles && typeof profiles === "object" && !Array.isArray(profiles) ? profiles : {};
  }

  function cbRigLoadStoredSettingsPayload(profiles) {
    var stored = {};
    var knownProfiles = profiles || cbRigLoadProfiles();
    try {
      stored = JSON.parse(window.localStorage.getItem(CB_RIG_STORAGE_KEY) || "{}") || {};
    } catch (_err) {
      stored = {};
    }
    if (!stored || typeof stored !== "object" || Array.isArray(stored)) stored = {};
    var storedTarget = String(stored["cb-rig-ssh-target"] || "").trim();
    if (storedTarget && knownProfiles[storedTarget]) {
      stored = Object.assign({}, knownProfiles[storedTarget], stored);
    }
    return stored;
  }

  function cbRigWriteProfiles(profiles) {
    try {
      window.localStorage.setItem(CB_RIG_PROFILES_STORAGE_KEY, JSON.stringify(profiles || {}));
    } catch (_err) {}
  }

  function cbRigRenderProfileOptions(profiles) {
    var list = $("cb-rig-ssh-target-options");
    if (!list) return;
    list.textContent = "";
    Object.keys(profiles || {}).sort().forEach(function (target) {
      if (!target) return;
      var option = document.createElement("option");
      option.value = target;
      list.appendChild(option);
    });
  }

  function cbRigSaveProfile(payload) {
    var target = String((payload && payload["cb-rig-ssh-target"]) || "").trim();
    if (!target) return;
    var profiles = cbRigLoadProfiles();
    profiles[target] = Object.assign({}, profiles[target] || {}, payload);
    cbRigWriteProfiles(profiles);
    cbRigRenderProfileOptions(profiles);
  }

  function cbRigApplyProfileForTarget(target) {
    var normalized = String(target || "").trim();
    if (!normalized) return false;
    var profiles = cbRigLoadProfiles();
    var profile = profiles[normalized];
    if (!profile || typeof profile !== "object") return false;
    cbRigApplyingProfile = true;
    CB_RIG_FIELD_IDS.forEach(function (id) {
      if (Object.prototype.hasOwnProperty.call(profile, id)) {
        cbRigWriteField(id, profile[id]);
        if (id === "cb-rig-card-port" || id === "cb-rig-gui-port" || id === "cb-rig-hil-port" || id === "cb-rig-remote-token") {
          cbRigClearAutoPortFlag(id);
        }
      }
    });
	    cbRigApplyingProfile = false;
	    cbRigUpdateGuiUrl();
      cbRigUpdatePortPlan();
	    cbRigSyncReaderFieldsToActiveReader();
	    return true;
	  }

  function cbRigLoadSettings() {
    var profiles = cbRigLoadProfiles();
    cbRigRenderProfileOptions(profiles);
    var stored = cbRigLoadStoredSettingsPayload(profiles);
    cbRigSelectedHostId = String(stored[CB_RIG_HOST_KEY] || "");
	    Object.keys(stored).forEach(function (id) {
	      if (id === CB_RIG_HOST_KEY) return;
	      cbRigWriteField(id, stored[id]);
	    });
	    cbRigSyncReaderFieldsToActiveReader();
	    cbRigUpdateGuiUrl();
      cbRigUpdatePortPlan();
	  }

  var CB_RIG_HOST_KEY = "cb-rig-selected-host";

  function cbRigSaveSettings(options) {
    var payload = cbRigReadSettingsPayload();
    payload[CB_RIG_HOST_KEY] = cbRigSelectedHostId;
    try {
      window.localStorage.setItem(CB_RIG_STORAGE_KEY, JSON.stringify(payload));
    } catch (_err) {}
    if (!options || options.updateProfile !== false) {
      cbRigSaveProfile(payload);
    }
  }

  function cbRigNumber(id, fallback) {
    var parsed = parseInt(cbRigReadField(id), 10);
    if (!isFinite(parsed) || parsed <= 0) return fallback;
    return parsed;
  }

  function cbRigPayloadValue(payload, id) {
    return String((payload && payload[id]) || "").trim();
  }

  function cbRigPayloadNumber(payload, id, fallback) {
    var parsed = parseInt(cbRigPayloadValue(payload, id), 10);
    if (!isFinite(parsed) || parsed <= 0) return fallback;
    return parsed;
  }

  function cbRigInputsFromPayload(payload) {
	    var cardPort = cbRigPayloadNumber(payload, "cb-rig-card-port", CB_RIG_DEFAULT_CARD_PORT);
	    var guiPort = cbRigPayloadNumber(payload, "cb-rig-gui-port", CB_RIG_DEFAULT_GUI_PORT);
	    return ccApplyActiveReaderBindingInputs({
	      device_id: cbRigSelectedHostId,
	      ssh_target: cbRigPayloadValue(payload, "cb-rig-ssh-target"),
	      identity_file: cbRigPayloadValue(payload, "cb-rig-identity-file"),
	      ssh_path: cbRigPayloadValue(payload, "cb-rig-ssh-path"),
	      reader_index: "",
	      reader_name: ccActiveReaderName() || cbRigPayloadValue(payload, "cb-rig-reader-name"),
	      local_card_port: cardPort,
	      remote_card_port: cardPort,
	      local_gui_port: guiPort,
	      remote_gui_port: guiPort,
      service_name: cbRigPayloadValue(payload, "cb-rig-service-name") || "yggdrasim-hil-supervisor.service",
      remote_card_url: "http://127.0.0.1:" + cardPort + "/apdu",
      remote_token_file: cbRigPayloadValue(payload, "cb-rig-remote-token") || cbRigDefaultTokenFileForPort(cardPort),
      remote_workdir: cbRigPayloadValue(payload, "cb-rig-remote-workdir") || "~/YggdraSIM",
      remote_python: cbRigPayloadValue(payload, "cb-rig-remote-python") || "~/YggdraSIM/.venv/bin/python",
      remsim_binary: cbRigPayloadValue(payload, "cb-rig-remsim-binary") || "osmo-remsim-client-st2",
	      usb_vidpid: cbRigPayloadValue(payload, "cb-rig-usb-vidpid") || "1d50:60e3",
	      hil_port: cbRigPayloadNumber(payload, "cb-rig-hil-port", CB_RIG_DEFAULT_HIL_PORT),
	      apdu_timeout_ms: 30000,
	    });
	  }

  function cbRigCommonInputs() {
    return cbRigInputsFromPayload(cbRigReadSettingsPayload());
  }

  function cbRigHasRenderedFields() {
    return CB_RIG_FIELD_IDS.some(function (id) { return !!$(id); });
  }

  function cbRigInputsFromSavedSettings() {
    if (cbRigHasRenderedFields()) {
      cbRigSaveSettings();
      return cbRigCommonInputs();
    }
    var stored = cbRigLoadStoredSettingsPayload();
    // Launching from the HIL panel never renders these fields, so the
    // chosen host comes back from storage rather than from the form.
    cbRigSelectedHostId = String(stored[CB_RIG_HOST_KEY] || cbRigSelectedHostId || "");
    return cbRigInputsFromPayload(stored);
  }

  function cbRigRemoteRigStartInputs(cfg) {
    return {
      ssh_target: cfg.ssh_target,
      identity_file: cfg.identity_file,
      ssh_path: cfg.ssh_path,
      reader_index: cfg.reader_index,
      reader_name: cfg.reader_name,
      local_card_port: cfg.local_card_port,
      remote_card_port: cfg.remote_card_port,
      local_gui_port: cfg.local_gui_port,
      remote_gui_port: cfg.remote_gui_port,
      service_name: cfg.service_name,
      remote_workdir: cfg.remote_workdir,
      remote_python: cfg.remote_python,
      remote_card_url: cfg.remote_card_url,
      remote_token_file: cfg.remote_token_file,
      remsim_binary: cfg.remsim_binary,
      usb_vidpid: cfg.usb_vidpid,
      hil_port: cfg.hil_port,
      apdu_timeout_ms: cfg.apdu_timeout_ms,
      forward_gui: true,
      restart_processes: true,
      install_service: true,
      confirm: true,
    };
  }

  function cbRigSetBusy(button, busyText) {
    if (!button) return function () {};
    var previous = button.textContent;
    button.disabled = true;
    button.textContent = busyText || "working...";
    return function () {
      button.disabled = false;
      button.textContent = previous;
    };
  }

  function cbRigSetNote(message, isError, options) {
    var note = $("cb-rig-note");
    if (!note) return;
    note.textContent = message || "";
    note.setAttribute("role", isError ? "alert" : "status");
    note.setAttribute("aria-live", isError ? "assertive" : "polite");
    note.setAttribute("aria-atomic", "true");
    note.dataset.state = isError ? "error" : "success";
    note.classList.toggle("cb-rig-note-error", !!isError);
    var flashOk = !!(options && options.flashOk && !isError);
    note.classList.toggle("cb-rig-note-ok", flashOk);
    note.classList.remove("cb-rig-note-ok-flash");
    if (flashOk) {
      void note.offsetWidth;
      note.classList.add("cb-rig-note-ok-flash");
    }
  }

	  function cbRigRequireSshTarget() {
	    if (cbRigReadField("cb-rig-ssh-target")) return true;
	    cbRigSetNote("SSH target is required for remote host actions.", true);
	    var field = $("cb-rig-ssh-target");
	    if (field && typeof field.focus === "function") field.focus();
	    return false;
	  }

	  function cbRigRequireActiveReader(actionLabel) {
	    if (ccActiveReaderName()) return true;
	    var label = actionLabel || "this bridge action";
	    var message = "Select a top-bar reader before starting " + label + ".";
	    cbRigSetNote(message, true);
	    setStatusAction(message);
	    return false;
	  }

  function cbRigDescribeAction(data, fallback) {
    if (!data) return fallback || "";
    var message = data.note || fallback || "action completed";
    var steps = Array.isArray(data.steps) ? data.steps : [];
    if (!steps.length) return message;
    var failed = steps.slice().reverse().find(function (step) { return step && step.ok === false; });
    var step = failed || steps[steps.length - 1] || {};
    var pieces = [message];
    if (step.name) pieces.push("step: " + step.name);
    if (step.note) pieces.push(step.note);
    if (step.log_tail) pieces.push(step.log_tail);
    return pieces.filter(Boolean).join(" | ");
  }

  function cbRigUpdateGuiUrl() {
    var port = cbRigNumber("cb-rig-gui-port", CB_RIG_DEFAULT_GUI_PORT);
    cbSetUrlText("cb-rig-gui-url", "http://127.0.0.1:" + port);
  }

  // A URL value keeps one line (CSS ellipsis); the whole URL is its title.
  function cbSetUrlText(id, value) {
    setText(id, value);
    var el = $(id);
    if (el) el.title = value && value !== "-" ? String(value) : "";
  }

  function cbRigUpdatePortPlan() {
    var host = $("cb-rig-port-plan");
    if (!host) return;
    var target = cbRigReadField("cb-rig-ssh-target");
    var card = cbRigNumber("cb-rig-card-port", CB_RIG_DEFAULT_CARD_PORT);
    var gui = cbRigNumber("cb-rig-gui-port", CB_RIG_DEFAULT_GUI_PORT);
    var hil = cbRigNumber("cb-rig-hil-port", CB_RIG_DEFAULT_HIL_PORT);
    var token = cbRigReadField("cb-rig-remote-token") || cbRigDefaultTokenFileForPort(card);
    if (!target) {
      host.textContent = "Port plan: card " + card + " · GUI " + gui + " · HIL " + hil + ".";
      return;
    }
    host.textContent = "Port plan for " + target + ": card " + card
      + " · GUI " + gui + " · HIL " + hil + " · token " + token + ".";
  }

  function cbRigRenderStatus(data, options) {
    var state = data && data.state ? data.state : {};
    cbSetSemanticStatus(
      "cb-rig-local-status",
      state.local_card_bridge_running ? "running" : "stopped",
      "PC bridge"
    );
    cbSetSemanticStatus(
      "cb-rig-tunnel-status",
      state.ssh_tunnel_running ? "running" : "stopped",
      "SSH tunnel"
    );
    var remote = state.remote_service || {};
    var remoteStatus = remote.ActiveState || (state.remote_error ? "error" : "-");
    if (remote.SubState) remoteStatus += " · " + remote.SubState;
    cbSetSemanticStatus("cb-rig-service-status", remoteStatus, "Remote service");
    var hil = state.remote_hil || {};
    var bridgeStatus = Object.prototype.hasOwnProperty.call(hil, "bridge_running")
      ? (hil.bridge_running ? "running" : "stopped")
      : "-";
    var usbStatus = Object.prototype.hasOwnProperty.call(hil, "usb_present")
      ? (hil.usb_present ? "present" : "missing")
      : "-";
    var remsimStatus = Object.prototype.hasOwnProperty.call(hil, "remsim_client_running")
      ? (hil.remsim_client_running ? "running" : (hil.remsim_binary_missing ? "missing" : (hil.remsim_client_enabled === false ? "disabled" : "stopped")))
      : "-";
    var linkStatus = "-";
    if (Object.prototype.hasOwnProperty.call(hil, "modem_path_ready")) {
      if (hil.modem_path_ready) {
        linkStatus = "connected";
      } else if (hil.control_connected === false) {
        linkStatus = "control waiting";
      } else if (hil.bankd_connected === false) {
        linkStatus = "bankd waiting";
      } else {
        linkStatus = "waiting";
      }
    }
    cbSetSemanticStatus("cb-rig-bridge-status", bridgeStatus, "Remote bridge");
    cbSetSemanticStatus("cb-rig-usb-status", usbStatus, "SIMtrace2");
    cbSetSemanticStatus("cb-rig-remsim-status", remsimStatus, "REMSIM");
    cbSetSemanticStatus("cb-rig-modem-link-status", linkStatus, "Modem link");
    if (state.local_gui_url) cbSetUrlText("cb-rig-gui-url", state.local_gui_url);
    if (Object.prototype.hasOwnProperty.call(state, "local_card_bridge_running")) {
      cbState.lastRigBridgeRunning = !!state.local_card_bridge_running;
    }
    if (Object.prototype.hasOwnProperty.call(hil, "bridge_running")) {
      cbState.lastRemoteBridgeRunning = !!hil.bridge_running;
    }
    cbRefreshGlobalBridgeStatus();
    cbRigSetNote(
      cbRigDescribeAction(data, "Remote host status refreshed."),
      !!(state.remote_error || (hil && hil.ok === false) || (data && data.ok === false)),
      options && options.flashOk ? { flashOk: true } : null
    );
  }

  async function cbRigRun(actionId, inputs, button, busyText, options) {
    if (!options || options.saveSettings !== false) {
      cbRigSaveSettings();
    }
    var clearBusy = cbRigSetBusy(button, busyText);
    try {
      var resp = await apiFetch("/api/actions/" + encodeURIComponent(actionId) + "/run", {
        method: "POST",
        body: JSON.stringify({ inputs: inputs || {} }),
      });
      var data = resp && resp.data ? resp.data : {};
      if (!resp || !resp.ok || data.ok === false) {
        cbRigSetNote((resp && resp.error) || cbRigDescribeAction(data, "action failed") || data.stderr, true);
        return data;
      }
      cbRigSetNote(
        cbRigDescribeAction(data, "action completed"),
        false,
        options && options.flashOk ? { flashOk: true } : null
      );
      return data;
    } catch (err) {
      cbRigSetNote(String((err && err.message) || err), true);
      return null;
    } finally {
      clearBusy();
    }
  }

  async function cbRigRefreshStatus(button) {
    var cfg = cbRigCommonInputs();
    var data = await cbRigRun("card_bridge.remote_rig_status", {
      ssh_target: cfg.ssh_target,
      identity_file: cfg.identity_file,
      ssh_path: cfg.ssh_path,
      service_name: cfg.service_name,
      local_gui_port: cfg.local_gui_port,
      remote_workdir: cfg.remote_workdir,
      remote_python: cfg.remote_python,
    }, button, "checking...");
    if (data) cbRigRenderStatus(data);
  }

	  async function cbRigStartLocal(button) {
	    if (!cbRigRequireActiveReader("Card Bridge")) return;
	    var cfg = cbRigCommonInputs();
	    var data = await cbRigRun("card_bridge.local_start", {
	      port: cfg.local_card_port,
	      reader_index: cfg.reader_index,
	      reader_name: cfg.reader_name,
	      apdu_timeout_ms: cfg.apdu_timeout_ms,
	      restart: false,
	      confirm: true,
	    }, button, "starting...", { flashOk: true });
    if (data) {
      loadCardBridgeStatus();
      cbRigRefreshStatus(null);
    }
  }

  async function cbRigStopLocal(button) {
    var data = await cbRigRun("card_bridge.local_stop", { confirm: true }, button, "stopping...");
    if (data) cbRigRefreshStatus(null);
  }

  async function cbRigStartTunnel(button) {
    if (!cbRigRequireSshTarget()) return;
    var cfg = cbRigCommonInputs();
    var data = await cbRigRun("card_bridge.remote_rig_tunnel_start", {
      ssh_target: cfg.ssh_target,
      identity_file: cfg.identity_file,
      ssh_path: cfg.ssh_path,
      local_card_port: cfg.local_card_port,
      remote_card_port: cfg.remote_card_port,
      local_gui_port: cfg.local_gui_port,
      remote_gui_port: cfg.remote_gui_port,
      forward_gui: true,
      restart: false,
      confirm: true,
    }, button, "opening...", { flashOk: true });
    if (data) cbRigRefreshStatus(null);
  }

	  async function cbRigStartAll(button) {
	    if (!cbRigRequireActiveReader("remote host onboarding")) return;
	    if (!cbRigRequireSshTarget()) return;
	    var cfg = cbRigCommonInputs();
    var data = await cbRigRun(
      "card_bridge.remote_rig_start",
      cbRigRemoteRigStartInputs(cfg),
      button,
      "starting rig...",
      { flashOk: true }
    );
    if (data) {
      loadCardBridgeStatus();
      cbRigRenderStatus(data, { flashOk: data.ok !== false });
    }
  }

	  async function cbRigStartAllFromSavedSettings() {
	    if (!cbRigRequireActiveReader("remote host onboarding")) {
	      return { ok: false, note: "Select a top-bar reader before starting remote host onboarding." };
	    }
	    var cfg = cbRigInputsFromSavedSettings();
    if (!cfg.ssh_target) {
      var missing = "Remote host SSH target is required. Configure it once in Remote Host Onboarding.";
      cbRigSetNote(missing, true);
      return { ok: false, note: missing };
    }
    var data = await cbRigRun(
      "card_bridge.remote_rig_start",
      cbRigRemoteRigStartInputs(cfg),
      null,
      "starting rig...",
      { flashOk: true, saveSettings: false }
    );
    if (data) {
      loadCardBridgeStatus();
      cbRigRenderStatus(data, { flashOk: data.ok !== false });
    }
    return data;
  }

  async function cbRigStopAll(button) {
    var cfg = cbRigCommonInputs();
    var data = await cbRigRun("card_bridge.remote_rig_stop", {
      ssh_target: cfg.ssh_target,
      identity_file: cfg.identity_file,
      ssh_path: cfg.ssh_path,
      service_name: cfg.service_name,
      local_gui_port: cfg.local_gui_port,
      remote_workdir: cfg.remote_workdir,
      remote_python: cfg.remote_python,
      confirm: true,
    }, button, "stopping rig...");
    if (data) {
      loadCardBridgeStatus();
      cbRigRenderStatus(data, { flashOk: data.ok !== false });
    }
  }

  async function cbRigStopAllFromSavedSettings() {
    var cfg = cbRigInputsFromSavedSettings();
    if (!cfg.ssh_target) {
      var missing = "Remote host SSH target is required. Configure it once in Remote Host Onboarding.";
      cbRigSetNote(missing, true);
      return { ok: false, note: missing };
    }
    var data = await cbRigRun("card_bridge.remote_rig_stop", {
      ssh_target: cfg.ssh_target,
      identity_file: cfg.identity_file,
      ssh_path: cfg.ssh_path,
      service_name: cfg.service_name,
      local_gui_port: cfg.local_gui_port,
      remote_workdir: cfg.remote_workdir,
      remote_python: cfg.remote_python,
      confirm: true,
    }, null, "stopping rig...", { saveSettings: false });
    if (data) {
      loadCardBridgeStatus();
      cbRigRenderStatus(data, { flashOk: data.ok !== false });
    }
    return data;
  }

  async function cbRigStopTunnel(button) {
    var data = await cbRigRun("card_bridge.remote_rig_tunnel_stop", { confirm: true }, button, "stopping...");
    if (data) cbRigRefreshStatus(null);
  }

  async function cbRigSyncToken(button) {
    if (!cbRigRequireSshTarget()) return;
    var cfg = cbRigCommonInputs();
    await cbRigRun("card_bridge.remote_rig_sync_token", {
      ssh_target: cfg.ssh_target,
      identity_file: cfg.identity_file,
      ssh_path: cfg.ssh_path,
      // Both ends read the token named for the port in use; without them
      // the action falls back to a fixed port and ships the wrong token.
      local_card_port: cfg.local_card_port,
      remote_card_port: cfg.remote_card_port,
      remote_token_file: cfg.remote_token_file,
      confirm: true,
    }, button, "syncing...");
  }

  async function cbRigInstallService(button) {
    if (!cbRigRequireSshTarget()) return;
    var cfg = cbRigCommonInputs();
    var data = await cbRigRun("card_bridge.remote_rig_install_service", {
      ssh_target: cfg.ssh_target,
      identity_file: cfg.identity_file,
      ssh_path: cfg.ssh_path,
      service_name: cfg.service_name,
      remote_workdir: cfg.remote_workdir,
      remote_python: cfg.remote_python,
      // The unit dials this port and reads the token named for it.
      remote_card_port: cfg.remote_card_port,
      remote_card_url: cfg.remote_card_url,
      remote_token_file: cfg.remote_token_file,
      remsim_binary: cfg.remsim_binary,
      usb_vidpid: cfg.usb_vidpid,
      hil_port: cfg.hil_port,
      apdu_timeout_ms: cfg.apdu_timeout_ms,
      start_now: true,
      confirm: true,
    }, button, "installing...");
    if (data) cbRigRefreshStatus(null);
  }

  async function cbRigServiceAction(action, button) {
    if (!cbRigRequireSshTarget()) return;
    var cfg = cbRigCommonInputs();
    var data = await cbRigRun("card_bridge.remote_rig_service", {
      ssh_target: cfg.ssh_target,
      identity_file: cfg.identity_file,
      ssh_path: cfg.ssh_path,
      service_name: cfg.service_name,
      action: action,
      confirm: action !== "status",
    }, button, action + "...");
    if (data) cbRigRefreshStatus(null);
  }

  function cbRigOpenGui() {
    cbRigSaveSettings();
    var port = cbRigNumber("cb-rig-gui-port", 27854);
    window.open("http://127.0.0.1:" + port, "_blank", "noopener");
  }

  function loadCardBridge() {
    cbRigLoadSettings();
    cbRigLoadHosts();
    var addHost = $("cb-rig-add-host");
    if (addHost && !addHost.dataset.wired) {
      addHost.dataset.wired = "1";
      addHost.addEventListener("click", cbRigAddHost);
    }
    loadCardBridgeStatus();
    cbRigRefreshStatus(null);
    if ($("cb-auto-refresh") && $("cb-auto-refresh").checked) {
      cbStartAutoRefresh();
    }
  }

  // Remote Bridge sections: Host (where the rig runs and how to reach it),
  // Rig (start, stop, its stages and status) and Status (the bridge this
  // GUI uses, probes, latency). The chosen tab is kept in the browser.
  var CB_TAB_KEY = "yggdrasim:remote-bridge-tab";

  function cbSelectTab(name, focus) {
    var tabs = document.querySelectorAll(".cb-tab[data-cb-tab]");
    var known = false;
    tabs.forEach(function (tab) {
      if (tab.getAttribute("data-cb-tab") === name) known = true;
    });
    if (!known) name = "host";
    tabs.forEach(function (tab) {
      var on = tab.getAttribute("data-cb-tab") === name;
      tab.setAttribute("aria-selected", on ? "true" : "false");
      tab.tabIndex = on ? 0 : -1;
      if (on && focus) tab.focus();
    });
    document.querySelectorAll(".cb-tabpanel[data-cb-tabpanel]").forEach(function (panel) {
      panel.hidden = panel.getAttribute("data-cb-tabpanel") !== name;
    });
    try {
      window.localStorage.setItem(CB_TAB_KEY, name);
    } catch (_err) {
      // Private mode: the tab lasts for this page only.
    }
  }

  function cbWireTabs() {
    var tabs = Array.prototype.slice.call(document.querySelectorAll(".cb-tab[data-cb-tab]"));
    if (tabs.length === 0) return;
    tabs.forEach(function (tab, index) {
      tab.addEventListener("click", function () {
        cbSelectTab(tab.getAttribute("data-cb-tab"), false);
      });
      tab.addEventListener("keydown", function (event) {
        var next = -1;
        if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
        else if (event.key === "ArrowLeft") next = (index - 1 + tabs.length) % tabs.length;
        else if (event.key === "Home") next = 0;
        else if (event.key === "End") next = tabs.length - 1;
        if (next < 0) return;
        event.preventDefault();
        cbSelectTab(tabs[next].getAttribute("data-cb-tab"), true);
      });
    });
    var saved = "";
    try {
      saved = window.localStorage.getItem(CB_TAB_KEY) || "";
    } catch (_err) {
      saved = "";
    }
    cbSelectTab(saved || "host", false);
  }

  function wireCardBridgePanel() {
    cbWireTabs();
    ["cb-status-summary", "cb-rig-note"].forEach(function (id) {
      var region = $(id);
      if (!region) return;
      region.setAttribute("role", "status");
      region.setAttribute("aria-live", "polite");
      region.setAttribute("aria-atomic", "true");
    });
    var statusBadge = $("cb-status-badge");
    if (statusBadge) {
      statusBadge.setAttribute("role", "status");
      statusBadge.setAttribute("aria-live", "polite");
    }

    var refreshBtn = $("cb-refresh-status");
    if (refreshBtn) refreshBtn.addEventListener("click", loadCardBridgeStatus);

    var probeBtn = $("cb-run-probe");
    if (probeBtn) probeBtn.addEventListener("click", runCardBridgeProbe);

    var clearBtn = $("cb-clear-history");
    if (clearBtn) clearBtn.addEventListener("click", cbClearHistory);

    var copyBtn = $("cb-copy-url");
    if (copyBtn) {
      copyBtn.addEventListener("click", function () {
        var url = (cbState.lastStatus && cbState.lastStatus.url) || "";
        if (!url) return;
        cbCopyText(url).then(function (ok) {
          var prev = copyBtn.textContent;
          copyBtn.textContent = ok ? "Copied" : "Failed";
          window.setTimeout(function () {
            copyBtn.textContent = prev || "Copy";
          }, 1200);
        });
      });
    }

    var autoToggle = $("cb-auto-refresh");
    if (autoToggle) {
      autoToggle.addEventListener("change", function () {
        if (autoToggle.checked) {
          cbStartAutoRefresh();
        } else {
          cbStopAutoRefresh();
        }
      });
    }

    CB_RIG_FIELD_IDS.forEach(function (id) {
      var el = $(id);
      if (!el) return;
      el.addEventListener("change", function () {
        if (id === "cb-rig-ssh-target") {
          var applied = cbRigApplyProfileForTarget(cbRigReadField(id));
          if (!applied) cbRigApplySuggestedPortsForTarget(cbRigReadField(id));
        } else if (id === "cb-rig-card-port") {
          cbRigClearAutoPortFlag(id);
          cbRigSyncTokenFileToCardPort();
        } else if (id === "cb-rig-gui-port" || id === "cb-rig-hil-port" || id === "cb-rig-remote-token") {
          cbRigClearAutoPortFlag(id);
        }
        cbRigSaveSettings();
        cbRigUpdateGuiUrl();
        cbRigUpdatePortPlan();
      });
      // The derived read-outs follow every keystroke; the two
      // localStorage writes and the profile lookup wait for a pause
      // in typing (the ``change`` handler above still commits on blur).
      var inputTimer = null;
      el.addEventListener("input", function () {
        cbRigUpdateGuiUrl();
        cbRigUpdatePortPlan();
        if (inputTimer) window.clearTimeout(inputTimer);
        inputTimer = window.setTimeout(function () {
          inputTimer = null;
          if (id === "cb-rig-ssh-target") {
            var applied = cbRigApplyProfileForTarget(cbRigReadField(id));
            if (!applied) cbRigApplySuggestedPortsForTarget(cbRigReadField(id));
            cbRigSaveSettings({ updateProfile: applied });
          } else if (id === "cb-rig-card-port") {
            cbRigClearAutoPortFlag(id);
            cbRigSyncTokenFileToCardPort();
            cbRigSaveSettings();
          } else if (id === "cb-rig-gui-port" || id === "cb-rig-hil-port" || id === "cb-rig-remote-token") {
            cbRigClearAutoPortFlag(id);
            cbRigSaveSettings();
          } else if (!cbRigApplyingProfile) {
            cbRigSaveSettings();
          }
          cbRigUpdateGuiUrl();
          cbRigUpdatePortPlan();
        }, 250);
      });
    });

    var rigRefresh = $("cb-rig-refresh");
    if (rigRefresh) rigRefresh.addEventListener("click", function () { cbRigRefreshStatus(rigRefresh); });
    var rigOpen = $("cb-rig-open-gui");
    if (rigOpen) rigOpen.addEventListener("click", cbRigOpenGui);
    var startAll = $("cb-rig-start-all");
    if (startAll) startAll.addEventListener("click", function () { cbRigStartAll(startAll); });
    var stopAll = $("cb-rig-stop-all");
    if (stopAll) stopAll.addEventListener("click", function () { cbRigStopAll(stopAll); });
    var startLocal = $("cb-rig-start-local");
    if (startLocal) startLocal.addEventListener("click", function () { cbRigStartLocal(startLocal); });
    var stopLocal = $("cb-rig-stop-local");
    if (stopLocal) stopLocal.addEventListener("click", function () { cbRigStopLocal(stopLocal); });
    var startTunnel = $("cb-rig-start-tunnel");
    if (startTunnel) startTunnel.addEventListener("click", function () { cbRigStartTunnel(startTunnel); });
    var stopTunnel = $("cb-rig-stop-tunnel");
    if (stopTunnel) stopTunnel.addEventListener("click", function () { cbRigStopTunnel(stopTunnel); });
    var syncToken = $("cb-rig-sync-token");
    if (syncToken) syncToken.addEventListener("click", function () { cbRigSyncToken(syncToken); });
    var installService = $("cb-rig-install-service");
    if (installService) installService.addEventListener("click", function () { cbRigInstallService(installService); });
    var startService = $("cb-rig-start-service");
    if (startService) startService.addEventListener("click", function () { cbRigServiceAction("restart", startService); });
    var stopService = $("cb-rig-stop-service");
    if (stopService) stopService.addEventListener("click", function () { cbRigServiceAction("stop", stopService); });
  }

  // Reusable streaming-log row appender. Used by both the Command Center
  // log_stream renderer and any future WS-backed panels.
  //
  // A single streaming action (e.g. a deep SCP03 scan, a long verify
  // run) can emit thousands of frames before completion. Without the
  // FIFO trim below we observed multi-hour GUI sessions accumulating
  // hundreds of MB of detached <div> nodes inside flow-log containers,
  // which is the dominant source of "GUI keeps eating RAM" reports.
  // Trimming on append keeps the per-flow log bounded; the bottom-dock
  // event bus (logBus) maintains its own independent trim + DOM cap.
  var FLOW_LOG_MAX_ROWS = 1500;
  var FLOW_LOG_MAX_MSG_CHARS = 4096;

  function _truncateFlowMessage(text) {
    var s = String(text == null ? "" : text);
    if (s.length <= FLOW_LOG_MAX_MSG_CHARS) return s;
    var keep = FLOW_LOG_MAX_MSG_CHARS - 32;
    return s.slice(0, keep) + "... [+" + (s.length - keep) + " chars truncated]";
  }

  function appendLogRow(logEl, level, message) {
    if (!logEl) return;
    var row = document.createElement("div");
    row.className = "flow-row flow-row--" + String(level || "info");
    var ts = document.createElement("span");
    ts.className = "flow-ts";
    ts.textContent = new Date().toISOString().substring(11, 19);
    var lvl = document.createElement("span");
    lvl.className = "flow-level";
    lvl.textContent = String(level || "info").toUpperCase();
    var body = document.createElement("span");
    body.className = "flow-body";
    body.textContent = _truncateFlowMessage(message);
    row.appendChild(ts);
    row.appendChild(lvl);
    row.appendChild(body);
    logEl.appendChild(row);
    while (logEl.childElementCount > FLOW_LOG_MAX_ROWS) {
      logEl.removeChild(logEl.firstChild);
    }
    logEl.scrollTop = logEl.scrollHeight;
  }

  // Background polls (health, readers, Remote Lab sessions, plugin pills)
  // run at their own rate while the window has focus, once per
  // BACKGROUND_POLL_UNFOCUSED_MS while it is shown without focus, and not
  // at all while the page is hidden. A window on a workspace that is not
  // displayed still reports itself visible, so focus is the signal that
  // somebody is looking; the focus event runs each poll again at once.
  var BACKGROUND_POLL_UNFOCUSED_MS = 30000;
  var backgroundPollLastRun = {};

  function backgroundPollDue(key) {
    if (document.hidden) return false;
    var now = Date.now();
    var focused = typeof document.hasFocus !== "function" || document.hasFocus();
    if (!focused && now - (backgroundPollLastRun[key] || 0) < BACKGROUND_POLL_UNFOCUSED_MS) {
      return false;
    }
    backgroundPollLastRun[key] = now;
    return true;
  }

  function scheduleHealthPoll() {
    setInterval(function () {
      if (!backgroundPollDue("health")) return;
      loadHealth();
    }, 10000);
    window.addEventListener("focus", function () {
      if (backgroundPollDue("health")) loadHealth();
    });
  }

  // QtWebEngine 6.11.1 does not collect renderer garbage on its own: an
  // idle window grows by what its polls allocate until it is closed
  // (upstream_patches/qt-qtwebengine-renderer-gc). The desktop window
  // starts V8 with --expose-gc and the page asks for a collection once a
  // minute. Another engine has no window.gc and collects by itself.
  var ENGINE_COLLECTION_INTERVAL_MS = 60000;

  function scheduleEngineCollection() {
    if (typeof window.gc !== "function") {
      if (String(navigator.userAgent || "").indexOf("QtWebEngine/") !== -1) {
        logBus.emit({
          level: "warn",
          source: "gui",
          message: "The window's engine does not expose its garbage collector "
            + "(--js-flags lacks --expose-gc); its memory grows until the window is closed.",
        });
      }
      return false;
    }
    setInterval(function () {
      try { window.gc(); } catch (_err) { /* a collection that fails is retried next minute */ }
    }, ENGINE_COLLECTION_INTERVAL_MS);
    return true;
  }

  // Coalesce a burst of resize events into one callback per frame so
  // xterm reflows and dock re-measures run once per paint, not once
  // per event while a window edge is being dragged.
  function addCoalescedResizeListener(handler) {
    var scheduled = false;
    window.addEventListener("resize", function () {
      if (scheduled) return;
      scheduled = true;
      var run = function () {
        scheduled = false;
        handler();
      };
      if (window.requestAnimationFrame) {
        window.requestAnimationFrame(run);
      } else {
        setTimeout(run, 16);
      }
    });
  }
