// Remove any legacy localStorage JWT (sessions now use HttpOnly cookies)
    localStorage.removeItem("cs_token");
    let activeWorkspaceId = localStorage.getItem("cs_ws_id") || "";
    let workspaces = [];

    function esc(value) {
      return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      }[ch]));
    }

    function formatIST(ts) {
      if (!ts) return "—";
      const s = String(ts);
      const hasOffset = /Z$|[+-]\d{2}:\d{2}$/.test(s);
      const d = new Date(hasOffset ? s : s + "Z");
      if (isNaN(d.getTime())) return s;
      return d.toLocaleString("en-IN", {
        timeZone: "Asia/Kolkata",
        day: "2-digit",
        month: "short",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: true,
      }) + " IST";
    }

    function notify(msg, isErr = false) {
      const el = document.getElementById("toast");
      el.textContent = msg;
      el.className = "alert" + (isErr ? " err" : "");
      el.classList.remove("hidden");
      setTimeout(() => el.classList.add("hidden"), 5000);
    }

    function copyText(text) {
      navigator.clipboard.writeText(text);
      notify("Copied to clipboard");
    }

    function copySnippet(elementId, btn) {
      const code = document.getElementById(elementId).textContent;
      navigator.clipboard.writeText(code);
      notify("Snippet copied to clipboard");
      if (btn) {
        const prev = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = prev; }, 2000);
      }
    }

    async function api(path, opts = {}) {
      const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
      const res = await fetch(path, Object.assign({ credentials: "same-origin" }, opts, { headers }));
      if (res.status === 204) return null;
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || "Request failed (" + res.status + ")");
      return data;
    }

    const EYE_OPEN_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`;
    const EYE_OFF_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>`;

    function showAuthAlert(msg, isOk = false) {
      const el = document.getElementById("authAlert");
      if (!el) return;
      el.textContent = msg;
      el.className = "auth-inline-alert" + (isOk ? " ok" : "");
      el.classList.remove("hidden");
    }

    function clearAuthAlert() {
      const el = document.getElementById("authAlert");
      if (el) el.classList.add("hidden");
    }

    let regFormStartedAt = Date.now() / 1000;
    let latestRecoveryCodes = [];
    let pending2faChallenge = "";

    function setAuthMode(mode, keepAlert = false) {
      const isReg = mode === "register";
      const isRec = mode === "recover";
      const is2fa = mode === "2fa";
      document.getElementById("loginForm").classList.toggle("hidden", isReg || isRec || is2fa);
      document.getElementById("registerForm").classList.toggle("hidden", !isReg);
      document.getElementById("recoverForm").classList.toggle("hidden", !isRec);
      document.getElementById("twoFactorForm").classList.toggle("hidden", !is2fa);
      document.getElementById("authTabLogin").classList.toggle("active", !isReg && !isRec);
      document.getElementById("authTabRegister").classList.toggle("active", isReg);
      document.getElementById("authTabLogin").setAttribute("aria-selected", String(!isReg && !isRec));
      document.getElementById("authTabRegister").setAttribute("aria-selected", String(isReg));
      document.getElementById("authHeading").textContent = is2fa
        ? "Two-factor verification"
        : (isRec
          ? "Recover account"
          : (isReg ? "Create your account" : "Welcome back"));
      document.getElementById("authSubheading").textContent = is2fa
        ? "Enter the 6-digit code from your authenticator app or a recovery code."
        : (isRec
          ? "Use one of your saved built-in recovery codes."
          : (isReg
            ? "Deploy Zero-Trust protection in under 2 minutes."
            : "Sign in to manage your Zero-Trust workspaces."));
      if (isReg) {
        regFormStartedAt = Date.now() / 1000;
      }
      if (!is2fa) pending2faChallenge = "";
      if (isRec) {
        const loginVal = document.getElementById("loginUsername").value.trim();
        if (loginVal && !document.getElementById("recIdentifier").value) {
          document.getElementById("recIdentifier").value = loginVal;
        }
      }
      if (!keepAlert) clearAuthAlert();
    }

    function togglePasswordVisibility(inputId, btn) {
      const input = document.getElementById(inputId);
      if (!input) return;
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.innerHTML = show ? EYE_OFF_ICON : EYE_OPEN_ICON;
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
    }

    function updatePasswordStrength(pw) {
      const hasLen = pw.length >= 8;
      const hasUpper = /[A-Z]/.test(pw);
      const hasLower = /[a-z]/.test(pw);
      const hasNum = /\d/.test(pw);
      const hasSym = /[^A-Za-z0-9]/.test(pw);
      document.getElementById("ruleLen")?.classList.toggle("ok", hasLen);
      document.getElementById("ruleUpper")?.classList.toggle("ok", hasUpper);
      document.getElementById("ruleLower")?.classList.toggle("ok", hasLower);
      document.getElementById("ruleNum")?.classList.toggle("ok", hasNum);
      document.getElementById("ruleSym")?.classList.toggle("ok", hasSym);

      let score = 0;
      if (hasLen) score++;
      if (hasUpper && hasLower) score++;
      if (hasNum) score++;
      if (hasSym) score++;
      const labels = ["Meet all 5 password rules", "Weak", "Fair", "Good", "Strong"];
      const cls = score <= 1 ? "s1" : score === 2 ? "s2" : score === 3 ? "s3" : "s4";
      for (let i = 1; i <= 4; i++) {
        const bar = document.getElementById("pwBar" + i);
        if (bar) bar.className = "pw-bar" + (i <= score && pw.length > 0 ? " " + cls : "");
      }
      const lbl = document.getElementById("pwLabel");
      const scoreText = document.getElementById("pwScoreText");
      if (lbl) lbl.textContent = pw.length === 0 ? labels[0] : (hasLen && hasUpper && hasLower && hasNum && hasSym ? "All requirements met" : "Complete all 5 rules below");
      if (scoreText) scoreText.textContent = pw.length === 0 ? "" : labels[score];
      checkPasswordMatch();
    }

    function checkPasswordMatch() {
      const pw = document.getElementById("regPassword").value;
      const confirm = document.getElementById("regPasswordConfirm").value;
      const hint = document.getElementById("pwMatchHint");
      if (!hint) return;
      if (!confirm) {
        hint.textContent = "";
        hint.style.color = "";
      } else if (pw === confirm) {
        hint.textContent = "Passwords match";
        hint.style.color = "var(--allow-text)";
      } else {
        hint.textContent = "Does not match";
        hint.style.color = "var(--deny-text)";
      }
    }

    function setBtnLoading(btn, loading, loadingText, defaultText) {
      if (!btn) return;
      btn.disabled = loading;
      if (loading) {
        btn.innerHTML = `<span class="auth-spinner" aria-hidden="true"></span><span>${esc(loadingText)}</span>`;
      } else {
        btn.textContent = defaultText;
      }
    }

    async function registerUser(event) {
      if (event) event.preventDefault();
      clearAuthAlert();
      const username = document.getElementById("regUsername").value.trim();
      const email = document.getElementById("regEmail").value.trim();
      const password = document.getElementById("regPassword").value;
      const confirm = document.getElementById("regPasswordConfirm").value;
      const website = document.getElementById("regWebsite").value;

      if (!/^[a-zA-Z0-9_.-]{3,50}$/.test(username)) {
        showAuthAlert("Username must be 3–50 characters using letters, numbers, underscores, dots, or hyphens.");
        return;
      }
      if (password.length < 8 || !/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/\d/.test(password) || !/[^A-Za-z0-9]/.test(password)) {
        showAuthAlert("Password must have 8+ chars with uppercase, lowercase, number, and symbol.");
        return;
      }
      if (password !== confirm) {
        showAuthAlert("Passwords do not match. Please re-enter them.");
        return;
      }

      const btn = document.getElementById("regSubmitBtn");
      setBtnLoading(btn, true, "Creating account...", "Create Developer Account");
      try {
        const data = await api("/auth/register", {
          method: "POST",
          body: JSON.stringify({ username, email, password, website, form_started_at: regFormStartedAt }),
        });
        document.getElementById("registerForm").reset();
        updatePasswordStrength("");
        document.getElementById("loginUsername").value = username;
        setAuthMode("login", true);
        showAuthAlert("Account created! Save your recovery codes, then sign in.", true);
        if (data && Array.isArray(data.recovery_codes) && data.recovery_codes.length) {
          openRecoveryCodesModal(data.recovery_codes, username);
        }
      } catch (e) {
        showAuthAlert(e.message || "Registration failed.");
      } finally {
        setBtnLoading(btn, false, "", "Create Developer Account");
      }
    }

    async function recoverPassword(event) {
      if (event) event.preventDefault();
      clearAuthAlert();
      const identifier = document.getElementById("recIdentifier").value.trim();
      const recovery_code = document.getElementById("recCode").value.trim();
      const new_password = document.getElementById("recNewPassword").value;
      const btn = document.getElementById("recSubmitBtn");
      setBtnLoading(btn, true, "Resetting...", "Reset Password & Sign Out Old Devices");
      try {
        const data = await api("/auth/recover", {
          method: "POST",
          body: JSON.stringify({ identifier, recovery_code, new_password }),
        });
        document.getElementById("recoverForm").reset();
        document.getElementById("loginUsername").value = identifier;
        setAuthMode("login", true);
        showAuthAlert(`${data.message} (${data.remaining_recovery_codes} recovery codes left).`, true);
      } catch (e) {
        showAuthAlert(e.message || "Password recovery failed.");
      } finally {
        setBtnLoading(btn, false, "", "Reset Password & Sign Out Old Devices");
      }
    }

    function openRecoveryCodesModal(codes, usernameLabel = "") {
      latestRecoveryCodes = codes.slice();
      const grid = document.getElementById("recoveryCodesGrid");
      grid.innerHTML = codes.map((c) => `<div class="recovery-code">${esc(c)}</div>`).join("");
      document.getElementById("recoveryModalUser").textContent = usernameLabel || "your account";
      document.getElementById("recoveryCodesModal").classList.remove("hidden");
    }

    function closeRecoveryCodesModal() {
      latestRecoveryCodes = [];
      document.getElementById("recoveryCodesGrid").innerHTML = "";
      document.getElementById("recoveryCodesModal").classList.add("hidden");
    }

    function copyRecoveryCodes() {
      if (!latestRecoveryCodes.length) return;
      navigator.clipboard.writeText(latestRecoveryCodes.join("\n"));
      notify("All recovery codes copied");
    }

    function downloadRecoveryCodes() {
      if (!latestRecoveryCodes.length) return;
      const text = "CloudShield One-Time Recovery Codes\nKeep these safe. Each code can be used once to reset your password.\n\n" + latestRecoveryCodes.join("\n") + "\n";
      const blob = new Blob([text], { type: "text/plain" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "cloudshield-recovery-codes.txt";
      a.click();
      URL.revokeObjectURL(url);
    }

    async function openAccountModal() {
      document.getElementById("accountModal").classList.remove("hidden");
      document.getElementById("accountAlert").classList.add("hidden");
      try {
        const info = await api("/auth/activity");
        document.getElementById("acctUsername").textContent = "@" + info.username;
        document.getElementById("acctEmail").textContent = info.email;
        document.getElementById("acctRole").textContent = info.role;
        document.getElementById("acctCodeCount").textContent = info.remaining_recovery_codes;
        const is2faOn = Boolean(info.totp_enabled);
        const tfaBadge = document.getElementById("acct2faBadge");
        tfaBadge.textContent = is2faOn ? "ENABLED" : "OFF";
        tfaBadge.className = is2faOn ? "pill-allow" : "pill-deny";
        document.getElementById("tfaSetupBox").classList.toggle("hidden", is2faOn);
        document.getElementById("tfaDisableBox").classList.toggle("hidden", !is2faOn);
        document.getElementById("tfaQrContainer").classList.add("hidden");
        const body = document.getElementById("acctActivityBody");
        if (!info.recent_logins.length) {
          body.innerHTML = `<tr><td colspan="4" class="muted">No login activity recorded yet.</td></tr>`;
        } else {
          body.innerHTML = info.recent_logins.map((e) => `
            <tr>
              <td style="white-space:nowrap;">${esc(e.timestamp_ist)}</td>
              <td><code>${esc(e.ip)}</code></td>
              <td>${esc(e.device)}</td>
              <td>${esc(e.method)}</td>
            </tr>`).join("");
        }
      } catch (e) {
        showAccountAlert(e.message || "Could not load account info.", true);
      }
    }

    function closeAccountModal() {
      document.getElementById("accountModal").classList.add("hidden");
    }

    function showAccountAlert(msg, isErr = false) {
      const el = document.getElementById("accountAlert");
      el.textContent = msg;
      el.className = "alert" + (isErr ? " err" : "");
      el.classList.remove("hidden");
    }

    async function changePassword(event) {
      if (event) event.preventDefault();
      const current_password = document.getElementById("cpCurrent").value;
      const new_password = document.getElementById("cpNew").value;
      try {
        const data = await api("/auth/change-password", {
          method: "POST",
          body: JSON.stringify({ current_password, new_password }),
        });
        document.getElementById("changePwForm").reset();
        showAccountAlert(data.message, false);
      } catch (e) {
        showAccountAlert(e.message || "Failed to update password.", true);
      }
    }

    async function regenerateRecoveryCodes() {
      const current_password = document.getElementById("regenPwInput").value;
      if (!current_password) {
        showAccountAlert("Enter your current password to regenerate recovery codes.", true);
        return;
      }
      try {
        const data = await api("/auth/recovery-codes/regenerate", {
          method: "POST",
          body: JSON.stringify({ current_password }),
        });
        document.getElementById("regenPwInput").value = "";
        document.getElementById("acctCodeCount").textContent = data.remaining_recovery_codes;
        closeAccountModal();
        openRecoveryCodesModal(data.recovery_codes, document.getElementById("acctUsername").textContent);
      } catch (e) {
        showAccountAlert(e.message || "Could not regenerate codes.", true);
      }
    }

    async function logoutAllDevices() {
      try {
        await api("/auth/logout-all", { method: "POST" });
        closeAccountModal();
        notify("Signed out from all devices.");
        await logout(false);
      } catch (e) {
        showAccountAlert(e.message || "Failed to sign out all devices.", true);
      }
    }

    async function start2faSetup() {
      const current_password = document.getElementById("tfaSetupPw").value;
      if (!current_password) {
        showAccountAlert("Enter your current password to generate a 2FA secret.", true);
        return;
      }
      try {
        const data = await api("/auth/2fa/setup", {
          method: "POST",
          body: JSON.stringify({ current_password }),
        });
        document.getElementById("tfaSetupPw").value = "";
        document.getElementById("totpQrImg").src = data.qr_data_uri;
        document.getElementById("totpSecretText").textContent = data.secret;
        document.getElementById("tfaQrContainer").classList.remove("hidden");
        showAccountAlert("Scan the QR code (or copy the secret), then enter the 6-digit code to enable 2FA.", false);
      } catch (e) {
        showAccountAlert(e.message || "Could not start 2FA setup.", true);
      }
    }

    async function confirm2faEnable() {
      const code = document.getElementById("tfaEnableCode").value.trim();
      try {
        const data = await api("/auth/2fa/enable", {
          method: "POST",
          body: JSON.stringify({ code }),
        });
        document.getElementById("tfaEnableCode").value = "";
        showAccountAlert(data.message, false);
        await openAccountModal();
      } catch (e) {
        showAccountAlert(e.message || "Invalid 6-digit code.", true);
      }
    }

    async function disable2fa() {
      const current_password = document.getElementById("tfaDisablePw").value;
      const code = document.getElementById("tfaDisableCode").value.trim();
      try {
        const data = await api("/auth/2fa/disable", {
          method: "POST",
          body: JSON.stringify({ current_password, code }),
        });
        document.getElementById("tfaDisablePw").value = "";
        document.getElementById("tfaDisableCode").value = "";
        showAccountAlert(data.message, false);
        await openAccountModal();
      } catch (e) {
        showAccountAlert(e.message || "Could not disable 2FA.", true);
      }
    }

    async function login(event) {
      if (event) event.preventDefault();
      clearAuthAlert();
      const username = document.getElementById("loginUsername").value.trim();
      const password = document.getElementById("loginPassword").value;
      if (!username || !password) {
        showAuthAlert("Please enter your username/email and password.");
        return;
      }

      const btn = document.getElementById("loginSubmitBtn");
      setBtnLoading(btn, true, "Signing in...", "Sign In to Portal");
      try {
        const body = new URLSearchParams({ username, password });
        const res = await fetch("/auth/login", { method: "POST", body, credentials: "same-origin" });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || "Invalid username/email or password");
        document.getElementById("loginPassword").value = "";
        if (data.two_factor_required && data.challenge_token) {
          setAuthMode("2fa", true);
          pending2faChallenge = data.challenge_token;
          document.getElementById("tfaCode").value = "";
          document.getElementById("tfaCode").focus();
          return;
        }
        await initSession();
      } catch (e) {
        showAuthAlert(e.message || "Sign in failed.");
      } finally {
        setBtnLoading(btn, false, "", "Sign In to Portal");
      }
    }

    async function verifyTwoFactor(event) {
      if (event) event.preventDefault();
      clearAuthAlert();
      const code = document.getElementById("tfaCode").value.trim();
      const btn = document.getElementById("tfaSubmitBtn");
      setBtnLoading(btn, true, "Verifying...", "Verify & Sign In");
      try {
        const res = await fetch("/auth/2fa/verify", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ challenge_token: pending2faChallenge, code }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || "Invalid verification code");
        pending2faChallenge = "";
        document.getElementById("twoFactorForm").reset();
        await initSession();
      } catch (e) {
        showAuthAlert(e.message || "2FA verification failed.");
      } finally {
        setBtnLoading(btn, false, "", "Verify & Sign In");
      }
    }

    async function logout(callServer = true) {
      closeApiKeyModal();
      closeCreateWsModal();
      if (callServer) {
        try { await fetch("/auth/logout", { method: "POST", credentials: "same-origin" }); } catch (_) {}
      }
      activeWorkspaceId = "";
      localStorage.removeItem("cs_token");
      localStorage.removeItem("cs_ws_id");
      document.getElementById("authView").classList.remove("hidden");
      document.getElementById("appView").classList.add("hidden");
      document.getElementById("logoutBtn").classList.add("hidden");
      document.getElementById("userBadge").classList.add("hidden");
      document.getElementById("userBadge").textContent = "";
    }

    async function initSession() {
      try {
        const me = await api("/users/me");
        const badge = document.getElementById("userBadge");
        badge.textContent = "@" + me.username + " (" + me.role + ")";
        badge.classList.remove("hidden");
        document.getElementById("logoutBtn").classList.remove("hidden");
        document.getElementById("authView").classList.add("hidden");
        document.getElementById("appView").classList.remove("hidden");
        await loadWorkspaces();
      } catch (e) {
        logout(false);
      }
    }

    async function loadWorkspaces() {
      workspaces = await api("/workspaces/");
      const sel = document.getElementById("workspaceSelect");
      sel.innerHTML = "";
      if (!workspaces.length) {
        sel.innerHTML = "<option value=''>No workspaces yet — create one below</option>";
        document.getElementById("gatewayUrlBox").textContent = "Create a workspace first";
        return;
      }
      workspaces.forEach((ws) => {
        const opt = document.createElement("option");
        opt.value = ws.id;
        opt.textContent = `${ws.name} (/${ws.slug || ws.id})`;
        sel.appendChild(opt);
      });
      if (!activeWorkspaceId || !workspaces.some((w) => String(w.id) === String(activeWorkspaceId))) {
        activeWorkspaceId = String(workspaces[0].id);
      }
      sel.value = activeWorkspaceId;
      localStorage.setItem("cs_ws_id", activeWorkspaceId);
      await loadWorkspaceDetails();
    }

    function selectWorkspace(id) {
      closeApiKeyModal();
      activeWorkspaceId = id;
      localStorage.setItem("cs_ws_id", id);
      loadWorkspaceDetails();
    }

    async function loadWorkspaceDetails() {
      if (!activeWorkspaceId) return;
      const ws = workspaces.find((w) => String(w.id) === String(activeWorkspaceId));
      if (ws) {
        document.getElementById("gatewayUrlBox").textContent = window.location.origin + ws.gateway_path;
        document.getElementById("editWsOrigins").value = ws.allowed_origins || "*";
        document.getElementById("editWsRate").value = ws.rate_limit_per_minute;
        document.getElementById("editWsForwardAuth").checked = Boolean(ws.forward_authorization);
        document.getElementById("editWsCacheEnabled").checked = Boolean(ws.cache_enabled);
        document.getElementById("editWsCacheTtl").value = ws.cache_ttl_seconds || 30;
        document.getElementById("editWsAlertWebhook").value = ws.alert_webhook_url || "";
        document.getElementById("editWsAlertThreshold").value = ws.alert_threshold || 10;
        document.getElementById("editWsBackupUrl").value = ws.backup_upstream_url || "";
        document.getElementById("editWsMaintenance").checked = Boolean(ws.maintenance_mode);
        document.getElementById("editWsAutoBan").checked = Boolean(ws.auto_ban_enabled);
        document.getElementById("editWsBanThreshold").value = ws.auto_ban_threshold || 15;
        document.getElementById("editWsBanMinutes").value = ws.auto_ban_minutes || 15;
        document.getElementById("editWsKeepAlive").checked = Boolean(ws.keep_alive_enabled);
        document.getElementById("editWsKeepAlivePath").value = ws.keep_alive_path || "/health";
      }
      try {
        const [upstreams, policies, keys, members, audit, integ, analytics, banned] = await Promise.all([
          api(`/workspaces/${activeWorkspaceId}/upstreams`),
          api(`/workspaces/${activeWorkspaceId}/policies`),
          api(`/workspaces/${activeWorkspaceId}/api-keys`),
          api(`/workspaces/${activeWorkspaceId}/members`),
          api(`/workspaces/${activeWorkspaceId}/audit-logs`),
          api(`/workspaces/${activeWorkspaceId}/integration`),
          api(`/workspaces/${activeWorkspaceId}/analytics`),
          api(`/workspaces/${activeWorkspaceId}/banned-ips`),
        ]);
        renderUpstreams(upstreams);
        renderPolicies(policies);
        renderKeys(keys);
        renderMembers(members);
        renderAudit(audit);
        renderAnalytics(analytics);
        renderBannedIps(banned);
        document.getElementById("signingSecretBox").textContent = integ.signing_secret;
        document.getElementById("expressSnippet").textContent = integ.express_middleware;
        document.getElementById("fastapiSnippet").textContent = integ.fastapi_middleware;
        document.getElementById("badgeMarkdownBox").textContent = integ.badge_markdown || "";
        if (integ.badge_url) document.getElementById("badgePreview").src = integ.badge_url;
      } catch (e) { notify(e.message, true); }
    }

    function renderUpstreams(items) {
      document.getElementById("upstreamsBody").innerHTML = items.map(u => `
        <tr>
          <td>${esc(u.id)}</td>
          <td><code>${esc(u.url)}</code></td>
          <td>${u.is_active ? "<span class='pill-allow'>ACTIVE</span>" : "<span class='pill-deny'>INACTIVE</span>"}</td>
          <td>${u.is_active ? `<button class='danger small' data-action='deleteUpstream' data-id='${Number(u.id)}'>Disable</button>` : "—"}</td>
        </tr>`).join("") || "<tr><td colspan='4' class='muted'>No backend configured yet.</td></tr>";
    }

    function renderPolicies(items) {
      document.getElementById("policiesBody").innerHTML = items.map(p => `
        <tr>
          <td>${esc(p.priority)}</td>
          <td>${esc(p.name)}</td>
          <td><code>${esc(p.role)}</code></td>
          <td>${esc(p.action)}</td>
          <td><code>${esc(p.resource)}</code></td>
          <td><span class="${p.effect === 'ALLOW' ? 'pill-allow' : 'pill-deny'}">${esc(p.effect)}</span></td>
          <td><button class="danger small" data-action="deletePolicy" data-id="${Number(p.id)}">Delete</button></td>
        </tr>`).join("") || "<tr><td colspan='7' class='muted'>No policies yet (all requests default-deny).</td></tr>";
    }

    function renderKeys(items) {
      document.getElementById("keysBody").innerHTML = items.map(k => `
        <tr>
          <td><code>${esc(k.key_prefix)}...</code></td>
          <td>${esc(k.name)}</td>
          <td>${esc(k.role)}</td>
          <td>${k.is_active ? "<span class='pill-allow'>ACTIVE</span>" : "<span class='pill-deny'>REVOKED</span>"}</td>
          <td class="muted">${esc(k.last_used_at ? formatIST(k.last_used_at) : "Never")}</td>
          <td>${k.is_active ? `<button class='danger small' data-action='revokeKey' data-id='${Number(k.id)}'>Revoke</button>` : "—"}</td>
        </tr>`).join("") || "<tr><td colspan='6' class='muted'>No API keys generated yet.</td></tr>";
    }

    function renderMembers(items) {
      document.getElementById("membersBody").innerHTML = items.map(m => `
        <tr>
          <td>${esc(m.user_id)}</td>
          <td>${esc(m.username)}</td>
          <td><code>${esc(m.role)}</code></td>
          <td><button class="danger small" data-action="revokeMember" data-id="${Number(m.user_id)}">Revoke</button></td>
        </tr>`).join("");
    }

    function renderAudit(items) {
      document.getElementById("auditBody").innerHTML = items.map(a => `
        <tr>
          <td><span class="${a.decision === 'ALLOW' ? 'pill-allow' : 'pill-deny'}">${esc(a.decision)}</span></td>
          <td>${esc(a.action)}</td>
          <td><code>${esc(a.resource)}</code></td>
          <td><code>${esc(a.request_id || "—")}</code></td>
          <td>${esc(a.reason)}</td>
          <td class="muted">${esc(formatIST(a.timestamp))}</td>
        </tr>`).join("") || "<tr><td colspan='6' class='muted'>No gateway traffic recorded yet.</td></tr>";
    }

    function openCreateWsModal() {
      document.getElementById("createWsModal").classList.remove("hidden");
    }

    function closeCreateWsModal() {
      const m = document.getElementById("createWsModal");
      if (m) m.classList.add("hidden");
    }

    async function createWorkspace() {
      try {
        closeApiKeyModal();
        const ws = await api("/workspaces/", {
          method: "POST",
          body: JSON.stringify({
            name: document.getElementById("wsName").value.trim(),
            slug: document.getElementById("wsSlug").value.trim() || null,
            allowed_origins: document.getElementById("wsOrigins").value.trim() || "*",
            rate_limit_per_minute: Number(document.getElementById("wsRate").value || 60),
          }),
        });
        activeWorkspaceId = String(ws.id);
        document.getElementById("wsName").value = "";
        document.getElementById("wsSlug").value = "";
        closeCreateWsModal();
        notify("Workspace created!");
        await loadWorkspaces();
      } catch (e) { notify(e.message, true); }
    }

    function renderAnalytics(a) {
      document.getElementById("statTotal").textContent = a.total_requests;
      document.getElementById("statAllow").textContent = a.allowed;
      document.getElementById("statDeny").textContent = a.denied;
      document.getElementById("statRate").textContent = a.rate_limited;
      document.getElementById("statCache").textContent = a.cache_hits;

      const cb = a.circuit_breaker || { state: "CLOSED", failures: 0, threshold: 5 };
      const cbBadge = document.getElementById("cbStateBadge");
      cbBadge.textContent = cb.state;
      cbBadge.className = cb.state === "CLOSED" ? "pill-allow" : "pill-deny";
      document.getElementById("cbFailuresText").textContent = `(${cb.failures}/${cb.threshold} failures)`;

      const chart = document.getElementById("trafficChart");
      const trend = a.hourly_trend || [];
      const maxVal = Math.max(1, ...trend.map((b) => b.allow + b.deny));
      chart.innerHTML = trend.map((b) => {
        const allowH = Math.round((b.allow / maxVal) * 100);
        const denyH = Math.round((b.deny / maxVal) * 100);
        return `
          <div style="flex:1; display:flex; flex-direction:column; align-items:center; justify-content:flex-end; height:100%;" title="${b.label} — Allow: ${b.allow}, Deny: ${b.deny}">
            <div style="width:100%; max-width:22px; display:flex; flex-direction:column; justify-content:flex-end; height:100px; gap:1px;">
              ${denyH ? `<div style="height:${denyH}%; background:#ef4444; border-radius:4px 4px 0 0;"></div>` : ""}
              ${allowH ? `<div style="height:${allowH}%; background:#22c55e; border-radius:${denyH ? '0 0 4px 4px' : '4px'};"></div>` : ""}
              ${!allowH && !denyH ? `<div style="height:2px; background:var(--border); border-radius:2px;"></div>` : ""}
            </div>
            <span style="font-size:9px; color:var(--muted); margin-top:6px;">${b.label.slice(0,2)}</span>
          </div>`;
      }).join("");

      document.getElementById("topResourcesBody").innerHTML = (a.top_resources || []).map((r) => `
        <tr>
          <td><code>${esc(r.resource)}</code></td>
          <td>${esc(r.allow)}</td>
          <td>${esc(r.deny)}</td>
          <td><strong>${esc(r.total)}</strong></td>
        </tr>`).join("") || "<tr><td colspan='4' class='muted'>No traffic yet.</td></tr>";
    }

    async function purgeCache() {
      try {
        const res = await api(`/workspaces/${activeWorkspaceId}/cache/purge`, { method: "POST" });
        notify(`Cleared ${res.cleared_entries} cached response(s)`);
      } catch (e) { notify(e.message, true); }
    }

    async function resetBreaker() {
      try {
        await api(`/workspaces/${activeWorkspaceId}/circuit-breaker/reset`, { method: "POST" });
        notify("Circuit breaker reset to CLOSED");
        await loadWorkspaceDetails();
      } catch (e) { notify(e.message, true); }
    }

    function toggleWebhookVisibility(btn) {
      const inp = document.getElementById("editWsAlertWebhook");
      if (inp.type === "password") {
        inp.type = "text";
        btn.textContent = "Hide";
      } else {
        inp.type = "password";
        btn.textContent = "Show";
      }
    }

    async function sendTestAlert() {
      try {
        const res = await api(`/workspaces/${activeWorkspaceId}/alerts/test`, { method: "POST" });
        notify(`Test alert sent: ${res.detail}`);
      } catch (e) { notify(e.message, true); }
    }

    async function runSecurityCheck() {
      const btn = document.getElementById("runSecCheckBtn");
      btn.disabled = true;
      btn.textContent = "Scanning...";
      try {
        const res = await api(`/workspaces/${activeWorkspaceId}/security-check`);
        document.getElementById("secScoreBox").classList.remove("hidden");
        document.getElementById("secScoreVal").textContent = `${res.score} / ${res.max_score}`;
        const badge = document.getElementById("secGradeBadge");
        badge.textContent = `Grade ${res.grade}`;
        badge.className = res.score >= 75 ? "pill-allow" : "pill-deny";
        document.getElementById("secChecksBody").innerHTML = res.checks.map((c) => {
          const pillCls = c.status === "pass" ? "pill-allow" : "pill-deny";
          const label = esc(String(c.status || "").toUpperCase());
          return `
            <div class="card" style="margin-bottom:0; padding:14px; background:var(--panel-2);">
              <div class="row" style="justify-content:space-between; margin-bottom:4px;">
                <strong>${esc(c.name)}</strong>
                <span class="${pillCls}">${label} · ${esc(c.points)}/${esc(c.max_points)}</span>
              </div>
              <div class="muted">${esc(c.detail)}</div>
              ${c.fix ? `<div style="font-size:12px; margin-top:6px; color:var(--accent-2);">Fix: ${esc(c.fix)}</div>` : ""}
            </div>`;
        }).join("");
      } catch (e) { notify(e.message, true); }
      finally {
        btn.disabled = false;
        btn.textContent = "Run Security Check";
      }
    }

    let auditSearchTimer = null;
    function debouncedAuditSearch() {
      clearTimeout(auditSearchTimer);
      auditSearchTimer = setTimeout(loadFilteredAudit, 250);
    }

    async function loadFilteredAudit() {
      if (!activeWorkspaceId) return;
      const params = new URLSearchParams();
      const dec = document.getElementById("auditDecisionFilter").value;
      const search = document.getElementById("auditSearchInput").value.trim();
      if (dec) params.set("decision", dec);
      if (search) params.set("search", search);
      const qs = params.toString() ? `?${params.toString()}` : "";
      try {
        const rows = await api(`/workspaces/${activeWorkspaceId}/audit-logs${qs}`);
        renderAudit(rows);
      } catch (e) { notify(e.message, true); }
    }

    async function exportAuditCsv() {
      if (!activeWorkspaceId) return;
      const params = new URLSearchParams();
      const dec = document.getElementById("auditDecisionFilter").value;
      const search = document.getElementById("auditSearchInput").value.trim();
      if (dec) params.set("decision", dec);
      if (search) params.set("search", search);
      const qs = params.toString() ? `?${params.toString()}` : "";
      try {
        const res = await fetch(`/workspaces/${activeWorkspaceId}/audit-logs/export${qs}`, {
          credentials: "same-origin",
        });
        if (!res.ok) throw new Error("Failed to export CSV");
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `cloudshield-audit-${activeWorkspaceId}.csv`;
        a.click();
        URL.revokeObjectURL(url);
        notify("Audit logs exported to CSV");
      } catch (e) { notify(e.message, true); }
    }

    function renderBannedIps(items) {
      const box = document.getElementById("bannedIpsList");
      box.innerHTML = "";
      if (!items || !items.length) {
        box.textContent = "No banned IPs.";
        return;
      }
      items.forEach((b) => {
        const row = document.createElement("div");
        row.className = "row";
        row.style.justifyContent = "space-between";
        row.style.marginTop = "6px";
        const span = document.createElement("span");
        const code = document.createElement("code");
        code.textContent = b.ip;
        span.appendChild(code);
        span.appendChild(document.createTextNode(` (${Number(b.failures) || 0} fails${b.ttl_seconds > 0 ? `, ${Number(b.ttl_seconds)}s left` : ""})`));
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "secondary small";
        btn.textContent = "Unban";
        btn.addEventListener("click", () => unbanIp(b.ip));
        row.appendChild(span);
        row.appendChild(btn);
        box.appendChild(row);
      });
    }

    async function unbanIp(ip) {
      try {
        await api(`/workspaces/${activeWorkspaceId}/banned-ips/${encodeURIComponent(ip)}`, { method: "DELETE" });
        notify(`Unbanned ${ip}`);
        await loadWorkspaceDetails();
      } catch (e) { notify(e.message, true); }
    }

    async function warmUpNow() {
      try {
        const res = await api(`/workspaces/${activeWorkspaceId}/warm-up`, { method: "POST" });
        if (res.warm) {
          notify(`Backend awake! HTTP ${res.status_code} in ${res.latency_ms}ms`);
        } else {
          notify(`Warm-up failed: ${res.error || "HTTP " + res.status_code} (${res.latency_ms}ms)`, true);
        }
      } catch (e) { notify(e.message, true); }
    }

    async function updateWorkspace() {
      try {
        await api(`/workspaces/${activeWorkspaceId}`, {
          method: "PUT",
          body: JSON.stringify({
            allowed_origins: document.getElementById("editWsOrigins").value.trim(),
            rate_limit_per_minute: Number(document.getElementById("editWsRate").value || 60),
            forward_authorization: document.getElementById("editWsForwardAuth").checked,
            cache_enabled: document.getElementById("editWsCacheEnabled").checked,
            cache_ttl_seconds: Number(document.getElementById("editWsCacheTtl").value || 30),
            alert_webhook_url: document.getElementById("editWsAlertWebhook").value.trim(),
            alert_threshold: Number(document.getElementById("editWsAlertThreshold").value || 10),
            backup_upstream_url: document.getElementById("editWsBackupUrl").value.trim(),
            maintenance_mode: document.getElementById("editWsMaintenance").checked,
            auto_ban_enabled: document.getElementById("editWsAutoBan").checked,
            auto_ban_threshold: Number(document.getElementById("editWsBanThreshold").value || 15),
            auto_ban_minutes: Number(document.getElementById("editWsBanMinutes").value || 15),
            keep_alive_enabled: document.getElementById("editWsKeepAlive").checked,
            keep_alive_path: document.getElementById("editWsKeepAlivePath").value.trim() || "/health",
          }),
        });
        notify("Workspace settings updated");
        await loadWorkspaces();
      } catch (e) { notify(e.message, true); }
    }

    async function addUpstream() {
      try {
        await api(`/workspaces/${activeWorkspaceId}/upstreams`, {
          method: "POST",
          body: JSON.stringify({ url: document.getElementById("upstreamUrl").value.trim() }),
        });
        notify("Backend origin registered & SSRF-validated");
        await loadWorkspaceDetails();
      } catch (e) { notify(e.message, true); }
    }

    async function deleteUpstream(id) {
      await api(`/workspaces/${activeWorkspaceId}/upstreams/${id}`, { method: "DELETE" });
      notify("Upstream disabled");
      await loadWorkspaceDetails();
    }

    async function addPolicy() {
      try {
        await api(`/workspaces/${activeWorkspaceId}/policies`, {
          method: "POST",
          body: JSON.stringify({
            name: document.getElementById("polName").value.trim(),
            role: document.getElementById("polRole").value.trim(),
            resource: document.getElementById("polResource").value.trim(),
            action: document.getElementById("polAction").value,
            effect: document.getElementById("polEffect").value,
            priority: Number(document.getElementById("polPriority").value || 10),
          }),
        });
        notify("Policy added");
        await loadWorkspaceDetails();
      } catch (e) { notify(e.message, true); }
    }

    async function deletePolicy(id) {
      await api(`/workspaces/${activeWorkspaceId}/policies/${id}`, { method: "DELETE" });
      notify("Policy deleted");
      await loadWorkspaceDetails();
    }

    let pendingRawKey = "";

    function openApiKeyModal(rawKey, keyName) {
      pendingRawKey = rawKey;
      document.getElementById("modalKeyName").textContent = keyName || "API Key";
      document.getElementById("modalKeyValue").textContent = rawKey;
      const copyBtn = document.getElementById("modalCopyBtn");
      copyBtn.textContent = "Copy Key";
      document.getElementById("apiKeyModal").classList.remove("hidden");
    }

    function copyModalKey() {
      if (!pendingRawKey) return;
      copyText(pendingRawKey);
      const copyBtn = document.getElementById("modalCopyBtn");
      copyBtn.textContent = "Copied!";
      setTimeout(() => { copyBtn.textContent = "Copy Key"; }, 2000);
    }

    function closeApiKeyModal() {
      pendingRawKey = "";
      const valEl = document.getElementById("modalKeyValue");
      if (valEl) valEl.textContent = "";
      const modal = document.getElementById("apiKeyModal");
      if (modal) modal.classList.add("hidden");
    }

    async function createApiKey() {
      try {
        const nameInput = document.getElementById("keyName");
        const daysInput = document.getElementById("keyDays");
        const keyName = nameInput.value.trim();
        const days = daysInput.value;
        const created = await api(`/workspaces/${activeWorkspaceId}/api-keys`, {
          method: "POST",
          body: JSON.stringify({
            name: keyName,
            role: document.getElementById("keyRole").value.trim(),
            expires_in_days: days ? Number(days) : null,
          }),
        });
        nameInput.value = "";
        daysInput.value = "";
        openApiKeyModal(created.raw_key, created.name);
        await loadWorkspaceDetails();
      } catch (e) { notify(e.message, true); }
    }

    async function revokeKey(id) {
      await api(`/workspaces/${activeWorkspaceId}/api-keys/${id}`, { method: "DELETE" });
      notify("API key revoked immediately");
      await loadWorkspaceDetails();
    }

    async function rotateSecret() {
      try {
        await api(`/workspaces/${activeWorkspaceId}/secret/rotate`, { method: "POST" });
        notify("Signing secret rotated");
        await loadWorkspaceDetails();
      } catch (e) { notify(e.message, true); }
    }

    async function addMember() {
      try {
        await api(`/workspaces/${activeWorkspaceId}/members`, {
          method: "POST",
          body: JSON.stringify({
            username: document.getElementById("memberUsername").value.trim(),
            role: document.getElementById("memberRole").value,
          }),
        });
        notify("Member updated");
        await loadWorkspaceDetails();
      } catch (e) { notify(e.message, true); }
    }

    async function revokeMember(userId) {
      await api(`/workspaces/${activeWorkspaceId}/members/${userId}`, { method: "DELETE" });
      notify("Member revoked immediately");
      await loadWorkspaceDetails();
    }

    function switchTab(id, btn) {
      closeApiKeyModal();
      document.querySelectorAll(".tabPanel").forEach((el) => el.classList.add("hidden"));
      document.querySelectorAll(".tab").forEach((el) => el.classList.remove("active"));
      document.getElementById(id).classList.remove("hidden");
      btn.classList.add("active");
    }

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeApiKeyModal();
        closeCreateWsModal();
      }
    });

    const SUN_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>`;
    const MOON_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`;

    function applyTheme(theme) {
      document.documentElement.setAttribute("data-theme", theme);
      localStorage.setItem("cs_theme", theme);
      const btn = document.getElementById("themeToggle");
      if (btn) {
        const isLight = theme === "light";
        btn.innerHTML = isLight ? MOON_ICON : SUN_ICON;
        const label = isLight ? "Switch to dark mode" : "Switch to light mode";
        btn.setAttribute("title", label);
        btn.setAttribute("aria-label", label);
      }
    }

    function toggleTheme() {
      const current = document.documentElement.getAttribute("data-theme") || "dark";
      applyTheme(current === "dark" ? "light" : "dark");
    }

    const savedTheme = localStorage.getItem("cs_theme")
      || (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
    applyTheme(savedTheme);

    document.querySelectorAll(".pw-toggle").forEach((btn) => { btn.innerHTML = EYE_OPEN_ICON; });
    initSession();

// ---- STRICT CSP EVENT DELEGATION (zero inline handlers) ----
const _ACTIONS = {
  toggleTheme: () => toggleTheme(),
  openAccountModal: () => openAccountModal(),
  logout: () => logout(),
  setAuthMode: (el) => setAuthMode(el.dataset.arg),
  togglePw: (el) => togglePasswordVisibility(el.dataset.target, el),
  switchTab: (el) => switchTab(el.dataset.tab, el),
  openCreateWsModal: () => openCreateWsModal(),
  copyElText: (el) => {
    const t = document.getElementById(el.dataset.target);
    if (t) copyText(t.textContent);
  },
  resetBreaker: () => resetBreaker(),
  updateWorkspace: () => updateWorkspace(),
  warmUpNow: () => warmUpNow(),
  sendTestAlert: () => sendTestAlert(),
  toggleWebhookVisibility: (el) => toggleWebhookVisibility(el),
  purgeCache: () => purgeCache(),
  addUpstream: () => addUpstream(),
  addPolicy: () => addPolicy(),
  createApiKey: () => createApiKey(),
  rotateSecret: () => rotateSecret(),
  copySnippet: (el) => copySnippet(el.dataset.target, el),
  addMember: () => addMember(),
  exportAuditCsv: () => exportAuditCsv(),
  loadWorkspaceDetails: () => loadWorkspaceDetails(),
  runSecurityCheck: () => runSecurityCheck(),
  closeCreateWsModal: () => closeCreateWsModal(),
  createWorkspace: () => createWorkspace(),
  copyModalKey: () => copyModalKey(),
  closeApiKeyModal: () => closeApiKeyModal(),
  copyRecoveryCodes: () => copyRecoveryCodes(),
  downloadRecoveryCodes: () => downloadRecoveryCodes(),
  closeRecoveryCodesModal: () => closeRecoveryCodesModal(),
  closeAccountModal: () => closeAccountModal(),
  logoutAllDevices: () => logoutAllDevices(),
  regenerateRecoveryCodes: () => regenerateRecoveryCodes(),
  start2faSetup: () => start2faSetup(),
  confirm2faEnable: () => confirm2faEnable(),
  disable2fa: () => disable2fa(),
  deleteUpstream: (el) => deleteUpstream(Number(el.dataset.id)),
  deletePolicy: (el) => deletePolicy(Number(el.dataset.id)),
  revokeKey: (el) => revokeKey(Number(el.dataset.id)),
  revokeMember: (el) => revokeMember(Number(el.dataset.id)),
};

document.addEventListener("click", (e) => {
  const backdrop = e.target.closest("[data-backdrop-close]");
  if (backdrop && e.target === backdrop) {
    const fn = _ACTIONS[backdrop.dataset.backdropClose];
    if (fn) fn(backdrop);
    return;
  }
  const el = e.target.closest("[data-action]");
  if (!el) return;
  const fn = _ACTIONS[el.dataset.action];
  if (fn) fn(el);
});

const _bind = (id, ev, fn) => {
  const node = document.getElementById(id);
  if (node) node.addEventListener(ev, fn);
};
_bind("loginForm", "submit", login);
_bind("twoFactorForm", "submit", verifyTwoFactor);
_bind("registerForm", "submit", registerUser);
_bind("recoverForm", "submit", recoverPassword);
_bind("changePwForm", "submit", changePassword);
_bind("regPassword", "input", (e) => updatePasswordStrength(e.target.value));
_bind("regPasswordConfirm", "input", checkPasswordMatch);
_bind("workspaceSelect", "change", (e) => selectWorkspace(e.target.value));
_bind("auditDecisionFilter", "change", loadFilteredAudit);
_bind("auditSearchInput", "input", debouncedAuditSearch);
