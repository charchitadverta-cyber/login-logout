(() => {
  'use strict';

  const THEME_KEY = 'secureauth_theme';

  // Elements
  const bootLoader = document.getElementById('bootLoader');
  const authView = document.getElementById('authView');
  const dashboardView = document.getElementById('dashboardView');
  const toastContainer = document.getElementById('toastContainer');

  // Theme toggles
  const authThemeToggle = document.getElementById('authThemeToggle');
  const dashThemeToggle = document.getElementById('dashThemeToggle');

  // Auth tabs & forms
  const segmentedTabs = document.querySelector('.segmented-tabs');
  const loginTab = document.getElementById('loginTab');
  const registerTab = document.getElementById('registerTab');
  const loginForm = document.getElementById('loginForm');
  const registerForm = document.getElementById('registerForm');
  const switchToRegister = document.getElementById('switchToRegister');
  const switchToLogin = document.getElementById('switchToLogin');
  const authAlert = document.getElementById('authAlert');
  const authAlertText = document.getElementById('authAlertText');

  // Auth inputs
  const loginEmail = document.getElementById('loginEmail');
  const loginPassword = document.getElementById('loginPassword');
  const loginRemember = document.getElementById('loginRemember');
  const loginSubmit = document.getElementById('loginSubmit');

  const registerName = document.getElementById('registerName');
  const registerEmail = document.getElementById('registerEmail');
  const registerPassword = document.getElementById('registerPassword');
  const registerConfirm = document.getElementById('registerConfirm');
  const registerRemember = document.getElementById('registerRemember');
  const registerSubmit = document.getElementById('registerSubmit');
  const registerStrengthLabel = document.getElementById('registerStrengthLabel');
  const registerStrengthBars = registerForm.querySelector('.strength-bars');

  // Dashboard elements
  const navAvatar = document.getElementById('navAvatar');
  const navUserName = document.getElementById('navUserName');
  const heroAvatar = document.getElementById('heroAvatar');
  const welcomeHeading = document.getElementById('welcomeHeading');
  const welcomeEmail = document.getElementById('welcomeEmail');
  const statAlgorithm = document.getElementById('statAlgorithm');
  const statLastLogin = document.getElementById('statLastLogin');
  const statSessionExpiry = document.getElementById('statSessionExpiry');
  const statCreatedAt = document.getElementById('statCreatedAt');
  const statActiveSessions = document.getElementById('statActiveSessions');
  const statRemember = document.getElementById('statRemember');
  const historyList = document.getElementById('historyList');

  const logoutBtn = document.getElementById('logoutBtn');
  const logoutAllBtn = document.getElementById('logoutAllBtn');

  const profileForm = document.getElementById('profileForm');
  const profileName = document.getElementById('profileName');
  const saveProfileBtn = document.getElementById('saveProfileBtn');

  const passwordForm = document.getElementById('passwordForm');
  const currentPassword = document.getElementById('currentPassword');
  const newPassword = document.getElementById('newPassword');
  const changePwBtn = document.getElementById('changePwBtn');
  const changeStrengthBars = document.getElementById('changeStrengthBars');
  const changeStrengthLabel = document.getElementById('changeStrengthLabel');
  const pwAlert = document.getElementById('pwAlert');
  const pwAlertText = document.getElementById('pwAlertText');

  let currentUser = null;

  // --- Theme ---
  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch (_) {}
  }

  function initTheme() {
    let saved = 'dark';
    try {
      const stored = localStorage.getItem(THEME_KEY);
      if (stored === 'light' || stored === 'dark') {
        saved = stored;
      }
    } catch (_) {}
    applyTheme(saved);
  }

  function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme');
    applyTheme(current === 'light' ? 'dark' : 'light');
  }

  // --- Helpers ---
  function showToast(message, type = 'info') {
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    toastContainer.appendChild(toast);

    setTimeout(() => {
      toast.classList.add('leaving');
      setTimeout(() => toast.remove(), 220);
    }, 3400);
  }

  function showAlert(box, textEl, message, type = 'error') {
    box.classList.remove('hidden', 'alert-error', 'alert-success');
    box.classList.add(type === 'success' ? 'alert-success' : 'alert-error');
    textEl.textContent = message;
  }

  function hideAlert(box) {
    box.classList.add('hidden');
  }

  function setButtonLoading(button, loading) {
    const spinner = button.querySelector('.btn-spinner');
    const label = button.querySelector('.btn-label');
    button.disabled = loading;
    if (spinner) spinner.classList.toggle('hidden', !loading);
    if (label) label.style.opacity = loading ? '0.85' : '1';
  }

  function getInitials(name) {
    if (!name) return 'U';
    const parts = name.trim().split(/\s+/).slice(0, 2);
    return parts.map((p) => p[0].toUpperCase()).join('') || 'U';
  }

  function formatDateTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '—';
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  }

  function formatDateOnly(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '—';
    return d.toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  }

  function evaluatePasswordStrength(pw) {
    if (!pw) return { score: 0, label: 'Enter 8+ characters' };
    let score = 0;
    if (pw.length >= 8) score++;
    if (pw.length >= 12) score++;
    if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
    if (/\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)) score++;
    if (pw.length < 8) score = Math.min(score, 1);

    const labels = ['Too short', 'Weak', 'Fair', 'Good', 'Strong'];
    return { score: Math.max(score, 1), label: labels[Math.max(score, 1)] };
  }

  function updateStrengthMeter(pw, barsEl, labelEl) {
    const result = evaluatePasswordStrength(pw);
    barsEl.setAttribute('data-score', String(result.score));
    labelEl.textContent = result.label;
  }

  async function apiRequest(url, options = {}) {
    const config = {
      method: options.method || 'GET',
      credentials: 'same-origin',
      headers: {
        Accept: 'application/json',
        ...(options.body ? { 'Content-Type': 'application/json' } : {}),
        ...(options.headers || {}),
      },
      ...(options.body ? { body: JSON.stringify(options.body) } : {}),
    };

    const res = await fetch(url, config);
    let data = {};
    try {
      data = await res.json();
    } catch (_) {}

    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  // --- View Switching ---
  function switchAuthMode(mode) {
    hideAlert(authAlert);
    const isRegister = mode === 'register';
    segmentedTabs.classList.toggle('register-active', isRegister);
    loginTab.classList.toggle('active', !isRegister);
    registerTab.classList.toggle('active', isRegister);
    loginTab.setAttribute('aria-selected', String(!isRegister));
    registerTab.setAttribute('aria-selected', String(isRegister));

    loginForm.classList.toggle('hidden', isRegister);
    registerForm.classList.toggle('hidden', !isRegister);

    setTimeout(() => {
      if (isRegister) {
        registerName.focus();
      } else {
        loginEmail.focus();
      }
    }, 30);
  }

  function renderHistory(items) {
    historyList.textContent = '';
    const list = Array.isArray(items) ? items : [];
    if (list.length === 0) {
      const empty = document.createElement('li');
      empty.className = 'history-item';
      const span = document.createElement('span');
      span.className = 'history-client';
      span.textContent = 'No recent activity recorded yet.';
      empty.appendChild(span);
      historyList.appendChild(empty);
      return;
    }

    list.forEach((entry) => {
      const li = document.createElement('li');
      li.className = 'history-item';

      const main = document.createElement('div');
      main.className = 'history-main';

      const dot = document.createElement('span');
      dot.className = 'history-dot';
      const actionText = String(entry.action || 'Event');
      if (/out/i.test(actionText)) dot.classList.add('is-logout');
      else if (/creat/i.test(actionText)) dot.classList.add('is-create');
      else if (/password|profile/i.test(actionText)) dot.classList.add('is-security');

      const info = document.createElement('div');
      info.style.minWidth = '0';

      const title = document.createElement('div');
      title.className = 'history-action';
      title.textContent = actionText;

      const client = document.createElement('div');
      client.className = 'history-client';
      client.textContent = String(entry.client || 'Browser');

      info.appendChild(title);
      info.appendChild(client);
      main.appendChild(dot);
      main.appendChild(info);

      const time = document.createElement('span');
      time.className = 'history-time';
      time.textContent = formatDateTime(entry.timestamp);

      li.appendChild(main);
      li.appendChild(time);
      historyList.appendChild(li);
    });
  }

  function renderDashboard(user, session) {
    currentUser = user;
    const initials = getInitials(user.name);
    navAvatar.textContent = initials;
    heroAvatar.textContent = initials;
    navUserName.textContent = user.name;
    welcomeHeading.textContent = `Welcome back, ${user.name}`;
    welcomeEmail.textContent = user.email;
    profileName.value = user.name;

    const iterText = user.iterations ? `${Number(user.iterations).toLocaleString()} rounds` : '';
    statAlgorithm.textContent = [user.algorithm || 'PBKDF2-SHA256', iterText].filter(Boolean).join(' · ');
    statLastLogin.textContent = formatDateTime(user.lastLoginAt);
    statCreatedAt.textContent = formatDateOnly(user.createdAt);

    if (session) {
      statActiveSessions.textContent = String(session.activeSessions || 1);
      statRemember.textContent = session.remember ? 'Remembered (7d cookie)' : 'Session cookie (24h)';
      statSessionExpiry.textContent = `Expires ${formatDateTime(session.expiresAt)}`;
    }

    renderHistory(user.loginHistory);

    bootLoader.classList.add('hidden');
    authView.classList.add('hidden');
    authThemeToggle.classList.add('hidden');
    dashboardView.classList.remove('hidden');
  }

  function showAuthScreen(mode = 'login') {
    currentUser = null;
    bootLoader.classList.add('hidden');
    dashboardView.classList.add('hidden');
    authView.classList.remove('hidden');
    authThemeToggle.classList.remove('hidden');
    switchAuthMode(mode);
  }

  // --- Password Visibility Toggles ---
  document.querySelectorAll('.toggle-pw').forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('data-target');
      const input = document.getElementById(targetId);
      if (!input) return;
      const isHidden = input.type === 'password';
      input.type = isHidden ? 'text' : 'password';
      btn.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
      btn.querySelector('.eye-open').classList.toggle('hidden', isHidden);
      btn.querySelector('.eye-closed').classList.toggle('hidden', !isHidden);
    });
  });

  // --- Event Handlers ---
  authThemeToggle.addEventListener('click', toggleTheme);
  dashThemeToggle.addEventListener('click', toggleTheme);

  loginTab.addEventListener('click', () => switchAuthMode('login'));
  registerTab.addEventListener('click', () => switchAuthMode('register'));
  switchToRegister.addEventListener('click', () => switchAuthMode('register'));
  switchToLogin.addEventListener('click', () => switchAuthMode('login'));

  registerPassword.addEventListener('input', () => {
    updateStrengthMeter(registerPassword.value, registerStrengthBars, registerStrengthLabel);
  });

  newPassword.addEventListener('input', () => {
    updateStrengthMeter(newPassword.value, changeStrengthBars, changeStrengthLabel);
  });

  // Login Submit
  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    hideAlert(authAlert);

    const email = loginEmail.value.trim();
    const password = loginPassword.value;
    if (!email || !password) {
      showAlert(authAlert, authAlertText, 'Please enter both your email and password.');
      return;
    }

    setButtonLoading(loginSubmit, true);
    try {
      const data = await apiRequest('/api/auth/login', {
        method: 'POST',
        body: {
          email,
          password,
          remember: loginRemember.checked,
        },
      });
      loginPassword.value = '';
      renderDashboard(data.user, data.session);
      showToast('Signed in successfully!', 'success');
    } catch (err) {
      showAlert(authAlert, authAlertText, err.message);
    } finally {
      setButtonLoading(loginSubmit, false);
    }
  });

  // Register Submit
  registerForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    hideAlert(authAlert);

    const name = registerName.value.trim();
    const email = registerEmail.value.trim();
    const password = registerPassword.value;
    const confirm = registerConfirm.value;

    if (!name) {
      showAlert(authAlert, authAlertText, 'Please enter your full name.');
      return;
    }
    if (!email) {
      showAlert(authAlert, authAlertText, 'Please enter a valid email address.');
      return;
    }
    if (password.length < 8) {
      showAlert(authAlert, authAlertText, 'Password must be at least 8 characters long.');
      return;
    }
    if (password !== confirm) {
      showAlert(authAlert, authAlertText, 'Passwords do not match.');
      return;
    }

    setButtonLoading(registerSubmit, true);
    try {
      const data = await apiRequest('/api/auth/register', {
        method: 'POST',
        body: {
          name,
          email,
          password,
          remember: registerRemember.checked,
        },
      });
      registerPassword.value = '';
      registerConfirm.value = '';
      updateStrengthMeter('', registerStrengthBars, registerStrengthLabel);
      renderDashboard(data.user, data.session);
      showToast('Account created & credentials saved securely!', 'success');
    } catch (err) {
      showAlert(authAlert, authAlertText, err.message);
    } finally {
      setButtonLoading(registerSubmit, false);
    }
  });

  // Logout
  logoutBtn.addEventListener('click', async () => {
    logoutBtn.disabled = true;
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
      showAuthScreen('login');
      showToast('You have been logged out.', 'info');
    } catch (err) {
      showToast(err.message || 'Logout failed.', 'error');
    } finally {
      logoutBtn.disabled = false;
    }
  });

  // Logout All Devices
  logoutAllBtn.addEventListener('click', async () => {
    logoutAllBtn.disabled = true;
    try {
      await apiRequest('/api/auth/logout-all', { method: 'POST' });
      showAuthScreen('login');
      showToast('Signed out from all devices.', 'info');
    } catch (err) {
      showToast(err.message || 'Could not revoke sessions.', 'error');
    } finally {
      logoutAllBtn.disabled = false;
    }
  });

  // Update Profile Name
  profileForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = profileName.value.trim();
    if (!name) {
      showToast('Display name cannot be empty.', 'error');
      return;
    }
    setButtonLoading(saveProfileBtn, true);
    try {
      const data = await apiRequest('/api/auth/update-profile', {
        method: 'POST',
        body: { name },
      });
      currentUser = data.user;
      const initials = getInitials(data.user.name);
      navAvatar.textContent = initials;
      heroAvatar.textContent = initials;
      navUserName.textContent = data.user.name;
      welcomeHeading.textContent = `Welcome back, ${data.user.name}`;
      renderHistory(data.user.loginHistory);
      showToast('Display name saved.', 'success');
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      setButtonLoading(saveProfileBtn, false);
    }
  });

  // Change Password
  passwordForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    hideAlert(pwAlert);

    const currPw = currentPassword.value;
    const nextPw = newPassword.value;
    if (!currPw || !nextPw) {
      showAlert(pwAlert, pwAlertText, 'Please fill in both password fields.');
      return;
    }
    if (nextPw.length < 8) {
      showAlert(pwAlert, pwAlertText, 'New password must be at least 8 characters long.');
      return;
    }

    setButtonLoading(changePwBtn, true);
    try {
      const data = await apiRequest('/api/auth/change-password', {
        method: 'POST',
        body: {
          currentPassword: currPw,
          newPassword: nextPw,
        },
      });
      currentPassword.value = '';
      newPassword.value = '';
      updateStrengthMeter('', changeStrengthBars, changeStrengthLabel);
      statActiveSessions.textContent = String(data.activeSessions || 1);
      renderHistory(data.user.loginHistory);
      showAlert(pwAlert, pwAlertText, data.message || 'Password updated.', 'success');
      showToast('Password updated securely!', 'success');
    } catch (err) {
      showAlert(pwAlert, pwAlertText, err.message);
    } finally {
      setButtonLoading(changePwBtn, false);
    }
  });

  // --- Boot: Restore Active Session ---
  async function boot() {
    initTheme();
    try {
      const data = await apiRequest('/api/auth/me');
      renderDashboard(data.user, data.session);
    } catch (_) {
      showAuthScreen('login');
    }
  }

  boot();
})();
