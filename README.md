# SecureAuth — Login & Logout Panel with Persistent Backend

A modern, zero-dependency Login, Registration, and Logout portal with persistent backend credential storage. Runs natively on Windows PowerShell 5.1 (.NET Framework 4.8+)—no Node.js, Python, or external packages required.

## Quick Start

1. Double-click **`start.bat`**, or run in PowerShell:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\server.ps1 -Port 3000
   ```
2. Open **http://localhost:3000** in your browser.

## Project Structure

- `server.ps1` — Local HTTP backend server serving static files and REST auth APIs.
- `start.bat` — One-click Windows launcher.
- `public/index.html` — Sign In, Create Account, and authenticated Account Dashboard UI.
- `public/styles.css` — Responsive dark/light theme styling.
- `public/app.js` — Client-side authentication, session restore, profile, and password management.
- `data/users.json` — Created automatically on startup; stores registered accounts and login history.
- `data/sessions.json` — Created automatically on startup; stores hashed active session tokens.

## Security Design

- **No plaintext passwords:** Every account password is salted with 16 random bytes and hashed with **PBKDF2-HMAC-SHA256 (100,000 iterations)**. Constant-time comparison is used during verification.
- **Hashed session tokens:** Session tokens are 32 random bytes stored only as SHA-256 hashes inside `data/sessions.json`.
- **Safe cookies:** Sessions use `HttpOnly; SameSite=Lax` cookies (24-hour session or 7-day when "Keep me signed in" is checked).
- **Origin check & security headers:** Cross-origin state-changing requests are rejected with `403`, and static file serving blocks path traversal.
- **Safe API responses:** Salts, password hashes, and session token hashes are never sent back to the browser.

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Health check |
| `GET` | `/api/auth/me` | Restore active session and fetch profile |
| `POST` | `/api/auth/register` | Create account, save hashed credentials, and sign in |
| `POST` | `/api/auth/login` | Verify credentials, record login activity, and sign in |
| `POST` | `/api/auth/logout` | Delete current session token and clear cookie |
| `POST` | `/api/auth/logout-all` | Revoke all active sessions for the signed-in account |
| `POST` | `/api/auth/update-profile` | Update display name |
| `POST` | `/api/auth/change-password` | Verify current password, update hash, revoke other sessions |
