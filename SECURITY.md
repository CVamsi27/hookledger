# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` (`main`) | Yes |
| `< 1.0.0` | Upgrade to latest `1.0.x` |

---

## Reporting a Vulnerability

If you discover a security issue (HMAC bypass, SSRF bypass, secret decryption flaw, workspace isolation bug, or session/API-key auth bypass):

1. **Do not open a public GitHub issue** with exploit details.
2. Report privately via **GitHub Security Advisories** (`https://github.com/CVamsi27/hookledger/security/advisories/new`) or email the maintainer (`cvamsik99@gmail.com`).
3. Include affected files, reproduction steps, and potential impact. You will receive an acknowledgement within 48 hours.

---

## Self-Hosted Production Hardening Checklist

Before exposing HookLedger on a public URL or shared server:

1. Set `NODE_ENV=production` so dev convenience tokens (`devToken`) and fallback dev encryption keys are disabled.
2. Generate and set a strong 256-bit envelope KEK:
   ```bash
   export HOOKLEDGER_MASTER_KEY_V1="$(openssl rand -hex 32)"
   ```
3. Set an explicit cookie signing secret (`HOOKLEDGER_SESSION_SECRET`).
4. Enforce workspace authentication: `HOOKLEDGER_AUTH_MODE=required`, and configure `HOOKLEDGER_APP_URL`, `RESEND_API_KEY`, and `HOOKLEDGER_EMAIL_FROM` so magic sign-in emails link to your public HTTPS domain.
5. Enable DNS-validated SSRF protection on all outbound webhook, replay, snapshot, and redirect requests (this also disables the loopback `/api/demo/seed` sandbox by design):
   ```bash
   export HOOKLEDGER_EGRESS_MODE=strict
   ```
6. Terminate TLS (`HTTPS`) in front of HookLedger so session cookies, WebSocket CLI tunnels (`wss://`), and Bearer API keys are never sent in plaintext.
