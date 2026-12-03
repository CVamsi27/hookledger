# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.5.x` (`main`) | Yes |
| `< 0.5.0` | Upgrade to latest `0.5.x` |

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
4. Enforce workspace authentication: `HOOKLEDGER_AUTH_MODE=required`.
5. Enable DNS-validated SSRF protection on all outbound webhook, replay, snapshot, and redirect requests:
   ```bash
   export HOOKLEDGER_EGRESS_MODE=strict
   ```
6. Terminate TLS (`HTTPS`) in front of HookLedger so session cookies and Bearer API keys are never sent in plaintext.
