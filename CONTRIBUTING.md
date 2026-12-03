# Contributing to HookLedger

Thank you for contributing to HookLedger! HookLedger is MIT-licensed and designed to run locally with zero external databases or third-party cloud accounts required.

---

## Local Development Prerequisites

- **Node.js `>= 24`** (uses built-in `node:sqlite` and native TypeScript type-stripping — no separate build step is needed to run the server or test suite)
- **npm** (`npm install`)

---

## Getting Started

```bash
git clone https://github.com/CVamsi27/hookledger.git
cd hookledger
npm install
npm run dev
```

- Web UI (Vite dev server): `http://127.0.0.1:4520`
- API & Ingest Server: `http://127.0.0.1:4521`

For zero-login local development against `ws_local_default`, start with:

```bash
HOOKLEDGER_AUTH_MODE=none npm run dev
```

---

## TypeScript & Runtime Conventions

Because `src/server/`, `src/shared/`, `src/cli.ts`, and `test/` execute directly in Node.js `>= 24` without transpilation:

1. **Explicit `.ts` extensions** on relative imports in server/shared/CLI/test files (`import { createApp } from "./app.ts"`).
2. **`import type`** for all type-only imports (`verbatimModuleSyntax: true`).
3. **No `enum`, `namespace`, or constructor parameter properties** (incompatible with Node native TypeScript stripping).
4. **Raw-byte HMAC safety:** signature verification must run against raw request bytes prior to JSON parsing, using `crypto.timingSafeEqual`.

---

## Verification Before Opening a PR

All pull requests run CI across TypeScript checking, the full `node:test` suite, and the Vite client build:

```bash
npm run typecheck
npm test
npm run build
```

Make sure no local SQLite artifacts (`data/`, `*.db*`) are committed, and keep tests self-contained without requiring live Stripe/Razorpay credentials.
