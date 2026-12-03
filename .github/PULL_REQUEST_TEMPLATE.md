## Summary
Describe what changed and why.

## Checklist
- [ ] Relative imports in `src/server/`, `src/shared/`, `src/cli.ts`, and `test/` use explicit `.ts` extensions and `import type` where applicable.
- [ ] No Node type-stripping unsupported syntax (`enum`, `namespace`, parameter properties).
- [ ] Tests run cleanly without external billing credentials (`npm run typecheck && npm test && npm run build`).
- [ ] No local database files (`data/`, `*.db`) committed.
