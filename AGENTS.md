# Contributing notes

## Before finishing

```bash
npm run typecheck && npm test && npm run build && node scripts/smoke.mjs
```

## Rules

- Node 26.14.0 only, latest TypeScript. Never downgrade; fix the tooling.
- No runtime dependencies in `src`. Use Node's built-in `crypto.subtle` and `fetch`.
- Exports in `src` need explicit types (`isolatedDeclarations`).
- Android accepts exactly one flow: `playIntegrity` or `keyAttestation`.
- Bad config throws `misconfigured` from `createAppCheck`. Bad client input returns a 4xx `AppCheckError`, never a 500.
- English only. Keep README.md short; option docs go in `src/config.ts`.
- New example file types must be added to `files` in `package.json`.

## Keep in sync

- Routes and request fields: `src/app-check.ts` (`handle`, `ROUTES`), `src/config.ts` (`AppCheckRoute`), the Kotlin and Swift clients in `examples/`. The clients are not compiled in CI.
- `examples/cloudflare` (Hono on Workers) has its own `package.json` and is not built or tested in CI: after an API change, run `npm install && npm run typecheck` there. `src` stays free of Workers-specific code.
- Do not change `app-check-proof:v1`, `app-check:play-integrity:v1`, `app-check:challenge:v1:` or the token issuer `'app-check'`: clients and issued tokens depend on them.
- Proof message: `createProofMessage` and `proofAuthorizationDigest` in `src/proof.ts` and the Swift and Kotlin clients. The test vector in `test/proof.test.ts` is repeated in the clients' comments.
- Stored key records (`IosKeyRecord`, `AndroidKeyRecord`): old records must keep working or get `reattestation_required`.
- Documentation: `docs/` (Astro Starlight site on GitHub Pages, own `package.json`, built by `docs.yml`, not by CI) and the agent skill in `skills/chillcrab-app-check/` describe the API, options, routes, error codes and client usage. After changing any of those, update both, and run `npm install && npm run build` in `docs/` (dead links fail the build).
- Package name `@chillcrab/app-check` also appears in `tsconfig.json`, `vitest.config.ts`, `examples/backend`, `examples/cloudflare` and `ci.yml`.

## Tests

- Fakes: `test/helpers.ts`. Real Apple/Google data: `test/fixtures` (never edit; sources in `SOURCES.md`).
