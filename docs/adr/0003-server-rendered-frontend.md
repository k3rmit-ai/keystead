# 0003. Server-rendered frontend with Twig, Stimulus and Turbo

- Status: Accepted
- Date: 2026-12-17

## Context

Because of ADR 0002, the browser does not perform cryptography. A single-page
application would add a large JavaScript dependency tree without a
functional need.

## Decision

- Pages are rendered with Twig. Interactivity uses Stimulus and Turbo, with
  small TypeScript modules where needed.
- Assets are built with Symfony AssetMapper where possible to keep the npm
  dependency tree small. Tooling (TypeScript compiler, ESLint, Playwright)
  stays a development dependency.
- Secret values never appear in rendered HTML. They are fetched one at a time
  on explicit user action through a `Cache-Control: no-store` endpoint, are
  audited, and pages showing them are excluded from Turbo's cache.
- A strict Content Security Policy with nonces; no inline scripts or
  `eval`.

## Consequences

- Smaller supply-chain surface and simpler CSP.
- A future end-to-end vault (see ADR 0002) would need client-side
  cryptography and may require revisiting this decision.
