# 0004. Public repository under AGPL-3.0

- Status: Accepted
- Date: 2026-12-17

## Context

The in-app updater reads the GitHub Releases API. A private repository would
require every installation to hold a read token. On the GitHub Free plan,
environment secrets and required reviewers are only available for public
repositories (needed for ADR 0007).

## Decision

- The repository `k3rmit-ai/keystead` is public.
- Keystead is licensed under the GNU Affero General Public License v3.0.

## Consequences

- Installations can check for updates without credentials; private forks
  can still configure a token.
- The source is open to review, which suits a security product.
- Anyone offering a modified Keystead as a network service must publish
  their changes.
- We do not copy code from TeamPass (GPL-3.0); we only match its feature set.
