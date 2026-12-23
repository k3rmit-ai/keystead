# 0040. Password health

- Status: Accepted
- Date: 2026-12-23
- Refines: [0002](0002-server-side-envelope-encryption.md), [0036](0036-breached-passwords-and-context-words.md), [0039](0039-password-policies.md)

## Context

Users and administrators want to see which stored passwords should
change: weak, used more than once, older than the policy allows, known
from breaches, or readable by someone who lost access. Decisions of
2026-12-23: online breach checks of vault passwords only where the
installation allows online checks and the tenant opts in (off); tenant
administrators see counts always and item titles only under
administrator visibility "allow".

## Decision

- **Analysis in the background worker** (`src/Vault/Health/HealthAnalyser.php`):
  queued when secrets change (`HealthTrigger` on the audit events
  `item.created`, `item.secrets_saved`, `item.version_restored`,
  `vault.imported`) and hourly for every tenant (`Maintenance\WorkerSchedule`),
  at most 500 items per run. The worker opens data keys with any
  principal's share (`ItemShares::systemDataKey`, like re-sealing) and
  reads the `password` field of the newest 50 versions; this is not
  audited, because nobody sees the values.
- **Stored per item** (`item_health`), never the password: a strength score
  0–4 (`PasswordStrength`, a documented heuristic: entropy of length and
  classes minus repeats, runs and the "word + digits" pattern), a reuse
  fingerprint HMAC-SHA-256(tenant, password) with a subkey of the root key
  (`Crypto\PasswordFingerprints`; recomputed after a root key rotation),
  since when the password is unchanged, and whether it is known from a
  breach (null when not checked). An unchanged password keeps its breach
  result.
- **Breach checks:** with a local list (`KEYSTEAD_BREACHED_PASSWORDS` = path)
  always; with `online` only where the tenant administrator switched it on
  (`/settings/health`, step-up, audited `tenant.vault_breach_check_changed`).
- **Overviews** (`HealthReport`): `/vault/health` for every user over the
  items they may read, reuse counted only among those (no hint about
  passwords elsewhere); `/settings/health` for tenant administrators over
  the tenant, titles only with visibility "allow". Categories: weak
  (score ≤ 1), reused, old (older than the effective policy's maximum age),
  breached, change recommended (`Item::rotationRecommended`, set when a
  principal loses a key share, ADR 0019; cleared when the password is
  saved). At most 10 000 items counted, 100 listed per category.

## Consequences

- With the root key and the database, an attacker could test guesses
  against fingerprints; that attacker can already decrypt the vault
  (ADR 0002), so nothing new is exposed.
- Results lag the change by the worker's queue time; the page says how
  many items are not analysed yet.
- The strength score is a heuristic, not a proof; it errs towards weak for
  common patterns.
