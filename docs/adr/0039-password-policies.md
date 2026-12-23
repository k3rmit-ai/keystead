# 0039. Password policies for vault items

- Status: Accepted
- Date: 2026-12-23

## Context

Organisations want the passwords their teams store to follow rules
(length, character classes, regular change). Milestone 0.8, step 14.2.
Keystead account passwords have their own rules (ADR 0016, 0036); this is
about the passwords kept in the vault.

## Decision

- **Policies** (`password_policies`): one default per tenant and one per
  shared top-level folder, which replaces the default for that folder and
  everything below it. Personal folders follow the default. Rules: minimum
  length (8 to 128 characters), required lower-case letters, capitals,
  digits, symbols (Unicode classes), an optional maximum age (1 to 3650
  days, evaluated by the password health overview, ADR 0040) and a mode:
  **warn** (saved after the user confirms) or **block** (not saved).
- **Where they apply:** the `password` field of every item type, when a
  password is new or changed (`Vault::createItem`, `Vault::saveSecretsIfChanged`,
  `src/Vault/Policy/PasswordPolicies.php`). Existing passwords never block
  editing the rest of an item; restoring an earlier version is not
  checked (a deliberate step back). Imports are never refused; the
  preview counts the passwords that break the policy.
- **Generator:** the item form starts the generator at the policy's
  minimum length (at least 20) and keeps the required classes on; the
  generator always includes one character of each chosen class.
- **Administration:** tenant administrators at `/settings/password-policies`
  with a second-factor confirmation; changes and removals audited
  (`password_policy.changed`, `password_policy.removed`) with the rules,
  never passwords. Deleting a folder deletes its policy.

## Consequences

- The check runs on the server, so API or form manipulation cannot avoid
  it; a user with write access in warn mode can still save a weak
  password, which the audit log and the health overview show.
- No command line for policies yet; administrators use the web.
