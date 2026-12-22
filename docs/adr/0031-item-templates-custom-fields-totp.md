# 0031. Item templates, custom fields and TOTP codes

- Status: Accepted
- Date: 2026-12-22
- Refines: [0010](0010-searchable-metadata.md), [0018](0018-vault-data-model.md), [0020](0020-vault-web-interface.md), [0027](0027-import.md)

## Context

Phase 2 starts with vault content: items other than logins and notes (cards,
keys, servers, ...), fields the user defines, and one-time codes for sites
protected with TOTP. Imports already store a TOTP secret (`totp`), further
URLs and the importer's custom fields as additional secret fields, without
their original labels (ADR 0027).

## Decision

- **Templates** are new item types: `card`, `bank`, `ssh_key`, `api_key`,
  `server`, `database`, `wifi`, `license` and `identity`, next to `login`
  and `note`. A template (`src/Vault/Domain/ItemTemplate.php`) lists its
  fields in display order with a kind (text, secret, multi-line text,
  multi-line secret, TOTP) and says whether the item uses the user name and
  URL metadata, under which label.
- **What stays searchable:** only title, user name, URL and tags (ADR 0010).
  Every template field is a secret field, encrypted like a password, even
  when it is shown unmasked (card holder, IBAN, host): a template never
  widens the plaintext metadata. The kind only decides how a field is
  entered and shown.
- **Custom fields:** up to 20 per item, each with a label (at most 64
  characters), a value and a "masked" flag. Values are stored as secret
  fields `custom_1` … `custom_20`; labels, order and flags as the secret
  field `custom_fields` (JSON), so labels are encrypted as well. Extra
  secret fields of earlier imports appear as custom fields labelled with
  their stored name and become regular custom fields at the next save.
- **TOTP:** the secret field `totp` holds an `otpauth://totp/` URI or a
  Base32 secret (SHA-1, SHA-256 or SHA-512, 6 to 8 digits, period 15 to 120
  seconds), validated when saved; HOTP (counter based) is refused. After
  the audited reveal the browser computes the current code with Web Crypto
  (`assets/src/lib/totp.ts`) and refreshes it until the secrets are hidden
  again; the server never logs or audits codes.
- The type of an item is fixed when it is created.

## Consequences

- No schema change: templates and custom fields are secret fields of the
  existing model, so versions, key shares, re-sealing, history and import
  work unchanged.
- Searching for a card holder or an IBAN is not possible; this is the
  price of keeping them encrypted.
- Revealing a TOTP item hands the seed to the browser, as revealing a
  password hands over the password; the reveal is audited and limited like
  every other.
