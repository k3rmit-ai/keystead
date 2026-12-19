# 0015. Audit hash chains per tenant and for the platform

- Status: Accepted
- Date: 2026-12-19
- Refines: [0005](0005-multi-tenancy-from-v1.md) (own audit chain per tenant)

## Context

Every security-relevant change must leave a record that tenant and
platform administrators can trust, that never contains secrets, and whose
manipulation can be detected. Tenants must not see each other's records.

## Decision

- **Chains:** one per tenant (`audit_events`, `tenant_id` with
  `ON DELETE CASCADE`) and one for the platform (`platform_audit_events`).
  Platform administration (tenants created, disabled, enabled, deleted)
  goes to the platform chain, so a tenant's deletion stays on record after
  its own chain is gone.
- **Hashing:** each event stores the SHA-256 hash of its predecessor and its
  own hash over a canonical JSON array of all fields, including the chain
  ID, the sequence number and a format version. The first event links to a
  chain-specific genesis value. Unkeyed SHA-256 keeps the chains verifiable
  with standard tools and independent of key rotations.
- **Concurrency:** `audit_chain_heads` holds one row per chain with the last
  sequence number and hash. Appending locks that row (`SELECT … FOR UPDATE`),
  so writers are serialised per chain and chains never fork or have gaps.
  A missing head is created inside a savepoint, so a concurrent creator
  does not abort the caller's transaction.
- **Atomicity:** events are written in the caller's transaction. Modules
  that must not depend on the audit module (Tenancy) dispatch events inside
  their transactions; the audit module records them.
- **No secrets:** context is a flat map of scalar values; names that suggest
  secrets (`password`, `secret`, `token`, `seed`, `otp`, …) are refused,
  strings are length-limited and stripped of control characters. A test
  runs the secret-handling operations and searches every table and log for
  a plaintext marker and the root key.
- **Verification:** `keystead:audit:verify` recomputes every chain, reports
  the first broken event and prints each chain's last event number and hash
  as an anchor. `--expect=CHAIN=SEQ:HASH` checks anchors noted earlier.
- **Platform head** is created by the migration, so first platform events
  cannot race (gap locks on MySQL/MariaDB would deadlock). Tenant heads are
  created inside the tenant's creation transaction.
- **Context size** is capped at 8 KiB encoded, so it always fits the column
  and is never truncated.

## Consequences

- Detected: changed fields, removed or inserted events, events moved
  between chains, events cut off the end (head row).
- **Not prevented:** someone with write access to the database can rewrite
  a whole chain including its head. Anchors kept elsewhere detect that;
  forwarding events to a SIEM (phase 3) makes it hard to hide. A keyed MAC
  was considered: its key would sit on the same server and would have to
  survive root key rotations, so it adds little against that attacker.
- Appends to one chain are serialised; this bounds the audit write rate per
  tenant, which is far above what interactive use produces.
- Actors are the operating system user on the command line for now; web
  requests will record the signed-in user once login exists.
