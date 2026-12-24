# Audit log

Keystead records security-relevant changes in hash chains: one chain per
tenant and one for the platform (ADR 0015). Each record contains who acted,
what happened, on which object, when, from which address, and a few details;
never a secret.

Recorded so far:

| Chain | Events |
|---|---|
| platform | `tenant.created`, `tenant.disabled`, `tenant.enabled`, `tenant.deleted` |
| platform | `platform_admin.created`, `platform_admin.login.succeeded`, `platform_admin.login.failed`, `platform_admin.account.locked`, `platform_admin.second_factor.enabled`, `platform_admin.logout`, … |
| platform | `tenant.backup_created`, `tenant.backup_failed` (file, size, rows, check result or reason), `tenant.restored` (also in the tenant's chain, after the restored events) (since 0.9, [backups.md](backups.md)) |
| platform and tenant | `access.denied`: a signed-in account was refused a page (HTTP 403) in the administration or platform area, with route and method; at most one per account and route per minute; platform administrators in the platform chain, everyone else in their tenant's chain (since 0.9) |
| tenant | `tenant.created`, `tenant_key.rotated`, `tenant_key.deleted`, `tenant_key.rewrapped`, `account.created`, `login.succeeded`, `login.failed`, `account.locked`, `recovery_code.used`, `second_factor.enabled`, `account.unlocked`, `account.second_factor.reset`, `session.logout` |

Further events come with their features (vault, directory, imports,
updates: `item.*`, `folder.*`, `directory.*`, `vault.imported`, `update.*`,
`audit.exported`, …).

## In the browser

- **Tenant administrators:** *Administration → Audit log* (`/settings/audit`)
  shows the tenant's chain, newest first, filterable by action (exact, or a
  prefix ending in a dot such as `item.`), actor and date (UTC), with a
  check of the hash chain. *Download CSV* exports the filtered events (at
  most 50 000; narrow the filter for more). The export needs a current code
  from the authenticator app and is itself recorded as `audit.exported`.
  Cells that a spreadsheet would read as a formula start with an apostrophe.
- **Platform administrators:** *Audit log* (`/platform/audit`) shows the
  platform chain the same way (ADR 0028).

## Verify

```sh
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:audit:verify
```

The command checks every chain and prints, per chain, the number and hash
of the last event. Note these anchors somewhere outside the server (a
ticket, an e-mail, your SIEM) from time to time, for example
`platform=42:3f9a…` and `ACME=17:b2c4…`. Later, pass them back:

```sh
bin/console keystead:audit:verify --expect=platform=42:3f9a… --expect=ACME=17:b2c4…
```

The check fails if the event with that number no longer has that hash. The
chains alone cannot reveal a complete rewrite by someone with database
access; the anchors can.

Deleting a tenant deletes its chain; the platform chain keeps the record of
the deletion.
