# Tenants

A tenant is one organisation on a Keystead installation: its own users,
groups, vault and keys. Users of a tenant sign in as `PREFIX\username`,
where the prefix is the tenant's NetBIOS domain name (ADR 0008).

Platform administrators manage tenants in the browser under
`/platform/tenants` (ADR 0028) or on the server's command line. Two settings
stay on the command line: the administrator visibility
(`keystead:tenant:admin-visibility`) and the sign-in source
(`keystead:tenant:sign-in`).

Run the commands as the deploy user on a VM, or in the `app` container with
Docker:

```sh
# VM
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:tenant:list

# Docker
docker compose exec app php bin/console keystead:tenant:list
```

## In the browser

Sign in at `/platform/login` as a platform administrator (created by
`keystead:setup` or `keystead:account:create --platform`). Every change asks
for a current code of your authenticator app; one code covers five minutes.

- **Tenants:** list with status, sign-in source, number of accounts and
  administrator visibility.
- **New tenant:** prefix and name; the administrator visibility follows the
  installation default chosen at `keystead:setup`.
- **Add an administrator:** creates a local tenant administrator and shows
  an activation code once; the person activates the account at `/activate`
  (password and two-step verification). In a tenant that signs in through a
  directory this needs extra local accounts to be allowed; otherwise use
  `keystead:account:create --emergency` on the server.
- **Disable / enable:** a disabled tenant keeps its data; nobody can sign in.
- **Delete:** only disabled tenants, after typing the prefix. All accounts,
  items, keys and audit events of the tenant are removed for good: back up
  the database first.
- **Audit log** (`/platform/audit`): the platform chain, filterable by
  action, actor and date, with a check of the hash chain. Changes made in the
  browser name the platform administrator as actor.

## Commands

| Command | Effect |
|---|---|
| `keystead:tenant:create PREFIX "Name" [--admin-visibility=deny\|allow]` | Creates an active tenant and its key (needs the root key, see [keys.md](keys.md)). |
| `keystead:tenant:list` | Lists all tenants with status, admin visibility and sign-in source. |
| `keystead:tenant:sign-in PREFIX [options]` | Shows or changes how the tenant's users sign in: purely local (default) or through a directory; see [accounts.md](accounts.md#sign-in-settings-per-tenant). |
| `keystead:tenant:disable PREFIX` | Nobody of the tenant can sign in; its queued background jobs are rejected. Data is kept. |
| `keystead:tenant:enable PREFIX` | Undoes `disable`. |
| `keystead:tenant:delete PREFIX --confirm=PREFIX` | Deletes a **disabled** tenant permanently, with its data and keys. |

Prefixes have 1 to 15 characters (letters, digits, `.`, `-`, `_`, starting
with a letter or digit), are unique and are compared without regard to
case. Use the tenant's NetBIOS domain name if it has an Active Directory;
otherwise pick a short code.

`--admin-visibility=allow` lets the tenant's administrators read every
secret of the tenant, personal items included; each access is audited. The
default is `deny`. The setting cannot be changed through the web interface
(ADR 0009).

Changing it later (`keystead:tenant:admin-visibility`) takes effect for
permissions at once; the item keys are re-sealed for (or taken from) the
administrator group by the background worker (`keystead-worker` service or
the compose `worker`). Make sure the worker runs; until it has processed
the job, administrators cannot yet open items after switching to `allow`
(ADR 0019).

## Isolation

Every table except a short, reviewed list carries `tenant_id`. The
application selects one tenant per request and per background job, and
database access outside that tenant fails. See ADR 0013 for the details and
the limits.
