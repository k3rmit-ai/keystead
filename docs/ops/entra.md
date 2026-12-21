# Sign-in with Microsoft Entra ID (beta)

A tenant can sign in with Microsoft Entra ID (formerly Azure AD): people use
their Microsoft account, with your MFA and Conditional Access policies.
Keystead talks only to the Microsoft sign-in and Graph hosts of the chosen
cloud. Background: [ADR 0026](../adr/0026-entra-id-sign-in.md).

## 1. Register the app in your Entra ID

In the Entra admin center (as at least Application Administrator):

1. **App registrations → New registration**
   - Name: for example `Keystead`.
   - Supported account types: **Accounts in this organizational directory
     only** (single tenant). Keystead refuses multi-tenant apps.
   - Redirect URI: platform **Web**, `https://<your keystead host>/login/entra/callback`.
2. Note the **Application (client) ID** and the **Directory (tenant) ID**
   from the overview.
3. **Certificates & secrets**:
   - preferred: **Certificates → Upload certificate** with the public
     certificate of a key pair you create, for example
     `openssl req -x509 -newkey rsa:3072 -nodes -days 730 -subj "/CN=Keystead" -keyout entra.key -out entra.crt`;
   - or **Client secrets → New client secret**; note the value and its
     expiry date.
4. **API permissions → Add a permission → Microsoft Graph → Application
   permissions**: `User.Read.All` and `GroupMember.Read.All`, then **Grant
   admin consent**. The delegated `openid`, `profile` and `email` for the
   sign-in need no consent from administrators.
5. Optional: **Token configuration** is not needed; Keystead reads groups
   through Graph, not from the token.

## 2. Configure Keystead

Set `DEFAULT_URI` in the environment (`shared/config/.env.local` or the
Compose `.env`) to Keystead's public address, for example
`DEFAULT_URI=https://keystead.example.com`. Keystead builds the redirect URI
from it, not from the request's Host header; it must match the redirect URI
registered in step 1.

On the server:

```sh
bin/console keystead:entra:configure ACME \
  --entra-tenant=<Directory (tenant) ID> --client-id=<Application (client) ID> \
  --certificate=/root/entra.crt --private-key=/root/entra.key
# or, with a client secret (asked, never an argument):
bin/console keystead:entra:configure ACME --entra-tenant=... --client-id=... \
  --client-secret --secret-expires=2027-06-30
bin/console keystead:entra:test ACME
```

The private key or secret is stored encrypted with the tenant key; delete
the key file afterwards. Clouds other than the global one: `--cloud=us_government`
or `--cloud=china`.

Then switch the tenant (it needs an active local emergency administrator):

```sh
bin/console keystead:tenant:sign-in ACME --source=entra
```

## 3. Signing in

On the sign-in page people choose **Sign in with Microsoft**, enter the
domain (the tenant prefix, `ACME`) and sign in at Microsoft. At the first
sign-in Keystead creates their account, bound to their Entra object id, so
a changed name or UPN keeps the account.

- Entra accounts cannot sign in with a password in Keystead.
- Emergency administrators sign in with their local password as before.
- Tenant administrators need Keystead two-step verification for their
  changes; they set it up at their first sign-in.
- Groups: map Entra groups to roles or Keystead groups as described in
  [directory.md](directory.md) (by group object id).
- Running sessions are checked against Graph every five minutes: an account
  disabled or deleted in Entra loses its Keystead session within five
  minutes.

## Synchronisation and administration

Every 15 minutes Keystead compares its Entra accounts with Entra ID through
Graph, with the same rules as for Active Directory and LDAP
([directory.md](directory.md#synchronisation-and-offboarding)):

- people disabled (`accountEnabled = false`) or deleted in Entra lose access;
  if Entra enables them again, they get access back (unless an administrator
  disabled them in Keystead);
- names, display names and e-mail addresses, roles and mirrored groups
  follow Entra (nested groups count);
- nothing changes if Graph cannot be read, if too many accounts would lose
  access, a role or a group at once, or if Entra reports no users.

```sh
bin/console keystead:directory:groups ACME --search=Keystead
bin/console keystead:directory:map ACME "Keystead administrators" --role=tenant_admin
bin/console keystead:directory:sync ACME --dry-run
```

`keystead:directory:map` finds Entra groups by their exact display name and
stores their object id. Tenant administrators can do the same under
**Administration → Directory**: test the connection, look up a person by
user principal name and see the role and groups they would get, map groups,
and preview or run the synchronisation. The page warns when the app
credential expires within 30 days.

Switching a tenant between Active Directory/LDAP and Entra ID: the
accounts of the old directory are not in the new one, so the next
synchronisation would see them as leavers and stops at the departure limit.
Remove or keep those accounts deliberately before switching; do not
override the limit for them.

## Renewing the credential

`keystead:entra:test` warns 30 days before the certificate or secret
expires. Upload a new certificate or create a new secret in the app
registration, then run `keystead:entra:configure` with the new one.

## Troubleshooting

`keystead:entra:test` shows Microsoft's error code (AADSTS…):

| Code | Meaning |
|---|---|
| 700016 | Wrong client id or tenant id |
| 7000215 / 7000222 | Wrong or expired client secret |
| 700027 | Certificate not uploaded to the app registration, or wrong key |
| Authorization_RequestDenied | Admin consent for the Graph permissions missing |

Sign-in failures are in the audit log as `login.failed` with a reason such
as `entra_token_signature`, `entra_changed` or `entra_cancelled`.
