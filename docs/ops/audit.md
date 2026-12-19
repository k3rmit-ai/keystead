# Audit log

Keystead records security-relevant changes in hash chains: one chain per
tenant and one for the platform (ADR 0015). Each record contains who acted,
what happened, on which object, when, from which address, and a few details;
never a secret.

Recorded so far:

| Chain | Events |
|---|---|
| platform | `tenant.created`, `tenant.disabled`, `tenant.enabled`, `tenant.deleted` |
| tenant | `tenant.created`, `tenant_key.rotated`, `tenant_key.deleted`, `tenant_key.rewrapped` |

Sign-ins, secret access and permission changes follow with the features
that cause them.

## Verify

```sh
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:audit:verify
```

The command checks every chain and prints its head hash. Note the head
hashes somewhere outside the server (a ticket, an e-mail, your SIEM) from
time to time. If a later run shows the same chain with a head hash that
does not continue from the noted one, the chain was rewritten.

Deleting a tenant deletes its chain; the platform chain keeps the record of
the deletion.
