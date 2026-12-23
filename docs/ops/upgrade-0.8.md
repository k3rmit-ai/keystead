# Updating from 0.7 to 0.8

The updater of 0.7 installs 0.8 like any other release, also when the
update is requested in the platform administration; Docker installations
switch the image tag ([docker.md](docker.md)). Nothing has to be done as
root.

## What is new

- **Secure Send** (ADR 0038): users send a text to someone without an
  account through a link; it is encrypted in the sender's browser and
  deleted after the last view or on expiry. **Off in every tenant** until a
  tenant administrator allows it at Administration → Secure Send.
- **Password policies** for vault passwords per tenant and shared folder
  (ADR 0039): minimum length, required characters, maximum age, warn or
  refuse. No policy exists after the update; existing passwords are not
  changed.
- **Password health** (ADR 0040): weak, reused, old and breached passwords
  and passwords to change after someone lost access, for each user and,
  as counts, for tenant administrators.
- **Command palette** (Ctrl+K / Cmd+K) and a clearer sharing page with
  "Who has access and why" and "Shared with me".

## The background worker

The worker (`keystead-worker` on VMs, the `worker` service in Docker) now
also removes expired Secure Sends and analyses passwords for the health
overview, both hourly and after changes. Its command and units stay the
same. After the update it analyses all existing items in batches of 500
per tenant and hour; until then the overview says how many items are not
analysed yet.

## Breached passwords in the vault

With `KEYSTEAD_BREACHED_PASSWORDS` set to a local list, vault passwords are
checked against it. With `online`, vault passwords are only checked where a
tenant administrator switches it on at Administration → Password health;
the worker then needs outgoing HTTPS to `api.pwnedpasswords.com`
([network.md](network.md)).
