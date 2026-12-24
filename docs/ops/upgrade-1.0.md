# Updating from 0.9 to 1.0

The updater of 0.9 installs 1.0 like any other release, also when the
update is requested in the platform administration; Docker installations
switch the image tag ([docker.md](docker.md)). 1.0 has no database
migrations. Older releases (0.4 and later) update straight to 1.0 as well;
read the upgrade notes of the versions in between.

From 1.0.0 on Keystead follows semantic versioning
([stability](../stability.md)), and only the latest release receives
security fixes ([SECURITY.md](../../SECURITY.md)). Release candidates and
other pre-releases are offered only on the `beta` and `alpha` channels.

## Check after the update

1. **VM installations: copy the PHP settings once more.** The shipped
   `deploy/php/keystead.ini` now sets `zend.exception_ignore_args`, so no
   function arguments (which might hold secrets) appear in stack traces.
   As root:

   ```sh
   cp /srv/keystead/current/deploy/php/keystead.ini /etc/php/8.4/fpm/conf.d/99-keystead.ini
   cp /srv/keystead/current/deploy/php/keystead.ini /etc/php/8.4/cli/conf.d/99-keystead.ini
   systemctl reload php8.4-fpm
   ```

   (Paths as in [install-vm.md](install-vm.md); the Docker image has it.)
2. **ClamAV on another host?** If `KEYSTEAD_CLAMAV` points at a `tcp://`
   address on another machine, move clamd onto this server or tunnel the
   connection: attachments travel to clamd in plain text
   ([attachments.md](attachments.md)).
3. **The worker runs.** Expired import jobs are now removed every hour by
   the worker, besides parsing imports.

## What changed

From the security review before 1.0 ([review](../security/review-1.0.md)):

- Failed sign-ins are counted reliably under parallel attempts, so the
  account lockout works against distributed guessing.
- Only **failed** sign-ins count against the limit per address, so many
  people behind one company address can sign in at the same time.
- The administrators' **directory test sign-in** asks for a fresh
  authenticator code for every password check, and the checks count
  against the same per-name limit as signing in.
- A person may send at most 300 changing requests in the vault and Secure
  Send per 10 minutes; a script beyond that gets "429 Too Many Requests".
- An **import** refuses a file whose name does not end in the extension of
  the chosen format (`.xml`, `.csv` or `.txt`, `.json`).
- The container image is signed only after the release has passed its
  checks and the signing approval; `cosign verify` works as before
  ([signing.md](signing.md)).

Further:

- **Accessibility:** every page is checked automatically against WCAG 2.1
  AA, and pages now work at 320 pixels width and with enlarged text
  spacing ([accessibility](../accessibility.md)).
- New documents: [security policy](../../SECURITY.md),
  [stability promise](../stability.md),
  [cryptographic inventory](../security/crypto-inventory.md).
