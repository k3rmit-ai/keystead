# Updating from 0.4 to 0.5

The updater of 0.4 installs 0.5 like any other release (`keystead:update`,
[install-vm.md](install-vm.md#updating)); Docker installations switch the
image tag ([docker.md](docker.md)). A few things need attention.

## Before the update

- **PHP extension `posix`** is required from 0.5. It is part of the PHP
  packages on Debian and Ubuntu; on the RHEL family install `php-process`
  (`dnf install php-process`) and restart PHP-FPM. Without it the updater's
  preflight refuses the release and 0.4 keeps running.

## What changes for users

- **Everybody signs in once more.** The session cookie is now called
  `__Host-keystead_session` and is always marked Secure, so sessions of 0.4
  end with the update.
- Two-step verification without a setup code can only be set up within ten
  minutes of signing in; recovery, setup and activation codes are longer
  (140 bits). Recovery codes issued by 0.4 keep working.
- New passwords must not be one of the 10 000 most common passwords.

## After the update (VM, as root, once)

These files are installed by `deploy/bin/install.sh` and are not touched by
the updater, which runs without root. Compare them with the new release and
take over the changes:

1. **Update requests from the browser:** install
   `keystead-update-requests.timer` as described in
   [install-vm.md](install-vm.md#from-the-browser).
2. **PHP-FPM pool:** add to your copy of `deploy/php-fpm/keystead.conf`
   and restart PHP-FPM, so application logs of web requests are kept
   ([logging.md](logging.md)):

   ```ini
   catch_workers_output = yes
   decorate_workers_output = no
   ```

3. **Web server:** take over the cipher list, `TraceEnable off` (Apache) and
   the headers for `/assets/` from `deploy/nginx/keystead-vm.conf` or
   `deploy/apache/keystead.conf`, then reload the web server.

The deploy user's commands now keep their cache in
`/srv/keystead/shared/deploy-cache` (mode 0700); it is created on first use.
