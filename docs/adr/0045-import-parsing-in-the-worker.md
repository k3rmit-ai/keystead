# 0045. Import files are parsed by the worker

- Status: Accepted
- Date: 2026-12-24
- Refines: [0027](0027-import.md), [0044](0044-personal-export.md)

## Context

Import files (KeePass XML, CSV, Bitwarden JSON) come from users and are
parsed with libxml and JSON and CSV code: the riskiest input Keystead
reads. Up to 0.8 they were parsed in the PHP-FPM process that serves the
request, with limits (5 MiB, object count, no DOCTYPE, no network for
libxml). ASVS V15.2.5 asks for isolation of such parts. PHP-FPM may not
start processes (`proc_open` and friends are disabled, a hardening worth
keeping), and the import staging lived on tmpfs, which the worker does
not share (PrivateTmp, separate containers). Decision of 2026-12-24:
parse in the worker.

## Decision

- **Upload.** The web server reads the upload (and opens a
  password-protected Bitwarden file with the typed password, ADR 0044),
  encrypts it with a fresh key bound to tenant, user, folder and job id,
  stores it as an import job (`import_jobs`) and queues `ParseImport` with
  the job id and the key. It answers with a waiting page (HTTP 202).
- **Parsing.** The worker (`ParseImportHandler`), a separate CLI process,
  lowers its memory limit to 512 MiB while parsing, marks the job
  `parsing`, parses, and stores the parsed entries encrypted with the same
  key (`ready`) or the reason (`failed`). A job found in `parsing` when a
  message arrives belonged to a worker that died (for example out of
  memory): it fails as `crashed` instead of killing the next worker.
  Failures are not retried.
- **Key.** The key is in the queue message only until it is handled
  (seconds; the Doctrine transport deletes handled messages) and otherwise
  only in the page's ticket. The server alone can read a job only while it
  is parsed, as it always could during parsing.
  While the worker is stopped, key (message) and ciphertext (job) are both
  in the database. Since 1.0 (security review #4) the worker drops a
  message whose job is older than 15 minutes without decrypting it, and an
  hourly schedule deletes expired jobs, so the window is at most 15
  minutes plus the time until the worker runs again.
- **Preview.** The waiting page asks again (Stimulus, or a button without
  JavaScript) until the job is ready, then shows the preview as before;
  confirming takes the job once. After 30 seconds it says the worker may
  not be running. Jobs live 15 minutes; older ones are deleted with the
  next upload. `import_jobs` is not part of tenant backups.
- `KEYSTEAD_IMPORT_STAGING_DIR` and its tmpfs cache are no longer used.

## Consequences

- Imports need the worker. It has always been required for other jobs.
- A hostile file can stop a worker, which systemd or Docker restarts; it
  cannot exhaust the web server's workers.
- Several application hosts no longer need sticky sessions for imports.
