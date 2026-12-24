# Dependency policy

State: 0.5 (2026-12). How Keystead keeps third-party components current,
how fast it fixes vulnerable ones, which components carry elevated risk,
and how a release pins what it ships. Covers ASVS 5.0 V15.1.1, V15.1.4 and
V15.2.1; the assessment is in [asvs/V15-secure-coding-and-architecture.md](asvs/V15-secure-coding-and-architecture.md).

## Scope

| Kind | Declared in | Pinned in | Shipped |
|---|---|---|---|
| PHP packages (runtime) | `composer.json` `require` | `composer.lock` | in the release package (`vendor/`) and the container image |
| PHP packages (development) | `composer.json` `require-dev` | `composer.lock` | no (`composer install --no-dev` in `tools/release/build-package.sh`) |
| Browser modules (Stimulus, Turbo) | `importmap.php` | committed files in `assets/vendor` | yes, as static files |
| Node packages (build, lint, browser tests) | `package.json` | `package-lock.json` | no (the compiled JavaScript in `assets/build` is committed and checked in CI) |
| PHP extensions (`ext-sodium`, `ext-ldap`, `ext-intl`, `ext-dom`, `ext-posix`, …) | `composer.json` | the PHP build of the host or image | from the operating system (VM) or the base image (Docker) |
| Container base image | `deploy/docker/Dockerfile` (`PHP_IMAGE`) and the development `Dockerfile` | tag **and digest** (since 0.9), updated by Dependabot | the published image |
| GitHub Actions | `.github/workflows/*.yml` | full commit SHA per action | no (build and release pipeline) |

The platform baseline (PHP 8.4+, Symfony 7.4 LTS, databases) and its
support windows are in ADR 0011.

## Remediation time frames

Keystead's policy from 0.5 on. The clock starts when an advisory that
affects a component Keystead ships becomes known to the maintainer (an
audit failure in CI, a Dependabot pull request, or a report under
`SECURITY.md`). Severity is the advisory's CVSS / GitHub severity. It is
lowered only with a written reason when the vulnerable code is not
reachable in Keystead, recorded in the pull request or issue that defers
the update.

| Severity | Fixed release or documented mitigation within |
|---|---|
| Critical | 72 hours |
| High | 7 days |
| Medium | 30 days |
| Low | with the next regular release |

- "Fixed" means a published, signed release that contains the patched
  version, or, when no patched version exists, a release or advisory with
  a mitigation (configuration, disabling the affected feature, replacing
  the component).
- Development-only packages (`require-dev`, `package.json`) are not
  shipped; their advisories are fixed with the next regular release unless
  they affect the build or release pipeline itself, which then counts at
  the advisory's severity.
- PHP, its extensions and the system libraries behind them (libsodium,
  OpenLDAP client, OpenSSL, libxml2, ICU) come from the operating system on
  a VM installation: patching them is the operator's job. For the
  container image, a fix in the base image is shipped by rebuilding and
  publishing the image within the same time frames.
- Routine updates without an advisory: Dependabot opens pull requests
  every Monday (`.github/dependabot.yml`: Composer with Symfony grouped,
  npm, GitHub Actions, Docker). They are merged once CI passes, and in any
  case before the next release, so no release ships a runtime dependency
  with a known advisory. Major versions are adopted within the support
  windows of ADR 0011 (PHP minimum raised in a minor release with notice
  in the release manifest; the next Symfony LTS after its release).
- Only the latest release receives fixes until 1.0 (`SECURITY.md`).

## How vulnerable components are found today

| Check | Where | When | Effect |
|---|---|---|---|
| `composer audit` (advisories; abandoned packages fail through `config.audit.abandoned: fail` in `composer.json`) | `.github/workflows/ci.yml`, job `quality` | every pull request and push to `main` | build fails |
| `npm audit --audit-level=low` | `.github/workflows/ci.yml`, job `assets` | every pull request and push to `main` | build fails |
| Dependabot version updates | `.github/dependabot.yml` | weekly (Monday) | pull requests |
| Semgrep (`p/php`, `p/security-audit`, `p/secrets`), CodeQL (`actions`, `javascript-typescript`, `security-extended`), Gitleaks (full history) | `.github/workflows/security.yml` | every pull request, push to `main` and weekly (Monday) | results in code scanning; Semgrep and Gitleaks fail the job |
| CycloneDX SBOM of the runtime PHP dependencies | `tools/release/build-package.sh` | every release | attached to the release, listed in `SHA256SUMS` |
| BuildKit SBOM and provenance of the image; cosign signature | `.github/workflows/publish-release.yml`, job `image` | every release | attached to the image |

Not in place:

- **No scheduled dependency audit (gap).** `composer audit` and
  `npm audit` run only on pull requests and pushes. The weekly schedule in
  `.github/workflows/security.yml` runs Gitleaks, Semgrep and CodeQL, not
  the audits. A new advisory against an unchanged `main` is noticed only
  through Dependabot or the next change. GitHub's Dependabot security
  alerts are a repository setting that the repository does not show; this
  policy does not rely on them.
- No container image scanner (such as Trivy or Grype) runs on the
  published image.
- The browser modules in `assets/vendor` are in the SBOM since 0.9
  (`tools/release/sbom-importmap.php`: npm package URL, version and SHA-256
  of the shipped file). The same versions are pinned in `package.json`, so
  `npm audit` covers them.
- Dependabot's Docker entry watches the repository root and
  `deploy/docker`; both Dockerfiles pin the base image by digest, so a new
  Debian or PHP patch level arrives as a pull request.

## Components with elevated risk

Components that parse untrusted input, take part in authentication or
cryptography, or reach out to the network. An advisory against one of them
is treated at least as *High* unless the affected code path is shown to be
unreachable in Keystead.

| Component | Why it is risky | What limits the exposure |
|---|---|---|
| `web-token/jwt-library` (JOSE) | Verifies Entra ID tokens at sign-in and signs the client assertion; JWT libraries have a history of algorithm-confusion bugs | Only RS256 is in the algorithm manager; the header must say RS256 and name a `kid` among the tenant's published RSA signing keys; exactly one signature; token size capped at 16 KiB; issuer, audience, tenant, nonce, times and object id checked (`src/Directory/Entra/IdTokenValidator.php::validate`). Used only by tenants with Entra sign-in |
| `ext-ldap` (OpenLDAP client library) | Native code that parses directory responses; carries user passwords to the directory | TLS always (LDAPS or StartTLS), server certificate required (`LDAP_OPT_X_TLS_HARD`), no plain-text option (`src/Directory/Domain/TransportSecurity.php`, `src/Directory/Ldap/LdapClient.php`); filter values escaped with `ldap_escape`; empty passwords refused (ADR 0024); per-tenant-and-name limit before every bind (`keystead_directory_sign_in` in `config/packages/rate_limiter.yaml`). Only operator-configured hosts are contacted |
| `spomky-labs/otphp` | Computes TOTP codes for the second factor | Wrapped by Keystead: six digits only, ±1 time step, every candidate compared in constant time, each step claimed once (`src/Identity/Totp/TotpVerifier.php::matchingStep`, `src/Identity/Account/SecondFactorClaims.php::claimTotpStep`) |
| `bacon/bacon-qr-code` | Renders the QR code that contains the TOTP secret; its SVG is inserted unescaped (`templates/account/second_factor.html.twig`) | Input is Keystead's own provisioning URI (secret, issuer, account label), not free user input; rendered on the server during set-up only (`src/Identity/Http/SecondFactorController.php`) |
| Import parsers in `src/Import/Source` (with `ext-dom`/libxml2 and PHP's JSON and CSV functions) | Parse user-uploaded export files (KeePass XML and CSV, Bitwarden JSON and CSV), which may be hostile | XML with a document type is refused, libxml runs without network (`LIBXML_NONET`), element and object counts checked before parsing, JSON depth 32, 5 MiB and 1000 entries per file, invalid UTF-8 refused, 10 uploads per user in 15 minutes (`src/Import/Source/KeePassXmlParser.php`, `src/Import/Source/BitwardenJsonParser.php`, `src/Import/Source/Csv.php`, ADR 0027). Parsing runs in the background worker with its own memory limit, not in PHP-FPM (`src/Import/ParseImportHandler.php`, ADR 0045) |
| `symfony/http-client` | Outbound HTTPS to Microsoft (Entra, Graph) and GitHub (updates) | Entra: TLS verified, no redirects, timeouts (`keystead.entra_http_client` in `config/services.yaml`); Graph paging links must start with the Graph host (`src/Directory/Entra/EntraClient.php::graph`). Updater: fixed GitHub API base, download URLs must start with the release download prefix of the configured repository, and the package is verified against the minisign signature before use (`src/Update/Source/GitHubReleaseSource.php`, `src/Update/Verification/MinisignVerifier.php`) |
| `ext-sodium` (libsodium) | All encryption, key wrapping, sealed boxes and release signature checks depend on it | libsodium's high-level constructions only, no own primitives (ADR 0014); format byte and key version in every ciphertext allow a later switch (`src/Crypto/Aead.php`, `src/Crypto/Box/SealedBox.php`); details in [cryptography.md](cryptography.md) |
| `symfony/cache` (filesystem adapter) | Unserializes what it reads from the cache directory (rate limiter state, the dummy password hash, Entra signing keys) | Processes of the deploy user (updater, console) use `shared/deploy-cache`, which only that user can enter, and never read cache files the web server user could have written (`src/Shared/Cache/CacheDirectory.php`) |
| `doctrine/orm`, `doctrine/dbal` | Build every SQL statement | Parameter binding through the ORM and DBAL; tenant filter in the ORM (ADR 0013) |

## How releases pin dependencies

- **PHP:** the release package is built from the committed `composer.lock`
  with `composer install --no-dev --prefer-dist --classmap-authoritative
  --no-scripts` in a tree exported by `git archive`
  (`tools/release/build-package.sh`). The SBOM is produced from the same
  lock file. `composer.json` sets `minimum-stability: stable`.
- **Browser modules:** the exact files are committed in `assets/vendor`;
  versions are pinned in `importmap.php`. Nothing is loaded from a CDN at
  run time.
- **Node packages:** exact versions in `package.json` and
  `package-lock.json`; used only for building, linting and tests. CI checks
  that the committed JavaScript matches the TypeScript sources.
- **Container image:** built in `.github/workflows/publish-release.yml`
  from the verified release package. The base image is pinned by digest
  (since 0.9), so two builds of one version use the same base; Dependabot
  proposes new digests weekly. The
  image is published by digest, with SBOM, provenance and a cosign
  signature. The bundled database in `deploy/docker/compose.yaml` is
  referenced by tag.
- **GitHub Actions:** every action is referenced by full commit SHA (with
  the version as a comment) and updated through Dependabot.
- **Integrity:** `SHA256SUMS` covers package, SBOM and manifest and is
  signed with minisign (ADR 0007); the updater refuses anything that does
  not verify.

## Review

This policy is reviewed with every minor release. A release is not signed
while a runtime dependency is past its remediation time frame (V15.2.1):
before approving the signing job, the maintainer checks that the `quality`
and `assets` jobs passed for the released commit and that no open
advisory against a runtime dependency is past its deadline.
