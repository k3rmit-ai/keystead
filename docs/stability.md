# Stability and versioning

From 1.0.0 on, Keystead follows [semantic versioning](https://semver.org/):
`MAJOR.MINOR.PATCH`.

- **Patch** releases (1.0.1) fix bugs and security problems.
- **Minor** releases (1.1.0) add features. They stay compatible with
  everything listed under "What we keep compatible".
- **Major** releases (2.0.0) may change it; their upgrade note lists every
  incompatible change and what to do.

Only the latest release receives security fixes ([SECURITY.md](../SECURITY.md)).
Pre-releases (`-alpha.N`, `-beta.N`, `-rc.N`) carry no promises; they are
offered only on the update channels `alpha` and `beta`.

## What we keep compatible within a major version

| Area | Promise |
|---|---|
| **Updates** | Every release updates from the previous minor release of the same major version and from the last minor of the previous major. Updates go forward only; downgrades are not supported. Database migrations run automatically and are backed up first. |
| **Configuration** | Environment variables keep their name and meaning. New variables have defaults that keep the previous behaviour. |
| **Console commands** | `keystead:*` commands keep their names, arguments, options and exit codes. Output meant for people may change. |
| **Release verification** | Packages stay signed with keys listed in [release-keys.md](security/release-keys.md); a key change is announced one release ahead and signed with the previous key. |
| **Data formats** | Tenant backups (`.ksbackup`, format 1) restore with the release that made them and every later release of the same major version that has the same schema; restoring an older backup means restoring it with its release and then updating. The personal export stays in Bitwarden's JSON formats. The audit hash chain format stays verifiable. |
| **Web addresses** | Sign-in, activation and Secure Send links (`/login`, `/activate`, `/s/…`) keep working. Other pages may move; links within the application follow. |
| **Metrics** | Metric names and labels at `/metrics` stay; new ones may appear. |
| **Supported platforms** | PHP, database and operating system versions listed as supported are not dropped in a minor release, unless their upstream support ends; that is announced in the release notes a minor release before. |

## What is not covered

- The internal PHP classes, services and database schema: Keystead is an
  application, not a library. Do not build on them.
- Features marked **beta** in the interface and documentation (for example
  Active Directory and Microsoft Entra ID sign-in until they are tested
  against real directories): they may change in a minor release.
- Texts, layout and the order of elements on pages.
- Behaviour that is a security problem: a fix may change it in a patch
  release; the release notes say so.

## Deprecations

Something that will be removed or changed incompatibly is marked
deprecated in the release notes and, where possible, warned about in the
administration or the logs, at least one minor release before the major
release that removes it.
