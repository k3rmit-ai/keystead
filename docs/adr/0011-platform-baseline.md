# 0011. Platform baseline: PHP, Symfony and databases

- Status: Accepted
- Date: 2026-12-17

## Decision

- **Symfony 7.4 LTS** (bug fixes until November 2028, security fixes until
  November 2029). We plan to move to the next LTS (8.4) after its release.
- **PHP 8.4 minimum.** CI tests PHP 8.4, 8.5 and 8.6. The Docker image uses
  PHP 8.5.
- **Databases:** MariaDB 11.4+ and MySQL 8.4+ as primary targets,
  PostgreSQL 16+ also supported. All three run in CI.
- **Distributions:** any Linux that provides PHP 8.4+ natively or through a
  standard repository. Installation smoke tests run on Debian, Ubuntu and
  Rocky Linux.
- **Directory tests:** Samba AD DC and OpenLDAP in containers. Active
  Directory support is labelled **beta** until it has been tested against a
  real Windows AD.
- Only free open-source dependencies.

## Consequences

- PHP 8.4 leaves active support on 31 December 2026 and receives security
  fixes until the end of 2028. The minimum version will be raised in a minor
  release with notice in the release manifest.
