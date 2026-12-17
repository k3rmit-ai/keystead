# 0010. Searchable item metadata stored unencrypted

- Status: Accepted
- Date: 2026-12-17

## Context

Search must work efficiently in the database, filtered by tenant and
permissions.

## Decision

- Item title, user name, URL and tags are stored unencrypted and indexed.
- Passwords, notes, secret custom fields, TOTP seeds and attachments are
  always encrypted (ADR 0002).
- Search filters by tenant and effective permissions inside the query, so
  that result counts reveal nothing either.

## Consequences

- Fast search and simple pagination.
- A database dump discloses which accounts exist and where, but no secrets.
  Administrators are told this in the installation guide.
