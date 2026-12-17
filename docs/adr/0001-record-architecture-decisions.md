# 0001. Record architecture decisions

- Status: Accepted
- Date: 2026-12-17

## Context

Keystead is a security product. Reviewers, auditors and contributors need to
understand why it is built the way it is, not only how.

## Decision

We record every significant architecture decision as a short Markdown file in
`docs/adr/`, using the structure Context, Decision, Consequences.

## Consequences

- A pull request that changes an accepted decision must add a new ADR that
  supersedes the old one.
- The ASVS traceability document links to the ADRs as evidence.
