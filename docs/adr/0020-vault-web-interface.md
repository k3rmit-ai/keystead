# 0020. Vault web interface: revealing secrets, caching and the generator

- Status: Accepted
- Date: 2026-12-20
- Refines: [0018](0018-vault-data-model.md), [0019](0019-access-control.md)

## Context

Milestone 0.3 adds the pages to browse folders and work with items
(Twig, Stimulus and Turbo, ADR 0003). They show decrypted secrets in a
browser, so where secrets appear, how long they stay and what caches or
history may keep them needs a decision. Users also need a password
generator.

## Decision

- **Secrets only on request.** Item pages show metadata (title, user name,
  URL, tags) and masked secret fields. Secrets appear only after a POST
  with a CSRF token to `/vault/items/{id}/reveal`, which the vault audits
  (`item.secrets_revealed`, field names only). The answer replaces a Turbo
  frame on the page; without JavaScript it is a page of its own.
- **Nothing keeps them.** Every vault page is sent with
  `Cache-Control: no-store, private` and tells Turbo not to keep a snapshot
  (`turbo-cache-control: no-cache`), so neither the browser cache, Turbo's
  page cache nor the back button shows a secret again. Turbo's prefetch on
  hover is off (`turbo-prefetch: false`): hovering over "Edit" must not
  reveal secrets. Revealed secrets
  are hidden again after 60 seconds or on request: the fields are cleared
  and the masked frame is loaded. Copying clears the clipboard after 30
  seconds if it still holds the copied value.
- **Editing** shows the current secrets (an audited reveal). They stay in
  the form while it is open (no auto-hide: it would discard the user's
  typing); the session ends after 30 minutes without activity. Saving
  writes a new version only if a secret changed
  (`Vault::saveSecretsIfChanged`); fields the form does not show (added by
  an import or the command line) are carried over. The form carries the
  version it was based on, checked under the item lock: if someone saved
  in the meantime, the change is refused with a message instead of
  overwriting theirs (their version would stay in the history anyway).
- **Throttling.** Revealing (including opening the edit form) is limited
  per user (120 per 10 minutes), so a script with a stolen session cannot
  dump the vault at full speed.
- **What a user may not read does not exist.** Folders and items without
  read access answer 404, so their ids reveal nothing; actions on a
  readable object that need more access answer 403. A folder is listed
  when it is readable or leads to something readable (`VaultBrowser`), so a
  deny on a top-level folder with an allow further down still lets the
  user navigate there without seeing what lies in between.
- **The pages offer, the vault decides.** Templates show only the actions
  the user's permission allows, but every action goes through the `Vault`
  service, which checks again (ADR 0019).
- **Domain refusals carry a reason.** `RuleViolation` (a subclass of
  `InvalidArgumentException`) names the rule (`last_manager`, `orphan`,
  `not_empty`, …) so the pages can explain it in German and English.
- **Generator in the browser.** Passwords are generated with
  `crypto.getRandomValues`, uniformly (rejection sampling) with at least
  one character of every selected class, shuffled (Fisher–Yates), 8 to 128
  characters. They are never sent to the server until the user saves an
  item. The module (`assets/src/lib/password_generator.ts`) has its own
  tests (`npm test`, node:test, no extra dependency).
- **Links.** Only `http` and `https` URLs become links, opened with
  `rel="noopener noreferrer"`; other schemes (ssh, rdp, …) are shown as
  text. The CSP stays as it is: no inline scripts or styles.

## Consequences

- A revealed secret is in the DOM for at most 60 seconds per reveal
  (the edit form excepted, see above), and every reveal is in the audit
  chain, including the one an edit performs.
- Browsing walks the folder tree per request, bounded to 2000 folders
  below unreadable ones per walk (deeper counts as not visible). This is
  fine for the alpha;
  search (milestone 0.3, part 5) adds a set-based permission filter that
  browsing can reuse for large vaults.
- Moving folders and items, restoring old versions and group management
  have no pages yet (moving and restoring: later 0.x milestones; groups:
  admin UI in 0.5). The command line covers groups meanwhile.
