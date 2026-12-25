# Accessibility

Keystead aims at **WCAG 2.1 level AA**. This statement describes what was
checked for 1.0.0, how, and what is known to be missing.

**Status: partially conformant.** The pages meet the WCAG 2.1 A and AA
success criteria that can be checked automatically and with the keyboard;
**a test with screen readers by people has not been done yet** and is
planned after 1.0.0 with an external tester (decision of 2026-12-24).

## What is checked, on every change

The browser tests (`tests/browser`, Playwright, in German and English, run
in CI for every pull request) check every page of every role: public pages
(start, sign-in, platform sign-in, activation), the vault and account pages
of a user, the tenant administration and the platform administration.

| Check | WCAG 2.1 | How |
|---|---|---|
| axe-core rules for WCAG 2.0/2.1 A and AA | many, among them 1.1.1, 1.3.1, 1.4.3 contrast, 2.4.4, 3.3.2, 4.1.2 | every visited page; critical and serious violations fail the build (`tests/browser/support.ts`) |
| Page structure | 1.3.1, 2.4.2, 2.4.6, 3.1.1 | language set, page title, one `main` landmark, one `h1`, heading levels not skipped (`tests/browser/accessibility.spec.ts`) |
| Keyboard | 2.1.1, 2.1.2 | Tab moves through every page without a trap |
| Visible focus | 2.4.7 | every element that gets focus shows a focus ring |
| Reflow | 1.4.10 | no horizontal scrolling at 320 CSS pixels (wide tables scroll inside their own box) |
| Text spacing | 1.4.12 | no horizontal scrolling with line height 1.5, letter spacing 0.12, word spacing 0.16 and paragraph spacing 2 |
| Bypass blocks | 2.4.1 | a "Skip to content" link is the first stop and moves the focus to `main` |
| Navigation on narrow screens | 2.1.1, 2.4.3, 4.1.2 | the menu button (`aria-expanded`) opens the left sidebar, moves the focus into it, and Escape closes it and returns the focus to the button |

Further properties built in by design:

- every form field has a label; errors are announced (`role="alert"`) and
  refer to their field;
- status messages use live regions (`role="status"`) without moving the
  focus; the command palette is a dialog with a combobox and a listbox;
- revealed secrets hide again on their own after 60 seconds and can be
  shown again with the keyboard; nothing else is time-limited without a way
  to continue;
- colour is never the only carrier of information (badges carry text);
- light and dark colour schemes follow the system setting; every text
  colour pair keeps at least 4.5:1, outlines of form fields and the focus
  ring at least 3:1 against their background;
- "increase contrast" in the operating system draws thicker and darker
  lines; in forced-colours mode (Windows High Contrast) the navigation, the
  current page and the focus get system colours and borders; "reduce
  motion" turns transitions off;
- messages carry a coloured bar and text, never colour alone;
- the navigation sits in a left sidebar in the same order on every page:
  main navigation, then the pages of the current area; without JavaScript
  the sidebar is shown above the content on narrow screens;
- no content flashes, moves on its own or plays sound.

## Known limitations

- **Screen readers:** not tested by people yet (NVDA, JAWS, VoiceOver,
  TalkBack). Dynamic parts deserve particular attention: the command
  palette, the import waiting page, revealed secrets, Turbo page changes.
- **Passkeys** depend on the browser's and the operating system's own
  dialogs.
- The **authenticator QR code** during two-step set-up has the secret as
  text next to it for people who cannot scan it.
- **Downloads** (exports, attachments, audit CSV) are files whose
  accessibility depends on the program that opens them.

## Feedback

Please report accessibility problems as an issue on GitHub, or privately
the way [SECURITY.md](../SECURITY.md) describes if you prefer. Say which
page, which browser and which assistive technology you use.
