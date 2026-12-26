# Updating from 1.1 to 1.2

1.2 is a minor release: it adds features and stays compatible with 1.1
([stability](../stability.md)). The updater of 1.1 installs it like any
other release, also when the update is requested in the platform
administration; Docker installations switch the image tag
([docker.md](docker.md)). 1.2 has no database migrations and no extra
steps.

## What changed

- **More room.** Signed-in pages use the width next to the sidebar
  instead of a narrow column. Each functional area of a page is a panel;
  lists and the forms that act on them sit side by side on wide screens.
  Disabling and deleting are collected in a red danger zone at the end of
  the page.
- **Fewer interactions.** A page with several administrative forms asks
  for the authenticator code once, in one field at the top. Deleting,
  exports and installing updates still ask for a fresh code in their own
  form. Adding a group member suggests user names; vault lists have a copy
  button next to each user name.
- **Icons** in the navigation, on buttons and in messages (Lucide, ISC
  licence, shipped with Keystead).
- **Built-in help.** A *Help* entry in the sidebar with topics for users,
  tenant administrators and platform administrators, in German and
  English. *Help for this page* in the top bar opens the matching section.
  Small help icons next to settings explain them on hover, keyboard focus
  or tap.
