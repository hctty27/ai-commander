# Windows Agent v0.4.5

- Restore the original native tray layout, with the application icon beside
  Status and unchanged left-side spacing; remove the extra header.
- Shorten the two exit labels to reduce right-side menu width while retaining
  the force-exit task interruption warning and all action behavior.
- Remove the status button outline in every custom-drawn state. Keyboard
  focus uses a distinct fill color; the native high-contrast fallback remains.
- Windows-only UI correction. No Linux, Cloud or protocol version changes.
