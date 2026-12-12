# Local Threat for Windows

Windows tray app for [eve-threat-server](https://github.com/Coop25/eve-threat-server)
(C#/.NET 10, WPF). Design and decisions: `docs/design.md`. The server's API:
`docs/desktop-api.md` in that repo.

- `src/LocalThreat.Core`: every decision (what is sent, for whom, with which
  system). No Windows calls; unit tested.
- `src/LocalThreat.App`: window, tray, clipboard, hotkey. Keep it thin.
- Version: `Directory.Build.props`. A matching `vX.Y.Z` tag publishes a release.

## Rules

- Say "capsuleer", not "pilot".
- Ship no server address. Examples use `threat.example.com`.
- Never log or store clipboard text or the token.
- Read the clipboard through `ClipboardText`, not WPF's `Clipboard`: WPF returns
  null when another program has it open, which lost about 1 copy in 4.
- No single-file compression: it doubled memory use.

## Testing by hand

- `eve-threat-tray.exe --data <folder>` runs a separate copy with its own settings.
- A fake EVE client is any window titled `EVE - <Name>` from an `exefile.exe`.
  The owner's own running copy sees it too and would send matching copies to the
  real server, so check for one first and never stop it.
- Put the owner's clipboard back afterwards.

## Open, before v0.1.0

- Owner is checking `out/v3` (the clipboard fix): does every copy of Local show
  under Recent scans?
- Owner to jump a gate and copy Local at once: is the system right, or
  corrected within 5 seconds?
- Proposed, not decided: starting a newer version replaces the running one. Now
  it only brings the old one to the front.
- Then tag v0.1.0, merge eve-threat-server PR #15 (Copy for desktop app button)
  and cut server v0.1.13; tell the owner when the Docker image is live.
