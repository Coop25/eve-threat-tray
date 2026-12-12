# Local Threat for Windows

A small desktop app for [eve-threat-server](https://github.com/Coop25/eve-threat-server).
Copy Local in EVE and the list goes to your server with the right capsuleer and
system. No pasting into the browser.

## Set up

1. Download `eve-threat-tray-vX.Y.Z.exe` from
   [Releases](https://github.com/Coop25/eve-threat-tray/releases) and run it.
   It is not code-signed, so Windows may warn you the first time: **More info**,
   then **Run anyway**. Each release has a SHA-256 file to check the download.
2. On your threat server, open **Profile** and create a token.
3. In Local Threat, enter your **server address** (for example
   `threat.example.com`) and the **token**, then press **Connect**. Or press
   **Copy for desktop app** on the Profile page and **Connect from clipboard** in
   the app, which fills in both. Change them later under Settings.
4. In EVE's chat settings, keep **Log chat to file** on. The system comes from
   those logs.

Needs 64-bit Windows 10 or 11 and an eve-threat-server you can sign in to.

## Use

- **Copy Local:** click a name in Local, press Ctrl+A, then Ctrl+C.
- **Hotkey:** Ctrl+Alt+L sends whatever list of names is on the clipboard. Pick
  other keys in Settings.
  If you type with AltGr, pick keys without Ctrl+Alt: Windows treats them as the
  same, so Ctrl+Alt+L is also AltGr+L (ł on a Polish keyboard).
- Settings can also clear the clipboard once a list was sent.
- Both can be switched off, in the window or from the tray icon.

Right after a jump EVE may log the new system a moment late. The app then sends
the list again with the right system; the first one stays on the old system's
card until it expires.

## What is sent

- **On copy:** only when every line looks like a capsuleer name, there are at
  least two, and one of them is logged in on this PC. A fleet or corp list with
  you in it looks the same and is sent too.
- **On the hotkey:** only when every line looks like a capsuleer name. A single
  word that fits the naming rules, such as a simple password, looks like one.
- With it go the capsuleer, their system and the app's version. Nothing else.
- Text a password manager marks as private is never read.

Scans go to your current session, so corp mates in your channel see them.

The app reads window titles, the clipboard and EVE's Local chat logs. It does
not touch the EVE client. The token is stored encrypted for your Windows user in
`%AppData%\eve-threat-tray`; the log there never contains copied names or the
token.

## Build

```sh
dotnet test
dotnet publish src/LocalThreat.App -c Release -o out
```

`eve-threat-tray.exe --data <folder>` runs a separate copy with its own settings.

The Barlow font is under the SIL Open Font License
(`src/LocalThreat.App/Fonts/OFL.txt`).
