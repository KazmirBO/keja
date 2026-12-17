# Keja - SSH and RDP session manager

Polish version: [README.pl.md](README.pl.md).

A desktop application for SSH and RDP sessions (and FTP file transfer) with a host tree in the style of mRemoteNG: folders, settings inherited from a folder by a host, passwords in a file encrypted with a master password. Rust + Tauri 2, interface in Svelte 5 with the xterm.js terminal, in English or in Polish (the diagnostic log is always in English). Until you choose a language, the program takes the system language, and when that is not Polish, English.

The program is called Keja (in Polish sailors' speech: the quay you moor at), and the command is `keja`. Up to version 0.1.1-rc3 it had the working name "Menedżer sesji" and the command `multiremotemanager`; the data directory kept the old identifier `dev.multiremotemanager.client`, so the hosts file and the settings stay in place.

## Project status

An early development version. The current release is the stable 0.2.1, which compared to 0.2.0 adds an order of the host tree by name (A-Z, Z-A) or a custom order set by dragging, a bundled terminal font Iosevka Term with Nerd Fonts icons and a custom font installed in the system, hardware acceleration on by default (H.264 in RDP decoded on the graphics card, the RDP image drawn with WebGL), with the processor as the fallback, an unsigned disk image for macOS (Apple silicon) and a more detailed diagnostic log (session tags, end reasons, connection stages and H.264 streams in RDP), makes the option of pre-release notifications also apply to a pre-release in use and brings the fixes of a maintenance and security review (among others trusted RDP certificates after a language switch, long bastion chains and the sync folder). The pre-release 0.2.2-rc1 adds short animations of the interface (windows, menus, the host tree, tabs and overlays), which turn off with the system setting for reduced motion, and 0.2.2-rc2 raises the limit of redirected card connections in RDP and logs the card connections and security key operations in more detail, and 0.2.2-rc3 opens an empty gap at the drop place when arranging the host tree by dragging, and 0.2.2-rc4 lets KeePassXC on the remote desktop use the challenge-response of a YubiKey through the redirected card reader (neutral reader names, Windows), and 0.2.2-rc5 asks before saving to a directory that was not picked in the system dialog, imports RDP sign-in settings only on request and brings the fixes of the rest of the maintenance and security review, and 0.2.2-rc6 adds a new folder, a new name and deleting in the panel of files on the server, a files tab without a terminal (also for accounts limited to SFTP) and FTP hosts (explicit FTPS by default, plain FTP on request). The stable release 0.2.0 made English the main language of the program (Polish stays as the second interface language, and program messages follow the interface language) and made the panel of files on the server refresh after commands. The stable release 0.1.3 added compared to 0.1.2, among others, server questions during SSH login (one-time codes), search and links in the terminal, adopting an existing hosts file on the first run, the list of trusted keys, system dialogs for choosing paths and the RDP process on a newer IronRDP stack, and fixed RDP connections to older Windows servers and to Remote Desktop Services servers, long RDP sessions breaking on Windows and SSH connections to older network devices; the packages are unsigned: an installer for Windows, a deb and, from 0.2.1-rc5, a macOS disk image; the changes are described in [CHANGELOG.md](CHANGELOG.md). Earlier pre-releases have the numbers 0.0.0-0.0.5 (until 2026-11-20 they had the numbers 0.1.0-0.1.5 and their installers still report them). Developed and used on Linux (Gentoo, KDE on Wayland). The code is also written for Windows: the installer was run on Windows, and RDP sessions and key capture (keyboard hook, since 0.0.3) were confirmed there in 0.0.4, but most features have no full check on Windows. macOS (Apple silicon, 11 or newer) has an unsigned disk image built in CI; on macOS the application was built and started to the first run screen, but SSH and RDP sessions, link opening, the hardware key and capturing system keys in RDP have not been checked (the last two are not implemented there yet).

Checked in use: SSH sessions (also through a bastion), RDP sessions with NLA, the desktop resolution following the window and the clipboard in both directions. Not checked: Kerberos with a real KDC and, added on 2026-11-16, the local RDP cursor, the link profile, key capture on Linux (confirmed on Windows in 0.0.4) and the WebGL renderer of the terminal.

## Features

- **Host tree** with folders, favorites, search, drag and drop, order by name (A-Z, Z-A) or a custom order set by dragging, duplicating a host and a note preview. The port, user, domain, password, bastion and terminal scheme are inherited from the folder, and a host can override every field.
- **Encrypted hosts file**: Argon2id and XChaCha20-Poly1305, atomic save, rotated backups (five by default, up to 20) with restoring. Passwords do not reach the interface layer. Optionally a FIDO2 hardware key as a component of the encryption and a one-time code (TOTP) on opening.
- **SSH**: a terminal in a tab with the WebGL renderer, authentication with a private key (stored in the hosts file or given by a path, also an encrypted one), the SSH agent or a password, bastions (the equivalent of ProxyJump, also chains), the terminal type and legacy SSH algorithms for old servers (e.g. AIX), remembering host keys with a warning when one changes, a command after login, keepalive, an optional session log, sending files to the server over SFTP (by dropping them on the terminal or from the tab menu), a slide-out panel with the tree of files on the server, expanded to the current directory of the terminal, downloading files and whole directories from that panel and, in its menu, a new folder, a new name and deleting (a folder together with its contents, after a question with the number of items; links are deleted, not followed). A files tab ("Open files (SFTP)" in the menu of an SSH host) opens the same panel over the whole view without a terminal, also for accounts limited to SFTP. Text search in the terminal buffer (the button in the corner of the terminal, the tab menu or your own shortcut) and addresses in the terminal that Ctrl+click copies to the clipboard.
- **RDP**: a desktop in a tab with NLA authentication (CredSSP), the resolution following the window size, full screen, Ctrl+Alt+Del, a local cursor, a link profile (fast or slow, also for a folder and a host), key capture with a setting and a button (also system keys, e.g. Win and Alt+Tab), the clipboard in both directions (text, HTML, images, files and directories), remembering certificates. On Windows also redirection of FIDO2/WebAuthn security keys (e.g. YubiKey) to the remote desktop, turned on for a host or a folder; not checked with a real key. Redirection of smart card readers (PIV, a hardware key with a card interface) is turned on the same way, also not checked with a real reader. Under neutral reader names Keja also answers the challenge-response (HMAC-SHA1) of KeePassXC through the USB keyboard interface of a YubiKey, because a key connected over USB computes it only there; checked by tests, not yet with a real key. A server without modern TLS ciphers (Windows Server 2012 R2 and older) gets a second attempt with the TLS of the system library (Schannel on Windows, OpenSSL on Linux); not checked with a real server.
- **FTP**: an FTP host opens a files tab with the same panel (browsing, uploading, downloading, a new folder, a new name, deleting). The connection is explicit FTPS (AUTH TLS) by default, with the server certificate trusted by its fingerprint like an RDP certificate; plain FTP without encryption only when chosen in the host or folder settings, with a warning. Without a user name the program logs in anonymously. FTP connects directly: a bastion inherited from a folder is skipped. A file with an FTP host cannot be opened by versions before 0.2.2-rc6, also on another computer that synchronizes the same file. Checked with a test server in the test suite, not yet with a real FTP server.
- **Hardware acceleration** (on by default, can be turned off in Settings, Appearance): RDP sessions use the graphics pipeline (EGFX), so the server can send the desktop as H.264, which is decoded on the graphics card: on Linux through GStreamer (VA-API on AMD and Intel, NVDEC on NVIDIA), on Windows through Media Foundation with Direct3D 11 (any vendor). Without a hardware decoder the processor decodes H.264 (GStreamer `avdec_h264`, the Media Foundation software decoder), and without any H.264 decoder the server sends other codecs, as before. The RDP image and the terminal are drawn with WebGL, with a 2D canvas or the DOM as the fallback. The session bar shows GPU or CPU. Windows N editions decode H.264 only with the Media Feature Pack. On macOS there is no H.264 decoder yet: the server sends the other codecs, decoded by the processor, and only the drawing uses WebGL. When the window stays blank (on Linux usually the NVIDIA driver with WebKitGTK), start Keja with `WEBKIT_DISABLE_DMABUF_RENDERER=1` or set `"hardware_acceleration": false` in `config.json` in the data directory. Not checked with a real server or graphics card yet.
- **Split screen**: up to four sessions side by side or one above another, by dragging a tab onto the session area or from the tab menu, with zooming a single pane.
- **CLI console of Windows hosts**: "Connect to CLI" in the menu of an RDP host opens a terminal over SSH (OpenSSH Server on Windows) with Windows PowerShell, PowerShell 7 or cmd.
- **Quick connect** (Ctrl+Shift+K by default), which without typed text starts with the recently used hosts, and `ssh://` and `rdp://` links. A link never connects by itself: it opens a saved host with a question or the form of a new one.
- **Notification about a new version** after start, with a link to the releases page (can be turned off in Settings).
- **SSH login with an additional server question** (keyboard-interactive): a one-time code after the password or after the key (e.g. `AuthenticationMethods publickey,keyboard-interactive`) is typed in a window with the server's question; the answers are not saved.
- **Sync** of the encrypted file through a chosen folder (e.g. Syncthing, Nextcloud, a network drive) with conflict detection and a preview of the differences between the local version and the one from the folder.
- **Export and import of hosts**: a separate file encrypted with a password, with a choice of data (e.g. without passwords and keys) on export and on import. The import merges by identifiers: it adds new hosts, and skips or updates existing ones, leaving unselected data unchanged. It also imports a plain host list in CSV, e.g. dumped from Active Directory (described below).
- A tray icon, locking the file (also automatic after inactivity), settings split into categories with a choice of the font (also a bundled Iosevka Term with Nerd Fonts icons for prompts such as Starship or Powerlevel10k, or any font installed in the system by its name), cursor and scrollback of the terminal, editable shortcuts, light and dark theme, a diagnostic log without secrets. The list of trusted host keys and certificates with search and removal (Settings, Security).

Out of scope: editing the content of files on the server and changing their permissions, tunnels, import from mRemoteNG. Not done yet: multiple monitors in RDP, registration of link schemes on Windows, automatic updates.

## Requirements

- Rust 1.94 or newer, Node.js 22 or newer, pnpm.
- Linux: the Tauri libraries, that is WebKitGTK 4.1, GTK 3 and libsoup 3 (in Debian and Ubuntu the packages `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libsoup-3.0-dev`), the appindicator library for the tray icon, the libudev headers for the hardware key (`libudev-dev`), the OpenSSL headers for the RDP process (`libssl-dev`) and the GStreamer headers for H.264 decoding (`libgstreamer1.0-dev`, `libgstreamer-plugins-base1.0-dev`). At run time the decoders come from GStreamer plugins: `gstreamer1.0-plugins-bad` (VA-API, NVDEC, the H.264 parser) and `gstreamer1.0-libav` (software); without them RDP works without H.264.
- Windows: the MSVC tools (Visual Studio Build Tools with C++ support). The NASM assembler is not needed: `.cargo/config.toml` lets the cryptographic library use prebuilt objects when the `nasm` command is not in `PATH`.
- macOS (11 or newer): the Xcode command line tools (`xcode-select --install`). OpenSSL for the RDP process is built from source and linked statically, so nothing else is needed (Rust, Node.js and pnpm e.g. from Homebrew).
- Optionally for tests: OpenSSH (`sshd`, `ssh-agent`) and `freerdp-shadow-cli`. The tests that need them are skipped when they are missing.

## Building and running

The commands are run from the repository directory; they work in bash and in fish.

```
pnpm --dir app/ui install
pnpm --dir app/ui build
cargo build --manifest-path tools/rdp/Cargo.toml
mkdir -p crates/app/binaries
cp tools/rdp/target/debug/rdp-worker "crates/app/binaries/keja-rdp-worker-$(rustc -vV | sed -n 's/^host: //p')"
cargo build -p app --features custom-protocol
./target/debug/keja
```

A few things that are not obvious:

- RDP support is a separate process (`tools/rdp`, its own Cargo workspace), because the IronRDP dependencies do not fit into one `Cargo.lock` with the SSH library. Building the application requires its copy in `crates/app/binaries`, hence the `mkdir` and `cp` steps; without it `cargo clippy` and `cargo test` for the whole workspace do not pass either. On Windows the file has the `.exe` extension.
- The `custom-protocol` feature embeds the interface in the binary. Without it the window loads `http://localhost:1420` and requires a running `pnpm --dir app/ui dev`.
- After a change of the interface, `pnpm --dir app/ui build` and the build of the application have to be repeated, and after a change of the RDP process, its build.

The installation package (deb) with the RDP process inside is built by `scripts/build-release.sh --bundles deb`, on macOS the application and the disk image by `scripts/build-release.sh --bundles app,dmg`. The macOS image is not signed or notarized: before the first start remove the quarantine attribute (`xattr -dr com.apple.quarantine /Applications/Keja.app`) or allow the program in System Settings, Privacy & Security. A release on GitHub (the tag, the NSIS installer, the deb and the macOS disk image) is made by the `release` workflow run by hand from the `main` branch; it takes the version from `crates/app/tauri.conf.json` and the description from `CHANGELOG.md`. The packages have no signature, but every release has a `SHA256SUMS` file and a provenance attestation from GitHub Actions: a downloaded file is checked with `sha256sum -c --ignore-missing SHA256SUMS` (in the directory with the downloaded files) or `gh attestation verify keja_<version>_x64-setup.exe --repo KazmirBO/keja`.

## Importing a host list from CSV

Besides its own export files the program imports a plain host list in CSV (Settings, "Import and export", section Import). The file has a header row and the columns:

| Column | Meaning |
|---|---|
| `name` | name of the host in the tree |
| `address` | address or DNS name |
| `protocol` | `ssh`, `rdp` or `ftp` |
| `folder` | optional: a path of folders separated with a slash, e.g. `Servers/Databases` |

The separator can be a comma, a semicolon or a tab, fields can be in quotes, and the file must be saved in UTF-8. The Polish column names used by versions up to 0.1.x (`nazwa`, `adres`, `protokol`, `katalog`) are still accepted. The list carries only names, addresses, the protocol and the folder structure; you set logins and passwords in the program (e.g. once, in the properties of a folder).

The identifier of a host follows from its address, and that of a folder from its path. Thanks to that, importing a refreshed list with the "Update" option changes the same hosts instead of duplicating them, and the data set in the program stays. The import does not remove hosts that disappeared from the list.

An example for Active Directory: the list of computers from an organizational unit, with its subunits as subfolders (PowerShell with the ActiveDirectory module; substitute your own unit path and DNS suffix):

```powershell
$ou = "OU=Servers,DC=corp,DC=example"
$suffix = "corp.example"
Get-ADComputer -Filter * -SearchBase $ou | ForEach-Object {
  $parts = @($_.DistinguishedName -split '(?<!\\),' | Where-Object { $_ -like 'OU=*' } | ForEach-Object { $_.Substring(3) })
  [array]::Reverse($parts)
  [pscustomobject]@{ name = $_.Name; address = "$($_.Name).$suffix"; protocol = "rdp"; folder = $parts -join "/" }
} | Export-Csv -Path servers.csv -NoTypeInformation -Encoding UTF8
```

To skip chosen subunits, add a filter right after `Get-ADComputer`, e.g. `| Where-Object { $_.DistinguishedName -notmatch 'OU=(Disabled|Linux),' }`.

## Data and security

- The hosts file `hosts.mrm` lies in the application data directory, on Linux in `~/.local/share/dev.multiremotemanager.client/`, on macOS in `~/Library/Application Support/dev.multiremotemanager.client/`. For trials without touching your own data: `env XDG_DATA_HOME=/tmp/trial ./target/debug/keja`.
- On the first run you set the master password (at least 8 characters). It cannot be recovered: without it the file cannot be decrypted.
- Do you already have a hosts file from another computer? On the first run screen choose "I already have a hosts file..." and point at the `hosts.mrm` file (from the data directory of that computer or from the sync folder). The program only checks that it is a hosts file, copies it to the data directory and asks for its master password (and the hardware key or the code, if the file requires them). It does not change the file you pointed at. If the password does not match, "Not this file" sets the adopted copy aside under the name `hosts.mrm.rejected-<time>` and goes back to the first run.
- You can protect the file with a FIDO2 hardware key (Settings, Security). The secret the key returns (the hmac-secret extension) is part of the encryption: the file is then opened by the master password together with the key, also in another tool. Every registered key (up to 4) opens the file by itself, so register two and keep the second one in a safe place; there is no recovery code and after losing the only key the file cannot be opened. The key must have a PIN set. On Linux the program asks for the PIN itself and talks to the key over USB (access to the device is given to the logged-in user by the udev rules from systemd), on Windows a system window asks. Backups of the file from before adding the key are still opened by the password alone: if that matters, remove them after adding the key. A file with a key has a newer format version and older versions of the program will not open it.
- You can additionally protect opening the file with a one-time code from an authenticator application (TOTP; Settings, Security). The secret lies in the encrypted file, so it is a gate in the program and not part of the encryption: it protects against opening the file in the program by someone who knows the password alone, but not against decrypting the file with another tool. When turning it on you get backup codes; without the phone and without them you will not open the file in the program. A file with codes turned on has a newer format version and older versions of the program will not open it.
- You can store an SSH private key in the hosts file (it is decrypted on import and protected by the master password) or give the path of a file; the program also uses the SSH agent.
- The session log, if you turn it on, writes the terminal output in plain text to the `logs` directory (on Linux with access only for the owner).
- Fields with paths (the sync folder, the SSH key file, the export file, the download target) have a button next to them that opens the system dialog. The dialog only gives a path: the program gets no access to any files through it, and the path can still be typed by hand.
- The RDP clipboard works only when the session view has focus, and it can be turned off in Settings.
- After start the program asks `api.github.com` for the list of releases and tells you when there is a newer version. It is the only connection you do not order yourself; it sends no data from the program, downloads nothing and can be turned off (Settings, Tools).

## Working on the code

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                          # including tests on a real sshd (about 20 s)
cargo test --manifest-path tools/rdp/Cargo.toml # tests of the RDP process
pnpm --dir app/ui check                         # svelte-check
pnpm --dir app/ui test                          # vitest
```

The interface alone can be viewed in a browser without Tauri and without real connections: `pnpm --dir app/ui dev`, then `http://localhost:1420/mock.html?seed=1`.

Repository layout:

| Directory | Contents |
|---|---|
| `crates/lang` | language of the backend messages (English and Polish) |
| `crates/vault` | format and encryption of the file, backups |
| `crates/model` | host tree, inheritance of settings, link parser |
| `crates/ssh` | SSH sessions, bastions, agent |
| `crates/sync` | sync of the file through a folder |
| `crates/fido` | FIDO2 hardware key (hmac-secret) as a component of the file encryption (Linux: USB HID, Windows: WebAuthn, a stand-in for tests) |
| `crates/keygrab` | Windows keyboard hook for capturing keys in an RDP session |
| `crates/rdp`, `crates/rdp-proto` | client of the RDP process and the shared protocol |
| `crates/app` | the Tauri application: commands, sessions, clipboard, tray |
| `app/ui` | interface (Svelte 5, xterm.js) |
| `tools/rdp` | the RDP process on IronRDP and a diagnostic probe |
| `design` | visual tokens, icons and design boards |

More: [CLAUDE.md](CLAUDE.md) (architecture and pitfalls, written for a coding assistant, but useful to people too).

## License

Your choice of: [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).

The bundled terminal font Iosevka Term Nerd Font Mono (a subset, in `app/ui/src/fonts/iosevka-term-nerd`) is under the SIL Open Font License 1.1, with the icon set licenses listed in its README.
