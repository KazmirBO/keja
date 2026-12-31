# Keja

SSH, RDP, VNC and FTP sessions in one host tree, with every password in a file encrypted by your master password.

Polish version: [README.pl.md](README.pl.md).

Keja is a desktop session manager in the spirit of mRemoteNG: folders whose settings flow down to hosts, a real terminal, a remote desktop in a tab and up to four sessions side by side. It is meant for people who look after many servers and Windows machines and want to set the user, domain, password or bastion once per folder instead of once per host. It is free software written in Rust with Tauri 2, for Linux, Windows and macOS, with the interface in English or Polish. Keja is Polish sailors' word for the quay you moor at.

![Keja with the host tree, an SSH terminal and the panel of files on the server](design/screenshots/ssh.webp)

**[Download the latest release](https://github.com/KazmirBO/keja/releases/latest)** · [All releases and pre-releases](https://github.com/KazmirBO/keja/releases) · [Changelog](CHANGELOG.md) · [Website](https://kazmirbo.github.io/keja/)

## Features

VNC and FTP hosts, the files tab, port forwards, command snippets, RDP through a bastion, import from other programs and updating from the program window come with version 0.2.2, for now available as a [pre-release](https://github.com/KazmirBO/keja/releases).

- **Host tree** with folders, favorites, search, drag and drop, order by name or a custom order, duplicating a host and a note preview. The port, user, domain, password, bastion and terminal scheme are inherited from the folder, and a host can override every field.
- **SSH terminal** in a tab (xterm.js with WebGL): a private key from the hosts file or a path, the SSH agent or a password, bastion chains (like ProxyJump), one-time codes asked by the server at login, legacy algorithms for old devices (e.g. AIX), host keys remembered with a warning when one changes, a command after login, port forwards saved with the host (local, remote and a SOCKS5 proxy, like `ssh -L`, `-R` and `-D`) started with every terminal and listed with their state on the session bar (one that lets other computers in starts only after you allow it on this computer), an optional session log, search in the scrollback with every match highlighted and a match counter, and http(s) addresses in the output that Ctrl+click opens in the browser (Ctrl+Shift+click copies them).
- **Files on the server** over SFTP: a slide-out panel next to the terminal that follows its current directory, or a files tab without a terminal (also for SFTP-only accounts). Upload by dropping files on the terminal, download files and whole folders, create folders, rename and delete.
- **FTP hosts** open the same files tab. The connection is explicit FTPS by default, with the server certificate trusted by its fingerprint; plain FTP only when you choose it, with a warning. Without a user name Keja logs in anonymously; when the account may only add files, new files go straight under their names after the first refusal, and FTP always connects directly, without a bastion. A hosts file with an FTP host needs version 0.2.2-rc6 or newer.
- **RDP in a tab** with NLA, also through a bastion (an SSH tunnel set up by Keja): the resolution and the scale (HiDPI) follow the window and its screen or the image scales to the window, the sound of the remote desktop, full screen, Ctrl+Alt+Del, capture of system keys (Win, Alt+Tab), the clipboard in both directions with text, images, files and folders, remembered certificates and a link profile for fast or slow connections. On Windows also redirection of FIDO2 security keys (Keja started on the remote desktop can open a hosts file protected by such a key) and smart card readers, and YubiKey challenge-response for KeePassXC on the remote desktop.
- **VNC in a tab**: a host of the VNC type connects to a VNC server (TigerVNC, TightVNC, x11vnc, macOS Screen Sharing) with the VNC password or, on macOS, with a macOS account, directly or through a bastion. The image fits the window or shows 1:1 (desktops up to 7680x4320 pixels in total), the server's cursor, full screen and Ctrl+Alt+Del. VNC itself is not encrypted, so over a network you do not trust use a bastion; there is no clipboard yet. A password taken from a folder goes to a new address only after you accept it, and the user name of a macOS account has to be set on the host itself. Not supported: servers that accept only encrypted connections, such as wayvnc in its default settings on Raspberry Pi OS. A hosts file with a VNC host needs version 0.2.2-rc8 or newer.
- **Hardware acceleration**: RDP uses the graphics pipeline (EGFX), so the server can send H.264, decoded on the graphics card through GStreamer on Linux (VA-API, NVDEC) or Media Foundation on Windows, with the processor as the fallback. The RDP image and the terminal are drawn with WebGL.
- **Split screen** for up to four sessions side by side or stacked, by dragging a tab onto the session area, with zoom on a single pane.
- **Command snippets** kept in the hosts file and sent from the tab menu to one terminal, every pane of the split screen or chosen sessions at once; text typed for one time goes the same way.
- **CLI console for Windows hosts**: "Connect to CLI" on an RDP host opens Windows PowerShell, PowerShell 7 or cmd over OpenSSH Server with the same account.
- **Quick connect** (Ctrl+Shift+K) that starts with recent hosts, and `ssh://` and `rdp://` links, which open a saved host or the form of a new one and never connect without asking.
- **Sync through a folder** (Syncthing, Nextcloud, a network share) with conflict detection, a preview of the differences and a merge of the changes from both sides (you choose the version only of items changed on both sides).
- **Import and export**: encrypted export files with a choice of data (e.g. without passwords), a plain CSV host list, for example dumped from Active Directory ([below](#importing-hosts-from-csv)), and the hosts of other programs: an OpenSSH client configuration, mRemoteNG connections and Remote Desktop files ([below](#importing-from-other-programs)).
- A tray icon, automatic locking after inactivity, light and dark theme, editable shortcuts, a terminal font of your choice (a bundled Iosevka Term with Nerd Fonts icons for prompts such as Starship), a list of trusted host keys and certificates, notifications about new versions, installed with one click ([below](#updating)), and a diagnostic log without secrets.

## Screens

| Split screen | Settings that flow down | Light theme |
|---|---|---|
| ![Two SSH sessions side by side](design/screenshots/split.webp) | ![Host properties with values inherited from folders](design/screenshots/host.webp) | ![The same window in the light theme with the file panel](design/screenshots/light.webp) |
| Up to four panes, by dragging a tab or from the tab menu. | A host shows which folder each inherited value comes from. | The file panel follows the terminal's current directory. |

## Installation

Every release on GitHub has packages built by GitHub Actions from the `main` branch. They are not signed yet.

- **Linux**: `keja_<version>_amd64.deb` for Debian 12, Ubuntu 22.04 or newer. For H.264 in RDP install the GStreamer plugins `gstreamer1.0-plugins-bad` (VA-API, NVDEC) and `gstreamer1.0-libav` (software decoding); without them RDP works with other codecs.
- **Gentoo**: the `net-misc/keja-bin` package in the [KazmirBO/gentoo-overlay](https://github.com/KazmirBO/gentoo-overlay) overlay, made from the deb. Pre-releases need `net-misc/keja-bin **` in `package.accept_keywords`.
- **Windows**: `keja_<version>_x64-setup.exe`, a 64-bit installer. Windows warns about an unknown publisher. Windows N editions decode H.264 only with the Media Feature Pack.
- **macOS**: `keja_<version>_aarch64.dmg` for Apple silicon and macOS 11 or newer. Before the first start remove the quarantine attribute with `xattr -dr com.apple.quarantine /Applications/Keja.app` or allow the program in System Settings, Privacy & Security.

Each release has a `SHA256SUMS` file and a build provenance attestation. In the folder with the downloaded files:

```
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify keja_<version>_x64-setup.exe --repo KazmirBO/keja
```

The checksum finds a damaged download; a package replaced in the release is found only by the attestation.

When the window stays blank (on Linux usually the NVIDIA driver with WebKitGTK), start Keja with `WEBKIT_DISABLE_DMABUF_RENDERER=1` or set `"hardware_acceleration": false` in `config.json` in the data directory.

### Updating

When there is a newer version, "Update to ..." appears at the bottom of the window, in Settings, Tools and in About. It is also on the unlock screen, next to "Check for updates", so the hosts file does not have to be unlocked. After a click Keja downloads the package from the GitHub release, checks it against the SHA-256 checksum given by GitHub and installs it. When sessions are open, it asks first, because the restart disconnects them.

- **Windows**: the installer runs with a progress bar only and starts Keja again.
- **Debian, Ubuntu**: `apt-get` installs the package after the system asks for the administrator password (`pkexec`), then Keja starts again.
- **Gentoo**: Portage owns the files, so Keja only shows the `emerge` command to copy.
- **macOS**: Keja opens the downloaded disk image, and you drag the program to Applications.

A copy built from source or unpacked by hand gets a link to the releases page. The checksum finds a damaged download, not a package replaced in the release; to be sure of that, download it yourself and check the attestation as above.

## First run

On the first run you set the master password (at least 8 characters). It cannot be recovered: without it the hosts file cannot be decrypted. If you already have a hosts file from another computer, choose "I already have a hosts file..." and point at its `hosts.mrm`; the program copies it to the data directory and asks for its password, without changing the file you pointed at.

The hosts file `hosts.mrm` lies in the data directory: on Linux `~/.local/share/dev.multiremotemanager.client/`, on Windows `%APPDATA%\dev.multiremotemanager.client\`, on macOS `~/Library/Application Support/dev.multiremotemanager.client/` (the identifier comes from the program's early working name and stays so that existing data is found). To try the program without touching your own data, quit Keja and start it with `env XDG_DATA_HOME=/tmp/trial keja`. While another Keja is running, that command only shows its window, with your real hosts.

## Security

- The hosts file is encrypted as a whole with XChaCha20-Poly1305 and a key derived from the master password with Argon2id. It is decrypted only in the Rust backend, and passwords never reach the interface layer. Saves are atomic, with rotated backups (five by default, up to 20) and the version from the start of each of the last 7 days with changes, which you can restore from the program.
- Optionally a **FIDO2 hardware key** becomes part of the encryption (the hmac-secret extension): the file then opens only with the password and one of up to four registered keys. The key must have a PIN. Register two and keep the second in a safe place, or create a **recovery code**: 28 characters to write down, which open the file together with the password in place of the key, also on a system without support for keys, and remove a lost key. The code can be used many times, changing the password keeps it, and removing any key ends it. A key can be registered on the computer it is plugged into or through RDP with the redirection of security keys turned on; on Windows it takes one of the places for passkeys on the key. Backups from before adding the key still open with the password alone, so after adding a key or changing the password the program lists the older copies and offers to delete them.
- Optionally a **one-time code (TOTP)** is required before the file opens, with backup codes. It is a gate in the program, not part of the encryption. A file with a hardware key or codes has a newer format that older versions of the program cannot open, and a file with a recovery code needs a program that knows such codes.
- An SSH private key (Ed25519, ECDSA, RSA or a post-quantum hybrid of OpenSSH: `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`) can be stored in the hosts file, protected by the master password, or given by a path.
- Host keys and RDP and FTPS certificates are remembered, with a warning when one changes. The same private address behind two bastions counts as two servers.
- The RDP clipboard works only while the session view has focus and can be turned off for a host or folder, or for all of them in Settings. A server that redirects a security key can use it only then too.
- The session log, if you turn it on, writes the terminal output in plain text to the `logs` directory. The diagnostic log leaves secrets out, but it names hosts, addresses and logins; "Copy for a report" replaces them with markers.
- The only connection Keja makes on its own is a check for new releases on `api.github.com` after start. It sends no data from the program, downloads nothing and can be turned off in Settings, Tools. A new version is downloaded only after you click "Update to ..." (see [Updating](#updating)).

## Status

An early development version, built and used every day on Linux (Gentoo, KDE on Wayland). Each change goes out first as a pre-release, and a stable release gathers them once they hold up. On Windows the installer, RDP sessions and key capture were checked, but most features have no full check there. On macOS the program was built and started to the first run screen only; capturing system keys in RDP, the hardware key and H.264 decoding are not implemented there yet.

Checked in everyday use: SSH sessions (also through a bastion), RDP with NLA and the desktop size following the window, the RDP clipboard in both directions, connections to Remote Desktop Services servers and long RDP sessions on Windows, the TLS fallback for older Windows servers (from Windows), YubiKey challenge-response for KeePassXC over RDP (with the card readers redirected under neutral names), opening a hosts file with a FIDO2 key redirected through RDP, installing an update from the program window, the custom order of the tree and notifications about pre-releases.

Waiting for a real-world check: opening a hosts file with a FIDO2 key plugged into the same Windows computer, adding a key to a hosts file on Windows and through RDP, opening a file with a recovery code, signing in to websites with a FIDO2 key redirected through RDP, smart cards in a redirected reader, H.264 decoding on a real graphics card and server, the TLS fallback for older Windows servers on Linux and macOS, FTP and VNC with real servers, Kerberos with a real KDC, SSH and RDP sessions on macOS.

Out of scope: editing files on the server and changing their permissions, X11 and agent forwarding. Not done yet: multiple monitors in RDP, registration of link schemes on Windows.

## Importing hosts from CSV

Besides its own export files Keja imports a plain host list in CSV (Settings, "Import and export"). The file has a header row and the columns:

| Column | Meaning |
|---|---|
| `name` | name of the host in the tree |
| `address` | address or DNS name |
| `protocol` | `ssh`, `rdp`, `ftp` or `vnc` |
| `folder` | optional: a path of folders separated with a slash, e.g. `Servers/Databases` |

The separator can be a comma, a semicolon or a tab, fields can be in quotes, and the file must be in UTF-8. The Polish column names from versions up to 0.1.x (`nazwa`, `adres`, `protokol`, `katalog`) are still accepted. The list carries only names, addresses, the protocol and the folders; logins and passwords are set in the program, e.g. once in the properties of a folder.

The identifier of a host follows from its address, and that of a folder from its path, so importing a refreshed list with the "Update" option changes the same hosts instead of duplicating them and keeps the data set in the program. The import does not remove hosts that disappeared from the list.

A new host in a folder with a saved password signs in with that password, so the preview and the report of every import list such hosts with their addresses. The report also lists hosts you already had that the file moved into such a folder.

<details>
<summary>Example: computers from an Active Directory organizational unit</summary>

Subunits become subfolders (PowerShell with the ActiveDirectory module; substitute your own unit path and DNS suffix):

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

</details>

## Importing from other programs

The same window (Settings, "Import and export") reads files of other programs; the kind of file is recognized from its content. Importing a refreshed file again with the "Update" option changes the same hosts instead of duplicating them: the port, the address and the values the file has come from the file, and what you set in Keja and the file does not hold stays. Entries that cannot be kept are skipped, and the preview says how many.

- **OpenSSH client configuration** (`~/.ssh/config`): every `Host` alias without a pattern becomes an SSH host in the `ssh_config` folder, with the values resolved the way `ssh` does it (the first value wins, `Host *` gives defaults): `HostName`, `Port`, `User`, the first `IdentityFile` (absolute or from `~`), `ProxyJump` as the bastion when the jump host is in the same file, and legacy algorithms when an algorithm list adds one with `+`. `Include` and `Match` blocks with conditions are skipped.
- **mRemoteNG** (`confCons.xml`): containers become folders and SSH2, RDP and VNC connections become hosts with the port, the user, the domain, the password and the description as the note; values that mRemoteNG inherits stay inherited from the folder (an inherited port is written on the host). Passwords are decrypted with the default master password of mRemoteNG or, when the file has its own, with the one you enter (AES-GCM files from mRemoteNG 1.76 and the older AES-CBC ones; other ciphers come without passwords). Passwords are imported only when the "Passwords" box is checked.
- **Remote Desktop** (`.rdp`): one RDP host named after the file, with the address, the port, the user and the domain. A password saved in the file is encrypted for the Windows account of its author and is not read.

## Building from source

Requirements:

- Rust 1.94 or newer, Node.js 22 or newer, pnpm.
- Linux: WebKitGTK 4.1, GTK 3 and libsoup 3 (in Debian and Ubuntu `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libsoup-3.0-dev`), the appindicator library for the tray icon, `libudev-dev` for the hardware key, `libssl-dev` and `libasound2-dev` (sound) for the RDP process and `libgstreamer1.0-dev`, `libgstreamer-plugins-base1.0-dev` for H.264.
- Windows: Visual Studio Build Tools with C++ support. NASM is not needed: `.cargo/config.toml` lets the cryptographic library use prebuilt objects.
- macOS 11 or newer: the Xcode command line tools (`xcode-select --install`). OpenSSL for the RDP process is built from source and linked statically.
- Optionally for tests: OpenSSH (`sshd`, `ssh-agent`) and `freerdp-shadow-cli`; the tests that need them are skipped when they are missing.

From the repository directory (works in bash and in fish):

```
pnpm --dir app/ui install
pnpm --dir app/ui build
cargo build --manifest-path tools/rdp/Cargo.toml
mkdir -p crates/app/binaries
cp tools/rdp/target/debug/rdp-worker "crates/app/binaries/keja-rdp-worker-$(rustc -vV | sed -n 's/^host: //p')"
cargo build -p app --features custom-protocol
./target/debug/keja
```

- RDP runs in a separate process (`tools/rdp`, its own Cargo workspace), so that a crash or a memory limit concerns one session and not the whole application. The application needs its copy in `crates/app/binaries`, also for `cargo clippy` and `cargo test` of the whole workspace. On Windows the file has the `.exe` extension.
- The `custom-protocol` feature embeds the interface in the binary. Without it the window loads `http://localhost:1420` and needs a running `pnpm --dir app/ui dev`.
- After a change of the interface repeat `pnpm --dir app/ui build` and the build of the application, after a change of the RDP process its build.

Packages: `scripts/build-release.sh --bundles deb` builds the deb with the RDP process inside, and `scripts/build-release.sh --bundles app,dmg` the macOS application and disk image. A GitHub release (the tag, the installer, the deb, the disk image and `SHA256SUMS`) is made by the `release` workflow run by hand from `main`; it takes the version from `crates/app/tauri.conf.json` and the description from `CHANGELOG.md`.

## Working on the code

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                          # including tests on a real sshd (about 20 s)
cargo test --manifest-path tools/rdp/Cargo.toml # tests of the RDP process
pnpm --dir app/ui check                         # svelte-check
pnpm --dir app/ui test                          # vitest
```

The interface alone runs in a browser without Tauri and without real connections: `pnpm --dir app/ui dev`, then `http://localhost:1420/mock.html?seed=1`.

| Directory | Contents |
|---|---|
| `crates/lang` | language of the backend messages (English and Polish) |
| `crates/vault` | format and encryption of the hosts file, backups |
| `crates/model` | host tree, inheritance of settings, link parser |
| `crates/ssh` | SSH sessions, bastions, agent, SFTP |
| `crates/ftp` | FTP and FTPS sessions |
| `crates/rfb` | VNC (RFB) client |
| `crates/sync` | sync of the file through a folder |
| `crates/fido` | FIDO2 hardware key (hmac-secret) as part of the encryption |
| `crates/update` | download, checksum and installation of a new version |
| `crates/keygrab` | Windows keyboard hook for capturing keys in RDP |
| `crates/rdp`, `crates/rdp-proto` | client of the RDP process and the shared protocol |
| `crates/app` | the Tauri application: commands, sessions, clipboard, tray |
| `app/ui` | interface (Svelte 5, xterm.js) |
| `tools/rdp` | the RDP process on IronRDP and a diagnostic probe |
| `design` | icons, design boards and screenshots |
| `site` | the [website](https://kazmirbo.github.io/keja/) on GitHub Pages |

Architecture and pitfalls are described in [CLAUDE.md](CLAUDE.md), written for a coding assistant but useful to people too.

## License

Your choice of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).

The bundled terminal font Iosevka Term Nerd Font Mono (a subset, in `app/ui/src/fonts/iosevka-term-nerd`) is under the SIL Open Font License 1.1, with the icon set licenses listed in its README.
