# Changelog

Description of the releases. The section of a version goes into the description of the release on GitHub (the `release` workflow). Versions up to 0.1.3 had Polish-only backend messages and Polish file names; where an entry quotes such a message or name, it is quoted as the program showed it.

## 0.2.2-rc19 - 2026-12-31

A pre-release, the nineteenth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc18 and post-quantum SSH keys. The logins were checked on Linux by the tests, with a real OpenSSH 10.7 server and keys made by its `ssh-keygen`. The program window with such a key, Windows and macOS were not checked by hand. The format of the hosts file does not change.

### Changes

- SSH, keys: the program accepts the post-quantum hybrid keys of OpenSSH, `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384`. They work as a key saved in the hosts file, as a key file (also with a passphrase) and through the SSH agent. The server needs OpenSSH 10.6 for the first type and 10.7 for the second; an older server refuses the key and the program goes on to the next login method. An earlier version of Keja opens a hosts file with such a key, but cannot log in with it.

### Packages

- `keja_0.2.2-rc19_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc19_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc19_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc18 - 2026-12-30

A pre-release, the eighteenth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc17 and updating from the unlock screen. The change was checked by the tests and in a browser with a stand-in for the program; an installation started from this screen was not yet checked on a real system. The format of the hosts file does not change.

### Changes

- Updating: the program can be updated without unlocking the hosts file. The unlock screen has a "Check for updates" button next to the language choice. When there is a newer version, the button changes to "Update to ..." and opens the same window as before. A version found by the check after startup shows there at once. Pre-releases count according to the setting of the computer.

### Packages

- `keja_0.2.2-rc18_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc18_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc18_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc17 - 2026-12-30

A pre-release, the seventeenth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc16 and the fixes from a review of the whole program. The changes were checked by the tests, and the program was run on Linux. They were not yet checked with a real security key, a real Windows server or on Windows. The format of the hosts file does not change.

### Changes

- RDP, security keys (WebAuthn, Windows): a request for a key plugged into your computer now goes whole to Windows, like in its own Remote Desktop client. Before, a program on the remote desktop that sent only the hash of its data was refused at once, and some extensions were lost. Opening a hosts file of Keja through RDP works the way it did. This version has to be on the computer with the key.
- RDP, KeePassXC and smart cards: a click on the notification no longer takes the focus away from a key that waits for a touch, and pulling the key out several times no longer makes the reader disappear until the next connection.
- RDP, clipboard: after two quick copies the newer one is pasted, a copy from the server never replaces a newer local one, and a format that is too large gives way to the next one. A message says when the clipboard is over the limit.
- RDP, session: a lost network ends the session with a message after about 2 minutes instead of a frozen picture, a decoder that failed is started again, and a refused login says why.
- Hosts file: a security key that does not answer no longer blocks the recovery code. A failed save while a key is removed is repeated without touching every key again.
- Synchronization: two quick saves cannot swap their order, a folder that hangs holds up one save and not every one, and a security key or a recovery code added on one computer stays after a merge. A conflict can be reported in cases that were resolved silently before.
- SSH: several hosts behind one new bastion ask about its key once, a key file with a passphrase asks for it only when the agent does not have the key, and a server with a low limit of login attempts gets the saved password on a second connection.
- SFTP and FTP: a file cut on the way over FTP is reported, stopping an upload works at once, and a removal does not follow a link shown as a directory.
- VNC and keys: closing a VNC session releases the keys still held, `~` works in VNC on Windows, the Windows key reaches RDP on Linux while the keys are captured, and one notch of the wheel is one notch. In VNC, 1:1 now means one physical pixel, so on a scaled screen the image is smaller than before.
- Import: refreshing from an `.rdp`, `ssh_config` or CSV file without folders leaves hosts in the folder you put them in, and `ssh_config` is read the way `ssh` reads it, so an update can change the user, port, key or bastion of a host.
- Interface: the window opened last is on top and takes the keys, locking the file hides everything at once, and Polish letters in the terminal have the right font from the first print. In a program that uses the mouse the right button goes to that program; with Shift the menu opens as before. Saving an SSH host as VNC or FTP removes its saved SSH key.
- Updating: a failed installation can be tried again without another download, and the update from this version to the stable 0.2.2 will work on Debian and Ubuntu.
- Dependencies: `zbus` and `zvariant` updated because of RUSTSEC-2026-0740 and RUSTSEC-2026-0741.

### Packages

- `keja_0.2.2-rc17_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc17_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc17_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc16 - 2026-12-29

A pre-release, the sixteenth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc15, a recovery code for the hosts file and changes in adding a security key on Windows. The changes were checked by the tests; they were not yet checked with a real key.

### Changes

- Recovery code: a hosts file with a security key (FIDO2) can have a code of 28 characters, which replaces a lost or unavailable key. The master password is still required. Create it in Settings, Security: it is shown once and saved after you type back its last group. When unlocking, "Use the recovery code" is in the step that asks for the key. The code can also remove all the lost keys at once. Changing the password keeps the code; removing the code or any key ends it.
- **Update Keja on every computer before you create a code.** Older versions refuse to open a file with one. Files without a code open as before.
- Security keys (FIDO2, Windows): adding a key could end with a message that the key does not support hmac-secret, although it does. Keja now asks Windows for a passkey stored on the key, because otherwise Windows leaves hmac-secret out. Such a passkey takes one of the places on the key and stays there after the key is removed from the file, or after an attempt that failed halfway.
- RDP, security keys (WebAuthn, Windows): a key plugged into your computer can also be added to a hosts file on the remote desktop. Both computers need this version, and the redirection of security keys has to be turned on for the host.
- Diagnostic log: adding a security key has entries with the result of each step, the time and the code Windows returned, and a registration through RDP says whether the remote desktop asked for hmac-secret.

### Packages

- `keja_0.2.2-rc16_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc16_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc16_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc15 - 2026-12-29

A pre-release, the fifteenth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc14 and updating from the program window. The download was checked with a real release; the installation itself was not yet checked on any system. This version still has to be installed by hand: the button works from the next release on.

### Changes

- Updating: when there is a newer version, "Update to ..." stays at the bottom of the window, and it is also in Settings, Tools and in About. After a click Keja downloads the package from the GitHub release, checks its size and SHA-256 checksum, installs it and starts again. Nothing is downloaded without a click. When sessions are open or the settings have unsaved changes, it asks first.
- How it installs depends on how Keja was installed. Windows: the installer with a progress bar only. Debian and Ubuntu: `apt-get`, after the system asks for the administrator password. macOS: the disk image opens, and you drag the program to Applications. Gentoo: Keja shows the `emerge` command to copy. Any other copy gets a link to the releases page.
- The checksum comes from GitHub, so it finds a damaged download, not a package replaced in the release. The attestation described in the README still serves for that.

### Packages

- `keja_0.2.2-rc15_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc15_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc15_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc14 - 2026-12-29

A pre-release, the fourteenth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc13 and a change in reading a security key plugged into the computer that keeps the hosts file. The change was checked by the tests; it was not yet checked with a real key.

### Changes

- Security keys (FIDO2, Windows): a key could open the hosts file through an RDP session, but Windows rejected the same key as unknown when it was plugged in locally. The local reading now asks Windows in the same way as the one that works through RDP. The cause is not confirmed, so this may not be enough. Registered keys and existing hosts files stay valid.
- Diagnostic log: every reading of a security key has an entry with the number of keys in the file, the time and, on Windows, the version of the system interface and the code it returned. Nothing secret is written.
- Smaller cleanup: unused code, icons and texts are gone, and the `zbus` library (Linux) is updated because of a security advisory.

### Packages

- `keja_0.2.2-rc14_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc14_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc14_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc13 - 2026-12-23

A pre-release, the thirteenth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc12 and the opening of a hosts file with a security key inside an RDP session. The change was checked by the tests; it was not yet checked with a real key and server.

### Changes

- RDP, security keys (WebAuthn, Windows): Keja started on the remote desktop can open a hosts file protected by a FIDO2 key that is plugged into your computer. Until now the redirection dropped the part of the request that such a file needs (hmac-secret), so it failed even with the right key. The computer you connect from needs this version. A key still has to be added to a hosts file on the computer it is plugged into: adding it through RDP does not work yet.
- Closing the system window of the key counts as a cancellation, not as the error 0x80004004, in the diagnostic log and in the window that opens the hosts file.
- Diagnostic log: a sign-in with a key has the number of credentials and whether it asks for hmac-secret, without their content.

If Windows says right after the PIN that the security key does not look familiar, the key most likely is not one of those added to that hosts file.

### Packages

- `keja_0.2.2-rc13_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc13_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc13_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc12 - 2026-12-23

A pre-release, the twelfth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc11 and a repair of the YubiKey for KeePassXC on the remote desktop. The change was checked by the tests; it was not yet checked with a real key.

### Changes

- RDP, card readers (Windows): KeePassXC could find the YubiKey but report that no slot is set up. For every command Keja asked all keyboards, mice and other input devices of the computer for their names; when one of them answered slowly, a command took longer than Windows lets a program hold the card, so Windows reset it. Now Keja asks only the devices of Yubico and keeps the key open as long as the remote program uses it. Which device was slow is not known yet; if it is the key itself, the repair helps only partly.
- Diagnostic log: slow steps on the way to the key and to the card have their own entries, also a card that was still busy when the session ended.
- The description of the card reader setting says what to do when KeePassXC does not see the key: close it completely on the remote desktop, also from the tray, and start it again during the connection.

### Packages

- `keja_0.2.2-rc12_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc12_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc12_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc11 - 2026-12-23

A pre-release, the eleventh candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc10 and updated libraries; the program itself has no other changes. The changes were checked by the tests; they were not yet checked in the running program.

### Changes

- macOS: the RDP process has OpenSSL 4.0.4 built in instead of 3.6.3, whose series no longer gets security fixes. It is used only with older servers that have no modern TLS ciphers, so such a server is worth a try on macOS.
- Libraries: the window library (Tauri), SSH, TLS, the import of hosts and the interface use the newest versions that work together.

### Packages

- `keja_0.2.2-rc11_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc11_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc11_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc10 - 2026-12-22

A pre-release, the tenth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc9 and the remaining repairs from the audit. The changes were checked by the tests; they were not yet checked in the running program. The new VNC client needs a try with a real server the most.

### Changes

- VNC: Keja has its own client instead of the `vnc-rs` library. The image is decoded faster and no longer falls behind, desktops may have up to 7680x4320 pixels, and memory use stays constant. Another program on the port and an account name too long for macOS have their own messages.
- Port forwards (behavior change): a remote forward, and one that listens beyond this computer, starts only after a one-time question on every computer, also when it was saved earlier. A forward that did not start can be tried again from the session bar.
- SSH and SFTP: a connection that takes no data ends instead of hanging, closing a tab that is still connecting ends the attempt at once, and a closed file channel is replaced. On Windows a host with a key on a network share has to be saved once more (behavior change).
- FTP: accounts that may only add files can upload, sending many files needs fewer listings, and a server that used FTPS before and now refuses it gives a warning.
- RDP: a security key answers the remote desktop only while its tab is active; this includes KeePassXC with a YubiKey (behavior change). The clipboard can be turned off for a host or folder, the image needs less memory and processor time, and a server known to have modern TLS never gets the older ciphers. A missing system library and a package updated under a running program are named in the message.
- Hosts file: settings saved by a newer version are kept, the first version of each of the last 7 days with changes stays among the backups, and after a change of the password the program offers to delete older copies that still open with the previous one. The upload to the sync folder runs in the background.
- Diagnostic log: "Copy for a report" replaces names, addresses, logins, paths and fingerprints with markers.
- Interface: the host tree is one Tab stop and is walked with the arrows, a window with unsaved data asks before closing and is not closed by a click beside it, and a window narrower than 900 px keeps the names of the hosts. The filter shows at most 200 hosts. Less output is still printed after Ctrl+C, and field borders and the gray terminal colors have more contrast.
- Start: without the appindicator library on Linux the program runs without a tray icon instead of closing, and any other error at the start is shown in a window. On KDE with Wayland another launch or an `ssh://` link may raise the window.
- macOS: the disk image has an ad hoc signature. The program is still not notarized, so the first start needs a permission in System Settings.

### Packages

- `keja_0.2.2-rc10_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc10_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc10_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc9 - 2026-12-22

A pre-release, the ninth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc8 and the repairs from an audit of that version. The changes were checked by the tests, now also with a real RDP server (FreeRDP) in every test run; they were not yet checked in the running program with a Windows server, a Kerberos domain, a real VNC server, Syncthing or Nextcloud.

### Changes

- Kerberos in RDP (behavior change): a host with Kerberos on never signs in with NTLM any more, even when the server asks for it, and needs the name of the server instead of an IP address. Hosts that quietly used NTLM until now will not connect and say why: turn Kerberos off for them or enter the full name.
- RDP library: a new series of IronRDP. The connection measurements of the server are answered in every phase, and according to the library authors Windows Server 2012 shows an image again.
- RDP image: on a screen with a scale above 100% the desktop has the physical pixels of the window and its scale, so the text is sharp. This needs more bandwidth, and a server that ignores the scale shows small text. A tab hidden for 2 seconds pauses the image; programs that take screenshots in the remote session may stop working then.
- RDP stability: a slow network, a big clipboard transfer, a stuck sound device or a slow local disk no longer freezes the session, and sound arriving during a resolution change no longer ends it. Caps, Num and Scroll Lock follow the keyboard, and a key released during a shortcut no longer stays pressed on the server.
- Sync: the file remembers its earlier versions, so with Syncthing or Nextcloud a file from the other computer made without our changes is a conflict to merge and no longer silently replaces them. The last ten common versions are kept for merging, and the first sync can be merged too.
- FTP and SFTP: names with a leading dot are visible on servers that leave them out of the listing (vsftpd), and sending or renaming a file no longer replaces them without a question. A replaced file keeps its owner, group and permissions as far as the server allows, a download cut on the way is an error, and closing the session stops a removal. Uploads over SFTP are faster on links with a high delay.
- SSH: a program that stops reading its forwarded connection no longer stops the terminal; when more than 16 MiB waits for 3 seconds, only that connection is closed. Trusted host keys remember the bastion they were met through, so the same private address behind two bastions is two servers.
- VNC: a password taken from a folder goes to a new address only after a one-time question, and a macOS account has to be set on the host itself (behavior change: a name inherited from a folder is ignored). A rejected password asks again, a lost network ends the session after about 30 seconds on Linux, moving the mouse no longer holds the image back, and AltGr works on Windows.
- Import: refreshing a list from another program keeps what was set in Keja. Settings that could send a saved password another way (bastion, plain FTP, older SSH algorithms) are a separate category, a new address switches the port forwards of the host off, and new hosts that inherit a saved password are listed.
- Interface: a question from a server no longer takes the focus while something is typed in another window or terminal, a snippet goes to the tab its window was opened for, and "Save" in Settings also saves a snippet being written. After waking the computer up the first mouse move no longer postpones the automatic lock.
- Compatibility: 0.2.2-rc8 and older versions open the hosts file, but drop the list of earlier versions and the bastions of trusted keys when they save it, and 0.2.2-rc8 refuses to merge a file saved by this version. Update every computer that synchronizes the file.

### Packages

- `keja_0.2.2-rc9_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc9_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc9_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc8 - 2026-12-19

A pre-release, the eighth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc7 and adds command snippets, port forwards saved with SSH hosts and VNC hosts. The changes were checked by the tests (an SSH server and a VNC server stand-in in the test suite); they were not yet checked in the running program, with a real VNC server or with port forwards on a real SSH server.

### Changes

- Command snippets: named commands kept in the hosts file (Settings, "Snippets") and sent from the tab menu (or a shortcut set in Settings) to the current session, to every pane of the split or to the ticked sessions. Multi-line text goes as one paste when the shell supports it, and "Press Enter after the text" runs it. Snippets are synchronized and merged after a sync conflict like hosts.
- Port forwards: an SSH host keeps local (`-L`), remote (`-R`) and dynamic (`-D`, a SOCKS5 proxy) forwards in the new "Port forwards" tab of the host editor. They start with the terminal of the host (not with a files tab or the CLI console), listen on `127.0.0.1` unless another address is given, and a forward that cannot start does not end the session. The session bar lists them with their state. Forwards belong to one host and are not inherited from a folder.
- VNC hosts: a new protocol `vnc` (port 5900) opens a remote desktop tab with the VNC password or, for macOS Screen Sharing, a macOS account, directly or through a bastion. The image fits the window or shows 1:1, with the server's cursor, full screen and Ctrl+Alt+Del. VNC is not encrypted: over a network you do not trust, use a bastion. There is no clipboard yet. CSV lists and mRemoteNG files import VNC hosts too.
- Sync: "Merge versions" is disabled with a note when there is no copy of the common version (the first sync on this version, or after a change of the folder, the master password or the security keys), instead of failing after a click.
- Compatibility: a hosts file with a VNC host cannot be opened by versions before 0.2.2-rc8, also on another computer that synchronizes the same file. Older versions open a file with snippets or port forwards, but drop them when they save the file.

### Packages

- `keja_0.2.2-rc8_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc8_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc8_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc7 - 2026-12-18

A pre-release, the seventh candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc6 and adds the import of hosts from other programs, RDP through a bastion, sound and image scaling in RDP, merging both versions after a sync conflict, and highlighted search and opening addresses in the terminal. The changes were checked by the tests; they were not yet checked in the running program, with real files of other programs or with a real RDP server behind a bastion.

### Changes

- Terminal: search highlights every match and shows their number. Ctrl+click on an http or https address in the output opens it in the system browser, and Ctrl+Shift+click copies it (until now Ctrl+click copied). Other kinds of addresses are not opened.
- Import (Settings, "Import and export"): besides CSV and export files, an OpenSSH client configuration (`~/.ssh/config`), mRemoteNG connections (`confCons.xml`, encrypted passwords with the mRemoteNG master password or its default one) and Remote Desktop `.rdp` files. The kind of file is recognized from its content, and the import goes through the same preview with categories as CSV; entries the program cannot use are counted as skipped.
- RDP through a bastion: an RDP host with a bastion (its own or inherited from a folder) is reached through an SSH tunnel over the bastion chain, with the bastions' own saved login data; the RDP password never goes to a bastion. Behavior change: an RDP host that inherits a bastion from a folder now connects through it, until now it connected directly.
- RDP sound: the sound of the remote desktop plays on the default output device (on by default, can be turned off for a host or a folder). On Linux the deb package now depends on `libasound2`.
- RDP scaling: an option for a host or a folder and a button on the session bar fit the remote desktop into the window with its proportions, without changing the desktop resolution (off by default).
- Sync: in a conflict "Merge versions" combines the changes of both sides and asks only about items changed on both sides; both previous versions stay as conflict copies. It works from the second sync on this version (the first one keeps the copy of the common version), and not after a change of the master password or the security keys, or with a file from a newer version: then a whole version is kept, as before.
- Compatibility: older versions open a hosts file with the new sound and scaling settings, but drop these settings when they save the file.

### Packages

- `keja_0.2.2-rc7_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc7_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc7_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc6 - 2026-12-17

A pre-release, the sixth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc5 and adds changing files on the server from the files panel, a files tab without a terminal and FTP hosts. The changes were checked by the tests (an SSH server and an FTP server in the test suite) and reviewed before the release; they were not yet checked in the running program or with a real FTP server.

### Changes

- Files panel (SFTP): a new folder, a new name and deleting in the menu of the panel (also F2 and Delete). Nothing is overwritten: a taken name is refused. Deleting a folder first counts its files and folders, asks with these numbers and deletes only when the numbers still match; a link is deleted itself, never followed, also on servers that report a link to a folder as a folder.
- Files tab: "Open files (SFTP)" in the menu of an SSH host opens the panel over the whole tab without a terminal, so it also works with accounts limited to SFTP (`ForceCommand internal-sftp`).
- FTP hosts: a new protocol `ftp` (port 21) with the same files tab: browsing, uploading, downloading, a new folder, a new name and deleting. The connection is explicit FTPS (AUTH TLS) by default, the server certificate is trusted by its fingerprint before the password is sent and must stay the same for every connection of the session; a server that refuses TLS is an error, never a silent fall back. Plain FTP only when chosen in the host or folder settings, with a warning. Without a user name the program logs in anonymously. FTP connects directly: a bastion inherited from a folder is skipped. An upload that replaces a file keeps the old one until the new one has its name.
- CSV import and export accept the protocol `ftp`.
- Compatibility: a hosts file with an FTP host cannot be opened by versions before 0.2.2-rc6, also on another computer that synchronizes the same file; update every computer that uses the file before adding an FTP host.

### Packages

- `keja_0.2.2-rc6_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc6_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc6_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc5 - 2026-12-16

A pre-release, the fifth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc4 and closes the rest of the maintenance and security review of 2026-12-13: the program asks before writing to a directory the user did not pick, the RDP sign-in settings come in an import only on request, and a series of smaller fixes. The changes were checked by the tests; the confirmation window, the release of a held modifier and the RDP clipboard on Windows were not yet checked in the running program.

### Changes

- Saving files: an export, a download and the sync folder go without a question only to a directory picked in the system dialog during this run or to a default one (downloads, home, the current sync folder). Any other directory gets a system warning window with the path, in which hidden characters are shown, and a note for network locations; network paths no longer open the dialog.
- Import of hosts: Kerberos and KDC, card reader and security key settings are a separate category "RDP sign-in settings", unchecked by default. An update that changes the address or protocol of a host drops its RDP sign-in settings unless the category was chosen. Files exported by earlier versions keep these settings under the options.
- Hosts file and sync: error messages do not quote the content of the file; the `.bakN` backups shift only up to the first free number and the newest is made with a hard link where the system allows it; creating a file cannot race with unlocking; a remote file with someone else's hardware key list is not pulled.
- SSH and SFTP: time limits also cover opening a channel; a server that refuses the shell or the command ends the terminal with a message; the algorithm list of a server in an error is filtered and shortened; names with spaces at the edges are kept; a download stops when the files on the server are much larger than the scan reported, and a download cancelled before the start creates nothing; an encrypted PKCS#8 key is decrypted once; an upload is finished under its own lock and aborted also after the session ended.
- RDP: the clipboard does not announce local contents read after the window lost focus, treats a clipboard held by another program as a failed read, drops waiting remote data when it is turned off, accepts a file list only on request and stops a download from the server when the local clipboard changes; file names with text direction characters are cleaned; long diagnostic entries and reader names are bounded; every H.264 parameter set is checked against the desktop and an unreadable one is rejected; on Windows a modifier held before key capture is also released in the system.
- Interface: F5, Ctrl+R, Ctrl+Shift+R and Ctrl+F5 no longer reload the window (it closed the sessions); the link hint in the terminal keeps the host whole and shows hidden characters, also in the link window; turning the session log off ends writing for open sessions; session log names avoid names reserved on Windows.
- CSV import skips blank lines and stops reading after the item limit; an imported CLI port 0 and a package nested too deep are rejected.

### Packages

- `keja_0.2.2-rc5_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc5_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc5_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc4 - 2026-12-16

A pre-release, the fourth candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc3 and lets KeePassXC on the remote desktop unlock a database with the challenge-response of a YubiKey through the redirected card reader. The change was checked by the tests, not yet with a real key and server.

### Changes

- RDP, card readers (Windows): KeePassXC asks a YubiKey for challenge-response through the smart card interface, but a key plugged into USB answers it only through its keyboard (HID) interface, which RDP does not redirect, and KeePassXC skips readers with "YubiKey" in the name. With neutral reader names Keja now answers the YubiKey OTP application itself: it takes the selection of that application, the serial number and the challenge-response commands for both slots from the card channel and performs them on the key through its HID interface, so KeePassXC sees the key and can unlock the database. All other commands go to the card as before. Only one YubiKey may be plugged in; writing the key configuration is refused. A slot that requires a touch answers the short probe of KeePassXC with "touch the key" at once and waits for the touch only on the real challenge. With real reader names nothing changes.

### Packages

- `keja_0.2.2-rc4_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc4_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc4_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc3 - 2026-12-15

A pre-release, the third candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc2 and gives a larger drop area when arranging the host tree by dragging (suggestion #55). The change was checked by the tests and in a browser with a stand-in backend, not yet in the running program.

### Changes

- Host tree, custom order: while dragging, an empty dotted gap opens between the rows where the element will land, instead of a thin line at the edge of a row, and a drop on the gap places the element too. The edges of a folder row that place an element before or after the folder are wider (a third of the row each). Right below an expanded folder with content an element goes inside it, and the rows among the favorites, sorted by name, no longer change the order.

### Packages

- `keja_0.2.2-rc3_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc3_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc3_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc2 - 2026-12-14

A pre-release, the second candidate for version 0.2.2: the packages are unsigned. It contains everything from 0.2.2-rc1 and makes the redirection of card readers and security keys in RDP easier to diagnose. The new log entries were checked by the tests, not yet with a real server and key.

### Changes

- RDP, card readers: a program on the remote desktop that connects to a card again and again without disconnecting keeps every handle until it releases its context. The limit of connected cards per session rises from 32 to 256, so such a program no longer gets an error after about three minutes, and reaching the limit goes to the diagnostic log. The log now gives the number of connected cards on every connection and tells a card disconnected by the server from one the server left connected and Keja closed when the context was released or the session ended.
- RDP, security keys (WebAuthn): the diagnostic log shows the first query of the session, every operation on a key (registering, signing in, cancelling) with its result (done, cancelled or an error code) and a channel closed by the server before the answer. The content of a request (the site, the user) never goes to the log.

### Packages

- `keja_0.2.2-rc2_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc2_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc2_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.2-rc1 - 2026-12-14

A pre-release, the first candidate for version 0.2.2: the packages are unsigned. It adds short animations and effects to the interface so it feels less stiff. The animations were checked in a browser with a stand-in backend, not yet in the running program.

### Changes

- Interface motion: modal windows and context menus fade and rise in; folders in the host tree slide open and their arrows turn; new session tabs slide in and the others move aside when a tab is closed or moved; the toast rises in and fades out; the unlock screen enters in steps, shakes once on a wrong password and shows a moving bar while it works; overlays of SSH and RDP sessions, the terminal search bar, transfer progress, the split preview, the remote files panel, settings panels and dialog lists fade in; buttons, fields and rows change state smoothly. The effects last 120-260 ms, move only the interface around the sessions (never the terminal or the remote desktop image) and turn off with the system setting for reduced motion.

### Packages

- `keja_0.2.2-rc1_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.2-rc1_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.2-rc1_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.1 - 2026-12-14

A stable release. It gathers the changes from the pre-releases 0.2.1-rc1 to 0.2.1-rc6, described in detail below. The code is the same as in rc6, only the version number changes. The packages are unsigned, so Windows warns about an unknown publisher during installation and macOS asks before the first start. The order of the host tree and the pre-release notifications were confirmed in use by the reporter of #54 and #55 (a larger drop area asked for in #55 is left for a later version); the other changes were checked by the tests in CI, not yet in the running program.

### Before updating

- The custom order of the tree and the two new terminal fonts are saved in the hosts file. Version 0.2.0 drops the order when it saves such a file, and versions older than 0.2.1-rc2 will not open a file in which one of the new fonts is chosen (they report a wrong master password or a damaged file). When syncing, update the program on all computers before arranging the tree or choosing one of the new fonts.
- The Linux package now depends on GStreamer (`libgstreamer1.0-0`, `gstreamer1.0-plugins-base`); for decoding H.264 install also `gstreamer1.0-plugins-bad` (VA-API, NVDEC) and `gstreamer1.0-libav` (the software decoder).
- When the window stays blank after the update (seen with some graphics drivers, e.g. NVIDIA with WebKitGTK), start the program with `WEBKIT_DISABLE_DMABUF_RENDERER=1` or set `"hardware_acceleration": false` in `config.json`, as the README describes.
- The option "Also notify about pre-releases (rc)" (Settings, Tools) is off by default, so a user of a pre-release hears only about stable releases unless they turn it on.
- macOS: the disk image is neither signed nor notarized. Before the first start remove the quarantine attribute (`xattr -dr com.apple.quarantine /Applications/Keja.app`) or allow the program in System Settings, Privacy & Security.

### Changes since 0.2.0

- Host tree: the order by name A-Z, by name Z-A or a custom order set by dragging, chosen with a button in the sidebar header; the choice travels with the hosts file (rc1, suggestion #55).
- Update check: the option of pre-release notifications also applies to a pre-release in use (rc1, suggestion #54).
- Terminal: a bundled font Iosevka Term with the Nerd Fonts icons and a custom font installed in the system; after a change of the font the terminal waits for it to load (rc2). Scrambled text after switching back to an earlier tab, brought in by rc2, is fixed (rc3).
- Hardware acceleration, on by default: the RDP graphics pipeline (EGFX) with H.264 decoded on the graphics card (GStreamer on Linux, Media Foundation on Windows) and the processor as the fallback, the RDP image drawn with WebGL2, and a switch in Settings, Appearance; the protocol between the application and the RDP process has version 5 (rc4).
- macOS (Apple silicon, 11 or newer): an unsigned application bundle and disk image (contributed by ssawicz in #89); there is no H.264 decoder on macOS yet, and the hardware key and capturing system keys in RDP are not implemented there (rc5).
- Diagnostic log: session tags, durations and end reasons of SSH and RDP sessions, the connection stages of RDP with their times, H.264 streams and the codecs the graphics pipeline painted with (rc5).
- Fixes of a maintenance and security review: trusted RDP certificates after a language switch, checking long bastion chains, reading the sync folder and the automatic upload, connections set up during a lock, escaping and limits in the diagnostic and session logs, auto-detection messages while connecting RDP, dropping a tree row on itself, and opening the releases page on macOS (rc6).

### Packages

- `keja_0.2.1_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.1_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.1_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.1-rc6 - 2026-12-13

A pre-release, the sixth candidate for version 0.2.1: the packages are unsigned. It brings the fixes of a maintenance and security review of the code; no critical or high severity problem was found. The fixes were checked by the tests in CI, not yet in the running program.

### Changes

- Trusted RDP certificates: the certificate algorithm was stored in the interface language, so after a language switch, or in a hosts file synced with a computer in another language, a trusted certificate was reported as changed. It is now stored as a fixed identifier, and the Polish label of older files is read as the same identifier.
- Bastions: checking the bastion chains after a change no longer grows with the square of the chain length. Importing a file with a chain of thousands of bastions stopped the program for minutes, and every later edit was slow.
- Sync: reading a file from the sync folder checks that the opened file is the one that was checked (on Linux and macOS), so a link swapped in at that moment cannot copy another file of the user into the shared folder. The automatic upload after a save reads each side once and does not overwrite a remote file that changed during the upload. A sync folder that does not respond holds at most four waiting operations.
- Sessions: a connection that was still being set up while the hosts file was locked and unlocked again is closed, as after a plain lock, instead of running without a tab.
- Diagnostic log: control characters and characters that change the direction of text in entries (e.g. names sent by a server) are shown as escapes, and an entry is cut at 4 KiB. A session log file stops growing at 1 GiB.
- RDP: a server that keeps sending auto-detection messages while connecting can no longer keep the connecting going without end. The size limit of H.264 pictures follows a Reset Graphics at once.
- Host tree: in the custom order, dropping a row on itself no longer moves it to the end.
- macOS: "Open the releases page" uses the system `open` command.
- The window accepts `http://tauri.localhost` as the application page only on Windows.

### Packages

- `keja_0.2.1-rc6_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.1-rc6_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.1-rc6_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.1-rc5 - 2026-12-13

A pre-release, the fifth candidate for version 0.2.1: the packages are unsigned. It adds a disk image for macOS and a more detailed diagnostic log. On macOS the application was built in CI and started to the first run screen; SSH and RDP sessions there have not been checked yet. The new log entries were checked by the tests of the RDP process, not with a real server.

### Before updating

- macOS: the disk image is neither signed nor notarized. Before the first start remove the quarantine attribute (`xattr -dr com.apple.quarantine /Applications/Keja.app`) or allow the program in System Settings, Privacy & Security.

### Changes

- macOS (Apple silicon, 11 or newer): an application bundle and a disk image, built in CI and in the `release` workflow (contributed by ssawicz in #89). `ssh://` and `rdp://` links are registered in the bundle, Cmd+Q and the Quit item of the application menu ask about open sessions like closing the window, and clicking the Dock icon shows the hidden window again. ECDSA keys work with the LibreSSL of macOS, and OpenSSL for the RDP process is built from source and linked statically. There is no H.264 decoder on macOS yet: the server sends the other codecs, decoded by the processor, and only the drawing uses WebGL. The hardware key and capturing system keys in RDP are not implemented on macOS.
- Diagnostic log: SSH and RDP entries name the host together with the session tag (the 8 hex digits from the name of the session log file), so two sessions to one host can be told apart. The end of a session gives its duration and reason (the server closed the channel, the session was closed in the program, an error), and SSH gives the exit code of the remote shell or command.
- Diagnostic log of RDP sessions: the connection stages with their times (name resolution, TCP per address, TLS, authentication, licensing and activation), Reset Graphics, surfaces of the graphics pipeline, every H.264 stream (why a decoder starts, the first picture and who decoded it, pictures decoded and skipped, errors at the end) and, at the end of the session, how many pictures each codec of the graphics pipeline painted. This shows whether the server really sent H.264.

### Packages

- `keja_0.2.1-rc5_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.1-rc5_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `keja_0.2.1-rc5_aarch64.dmg` - disk image for macOS (Apple silicon, 11 or newer).
- `SHA256SUMS` - checksums of the packages.

## 0.2.1-rc4 - 2026-12-13

A pre-release, the fourth candidate for version 0.2.1: the packages are unsigned. It turns on hardware acceleration by default, with the processor as the fallback. On Windows the Media Foundation software decoder was checked on a test stream in CI; decoding on a real graphics card (AMD, Intel, NVIDIA) and H.264 from a real Windows server have not been checked yet.

### Before updating

- The Linux package now depends on GStreamer (`libgstreamer1.0-0`, `gstreamer1.0-plugins-base`); for decoding H.264 install also `gstreamer1.0-plugins-bad` (VA-API, NVDEC) and `gstreamer1.0-libav` (the software decoder).
- When the window stays blank after the update (seen with some graphics drivers, e.g. NVIDIA with WebKitGTK), start the program with `WEBKIT_DISABLE_DMABUF_RENDERER=1` or set `"hardware_acceleration": false` in `config.json`, as the README describes.

### Changes

- Hardware acceleration, on by default. RDP sessions turn on the graphics pipeline (EGFX), through which the server can send the desktop as H.264. The RDP process decodes it on the graphics card: on Linux through GStreamer (VA-API on AMD and Intel, NVDEC on NVIDIA, chosen from the installed plugins), on Windows through Media Foundation with a Direct3D 11 device. When no hardware decoder starts, or one fails three times in a row during a session, the processor decodes H.264 (GStreamer `avdec_h264`, the Media Foundation software decoder); a decoder that starts in the middle of a stream waits for a key frame and the graphics pipeline is reset for a new stream. Without any H.264 decoder the server sends the image in other codecs, decoded by the processor as before. Servers without the graphics pipeline keep using bitmaps and RemoteFX. The process accepts no H.264 stream larger than the desktop and at most four H.264 surfaces, because the decoders keep their memory outside the limit of the process. Media Foundation is loaded at run time, so on Windows N editions without the Media Feature Pack RDP works without H.264.
- The RDP image is drawn with WebGL2 instead of a 2D canvas; without WebGL2 the view draws on the 2D canvas, and after a lost WebGL context, or for a desktop larger than the graphics card can hold in one texture, it goes over to the 2D canvas and the RDP process sends the whole desktop again. A closed view frees its WebGL context at once. The session bar shows GPU or CPU, and its hint says who decodes and who draws the image.
- Settings, Appearance: "Hardware acceleration (graphics card)". Turning it off makes RDP sessions decode H.264 in software at once, and after a restart the window draws without the graphics card (WebKitGTK policy `Never`, WebView2 `--disable-gpu`; when on, both keep their defaults), the terminal uses the DOM renderer and RDP the 2D canvas. Meant for drivers that show a blank window or a broken image.
- The Linux packages depend on GStreamer (`libgstreamer1.0-0`, `gstreamer1.0-plugins-base`) and recommend `gstreamer1.0-plugins-bad` and `gstreamer1.0-libav` for the decoders.
- The protocol between the application and the RDP process has version 5: a process from an older version is rejected with a readable error.

### Packages

- `keja_0.2.1-rc4_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.1-rc4_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.2.1-rc3 - 2026-12-13

A pre-release, the third candidate for version 0.2.1: the packages are unsigned. It fixes scrambled terminal text that 0.2.1-rc2 brought in. The fix has not been checked in the running program yet.

### Before updating

- As in 0.2.1-rc2: version 0.2.1-rc1 and older will not open a synced hosts file in which one of the new terminal fonts is chosen, so update the program on all computers before choosing one.

### Changes

- Terminal: after opening a second SSH tab and switching back to the first one, its text was scrambled (pieces of other characters in every cell), whatever the font. Terminals with the same font, size and scheme share one glyph atlas of the WebGL renderer, and since 0.2.1-rc2 a new tab cleared that atlas after loading its font without the other tabs knowing. The atlas is now cleared in all tabs at once, and a new tab whose font is already loaded does not clear it.

### Packages

- `keja_0.2.1-rc3_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.1-rc3_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.2.1-rc2 - 2026-12-13

A pre-release, the second candidate for version 0.2.1: the packages are unsigned. It adds two terminal fonts: a bundled Iosevka Term with the Nerd Fonts icons and any font installed in the system. These changes have not been checked in the running program yet.

### Before updating

- The choice of the terminal font travels with the hosts file. Version 0.2.1-rc1 and older do not know the two new choices and will not open a file in which one of them is chosen (they report a wrong master password or a damaged file). When syncing, update the program on all computers before choosing one of the new fonts.

### Changes

- Terminal: a new font "Iosevka Term with Nerd Fonts icons (bundled)" (Settings, Terminal, Font). It is a subset of Iosevka Term Nerd Font Mono from Nerd Fonts 3.5.1 with the characters a terminal shows (Latin, Greek, Cyrillic, symbols, box drawing, braille) and all the Nerd Fonts icons, so prompts such as Starship or Powerlevel10k show icons instead of empty boxes, also on Windows without installing anything. Every icon takes one cell. The font is under the SIL Open Font License 1.1; the program grows by about 2 MB.
- Terminal: a new choice "Custom (installed font)" with a field for the name of a font family installed on the computer, e.g. FiraCode Nerd Font. Characters the font lacks come from JetBrains Mono. The name can have at most 64 characters, without quotes, backslashes, commas, semicolons, braces and angle brackets.
- Terminal: after a change of the font the terminal waits for the font to load and draws the text again, so the width of the cells and the icons come from the chosen font and not from the fallback one.

### Packages

- `keja_0.2.1-rc2_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.1-rc2_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.2.1-rc1 - 2026-12-12

A pre-release, the first candidate for version 0.2.1: the packages are unsigned. It adds the order of the host tree and fixes the choice of pre-release notifications. These changes have not been checked in the running program yet.

### Before updating

- The custom order of the tree is saved in the hosts file as a new field of folders and hosts. Version 0.2.0 and older open such a file without trouble, but they drop the order when they save it. When syncing, update the program on all computers before arranging the tree.
- The option "Also notify about pre-releases (rc)" (Settings, Tools) is off by default. Whoever runs a pre-release and wants to hear about the next ones must turn it on.

### Changes

- Host tree: a new button in the sidebar header chooses the order: by name A-Z (as before), by name Z-A, or custom. Folders still come before the hosts of the same folder. In the custom order a host dropped on the upper or lower half of a host row lands before or after it, and a folder dropped on the top or bottom edge of a folder row lands before or after that folder; the middle of a folder row still moves the element inside. A line at the edge of the row shows the place. A new host lands at the end of its folder, and an element moved to another folder loses its place. The choice of order travels with the hosts file. The sync preview reports a changed place (suggestion #55).
- Update check: the option of pre-release notifications now also applies to a pre-release in use. With the option off the program reports only stable releases newer than the version in use; until now a user of a pre-release always heard about further pre-releases (suggestion #54).

### Packages

- `keja_0.2.1-rc1_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.1-rc1_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.2.0 - 2026-12-12

A stable release. It gathers the changes from the pre-release 0.2.0-rc1, described in detail below. The code is the same as in rc1, only the version number changes; the README describes the split screen and the CLI console of Windows hosts as features. The packages are unsigned, so Windows warns about an unknown publisher during installation. The switch to English has not been checked in the running program before this release.

### Before updating

- The interface language: a computer that already has a language saved in its settings keeps it. Without a saved choice (a new installation) the program takes the system language: Polish when the system is Polish, otherwise English. The language can be changed on the unlock screen and in Settings (Appearance).
- Names of files that the program sets aside are now English: `.damaged-<time>` and `.rejected-<time>` next to the hosts file, `*.conflict-<time>` for the losing version of a sync conflict, `<file>.before-pull` before a pull and `hosts-YYYY-MM-DD.mrmx` as the proposed export name. Files with the older Polish names stay where they are and are not renamed.
- Terminal color schemes are saved under English identifiers. Older files are read without changes, but version 0.1.x opening a hosts file saved by this version shows the default scheme instead of a non-default one. When syncing, update the program on all computers.
- CSV import: the columns are now called `name`, `address`, `protocol` and `folder`; the Polish names `nazwa`, `adres`, `protokol` and `katalog` are still accepted.

### Changes since 0.1.3

- English is the main language of the program and of the project; Polish stays as the second interface language. Program messages (errors, questions, notifications, the tray menu, messages of an RDP session) follow the interface language, and the diagnostic log is in English (rc1).
- Files on the server: a "Refresh the list" button in the panel header and an automatic refresh of the expanded folders after a command in the terminal (rc1, report #68).
- The release workflow is called `release`, and the Polish description of the project is in `README.pl.md` (rc1).

### Packages

- `keja_0.2.0_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.0_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.2.0-rc1 - 2026-12-10

A pre-release, the first candidate for version 0.2.0: the packages are unsigned. English becomes the main language of the program and of the project; Polish stays as the second interface language. These changes have not been checked in the running program yet.

### Before updating

- The interface language: a computer that already has a language saved in its settings keeps it. Without a saved choice (a new installation) the program takes the system language: Polish when the system is Polish, otherwise English. The language can be changed on the unlock screen and in Settings (Appearance).
- Names of files that the program sets aside are now English: `.damaged-<time>` and `.rejected-<time>` next to the hosts file, `*.conflict-<time>` for the losing version of a sync conflict, `<file>.before-pull` before a pull and `hosts-YYYY-MM-DD.mrmx` as the proposed export name. Files with the older Polish names stay where they are and are not renamed.
- Terminal color schemes are saved under English identifiers. Older files are read without changes, but version 0.1.x opening a hosts file saved by this version shows the default scheme instead of a non-default one. When syncing, update the program on all computers.
- CSV import: the columns are now called `name`, `address`, `protocol` and `folder`; the Polish names `nazwa`, `adres`, `protokol` and `katalog` are still accepted.

### Changes

- Messages of the program (errors, questions, notifications, the tray menu, messages of an RDP session) are in English or in Polish, following the interface language. Until now they were only in Polish.
- The diagnostic log is in English. An error quoted in an entry can be in the interface language.
- Files on the server: a "Refresh the list" button in the panel header, and an automatic refresh of the expanded folders after a command in the terminal (after Enter, once the output has been quiet for 1 s, and after a new shell prompt reported with OSC 7). An automatic pass reads at most 12 folders; a folder keeps its old listing until the server answers, so the tree does not flicker (report #68).
- The release workflow is now called `release`.
- Project: the code, comments, tests, commit messages and documentation are in English. The Polish description is in `README.pl.md`. `PROJECT.md`, `design/DESIGN.md` and `TESTY-RECZNE.md` were removed (their content stays in the git history).

### Packages

- `keja_0.2.0-rc1_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.2.0-rc1_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.3 - 2026-12-10

A stable release. It gathers the changes from the pre-releases 0.1.3-rc1 to 0.1.3-rc5; their detailed descriptions are below. The code is the same as in rc5, only the version number changes. The packages are unsigned, so Windows warns about an unknown publisher during installation.

Confirmed in the running program (reports from 2026-12-10): an RDP connection to an older Windows server, that is the second TLS attempt through Schannel and the link measurement after licensing, and an SSH connection to an older switch. The new features from rc3 and the RDP session on the newer IronRDP stack (clipboard, resolution change) have a general report, not broken down into steps. Not confirmed with a real server: the second TLS attempt from Linux (OpenSSL), the RDP fixes from rc1 (licensing of Remote Desktop Services, long sessions on Windows), Kerberos, smart cards and WebAuthn over RDP.

### Before updating

- The format of the hosts file did not change: version 0.1.2 opens a file saved by 0.1.3 and the other way round.
- The deb package now also depends on `libssl3` (it is in Ubuntu 22.04 and in Debian 12).
- Building from source requires Rust 1.94, and on Linux the OpenSSL headers (`libssl-dev`).

### Changes since 0.1.2

- RDP, older Windows servers: a second TLS attempt with the system library (Schannel on Windows, OpenSSL on Linux) when the server has no modern ciphers (rc4), and an answer to the link measurement the server sends during licensing and after it (rc1, rc5).
- RDP: long sessions on Windows no longer break with the error "cannot decrypt peer's message" (rc1). The RDP process runs on a newer IronRDP stack, and a faulty bitmap from the server does not end the session (rc3).
- SSH and network devices: connecting to older switches that give a small DH group in the group-exchange key exchange, more precise messages about missing algorithms and about an unavailable agent on Windows (rc2).
- SSH: server questions during login, e.g. for a one-time code, also in chained login (key, then code) (rc3).
- Terminal: search in the buffer and links copied with Ctrl+click (rc3).
- Hosts file and settings: adopting an existing file on the first run, the list of trusted host keys and RDP certificates with removal, choosing paths with the system dialog, recently used hosts in quick connect, a question before locking the file with connected sessions and first-step hints in an empty tree (rc3).
- Diagnostic log: entries about trust questions and their result (rc2) and about the second TLS attempt (rc4).
- Dependencies: Tauri 2.13.0, russh 0.66.1, Svelte 5.60.2, Vite 8.4.1 and the other packages on the newest compatible versions (rc3). Security advisories removed: RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (`serde_json`, rc1), RUSTSEC-2026-0620 (`curve25519-dalek`, rc3), RUSTSEC-2026-0662 (`p521` and `ecdsa`, rc5).
- deb package: the menu entry has the categories `Network;RemoteAccess` (rc3).

### Packages

- `keja_0.1.3_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.3_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.3-rc5 - 2026-12-10

A pre-release, the fifth candidate for version 0.1.3: the packages are unsigned. Two changes since rc4: a fix for RDP connections to an older Windows server and an update of two cryptographic packages after a security advisory. The RDP fix is checked with unit tests and waits for a trial with a real server. The second TLS attempt through Schannel from rc4 worked with a real server (2026-12-10).

### Fixes

- RDP: a connection to an older Windows server ended, after trusting the certificate, with the error "uwierzytelnianie (NLA) i licencjonowanie: ... MultitransportRequestPdu ... received 10 bytes, expected 28 bytes". The server sends the link measurement (auto-detection) also after licensing, and the RDP library accepted only a UDP transport request at that point. The program now answers such a measurement until the end of setting up the session, as it has done during licensing since rc1.

### Changes

- Dependencies: `p521` 0.14.1 and `ecdsa` 0.17.1 in the program and in the RDP process (advisory RUSTSEC-2026-0662 about the ECDSA P-521 signature).

### Packages

- `keja_0.1.3-rc5_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.3-rc5_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.3-rc4 - 2026-12-09

A pre-release, the fourth candidate for version 0.1.3: the packages are unsigned. One change since rc3: a second TLS attempt for older RDP servers. Checked with tests on Linux (OpenSSL); the path for Windows (Schannel) has not been run yet and waits for a trial with a real server.

### Fixes

- RDP: a connection to an older server that has no modern TLS ciphers (e.g. Windows Server 2012 R2 with an RSA certificate) ended at once with the error "połączenie: TLS: ... (os error 10054)". When the first TLS handshake ends with no common version or cipher, the program connects again and uses the TLS library of the system: Schannel on Windows, OpenSSL on Linux. The versions and ciphers are then set by the system settings. The question about the server certificate appears as before, once. The diagnostic log gets "TLS: ..." entries with the reason for the second attempt and its result.

### Changes

- The deb package depends on `libssl3`, and building on Linux requires the OpenSSL headers (`libssl-dev`).

### Packages

- `keja_0.1.3-rc4_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.3-rc4_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.3-rc3 - 2026-12-09

A pre-release, the third candidate for version 0.1.3: the packages are unsigned. New SSH, terminal and settings features, all dependencies on current versions and the RDP process on a newer IronRDP stack. Checked with tests (including a local FreeRDP test server), but not yet in the program window or with a Windows server. The RDP fixes from rc1 and the SSH fixes from rc2 are unchanged.

### New

- SSH: server questions during login. A server that asks for something more after the password or the key (e.g. a one-time code) gets an answer from a window with the question instead of a failed attempt. Chained login (key, then code) works too. The server can ask at most 3 questions per attempt, and there are 120 s for the answer.
- Terminal: search in the buffer. The bar is opened by the magnifier button, the "Find in terminal" item in the tab menu or a shortcut action (without a default key). Enter searches backward, Shift+Enter forward, Esc closes.
- Terminal: links. Ctrl+click copies the address to the clipboard, and a bar at the bottom shows the full address under the cursor. The program does not open addresses from the server in a browser.
- First run: "I already have a hosts file..." adopts an existing `hosts.mrm` file from another computer and asks for its password right away. "Not this file" goes back to the choice and sets the adopted copy aside as `hosts.mrm.odrzucony-<time>`.
- Settings, Security: the list of trusted host keys and RDP certificates with search and removal ("Show and remove...").
- Choosing paths with the system dialog: a button next to the sync folder, the SSH key file, the export file and the download target.
- Quick connect without typed text starts with the recently used hosts (remembered on this computer, outside the hosts file).
- Locking the file from the button and from the shortcut asks when there are connected sessions and the question before closing a tab is turned on. Locking after inactivity and from the tray does not ask.
- An empty tree and an empty session area hint at the first steps (new host, new folder, import of hosts).

### Changes

- RDP: the RDP process runs on a newer IronRDP stack (`ironrdp-connector` 0.12, `ironrdp-session` 0.13, `sspi` 0.23). A faulty bitmap from the server no longer ends the session: the program rejects it, asks the server to draw the desktop again and leaves an entry in the diagnostic log. The new `sspi` improves NTLM and Kerberos login. Not checked with a Windows server: Kerberos, licensing of Remote Desktop Services, the clipboard, the resolution change, smart cards and WebAuthn.
- Dependencies: Tauri 2.13.0, russh 0.66.1, Svelte 5.60.2, Vite 8.4.1 and the other packages on the newest compatible versions; building requires Rust 1.94. `curve25519-dalek` 5.0.0-rc.1 disappears from `tools/rdp` (advisory RUSTSEC-2026-0620), 5.1.0 is there instead.
- A new hosts file has the questions before closing a tab with a connected session and before closing the program turned on. Existing files keep their setting.
- Path examples in the fields depend on the system, and Settings explain that a pre-release tells about the next pre-releases regardless of the option.
- deb package: the menu entry has the categories `Network;RemoteAccess`.

### Packages

- `keja_0.1.3-rc3_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.3-rc3_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.3-rc2 - 2026-12-08

A pre-release, the second candidate for version 0.1.3: the packages are unsigned. SSH fixes for older network devices; checked with tests (including a test server that gives a 1024-bit DH group), but not yet with the devices on which the error occurred. The RDP fixes from rc1 are unchanged.

### Fixes

- SSH: a connection to some older switches ended with the error "Key exchange init failed" despite the "Legacy SSH algorithms" option being on. The cause: in the group-exchange key exchange the device gives a DH group smaller than the russh library accepts (so far at least 3072 bits), and the list of legacy algorithms puts group-exchange before the fixed groups. Now with legacy algorithms the program accepts groups from 2048 bits, and when the key exchange still fails, it connects again without group-exchange (with a fixed DH group) and remembers that for this server until the program is closed. The diagnostic log records such a connection.
- SSH: when the server offers only legacy algorithms and the host does not have the "Legacy SSH algorithms" option on, the error now says what is missing and what the server offers, and suggests turning the option on (instead of a bare "No common Kex algorithm").
- SSH on Windows: the message "agent SSH jest niedostępny: early eof" now says directly that the agent closed the connection, which usually means that neither the OpenSSH agent service nor Pageant is running. The log also records that in this situation the program asks for a password and connects again.
- Diagnostic log: a question about trusting a host key or an RDP certificate leaves an entry about the question and about its result (trusted, rejected in the window, no answer within 120 s, interrupted), so after the entry "klucz hosta ... został odrzucony" it is visible where the refusal came from.

### Packages

- `keja_0.1.3-rc2_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.3-rc2_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.3-rc1 - 2026-12-07

A pre-release, the first candidate for version 0.1.3: the packages are unsigned. Two RDP fixes; both checked with tests, but not yet with the server on which the error occurred.

### Fixes

- RDP: a connection to some Remote Desktop Services servers (with a license server) ended with the error "decode during SERVER_NEW_LICENSE/LicenseExchangeState::UpgradeLicense ... decode error" (sometimes "...PlatformChallenge"), and the next attempt was often successful. The probable cause: during the license exchange the server sends a network measurement (auto-detection), which the IronRDP library tried to read as a license message. Now such a message gets an answer or is skipped. When licensing still fails, the diagnostic log shows the frame headers (without content), and the error gives the full chain of causes instead of a bare "decode error".
- RDP on Windows: long sessions broke after several dozen minutes with the error "odczyt z serwera: cannot decrypt peer's message". The RDP process checked the network with a read with a 5 ms time limit, and after such a limit expires Windows does not guarantee a correct state of the connection. During the session the socket is now non-blocking.
- Dependencies: serde_json 1.0.157 (security advisories RUSTSEC-2026-0649 and RUSTSEC-2026-0650).

### Packages

- `keja_0.1.3-rc1_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.3-rc1_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.2 - 2026-12-04

A stable release. It gathers the changes from the pre-releases 0.1.2-rc1 to 0.1.2-rc12; their detailed descriptions are below. The packages are unsigned, so Windows warns about an unknown publisher during installation.

The changes were checked with tests (including a local OpenSSH server) and in the interface stand-in. They have no confirmations in the running program yet, in particular the screen split, the file panel, downloading, logging in to switches and the CLI console with a real Windows server; the list of things to go through by hand is in `TESTY-RECZNE.md`.

### Before updating

- The format of the hosts file did not change: version 0.1.1 opens a file saved by 0.1.2 and the other way round. When syncing with a computer that stays on 0.1.1, the CLI console settings (port and shell) disappear from the file when 0.1.1 saves it, and the "Color" terminal scheme looks like the default one there. It is best to update the program on all computers.
- Versions 0.1.2-rc1 to 0.1.2-rc9 do not see the releases rc10-rc12, but they detect this release normally, just like 0.1.1.

### Changes since 0.1.1

- Files in an SSH session (SFTP, in the same connection, also through a bastion): sending files by dropping them on the terminal or from the tab menu (rc2), a panel of files on the server with a tree from `/` expanded to the current directory of the terminal (rc3) and downloading files and directories without overwriting anything locally (rc4).
- Screen split: up to 4 SSH and RDP sessions visible at once, from the tab menu or by dragging a tab to the edge of the view (rc9).
- CLI console of Windows hosts: "Connect to CLI" in the menu of an RDP host opens PowerShell (or another shell from the list) over SSH with the same account as RDP (rc12).
- SSH and network devices: ECDH key exchange on NIST curves (rc6), login only with the methods the server accepts, the password through the keyboard-interactive method and a more precise message about a failed login (rc7, rc8), OpenSSH certificates from the agent (rc8), the `russh` library 0.65.4 (rc8).
- Terminal: a color scheme with real ANSI colors (rc6); pasted text loses control characters (rc8).
- Import of hosts in a separate window with a preview (rc5), a clearer message about a taken shortcut (rc5), a manual update check and an option to be told about pre-releases (rc5) and a correct comparison of the numbers `rc10` and further (rc11).
- Resistance to a hostile or hung SSH, SFTP and RDP server, a hung sync folder and planted files: limits of memory, time and size, closing sessions without waiting for a hung connection, protection against swapping the hosts file during sync and import, restoring a backup when the file is damaged (rc1, rc8).
- Packages: a deb for Ubuntu 22.04 and Debian 12 with correctly declared dependencies, the RDP process on Windows without the Visual C++ Redistributable package, a `SHA256SUMS` file and a provenance attestation (rc8).
- The repository is called `KazmirBO/keja` (rc1).

### Packages

- `keja_0.1.2_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.2-rc12 - 2026-12-04

A pre-release, the twelfth candidate for version 0.1.2: the packages are unsigned. The CLI console of Windows hosts over SSH ("Connect to CLI"); checked with tests and in the interface stand-in, but not yet with a real Windows server.

### Changes

- CLI console of Windows hosts: the menu of an RDP host (right button) has the item "Connect to CLI", which opens a terminal tab with a PowerShell console on the same server. The connection goes over SSH, so OpenSSH Server must be running on the Windows server (Windows Server 2025 has it installed but turned off; older versions install it as an optional feature). Login with the same account as RDP: with the domain of the host (`DOMAIN\user`) and the saved password or a password given for this session. New fields of a host and a folder (Connection): "CLI console port (SSH)", 22 by default, and "CLI console shell": Windows PowerShell (the default), PowerShell 7, the command prompt or the default shell of the server. A bastion can now also be set for an RDP host; it applies only to the CLI console. The console tab has the "CLI" mark on the bar and works like an SSH tab (sending files, reconnecting, screen split). A command after login inherited from a folder is not sent to the CLI console. Checked with tests and in the interface stand-in, not checked with a real Windows server.

### Packages

- `keja_0.1.2-rc12_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2-rc12_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.2-rc11 - 2026-12-03

A pre-release, the eleventh candidate for version 0.1.2: the packages are unsigned. A fix of the update check.

### Changes

- Update check: release `0.1.2-rc10` and newer were considered older than `0.1.2-rc9`, because the `rc10` suffix was compared as text. Now the number at the end of the suffix is compared as a number. Versions up to 0.1.2-rc9 have this bug for good and will not show the releases from rc10 to the further 0.1.2 candidates, so rc11 has to be installed by hand; they will detect release 0.1.2 and newer numbers correctly.

### Packages

- `keja_0.1.2-rc11_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2-rc11_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.2-rc10 - 2026-12-03

A pre-release, the tenth candidate for version 0.1.2: the packages are unsigned. The program is unchanged since 0.1.2-rc9; newer versions of the GitHub actions in the build and the release.

### Changes

- Build and release: the actions `actions/checkout` 7.0.1, `actions/setup-node` 7.1.0, `pnpm/action-setup` 6.1.1, `actions/upload-artifact` 7.0.2 and `actions/download-artifact` 8.0.2 (instead of the versions 4, which ran on the Node.js 20 being retired).

### Packages

- `keja_0.1.2-rc10_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2-rc10_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.2-rc9 - 2026-12-02

A pre-release, the ninth candidate for version 0.1.2: the packages are unsigned. A split of the screen into several SSH and RDP sessions; checked with tests and in the interface stand-in, but not yet in the running program (dragging in the program window, key capture and the RDP clipboard with several sessions visible).

### Changes

- Split of the session screen: up to 4 SSH and RDP sessions visible at once. A pane is split to the right or down from the tab menu (right button on a tab: "Split right", "Split down", "Remove from split", "End split") or by dragging a tab to the edge of the view; dropping a tab on the middle of a pane shows it in that pane. The borders of the panes are moved with the mouse or with the arrows on the handle. The pane with focus has a border, and the tabs visible in panes have the pane number on the bar. Clicking a tab from outside the layout shows it in the pane with focus, and closing a session in a pane gives its place to the neighbor. RDP full screen in a pane first enlarges the pane to the whole view. New actions in Settings (Shortcuts): split right and down, next and previous pane, enlarging a pane and ending the split, without keys by default. The layout is not saved: it disappears when the file is locked. Without a split the program works as before.

### Packages

- `keja_0.1.2-rc9_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2-rc9_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.2-rc8 - 2026-12-02

A pre-release, the eighth candidate for version 0.1.2: the packages are unsigned. Fixes after an audit of stability and security (a hostile SSH, SFTP and RDP server, pasting into the terminal, sync, import, the hosts file), a newer `russh` library and a deb package for older systems; the connection to a switch after the `russh` change is not checked yet.

### Changes

- deb package: built on Ubuntu 22.04 and declares the required `libc6 (>= 2.35)` and `libudev1`. Earlier the package from the release required glibc 2.38 without declaring it, so on Debian 12 and Ubuntu 22.04 it installed, but the program did not start. The rpm package declares `libudev.so.1`.
- Windows: the RDP process has the Visual C++ runtime built in (like the application itself), so RDP connections work on a clean Windows without the "Microsoft Visual C++ Redistributable" package.
- The release on GitHub has a `SHA256SUMS` file with the checksums of the packages and a provenance attestation; a downloaded file is checked with `sha256sum -c --ignore-missing SHA256SUMS` or `gh attestation verify <file> --repo KazmirBO/keja`.
- SSH: the `russh` library 0.65.4 (with `rsa` 0.10.0) instead of 0.64.1; the newer version checks whether the host key signature uses the negotiated algorithm (like OpenSSH), and accepts ECDSA signatures with redundant zeros (e.g. Huawei devices). The dependencies `url`, `cookie` and `curve25519-dalek` raised to versions with fixes for published security advisories.
- Terminal: pasted text (right button, shortcut, middle button) loses ESC and the other control characters except the tab and the line end. Text from the clipboard of a remote desktop or a path made of names from the server can no longer end the bracketed paste mode early and run a command in the shell.
- File panel: "Copy path" refuses a path with invisible control characters (e.g. a line end in a file name), and names with control characters and text direction characters (e.g. U+202E, which shows `fakturaexe.pdf` instead of `faktura...fdp.exe`) are shown by the panel and the download window as the visible notation `\u202E`. A downloaded file has `_` in place of such a character.
- Dropping a file or a link outside the places that accept them (e.g. on the RDP desktop or the unlock screen) does nothing. Earlier the program window opened the dropped file or page instead of the interface, and all sessions closed. In addition the window does not navigate to any address outside the application.
- An `ssh://` or `rdp://` link passed while a window is open (the host form, settings, import) no longer closes that window together with unsaved changes or backup codes shown once; it opens after the window is closed.
- SSH: the program rejects channels the server tries to open (forwarding, X11, agent). Earlier every such channel stayed in memory until the end of the connection, so a hostile server could take up the memory of the whole program with them.
- SSH: a server flooding the terminal with tiny packets or a repeated exit code no longer clogs the program window: the output goes to the interface in larger chunks, and the exit code only once.
- SSH: a server that does not open a shell after login ends the attempt with an error after the connection time limit (30 s) instead of an endless "Connecting...".
- SSH: keyboard data waiting for a server that does not receive it has a limit (8 MiB); after it is exceeded further data is dropped, and the diagnostic log gets one entry.
- SSH: accepting a changed host key with remembering removes all old keys of that host, also a key of another algorithm (e.g. an old RSA one after moving to Ed25519).
- SSH: a server that disconnects after a few rejected keys (a low `MaxAuthTries`) gives a message about a failed login and a password question instead of the protocol error "Could not reach the event loop".
- SSH: servers accepting the password only through the keyboard-interactive method (common in network devices) get the password through that method; a server that does not accept a password at all no longer causes a useless password question.
- SSH: OpenSSH certificates from the agent (e.g. short-lived certificates from a company CA) work at login; they are tried after the ordinary keys of the agent.
- Locking the file (also automatic), reloading the interface and closing a tab no longer hang on an SSH server that stopped receiving data: sessions close in parallel, each with a time limit, and the other sessions and the lock screen do not wait for the hung one.
- Sending files: locking the file, reloading the interface, closing a tab, the end of a session and quitting the program abort the uploads in progress before disconnecting, so no hidden `.keja-*.part` file stays in the target directory.
- Locking the file during unlocking (e.g. "Lock" in the tray right after typing the password, while waiting for the hardware key or the code) aborts the unlocking; earlier the file could end up unlocked despite the lock.
- File panel and downloading: directories are read with a limit in a separate SFTP channel, so a server that never ends a directory listing will no longer take up the whole memory of the program. Repeated names (e.g. two files with names in ISO-8859-2 that look the same after conversion to text), empty names and names with `/` are skipped and counted in the "and N other entries" note instead of stopping the refresh of the panel.
- File panel: a directory reported with the OSC 7 sequence is accepted only as a plain path without `.` and `..`, at most 64 levels; a file with a planted sequence displayed in the terminal no longer hangs the panel with hundreds of reads.
- Downloading: a file the server sends much larger than it said during the scan aborts the download instead of filling the disk; the abort button works at once also when the server stopped responding (earlier it waited up to a minute and ended with an error message); a file that appeared locally during the download is never replaced; hidden `.keja-*.part` files disappear also after the program quits during a download; the " (1)" suffix on a very long name shortens it instead of aborting the download; on Windows the names `COM¹`, `LPT¹`, `CONIN$` and the like get `_` at the start.
- Sending files: an overwritten file with narrowed permissions (e.g. 0600) is not readable by other users of the server during the upload; a file name with `\` is rejected (on a Windows server it would be a path outside the target directory).
- The diagnostic log on a failed upload or download records only the stage and the kind of error, without local paths and file names from the server.
- RDP: the session process ends by itself at most 5 s after the session or the program is closed, also when the server drags out connecting or reactivation; earlier after quitting the program at such a moment it stayed in the background.
- RDP: a server that keeps switching the cursor shape no longer freezes the program: the cursor shape changes at most 20 times a second (the last one counts).
- RDP clipboard: the server gets an answer to one data request at a time (further ones get a refusal until the answer), so flooding with requests no longer holds up unlocking the file, SSH connections or other sessions.
- RDP clipboard: data and files from the remote clipboard that arrived after switching to another program no longer replace the local clipboard: the program shows a notification, and the fetched data goes to the clipboard after returning to the session, without fetching again (unless something new was copied locally or in the session in the meantime). A server answer late by more than 2 minutes is skipped.
- RDP clipboard: the result of a focus change of a session can no longer overtake the previous one (earlier a quick focus and blur could leave announcing the local clipboard on without focus).
- RDP clipboard: the notification about items copied from the remote session appears only after the files are put in; when the system clipboard refuses, the program says so, and the cause goes to the diagnostic log.
- RDP clipboard: a malformed clipboard message from the server is skipped with a log entry instead of ending the session; the server no longer gets the path of the local temporary directory (on Windows with the account name).
- RDP clipboard: files from the remote clipboard lie in a directory accessible only to the owner (Linux: 0700, files 0600).
- RDP clipboard: announcing a copied directory with many files (e.g. on a slow network share) no longer holds up the image and input of the session.
- RDP (Windows): turning key capture off from outside (a click outside the desktop, a modal window, another tab, Win+L) releases in the remote session the keys that stayed pressed in it, e.g. Win after locking the computer.
- Sync: a folder that stopped responding (e.g. an NFS, sshfs or SMB share after losing the network) no longer hangs the program: saving a host waits for it at most a few seconds and saves the file without sending, locking the file (also automatic) and closing the program work, and the sync window shows that the sync folder does not respond.
- Sync: a file in the folder larger than 64 MiB (foreign or damaged) is rejected before reading instead of taking up the whole memory on every state check.
- Sync: a pull saves exactly the version of the file from the folder that the program checked; a file being changed at the same moment by another machine will no longer replace it with a truncated version. A send does not overwrite a file that changed in the folder after the decision, it asks to retry instead.
- Sync: the folder must be given as an absolute path. A relative path pointed at a different folder depending on where the program was started from; such a path in `config.json` is skipped with an entry in the diagnostic log.
- Settings: a number of backups outside the range 1-20 typed by hand into `config.json` is clamped at start (earlier e.g. a very large number hung every save).
- Sync: a pull refuses a file from the folder that does not require the hardware key or the one-time codes protecting the file on this computer (e.g. a planted older version from before they were added, which would open with the password alone). A component removed on purpose on another computer first has to be removed here too, and then the remote version chosen.
- Sync: a file from the folder from before adding a hardware key (the same salt) is fully authenticated before the pull; one damaged in the middle no longer replaces the local file.
- Backups: failed saves (e.g. the file briefly held by an antivirus or a cloud client on Windows) no longer push out the older `.bakN` copies; earlier every further attempt deleted the oldest copy.
- Unlock screen: when the hosts file is missing and its backups lie next to it, or when the file is damaged (it does not have the structure of a hosts file), the program offers to restore the newest backup; the damaged file stays next to it with the `.uszkodzony-<time>` suffix. A file saved by a newer version of the program is not considered damaged and gets no such offer. An unlock error (a wrong password or a damaged file) also gives the path of the newest backup.
- Hosts file: the key in the cipher object and the state of Argon2, HKDF and HMAC are zeroed in memory on release (the `zeroize` feature of the cryptographic libraries); files larger than 64 MiB are rejected before reading.
- Settings: an error saving `config.json` (e.g. a full disk) is reported when changing the settings of this machine (sync folder, language, backups, session log, RDP clipboard, version check) instead of a silent success after which the change disappeared on the next start.
- Import: a trusted key from the file no longer goes to a host for which you have a trusted key of another algorithm (e.g. RSA from the file with a remembered Ed25519); earlier such a key passed as new and a connection to a planted RSA server did not ask about the key. The skip is counted in the import result as "another trusted key". For a host you do not know yet, the file carries all its keys (e.g. RSA and Ed25519), so importing your own export on a new computer loses none of them.
- Import: a host whose address or protocol the file changes with "Update" loses the locally saved password, SSH key and key path (unless you take this data from the file), so that they do not go to another server; the import result gives the number of such hosts. A host that inherits the password, the key or the key path from a local folder or from the default settings stays at its previous address and protocol (the other changes from the file come in), and the import result says how many hosts this concerns.
- Import: key paths pointing at a network share (`\\server\share`, `//server/share`, also after `~/`, e.g. `~/\\server\share`) are skipped; on Windows merely connecting to the host would send the hash of the Windows account password (NTLM) to such a server. The program still accepts a network path typed by hand in the form.
- Import: a file with folders nested deeper than 32 levels is rejected, and a long chain of folders or a cycle is detected at once; earlier such a file blocked the program for many minutes. A CSV list with a very deep folder path or with over 20000 hosts and folders ends with an error at once, instead of taking up gigabytes of memory.

### Packages

- `keja_0.1.2-rc8_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2-rc8_amd64.deb` - package for Debian and Ubuntu (from Ubuntu 22.04 and Debian 12).
- `SHA256SUMS` - checksums of the packages.

## 0.1.2-rc7 - 2026-12-02

A pre-release, the seventh candidate for version 0.1.2: the packages are unsigned. SSH login to devices that accept only a password, and a more precise message about a failed login; checked with tests, but not yet on a real switch.

### Changes

- SSH: before login the program asks the server which methods it accepts (like OpenSSH), and skips the others. Switches that accept a password alone and disconnect after a few failed attempts get the password at once instead of keys from the agent first.
- SSH: a failed login gives the user name, the methods the server accepts and the methods the program tried (in the message and in the diagnostic log; without passwords and keys).

### Packages

- `keja_0.1.2-rc7_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2-rc7_amd64.deb` - package for Debian and Ubuntu.

## 0.1.2-rc6 - 2026-12-02

A pre-release, the sixth candidate for version 0.1.2: the packages are unsigned. Connections to SSH servers that know only ECDH on NIST curves, and a color terminal scheme; checked with tests on an OpenSSH server and in the interface stand-in, but not yet in the running program.

### Changes

- SSH: the key exchanges `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384` and `ecdh-sha2-nistp521`. A connection to a server that offers only these (e.g. network devices, systems in FIPS mode) ended with the error "No common Kex algorithm". The algorithms stand in the same place as in OpenSSH, right after `curve25519`, so a server that knows `curve25519` will still choose it. The legacy algorithms option does not have to be turned on.
- Terminal: a new color scheme "Color" (Settings, Terminal, or for a folder and a host) with real ANSI colors in a version for the dark and the light theme. A colored `ls`, `git diff` and syntax highlighting are no longer gray. The existing grayscale schemes stay, and the interface of the program is still without hue.

### Packages

- `keja_0.1.2-rc6_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2-rc6_amd64.deb` - package for Debian and Ubuntu.

## 0.1.2-rc5 - 2026-12-02

A pre-release, the fifth candidate for version 0.1.2: the packages are unsigned. A more convenient import of hosts, a clearer message about a taken shortcut and a manual update check with a pre-release option; checked in the interface stand-in, but not yet in the running program.

### Changes

- Import of hosts in a separate window: after choosing a file (Settings, Import and export, "Import from file...") a window opens that first asks for the password of the file (Enter goes on), and then shows the content, the choice of imported data and the import button. A CSV list has no password, so it shows the preview at once.
- Taken keyboard shortcut: the message appears in a frame under the edited row (not under the whole list), the action that already has this shortcut gets a border, and the "Show" button scrolls to it.
- Updates: the "Check for updates" button in Settings (Tools) says at once whether there is a newer version, and when there is, shows the button of the releases page. The new setting "Also notify about pre-releases (rc)" lets you be told about rc versions also on a stable version (so far only someone already using an rc version was told).

### Packages

- `keja_0.1.2-rc5_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2-rc5_amd64.deb` - package for Debian and Ubuntu.

## 0.1.2-rc4 - 2026-12-02

A pre-release, the fourth candidate for version 0.1.2: the packages are unsigned. Downloading files and directories from an SSH server; checked with tests on an OpenSSH server and in the interface stand-in, but not yet in the running program.

### Changes

- Downloading files and whole directories from an SSH server: "Download..." in the menu of a file or a directory in the panel of files on the server. The window shows what will be downloaded (number of files, size, skipped links) and the save path, by default in the downloads folder. Nothing on the disk is overwritten: when a name is taken, the program proposes a free one, e.g. `raport (1).pdf`. The progress and the abort button are visible above the terminal. Symbolic links inside a directory are skipped, and names not allowed on Windows are replaced with safe ones. The limit of one download is 20000 items.

### Packages

- `keja_0.1.2-rc4_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2-rc4_amd64.deb` - package for Debian and Ubuntu.

## 0.1.2-rc3 - 2026-12-02

A pre-release, the third candidate for version 0.1.2: the packages are unsigned. A panel of files on the server in an SSH session; checked with tests on an OpenSSH server and in the interface stand-in, but not yet in the running program.

### Changes

- Panel of files on the server in an SSH session: it slides out from the right side of the terminal (the button in the corner of the terminal or "Files on the server" in the tab menu) and shows the tree of directories and files from `/`, expanded to the current directory of the terminal. The program reads the directory of the terminal by itself on Linux servers (also when another program runs in it, e.g. a subshell); where that is not possible, it shows the home directory. A button in the panel determines the current directory again. Hidden files are shown by a switch. Dropping files on a directory in the tree or "Upload files here..." in its menu sends them to that directory. The panel only browses: files cannot be downloaded, deleted or changed from it.

### Packages

- `keja_0.1.2-rc3_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2-rc3_amd64.deb` - package for Debian and Ubuntu.

## 0.1.2-rc2 - 2026-12-01

A pre-release, the second candidate for version 0.1.2: the packages are unsigned. Sending files to an SSH session over SFTP; checked with tests on an OpenSSH server and in the interface stand-in, but not yet in the running program.

### Changes

- Sending files to an SSH session over SFTP, in the same connection as the terminal (without logging in again, also through a bastion). Files are chosen by dropping them on the terminal or with the "Upload files..." item in the tab menu. The window asks for the target directory (by default the home directory, then the one last used for the host), and for an existing file whether to replace, skip or abort. The progress and the abort button are visible above the terminal, which works normally in the meantime. A file appears under its proper name only after the whole of it is received, and a replaced file keeps its permissions. For now only single files, without directories and without downloading from the server. The server must have the SFTP subsystem turned on (OpenSSH has it by default).

### Packages

- `keja_0.1.2-rc2_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2-rc2_amd64.deb` - package for Debian and Ubuntu.

## 0.1.2-rc1 - 2026-12-01

A pre-release, the first candidate for version 0.1.2: the packages are unsigned. A new name of the repository and fixes from a review of the whole code; the changes were checked with tests, but not in the running program.

### Changes

- The repository is now called `KazmirBO/keja` (so far `KazmirBO/remotemanager`). The check for a new version and the "Releases page" button use the new address. Versions up to 0.1.1 use the old address, which GitHub redirects to the new one.
- Maintenance (a review of the whole code by 24 agents, only small and confirmed fixes). Changes noticeable in the program:
  - Restoring a backup no longer changes the one-time codes: a backup from before they were turned on does not turn them off without a code and does not bring back used backup codes.
  - Sync refuses to work with a symbolic link, a pipe or a device in place of the hosts file (in the sync folder and locally), instead of reading its target.
  - An export whose file would exceed the import limits (e.g. a very long note) ends with a readable error and does not save the file.
  - CSV import accepts files with old-style line ends (a bare CR), and treats folders differing only in letter case as one folder.
  - An abandoned code or key step during unlocking expires after 5 minutes also when the program is not used; the decrypted file does not wait in memory then.
  - A change of the system theme also switches the terminal colors at once; Escape closes the preview of a host note; locking the file clears the notification history.
  - RDP clipboard: the notification about skipped files also names too deep nesting and directories that cannot be read.

### Packages

- `keja_0.1.2-rc1_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.2-rc1_amd64.deb` - package for Debian and Ubuntu.

## 0.1.1 - 2026-12-01

A stable release. It gathers the changes from the pre-releases 0.1.1-rc1 to 0.1.1-rc6; their detailed descriptions are below. The packages are unsigned, so Windows warns about an unknown publisher during installation.

Confirmed in the running program: import of an `.mrmx` file, one-time codes (TOTP), the hardware key on Windows 11 (adding and unlocking), the SSH key passphrase field visible at once and closing a tab with the middle mouse button. The other changes were checked with tests and in the interface stand-in; the list of things to go through by hand is in `TESTY-RECZNE.md`.

### Before updating

- The program is now called Keja, and the command is `keja`. On Windows it installs next to "Menedżer sesji": uninstall the old version by hand, without selecting the removal of the program data. The hosts file, the backups and the settings stay in place.
- The deb package of version 0.1.0 and earlier could not be installed (a non-ASCII character in the package name); the `keja` package from this release installs normally.
- A file with one-time codes or a hardware key turned on has version 2 of the format, which versions before 0.1.1 will not open. When syncing, update the program on all computers before you turn on either of these components.

### Changes since 0.1.0

- Export and import of hosts to an encrypted `.mrmx` file with a choice of the data carried over (rc1) and import of a host list from a CSV file, e.g. from Active Directory (rc2).
- Sync: a preview of the differences between the local version and the file from the folder (rc2).
- Additional components when opening the hosts file: TOTP one-time codes with backup codes (rc2) and a FIDO2 hardware key as part of the encryption, up to 4 keys (rc3).
- A notification about a new version after start, which can be turned off (rc2).
- The new name Keja and the command `keja` (rc4).
- A choice of the interface language: Polish or English; error messages and the diagnostic log stay in Polish (rc4).
- Smaller improvements from reports: a button clearing the search, the SSH key passphrase field visible at once, a clearer message of a save error, closing a tab with the middle mouse button (rc5), duplicating a host and a preview of a host note (rc6).

### Packages

- `keja_0.1.1_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.1_amd64.deb` - package for Debian and Ubuntu.

## 0.1.1-rc6 - 2026-11-30

A pre-release, the sixth candidate for version 0.1.1: the packages are unsigned. Two new features from reports; they have not been checked in the running program yet.

### Changes

- Duplicating a host (report #26): the "Duplicate" item in the host menu opens the window of a new host with its data (the name with the suffix "(copy)", address, folder, note, all settings). The saved password and SSH key pass to the copy, unless you change or remove them in the window. The copy is not a favorite.
- Preview of a host note (report #27): a host with a note has a note icon in the tree, and after hovering over it for a moment (or at once after moving to it with the keyboard) a small window with the name, the address and the text of the note appears next to the row.

### Packages

- `keja_0.1.1-rc6_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.1-rc6_amd64.deb` - package for Debian and Ubuntu.

## 0.1.1-rc5 - 2026-11-30

A pre-release, the fifth candidate for version 0.1.1: the packages are unsigned. Small interface improvements from reports; they have not been checked in the running program yet.

### Changes

- The host search field has a clear button (x), visible when there is text in the field. After clearing, the focus stays in the field.
- The SSH key passphrase can be given at once (report #23): the "Key passphrase" field in the host and folder window is visible as soon as the key is pasted or loaded from a file, and not only after a failed save.
- The message of a save error in the host, folder and settings windows is clearer (report #23): it has a border, a warning icon and larger, bold text, like on the unlock screen.
- Clicking a tab with the middle mouse button closes it (report #24), with a confirmation question if it is turned on in Settings.

### Packages

- `keja_0.1.1-rc5_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.1-rc5_amd64.deb` - package for Debian and Ubuntu.

## 0.1.1-rc4 - 2026-11-30

A pre-release, the fourth candidate for version 0.1.1: the packages are unsigned. The first release under the name Keja and the first with a deb package that can be installed. The new name, the language choice and the hardware key have not been checked in the running program yet; the list of things to go through by hand is in `TESTY-RECZNE.md`.

### Changes

- A choice of the interface language: Polish (the default) or English. The language is chosen on the unlock screen and in Settings (Appearance); the change works at once and is remembered for this computer, so people using a shared, synced file can have different languages. The fixed interface texts are translated: windows, buttons, labels, hints, shortcut names. Error messages, questions about trust in a host key, the texts of the tray icon and the diagnostic log stay in Polish also with the English interface.
- The program is now called Keja (in Polish sailors' speech: the quay you moor at), and the command is `keja`; until now these were the working "Menedżer sesji" and `multiremotemanager`. The name of the window, of the tray icon and of the menu entry, the executable, the RDP session process (`keja-rdp-worker`) and the names of the release files (`keja_<version>_...`) change. The hosts file, the backups and the settings stay where they were: the data directory keeps the old identifier. The file format and the registered hardware keys do not change.
- Moving from an older version: on Windows Keja installs next to "Menedżer sesji", so the old version has to be uninstalled by hand (without selecting the removal of the program data). New accounts in an authenticator app (TOTP) get the issuer "Keja"; the existing ones keep working under the old name.
- Fixed deb package: the packages so far had a non-ASCII character in the package name (`menedżer-sesji`), because of which `dpkg` refused to install them. The package is now called `keja`.

### Packages

- `keja_0.1.1-rc4_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `keja_0.1.1-rc4_amd64.deb` - package for Debian and Ubuntu.

## 0.1.1-rc3 - 2026-11-27

A pre-release, the third candidate for version 0.1.1: the packages are unsigned. The hardware key has not been checked with a real key yet, neither on Linux nor on Windows (the tests use a software stand-in for the key). Before you turn it on for your real hosts file, go through the points from `TESTY-RECZNE.md` on a separate test file.

### Changes

- A FIDO2 hardware key when opening the hosts file (report #17; Settings, Security). After a key is added, the file is opened by the master password together with the key: the secret that the key returns (the hmac-secret extension) is part of the encryption, so the file and the password alone are not enough, also in another tool. Up to 4 keys can be registered and each opens the file on its own. There is no recovery code: a second key is the only way to regain access after losing the first one, and after losing the only key the file cannot be opened.
- The key always checks the PIN, so it must have one set. On Linux the program talks to the key over USB and asks for the PIN itself (the PIN is not saved); on Windows a system window asks for the PIN and the touch. Adding a key takes three touches (registration and reading the secret twice, which must come out the same).
- Removing a key: the last key has to be touched for that, and when others stay, the file gets a new encryption key and every remaining key has to be touched twice (the program leads through the keys one by one). The "Check key" button says whether the connected key will open the file, without changing anything; it also serves to confirm that a key registered on one system works on the other.
- The order when opening: master password, hardware key, one-time code (if turned on). The password cannot be checked without the key, so a wrong password shows up only after the key is used. Changing the master password does not need the key.
- A file with a key has version 2 of the format, with the list of keys in the header; versions of the program older than this one will not open it. When syncing, all computers must have this version of the program before you add a key, and after the list of keys changes on one computer the others unlock the file again after downloading it. Backups from before the key was added are still opened by the password alone; a backup with the same list of keys as the open file is restored without touching the key, and a backup with a different list of keys cannot be read.
- Building from source on Linux now needs the libudev headers (the `libudev-dev` package in Debian and Ubuntu).

### Packages

- `multiremotemanager_0.1.1-rc3_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `multiremotemanager_0.1.1-rc3_amd64.deb` - package for Debian and Ubuntu.

## 0.1.1-rc2 - 2026-11-27

A pre-release, the second candidate for version 0.1.1: the packages are unsigned. The new features of this release have not been checked in the running program yet; the list of things to go through by hand is in `TESTY-RECZNE.md`.

### Changes

- One-time codes when opening the hosts file (TOTP, report #17): after turning them on in Settings (Security) the program asks, after the master password, for a code from an authenticator app as well. Turning them on needs a confirmation with the first code and gives 8 single-use backup codes for when the phone is not at hand; after 5 wrong codes the password has to be given again. This protects opening the file in the program and is not part of the encryption: whoever has the file and the master password will decrypt it with another tool. Only the hardware key (in preparation) will be a component of the encryption.
- A new version of the hosts file format (2) for files with an additional component turned on. Older versions of the program will not open such a file and will show an error about an unsupported version, so they will not skip the code requirement. Files without an additional component stay in version 1 and nothing changes for them. When syncing, all computers must have a version of the program with this change before you turn the codes on.
- Notification about a new version: after start the program asks GitHub for the list of releases and shows a notification when there is a newer release; the "About" window then gives the number and has a button opening the releases page. The program downloads and installs nothing by itself. Pre-releases are seen only by someone who uses a pre-release. The check is turned off in Settings (Tools); the setting applies to one machine.
- Import of a host list from a CSV file (Settings, "Import and export"): the columns `nazwa`, `adres`, `protokol` (`ssh` or `rdp`) and optionally `katalog` (a path separated with slashes); the separator is a comma, a semicolon or a tab. The list has no password and carries only names, addresses, the protocol and the folder structure. The identifiers follow from the host address and the folder path, so importing a refreshed list updates the same hosts instead of duplicating them. The README has an example of dumping the computers of an Active Directory unit.
- Sync: a "Show differences" button in Settings (the Sync category) for local changes, remote changes and a conflict. The list shows the hosts and folders that are only on your side, only in the folder or differ on both sides, and for the differing ones it names what changed: the name, address, protocol and location with both values, the other data as names (e.g. password, connection options, notes), without their content. Separately it gives the differences in the default settings of the tree, the trusted keys and the program settings. The list is for viewing only: sync still applies to the whole file. When the file in the folder has a different master password, the comparison is not possible and the program says so.

### Packages

- `multiremotemanager_0.1.1-rc2_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `multiremotemanager_0.1.1-rc2_amd64.deb` - package for Debian and Ubuntu.

## 0.1.1-rc1 - 2026-11-20

A pre-release, a candidate for version 0.1.1: the packages are unsigned.

### Changes

- Export and import of hosts (Settings, the "Import and export" category; export of one folder also from its menu). Export saves folders and hosts to a separate `.mrmx` file, encrypted with a password given at export (the same cipher as the hosts file). At export you choose which data goes into the file, and at import which of it you take: user names and domains, passwords, SSH private keys, key file paths, connection options, the command after login, notes, trusted host keys. Passwords, keys and key paths are unselected by default, and at import also the command after login and the trusted keys. Import first shows a preview (how many hosts and folders are new and how many you already have) and merges by identifiers: it adds new items in the same folder structure, and skips or updates the existing ones, changing only the selected data, so your own logins and passwords stay. Importing the same file again creates no duplicates. The program settings are not carried over.

### Packages

- `multiremotemanager_0.1.1-rc1_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `multiremotemanager_0.1.1-rc1_amd64.deb` - package for Debian and Ubuntu.

## 0.1.0 - 2026-11-20

The first regular release. The packages are still unsigned. The earlier pre-releases were renumbered from 0.1.0-0.1.5 to 0.0.0-0.0.5 (tags, titles, descriptions and file names); their installers themselves still report the old numbers. On a system with an installed pre-release whose old number is higher than 0.1.0 (e.g. 0.1.5) the package manager will treat the installation as a downgrade.

### Changes

- SSH: logging in with a private key. The key can be pasted or loaded from a file into the hosts file (it is then decrypted at import, so you give the key passphrase once and it is not saved) or pointed at with a path to a file read when connecting (an encrypted key then needs the passphrase at every connection). Both options are inherited from a folder by a host; the supported formats are OpenSSH, PKCS#8, PEM and PuTTY .ppk, the limit is 64 KiB. The order of attempts: the key from the hosts file, the key file, the SSH agent, the saved password, and finally a question about the password; the number of attempts per hop is limited to 5.
- Building from source on Windows no longer needs the NASM assembler (`.cargo/config.toml`).
- Dependencies updated to the newest compatible versions.
- SSH for old servers (report #12): the "Terminal type (SSH)" field sets the name sent to the server as TERM (e.g. `vt100`, `vt220`, `aixterm` instead of the default `xterm-256color`), and the "Legacy SSH algorithms" field allows key exchange and digests based on SHA-1 and CBC ciphers for servers that do not know the new algorithms. Both fields are for a host or a folder, inherited, and change nothing by default. No Telnet and no emulation of terminals other than xterm-compatible ones.
- RDP security: the application checks the signature in the TLS handshake. Before, a remembered certificate fingerprint did not prove that the server has the private key of that certificate, so an intermediary in the network could present someone else's certificate and be accepted without a question. A server that does not pass this check is rejected with a message about possible eavesdropping.
- Maintenance: the hosts file, its backups and the file in the sync folder are saved through a temporary file with a unique name and with permissions for the owner only (Unix: 0600); before, the fixed name of the temporary file let a link in the sync folder redirect the save. A remote file with invalid KDF parameters is no longer downloaded.
- Maintenance: `ssh://` and `rdp://` links reject Unicode formatting characters and encoded characters of the address structure; a question about a host key does not pass to the interface after it reloads or after the file is locked; closing an RDP session does not hang on a process that stopped reading; small fixes of interface texts.
- A new layout of the settings: the Settings window has a list of categories (Appearance, Terminal, RDP, Sessions, Security, Sync, Shortcuts, Tools) and one Save button, and sync and shortcuts are categories instead of separate windows. The host and folder windows have the tabs General, Login, Connection, Terminal and Redirection, and a save error is visible in every tab and points at the one where the field lies. The tabs and the list of categories support the arrow keys.
- New options: font family, cursor shape and blinking, scrollback, copy on selection, paste with the right button and the default TERM (terminal); a question before closing a tab and the program, and the SSH keepalive interval (sessions); automatic lock after inactivity and the number of backups (security); for a host and a folder the terminal font size and the command after login (SSH, only the target of the connection). By default the program works as before, and old hosts files are read without changes.
- Session tabs can be rearranged: by dragging on the tab bar (a line at the edge of a tab shows the place of insertion, dropping on the free part of the bar moves to the end), with the items Move left and Move right in the tab menu and with two new shortcut actions (without default combinations, to be assigned in Settings). Rearranging does not interrupt a session.

### Packages

- `multiremotemanager_0.1.0_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `multiremotemanager_0.1.0_amd64.deb` - package for Debian and Ubuntu.

## 0.0.5 - 2026-11-17

Still a pre-release: the packages are unsigned.

### Changes

- Windows: RDP sessions no longer break off now and then with the error "Pokrywająca się operacja We/Wy jest w toku (os error 997)" (overlapped I/O operation is in progress).
- Host tree: while a host or a folder is dragged, the list scrolls by itself when the pointer is at its upper or lower edge.
- RDP on Windows: redirection of smart card readers to the remote desktop (report #3), turned on for a host or a folder with the "Smart cards (RDP)" field, off by default. The remote system sees the readers of this computer, including a hardware key with a card interface (e.g. a YubiKey with CCID enabled): PIV certificates, logging in with a card. The "under neutral names" variant is for programs that skip readers with "YubiKey" in the name (KeePassXC). A server with the redirection turned on can send any command to the card, so the feature is for trusted servers. It has not been checked with a real reader and server yet; it is not known whether a key connected over USB will answer a KeePassXC challenge this way.
- Keyboard shortcuts: new actions to assign (reconnect, duplicate tab, search for a host, go to tab 1-9), an editable shortcut for copying in the SSH terminal and the possibility of turning a shortcut off. The new actions have no default shortcuts.

### Packages

- `multiremotemanager_0.0.5_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `multiremotemanager_0.0.5_amd64.deb` - package for Debian and Ubuntu.

## 0.0.4 - 2026-11-17

A fix release, still a pre-release: the packages are unsigned.

### Changes

- SSH terminal: after a session ends (e.g. after `exit`) the "Reconnect" and "Close tab" buttons react to clicks again; before, a click landed in the terminal underneath.
- Windows: capturing keys in an RDP session (Alt+Tab, the Windows key) works from version 0.0.3, which a test on a real machine confirmed.
- Windows: in the key capture mode the right Shift works in an RDP session; before, it reached the session as a different key, so e.g. right Shift+1 gave 1.
- The right mouse button no longer shows the browser menu (Back, Reload, Print); it stays in text fields and in the terminal, where it gives copying and pasting.
- Session tabs have their own menu under the right mouse button: reconnect, duplicate tab, close tab, close the others, close all.
- The tab bar gets no scrollbars with many sessions: the tabs get narrower, and when they do not fit, the bar scrolls with the mouse wheel.
- SSH terminal: Ctrl+Shift+C copies the selection.
- RDP on Windows: redirection of FIDO2/WebAuthn security keys (e.g. a YubiKey) to the remote desktop, turned on for a host or a folder with the "FIDO2 security keys (RDP)" field, off by default. Every use of the key is confirmed in a system window. The feature has not been checked with a real key and server yet.

### Packages

- `multiremotemanager_0.0.4_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `multiremotemanager_0.0.4_amd64.deb` - package for Debian and Ubuntu.

## 0.0.3 - 2026-11-17

A fix release, still a pre-release: the packages are unsigned.

### Changes

- Windows: the application no longer registers raw keyboard and mouse input. The counters from version 0.0.2 showed that the system did not call the keyboard hook at all in the capture mode; the cause is this registration, which the window library does by default and with which the system skips the hook of its own process when its window is active.

### Packages

- `multiremotemanager_0.0.3_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `multiremotemanager_0.0.3_amd64.deb` - package for Debian and Ubuntu.

## 0.0.2 - 2026-11-17

A diagnostic release, still a pre-release: the packages are unsigned. The hook fix from version 0.0.1 did not help: on Windows in the capture mode Alt+Tab still works locally, and the cause is not known yet.

### Changes

- When the hook is removed, the diagnostic log gets an entry `RDP: klawisze systemowe: liczniki haka: ...` (calls, stopped, passed through, without a scancode, injected; without the content of the keys). Zero calls means that the system does not call the hook function.
- Windows: a key that arrives without a scancode (injected by a program with the virtual code alone) gets a scancode from the keyboard layout and reaches the session; before, the hook passed it through to the system.

### Packages

- `multiremotemanager_0.0.2_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `multiremotemanager_0.0.2_amd64.deb` - package for Debian and Ubuntu.

## 0.0.1 - 2026-11-17

A fix release, still a pre-release: the packages are unsigned. The list of things not checked in operation from version 0.0.0 still holds.

### Changes

- The panel with buttons in the RDP view can be moved with the handle on its left side; before, it covered elements of the remote desktop. The position is shared by the tabs and remembered on the given machine, and a double click on the handle restores the default place.
- Windows: the keyboard hook of the capture mode runs in its own thread. This is a fix for the report that in this mode Alt+Tab worked locally, and the Windows key on both sides at once. It has not been confirmed on Windows yet.
- The diagnostic log has entries `RDP: klawisze systemowe: ...` (hook installed, released with the reason, removed), without the content of the keys.

### Packages

- `multiremotemanager_0.0.1_x64-setup.exe` - installer for Windows (NSIS, 64-bit).
- `multiremotemanager_0.0.1_amd64.deb` - package for Debian and Ubuntu.

## 0.0.0 - 2026-11-16

The first pre-release. An early development version: the packages are unsigned and have not been run outside the build environment so far, and some of the features wait for a check in operation (the list is below).

### Packages

- `multiremotemanager_0.0.0_x64-setup.exe` - installer for Windows (NSIS, 64-bit). Windows SmartScreen will show a warning, because the file is not signed. It needs WebView2 (built into Windows 10 from version 1803 and into Windows 11).
- `multiremotemanager_0.0.0_amd64.deb` - package for Debian and Ubuntu, built on Ubuntu 24.04.

Both packages contain the RDP process as a separate file next to the application.

### Features

- A host tree with folders, favorites, search and dragging; the port, user, domain, password, bastion, terminal scheme and RDP link profile are inherited from the folder.
- An encrypted hosts file (Argon2id and XChaCha20-Poly1305), atomic save, rotated backups with restoring. Passwords do not reach the interface layer.
- SSH: a terminal in a tab with the WebGL renderer, the SSH agent or a password, bastions (also chains), remembering host keys, an optional session log.
- RDP: a desktop in a tab with NLA (CredSSP), a resolution following the window, full screen, Ctrl+Alt+Del, a clipboard in both directions (text, HTML, images, files and directories), cursor shapes from the server, a link profile (fast or slow), capturing keys with a setting and a button, also system keys (Windows and Linux on Wayland).
- Quick connect (Ctrl+Shift+K) and `ssh://` and `rdp://` links.
- Sync of the encrypted file through a folder with conflict detection.
- A tray icon, locking the file, editable shortcuts, a light and a dark theme, a diagnostic log without secrets.

### Not checked in operation

- The application on Windows: so far only compilation and tests in CI.
- The keyboard hook on Windows and taking over keys on Wayland.
- Cursor shapes and the slow profile with a Windows server.
- The WebGL renderer in WebKitGTK and WebView2.
- Kerberos with a real KDC.

### Known limitations

- Registration of `ssh://` and `rdp://` links works only in the deb package; on Windows there is none.
- On X11 the capture mode covers only the application shortcuts, without system keys.
- No multiple monitors in RDP, no list of recently used hosts and no updates.
