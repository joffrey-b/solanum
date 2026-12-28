# Changelog

All notable changes to Solanum are documented here.

---

## [1.2.1]

Solanum 1.2.1 is a maintenance release: on Linux, its file dialogs no longer use a library that a security advisory named just after 1.2.0 came out. It installs over every earlier version, on every system, and opens the same profiles as 1.2.0. If you come from 1.1.4 or older, read the notes of 1.2.0 first: update every computer and phone you use the same profile on.

### Fixed

- **File dialogs on Linux no longer use `zbus`** (RUSTSEC-2026-0724). In every earlier version on Linux, another program running under your account could cut Solanum off from the desktop service that opens its file dialogs, and choosing files, Export and Import could then stop working until you restarted Solanum. Your files, profiles and passwords were not at risk, and the Windows, macOS and Android apps never contained this library. Your desktop still draws the dialogs, as before.
- **The private key picker on Linux shows keys without an extension**, such as `id_ed25519`. It used to hide them.

### Updated

- **`rfd` 0.18**, the library that opens the file dialogs on Linux, Windows and macOS.
- **`field-offset` 0.3.8**, because its author withdrew the version 1.2.0 used.
- **The list of third-party licences** (About > View licences) now has a few copyright notices it lacked, for code that some of Solanum's libraries took from other projects.

---

## [1.2.0]

Solanum 1.2.0 brings remote desktops to Android, makes file transfers over a fast link much faster, and closes two ways to have files end up in the wrong place: another user of the same computer could turn a transfer towards one of your own folders, and a hostile remote desktop server could slip a start-up file in among the files you saved with "Save to…". It installs over every earlier version, on every system. **Update every computer and phone you use the same profile on**: a profile saved by 1.2.0 does not open in older versions.

### New: remote desktops on Android

A Windows server, or a Linux one running xrdp, now opens on your phone over RDP, with the servers and logins you already saved.

- **The whole screen, in your phone's own shape.** A desktop opens full screen on a phone and says whose it is; Back or the handle at the top brings the controls back.
- **Two ways to point.** *Touchpad* (the default) moves the pointer with a finger, as on a laptop; *Touch* clicks where you tap. In both, two fingers scroll, a pinch zooms, and holding is a right click.
- **The keyboard.** Your phone's keyboard types into the desktop whatever layout the server uses. A bar has Ctrl, Alt, Win, the arrows, F1 to F12 and Ctrl+Alt+Del. The keyboard is asked not to suggest or learn what you type there, so there is no swipe typing and no Chinese or Japanese input.
- **Text size**, in the controls. xrdp ignores the scale a phone asks for: if its desktop is tiny, edit the server and turn off **Match this screen's scale**.
- **Kind to the battery.** A desktop you do not see stops drawing and playing sound. The screen stays on while you use a desktop and turns off 10 minutes after your last touch.
- **What a phone does not get:** the clipboard carries text only (up to 512 KiB), and there are no files, no shared folder and no other monitors. A server's settings for those stay saved for your computers.

### Changed: SSH compression is off unless you turn it on

Solanum offered to compress every SSH connection, and that held file transfers at about 25 MiB/s on a fast network in our tests. Compression is now a setting of each server, **Compress**, off by default, also for the servers you already have. Turn it on for a server behind a slow link where you mostly work in the terminal.

A server that takes only compressed connections is refused with a message that names the setting. Such a server can no longer be used as a jump host, because the connection it carries is encrypted already and compressing it gains nothing.

### Fixed: files on this computer

- **A download could change the permissions of another of your files.** When a download replaced a file (in the file browser or a folder mirror), every earlier version on Linux and macOS set the new file's permissions by its name. Another user of the same computer who could write in that folder could put a link there at that moment, and have one of your own files opened to everyone. This needed a folder that others can write in.
- **Links are followed once, when you see where they lead.** The local pane shows a folder's real path. From there downloads, uploads, the folder mirror, New folder, Rename, Move and Delete work in the folder that was shown, and never through a link somebody puts there since. Before, another user who could write in a shared folder could make a transfer land in, or read from, another of your folders. On a network share Solanum cannot check this, because the file server follows the names itself.
- **"Save to…" on a remote desktop checks every file.** When a server offers more than 2 GiB of copied files, or more than 10,000, you choose where to save them. Versions 1.1.0 to 1.1.4 checked the folder you chose, but not each file: a hostile server could have added a start-up file, had you chosen your home folder or one like `~/.config`. Such files are now left out, and Solanum says how many. If you saved there from a server you do not trust, look there for files you do not recognise, hidden ones too (their names start with a dot).
- **Start-up files and keys are protected where they really are.** The file browser, the folder mirror and "Save to…" never write over `~/.ssh`, shell start-up files and the like. They now also know them when they are linked from another folder, or when Windows keeps your Documents somewhere else. And on Windows, a server can no longer name a file like `.vimrc` in your home folder by its short name (`VIMRC~1`) to have a download replace it.
- **Rename and Move no longer replace a file that has the name.** They say so and leave both files as they are.
- **The file browser's toolbar fits a narrow panel.** At the panel's usual width its buttons lay over each other and hid the path, which now has a row of its own.
- **"Save terminal output" and Export profile** replace what has the name you chose instead of writing through a link.

What you may notice: a link picked in the local pane is not uploaded and a folder is not downloaded onto one (the message says where the link leads), and a folder download leaves out, and counts, what would go through a link. On Windows and macOS a folder also no longer comes into one you have under another spelling (`Docs` and `docs`): inside a download it is left out and counted, and the downloaded folder itself is refused with a message.

### Fixed: the folder mirror

- **Changes made while the first sync runs are picked up.** A file you save, add or delete meanwhile used to be missed; it now goes to the server as soon as the mirror watches.
- **A download replaces a local file only if the preview listed it, and only as it was then.** If you saved it since, yours is not overwritten; where both versions stay, the log names the file. A mirror now starts from its own preview, on the very folder it showed.
- **A deletion goes to the server only for what the mirror knows was here.** Where two versions were kept, or a folder could not be compared, the server keeps its own. A folder you delete here goes to `.solanum-trash` on the server with everything the server has in it; with **Soft delete** off, all of that is deleted for good. If another folder or drive takes the place of the mirrored one, nothing of it is sent and nothing is deleted, as far as your system can tell the two apart.
- Names with a backslash are left alone on both sides and reported, and so are folders nested more than 256 deep on this computer.

The few cases that remain are in [SECURITY.md](https://github.com/joffrey-b/solanum/blob/main/SECURITY.md#known-limitations), under "Known limitations".

### Fixed: remote desktops

- A server's clipboard and sound messages are now held to 512 MiB (64 MiB on a phone), the last channels that had no such limit. Past it the session ends.

### Your profiles

The profile format is new (schema 13). **A profile from any earlier version is upgraded automatically when you unlock it**; nothing is lost and there is nothing to do. Once 1.2.0 has saved it, older versions cannot open it any more. The `.bak` file beside a profile keeps it as it was when you last unlocked it, so the second unlock with 1.2.0 replaces the old copy: to be able to go back to an older version, **Export** your profile before you update.

---

## [1.1.4]

Solanum 1.1.4 is a security release. An audit of the whole code base in December 2026, and the review of its fixes, found one serious problem in remote desktop connections, which every earlier 1.1 release has, and a number of smaller ones; all of them are fixed here, and the SSH and remote desktop libraries are updated. **If you use remote desktops, read the first point below.** It installs over every earlier version, on every system, and your profiles open as they are.

### Fixed: remote desktops

- **The server must now prove it holds its certificate's key.** Solanum pins a remote desktop server's certificate the first time you connect, but 1.1.0 to 1.1.3 did not check the signature by which the server proves, during the TLS handshake, that the certificate is its own. Anyone who could intercept or redirect the connection (on the same Wi-Fi or network, a router or provider on the way, or a hostile SSH jump host) could pass as the server, the first time too: they showed its real certificate, which is public, so even a fingerprint you had checked looked right. Whether Network Level Authentication was on (the default) or off (xrdp), they could then read your password, and read or change everything the session carried: what you typed and saw, the clipboard, files and the shared folder. Solanum now sets up TLS itself, with rustls (the TLS library it already used), and checks that signature against the certificate. It refuses what it cannot check, and says why: an RSA key under 2048 or over 8192 bits, P-521 and Ed448 keys, certificates before X.509 version 3, and a server that signs only with SHA-1. The certificates Windows and xrdp make for themselves are fine. **If you connected to a remote desktop over a network you do not trust (public Wi-Fi, a hotel, a shared office) or through an SSH jump host you do not control, change the passwords you used there.** SSH was not affected.
- **No TLS keys are written to disk.** 1.1.x wrote every remote desktop session's TLS secrets to the file the `SSLKEYLOGFILE` environment variable names, when it was set (a debugging feature of the library Solanum used). 1.1.4 never does. If you had that variable set, delete that file: with a recording of the traffic, it decrypts those sessions.
- **A server can no longer make Solanum hold as much memory as it sends** through the device channel (8 MiB at most; it serves shared folders, and opens for sound too, so it was open by default), the dynamic channels (64 MiB a message) or their carrier (64 KiB). The clipboard's and sound's channels still have no such bound (SECURITY.md says what that means).
- **A server can no longer keep Solanum computing at will during licensing**: the licensing key it sends is held to 505 to 16,384 bits with a small exponent. The remote desktop library is IronRDP 0.14; xrdp 0.9 servers keep working, as their licensing key is a bit short for IronRDP 0.14 and Solanum accepts it for licensing alone (inside TLS that key protects only the licensing messages).

### Fixed: SSH

- **Channels a server opens on its own are refused.** 1.1.x accepted the shells, X11, agent and other channels a server opened towards Solanum without being asked (nothing was behind them, but each cost memory), so a hostile server, even one you only monitor in the background, could make it run out of memory and close, with every session in it. They are refused now, and a server that keeps trying is disconnected. Remote tunnels you set up still get their connections.
- **A server that holds up a key exchange no longer keeps its connection alive after Disconnect, a lock or a reconnect.** Before, such a connection stayed open in the background until Solanum quit, holding up to about 1 GiB of memory, and each reconnect could leave another.
- **A host key is checked again at every key re-exchange** (every hour or 1 GB). If the server shows another key there, the session ends, its log says why, and it does not reconnect by itself.
- **A program that stops reading a tunnel connection no longer holds up the session.** A paused download through a tunnel, for example, used to stop the session's terminals and transfers until the connection was declared lost; now only that tunnel connection waits.
- **Tunnels to unreachable addresses no longer slow the session.** Browsing through a dynamic tunnel to pages that pull dead hosts made new terminal tabs and the file browser wait, or time out.
- **About one ECDSA P-256 key in 512 made by `ssh-keygen` was refused** as invalid ("length invalid"); it loads now.
- The SSH library is russh 0.67.1, with the client fixes its authors published on 21 November and 22 December 2026 (none of them is in RustSec), and `ssh-key` 0.7.1. russh 0.67 is stricter with servers that break the protocol: if a device that connected with 1.1.3 is refused now, please report it.

### Fixed: files

- **A server can no longer make a folder listing grow without end.** The file browser lists at most 200,000 entries of a folder (50,000 on Android) and says when it shows only part; it now draws only the rows on screen, so a huge folder no longer slows down or crashes the window. Deleting or downloading a folder stops with an error past its limits rather than act on part of it; the folder mirror leaves such a folder alone and reports it.
- **An SFTP message's length no longer decides how much memory is reserved** (up to 4 GiB before; on 32-bit Android that closed the app).
- **About the 1,020th file opened on one SFTP session was refused** until a reconnect (a folder download of more than about 1,000 files, or a folder mirror's first sync, with OpenSSH): fixed.
- **On Linux and macOS, Windows file types are not opened** (`.url`, `.chm`, `.vbs`, `.hta`, `.reg` and the like), as Windows itself refuses them or opens them as plain text: Wine or CrossOver could run them. Code that runs on your system too (`.py`, `.js`, `.ps1`) is handled as before.
- The folder mirror says "watching" only once it really watches.

### Fixed: profiles

- **1.1.x could save a profile that had grown past 64 MiB (a very large note, say), then refuse to unlock it**; the `.bak` beside it still opened. 1.1.4 refuses that save and says so, and saves again once you have removed something large (a long note or library entry).
- Solanum makes no extra copies of an unlocked profile's decrypted contents when it saves or unlocks it, wipes its own copies after use, and wipes the working copies of the encryption key (the cipher's round keys) too.
- Unlocking a profile while another is open is refused instead of replacing it (the window never asks for this; a script inside it, or a lock that failed at start-up, could), which kept the first profile's sessions running against the second and lost its unsaved changes.
- Quick connect says when it saves the password or key with the host, not only the host.

### Also

- Updated the build tools Vite (7.3.8) and `postcss-selector-parser` (6.1.6), for GHSA-p4f5-76q4-ffq7 and GHSA-67xj-gfww-g738 (none of them runs in the app).

---

## [1.1.3]

Solanum 1.1.3 is a maintenance release: it updates some of the libraries Solanum is built on, after security advisories published since 1.1.2. Nothing else changes, and there is nothing for you to do beyond installing it. It installs over every earlier version, on every system.

### Updated

- **`p521` 0.14.1 and `ecdsa` 0.17.1** (RUSTSEC-2026-0662, a way to recover a P-521 private key from some signatures). **Solanum was not affected, and no SSH key needs replacing**: it signs with P-521 keys only in the ordinary way, which the advisory names as safe.
- **`serde_json` 1.0.157** (RUSTSEC-2026-0649, -0650 and -0659). One of the three could reach Solanum: text made for the purpose and pasted into **Import hosts** closed the app. It is refused now. Nothing a server sends is read that way.
- **`serde` 1.0.230 and `pin-project-lite` 0.2.19**, because their authors withdrew the versions 1.1.2 used: a version-labelling mistake, and bugs fixed since.

---

## [1.1.2]

Solanum 1.1.2 lets you choose the keyboard layout of a remote desktop, which xrdp servers need, and makes full screen sharp from a maximized window on Windows. It installs over every earlier version, on every system.

### New

- **A keyboard layout for each remote desktop.** Solanum sends the keys you press, and the server applies a keyboard layout to them. Windows uses its own; an xrdp server, told none, used US English, so an AZERTY or QWERTZ keyboard typed the wrong characters. Edit the server and choose your keyboard's layout under **Keyboard layout** (21 layouts); **The server's own** stays the default. A Windows server loads the layout you choose for the session, as with Microsoft's client.

### Fixed

- **Full screen from a maximized window is sharp** (Windows). Going full screen from a maximized Solanum window left the desktop a few pixels short of the screen: blurred, with a thin line along the bottom. From a window that was not maximized it was already right.

### Your profiles

Saving the keyboard layout needed a new version of the profile format. **A profile from 1.0 or from 1.1.0 and 1.1.1 is upgraded automatically when you unlock it** with 1.1.2; nothing is lost and there is nothing to do, and every RDP server keeps the server's own keyboard layout until you choose another. Once 1.1.2 has saved a profile, earlier versions cannot open it any more, so update every computer and phone you use the same profile on. The `.bak` file beside a profile keeps it as it was when you unlocked it.

---

## [1.1.1]

Solanum 1.1.1 fixes the shared folder of remote desktops on Windows, which 1.1.0 refused. It is otherwise 1.1.0. It installs over 1.1.0 and 1.0 on every system.

### Fixed

- **A shared folder works from Windows.** Solanum 1.1.0 for Windows refused every shared folder when connecting ("The shared folder could not be prepared"); Linux and macOS were not affected. A folder on a network drive cannot be shared from Windows: Solanum says so when connecting.

---

## [1.1.0]

> **Windows:** a shared folder does not work in this version. It is fixed in 1.1.1.

Remote desktops: a Windows server, or a Linux one running xrdp, opens over RDP in a tab like any server. Desktop only.

### New

- **RDP.** In Add server, choose **RDP** instead of SSH, or use the **RDP** tab of Quick connect. The desktop takes the tab's size and follows it when you resize the window (or keeps a size you choose), and stays sharp on a scaled screen. **Full screen** (or Ctrl+Alt+Enter) gives the desktop the whole screen, with a ribbon of controls at the top. Keys your computer keeps for itself go through buttons: Ctrl+Alt+Del, Win, Alt+Tab, Task View and the server's previous and next virtual desktop (in a narrow tab, under **Keys**).
- **The clipboard, both ways**: text, pictures, and files and folders with Ctrl+C and Ctrl+V. What you copied here reaches the server when you come back to its desktop; what is copied there reaches you while you use its desktop. Each server has its own settings (on by default; files can be turned off on their own).
- **Sound** from the server plays here.
- **A shared folder**: a folder of this computer that the server sees as a drive under the folder's name, read-only unless you allow writing.
- **Several monitors**: up to four; the tab is the first, the others open in windows of their own that you can move to other screens and make full screen.
- **Through an SSH jump host** (one you have connected to before, with its login saved), and **Performance** settings (best picture, balanced, fastest) for slow links. After a network drop the tab connects again by itself; a server that signs you out, or a refused login, stays ended.
- **Your login, and the certificate.** The server's certificate is pinned on first use as SSH host keys are: the question shows its SHA-256 fingerprint and the SHA-1 thumbprint Windows shows, and a changed certificate gets a red warning. Neither your user name nor your password is sent before you accept it. Network Level Authentication is required unless you turn it off for a server (xrdp needs that). The login makes no network request of its own (NTLM only, no Kerberos lookup), and the server sees `solanum` as the client's name, not your computer's. A password typed when connecting is kept for that tab only, to connect again after a drop.

### What it does not do yet

- No RD Gateway, microphone, smart cards or printers, and no RDP on Android.
- The keyboard sends physical keys and the server applies its own layout to them, as Microsoft's client does: use the same layout on both sides.
- H.264 is not used, so full-screen video is choppier than in Microsoft's client.
- Windows Server plays sound in a remote session only when its "Windows Audio" service runs and the policy "Allow audio and video playback redirection" allows it.
- A shared folder cannot be your home folder, a folder holding it, a system folder, or a folder that holds start-up or settings folders (`~/.config`; `Documents` and `AppData` on Windows): share a folder inside them.
- Files copied on the server stay in Solanum's cache until the session ends (closing the tab, Disconnect, a lock); paste them before. More than 2 GiB at once is offered with **Save to…** instead.
- A certificate signed by a certificate authority is pinned like a self-signed one, not checked against that authority.

SECURITY.md lists these, and what the clipboard, files and shared folder let a server do, in full.

### Checked before this release

An audit of everything since 1.0.2 found no critical or high issue. What it found was fixed before this release, among others:

- a server can no longer make Solanum reserve a huge desktop (which could close the app with every session in it), send oversized pointer images, or fetch a file it lists without a size for ever;
- a shared folder may no longer hold start-up or settings folders, and a read-only one takes no file locks for the server;
- a file you copied is given to the server only while it is still that file, not another one put under its name since;
- a clipboard answer the server holds back until you have left its tab waits until you are back;
- the windows of the other monitors can act only on their own monitor, and close with their session, the lock and the main window;
- a session stopped in the middle of something still removes the files it fetched, and a server sending what Solanum cannot read no longer gets a new login every minute;
- when Windows accepts the password but cannot log you on, the tab says so plainly.

### Your profiles

Saving RDP servers needed new versions of the profile format. **A profile from 1.0.0, 1.0.1 or 1.0.2 is upgraded automatically when you unlock it** with 1.1.0; nothing is lost and there is nothing to do. Once 1.1.0 has saved a profile, older versions cannot open it any more, so update every computer and phone you use the same profile on. The `.bak` file beside a profile keeps it as it was when you unlocked it.

### Also

- Dependency updates: `url` 2.5.9 and `cookie` 0.18.3, for advisories RUSTSEC-2026-0592 and -0594, and `curve25519-dalek` 5.1.0 for RUSTSEC-2026-0620 (published the day of this release; the affected AVX-512 code is not in Solanum's builds).
- Building from source needs Rust 1.94 or newer.

---

## [1.0.2]

Serial consoles: a COM port or `/dev/tty*` device opens in a tab like any server, with the settings PuTTY offers. Desktop only.

### New

- **Serial consoles.** In Add server, choose **Serial** instead of SSH, or use the **Serial** tab of Quick connect. Pick the port from the list of the computer's ports (USB adapters first, with their maker and product) or type its name, choose the speed (9600 by default) and, if needed, the data bits, parity, stop bits and flow control. The tab has **Send break** (for a router's ROMMON or a console server), and when the cable is pulled the terminal says so and offers **Reconnect**. Serial servers live in folders like any other, and keep their notes, colour, autostart and commands run on connect; session logs, broadcast input and the Wall work as for any terminal.
- On Linux, opening a port needs membership in the group that owns it (`dialout` on Debian, Ubuntu, Mint and Fedora, `uucp` on Arch). If you are not in it, Solanum names the group and the command that adds you.
- Serial ports are not available on Android. A profile with serial servers still opens on a phone; those servers just cannot be opened there.

### Your profiles

Saving serial servers needed a new profile format. **A profile from 1.0.0 or 1.0.1 is upgraded automatically when you unlock it** with 1.0.2; nothing is lost and there is nothing to do. Once 1.0.2 has saved a profile, older versions cannot open it any more, so update every computer and phone you use the same profile on. The `.bak` file beside a profile keeps it as it was when you unlocked it.

### Also

- Dependency updates: two crates in the lockfile (`quinn-proto`, `quinn-udp`) for advisories RUSTSEC-2026-0523, -0524 and -0538. They belong to an HTTP/3 feature Solanum does not use and were never built into it.

---

## [1.0.1]

A maintenance release: fixes for Android, an easier-to-find host import, an updated SSH library and clearer documentation. Profiles are unchanged, and 1.0.1 installs over 1.0.0 on every system.

### Changes

- **Host import is easier to find.** In Add server, the button is now **Import hosts**, and its tooltip names what it reads: an OpenSSH config, PuTTY (`.reg` export), MobaXterm (`.mxtsessions`) or a JSON list. On Android the import window opens straight on the paste field. It brings each host's name, address, port and user, never a password or key.
- **Android: reopening Solanum right after swiping it away from the recent apps no longer closes it at start.**
- **Android: the app library is aligned for 16 KB memory pages** on every architecture, as newer phones and Google's requirements expect.
- **SSH library updated** (russh 0.65.1), with its upstream fixes. This also clears advisory RUSTSEC-2026-0495, which was in a part of the library Solanum does not use (its SSH-agent server).
- **Documentation.** The README says where the import is and answers Submarine users correctly. SECURITY.md now says that, on a Windows machine without Microsoft's WebView2 runtime, the `.exe` and `.msi` installers download it from Microsoft while installing (Solanum itself never makes that connection; installing WebView2 first avoids it).
- **Release build.** The Android APK is built with the NDK the project pins; 1.0.0's had been built with a newer one the build machine also had.

---

## [1.0.0]

The first public release of Solanum, a local-first SSH and SFTP client for Windows, macOS, Linux and Android. Each server gets one tabbed window with a terminal, a file browser, port forwarding, a folder mirror, server info and Docker. Everything you save stays in an encrypted file on your device: no account, no cloud, no telemetry.

### Highlights

- Terminal with keyword highlighting, bundled fonts, themes, session logs, split view, a Wall of terminals and broadcast input
- Local shell tabs next to your SSH sessions (PowerShell, Command Prompt, WSL, Git Bash, or your own shell)
- SFTP with live edit, bookmarks, drag and drop, and transfers that never leave a half-written file
- Folder mirror with soft delete and a pause on mass deletions
- Local, remote and dynamic (SOCKS / HTTP) tunnels, jump hosts and proxies
- Cisco and other one-channel devices work as plain terminal sessions; SHA-1 algorithms only for the servers you allow
- Profiles sealed with Argon2id and AES-256-GCM, moved between computers and phones with Export and Import

Solanum does not open profiles from the original Submarine app.
