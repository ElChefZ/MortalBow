<div align="center">

<img src="assets/banner.png" alt="MortalBow: malware protection for Windows, written in pure Rust" width="100%">

### Catches the trick hackers use to turn your antivirus off. Free, open source, zero tracking.

![Price: free](https://img.shields.io/badge/price-free-brightgreen) ![Status: early release](https://img.shields.io/badge/status-early%20release-orange) ![License: MIT](https://img.shields.io/badge/license-MIT-blue) ![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0b3a52) ![Rust](https://img.shields.io/badge/Rust-100%25-b7410e) ![No telemetry](https://img.shields.io/badge/telemetry-none-2ea44f)

<a href="https://github.com/ElChefZ/MortalBow/releases/latest/download/MortalBow-Setup.exe"><img src="https://img.shields.io/badge/Download%20for%20Windows-MortalBow--Setup.exe-36D9C6?style=for-the-badge&logo=windows&logoColor=white&labelColor=062A4A" alt="Download MortalBow for Windows" height="44"></a>

<sub>Windows 10/11 · free · <a href="https://github.com/ElChefZ/MortalBow/releases/latest">all downloads and SHA-256</a></sub>

**🌐 English** · [Português (BR)](README.pt-BR.md) · [Español](README.es.md)

</div>

> [!WARNING]
> **Early release (0.1.0).** MortalBow has passed its own test suite and internal security reviews, but it has **not** had an independent audit yet, and the installer is **not code-signed** yet. It does **not** replace Microsoft Defender: keep Defender on. It is provided "as is", without warranty (see [LICENSE](LICENSE)).

**100% free and open source.** No ads, no account, no subscription, no telemetry. MortalBow sends nothing anywhere. The only connection it can make is an optional, off-by-default check for new versions.

<p align="center">
<img src="assets/screenshots/01-home.png" alt="MortalBow home screen showing Protected" width="49%">
<img src="assets/screenshots/02-scan.png" alt="Scan results ordered by priority, with a button to quarantine the serious ones" width="49%">
</p>

## What it does

| Feature | What it means for you |
|---|---|
| **Scanner** | Finds disguised files (a `.jpg` that is really a program, `invoice.pdf.exe`), known malware by hash, vulnerable drivers and suspicious programs (YARA rules). Results come ordered by priority, and **Quarantine serious** sends the dangerous ones away in one click |
| **Real-time folder watch** | New files in the folders you choose (Downloads, for example) are checked within seconds; automatic quarantine is optional |
| **Quarantine** | The file is locked away and cannot run. You can restore it later |
| **Vulnerable driver shield** | Stops the "bring your own vulnerable driver" trick used to switch antivirus off (BYOVD, like the *Blackout* tool): a list of over 4,100 known bad drivers, an alert when a new driver service appears outside the system folders, and an optional network cut if your antivirus dies right after |
| **Firewall per app** | *Open* mode (everything goes out except what you block) or *strict* mode (nothing goes out except what you allow). Rules per program and per IP. Uses the Windows Filtering Platform, no driver, and the rules keep working even if MortalBow is stopped |
| **Block lists** | Ready lists you switch on and off: Windows telemetry (WindowsSpyBlocker) and malicious IPs found in 5 or more public lists (IPsum) |
| **Public Wi-Fi mode** | Refuses every incoming connection and ping, for cafés, hotels and airports |
| **Cut the internet** | One button isolates the computer if you think someone is breaking in |
| **Behavior alerts** | Warns about attack techniques as they start: a document opening PowerShell, hidden commands, deleting backups (ransomware), turning Defender off, crypto mining |
| **Anti-ransomware** | Decoy files in the folders you protect and an alert when many files change in seconds. Can cut the network by itself |
| **Camera and microphone** | Tells you when a program outside your list uses them, with a history |
| **Brute-force blocker** | Bans an IP that keeps failing to log in (RDP and others); the ban doubles each time it comes back |
| **Windows Defender in the history** | Detections made by Defender show up in MortalBow too, in plain language |
| **Audits** | Security score of your Windows settings with a **Fix everything** button, passwords and keys stored in plain text, browser extensions that can read every site or came from outside the store (with a button that opens the right browser page), and which DNS Windows and each browser really use |
| **New version notice** | Optional and off by default. Once a day it asks GitHub for the latest version number and shows a notice with a link to the release page. It sends nothing from your computer and never downloads or installs by itself |
| **Copy or save results** | Every result can be copied or saved as a text file, to share or keep |
| **Made for everyone** | One question on the home screen: *am I protected?* Green, yellow or red, always with text and with the button that solves it. Technical things live in **Advanced** |
| **Looks the way you like** | 10 color themes, a softly moving background, 5 languages (English, Português, Español, Français, Deutsch) following Windows, and it keeps running in the tray when you close the window |

<p align="center">
<img src="assets/screenshots/07-themes-and-languages.png" alt="Five color themes and the German interface" width="100%">
</p>

<details>
<summary><b>More screenshots</b></summary>

<p align="center">
<img src="assets/screenshots/03-protections.png" alt="Protections screen with on and off switches" width="49%">
<img src="assets/screenshots/04-history.png" alt="History with a Windows Defender detection" width="49%">
<img src="assets/screenshots/05-audits.png" alt="Audits: drivers, Windows settings, passwords, camera, browser extensions and DNS" width="49%">
<img src="assets/screenshots/06-appearance.png" alt="Appearance: color themes, moving background and language" width="49%">
</p>

The screenshots use made-up data.
</details>

## Download and install

1. Get `MortalBow-Setup.exe` from the [Releases](../../releases) page.
2. Check it against `SHA256SUMS.txt` in the same release:
   ```powershell
   Get-FileHash .\MortalBow-Setup.exe -Algorithm SHA256
   ```
3. Open it and click **Install**. It asks for administrator rights, turns the protection on and adds **MortalBow** to the Start menu.

The installer is **not code-signed** yet, so Windows SmartScreen may warn: *More info → Run anyway*.

To remove it: **Settings → Apps → Installed apps → MortalBow → Uninstall**.

## Limits you should know

- **No kernel driver of its own.** A file cannot be stopped *before* it opens (the scan comes seconds later), and a connection cannot be paused to ask you (it is blocked, you get a notice and decide for the next time).
- **A vulnerable driver that is already loaded beats any normal program.** The real defense is stopping the load: keep Windows **Memory integrity** and the **Microsoft vulnerable driver blocklist** on. The Drivers audit checks both.
- **Not a protected process.** Malware running as administrator can stop the service. The firewall rules stay and Windows restarts the service, but nothing guarantees protection against someone who is already administrator.
- **Behavior, ransomware and camera alerts are warnings, not blocks.** They arrive after the action started. What stops ransomware from changing your files is Windows **Controlled folder access**; the Windows settings audit asks for it.
- **No antivirus signature database.** It detects what is in its lists and rules; the volume is handled by Defender.
- **Blocking is by IP, not by domain.** Compressed files are not opened. The malicious IP list is a snapshot from the release date.
- **Installing turns on Windows process-creation auditing with command lines.** The Security log grows faster, and command lines can contain passwords typed into commands. Only administrators can read that log.
- **Shredding on an SSD** does not guarantee the old data is gone from the disk.

## Command line

Everything in the app is also available from `mortalbow.exe`, in `C:\Program Files\MortalBow`:

```
mortalbow status
mortalbow scan C:\Users\you\Downloads
mortalbow drivers
mortalbow harden --fix
mortalbow extensions
mortalbow dns
mortalbow fw modo restrito
mortalbow fw permitir "C:\Program Files\App\app.exe"
mortalbow fw zona ativar ips-maliciosos
mortalbow isolate on
mortalbow protect add C:\Users\you\Documents
```

`mortalbow help` lists every command. Commands that change the protection need an administrator terminal. Some arguments are still in Portuguese (`livre`/`restrito`, `permitir`/`bloquear`, `ativar`/`desativar`).

Off by default, worth turning on after a few days of use:
`set quarentena_automatica sim` · `set desativar_driver_suspeito sim` · `set isolamento_automatico sim`

Data lives in `C:\ProgramData\MortalBow`, writable only by administrators.

## How it is built

- **Pure Rust**, interface included ([egui](https://github.com/emilk/egui)). Five crates: `mb-core` (all the logic, `#![forbid(unsafe_code)]`), `mb-win` (the only crate with `unsafe`: small, commented calls to the Windows API), `mb-cli` (`mortalbow.exe`: commands and the service), `mb-ui` (`mortalbow-ui.exe`) and `mb-setup` (the installer).
- **The interface runs without privileges and only reads.** Every change goes through `mortalbow.exe` elevated, so Windows UAC is what authorizes it.
- **No telemetry.** The service never touches the network. The interface connects only if you turn on the new version notice: one HTTPS request a day to `api.github.com`, through the Windows HTTP stack, with TLS 1.2+ and no redirects. In strict firewall mode, allow `mortalbow-ui.exe` for it to work. List updates are only accepted with a valid Ed25519 signature and a newer version (off in this release: no signing key is published yet).
- **Pinned dependencies** and a committed `Cargo.lock`. The service has about 240 dependencies with YARA and about 50 without it (`build-min.bat`).
- Executables are built with a static C runtime, Control Flow Guard and DLL loading limited to `System32`.

## Build from source

Requirements: [Rust](https://rustup.rs) (stable) with the Visual Studio C++ build tools.

```bat
cargo test --workspace
build.bat               rem mortalbow.exe + mortalbow-ui.exe
build-instalador.bat    rem MortalBow-Setup.exe with both programs inside
instalar.bat            rem install from the build (desinstalar.bat removes it)
```

Builds go to `target\`. To use other folders, copy `local.example.bat` to `local.bat` and edit it.

## Support the project

MortalBow is free and open source. If it helps you, a donation keeps development going. Thank you! 💛

| Coin | Network | Address |
|---|---|---|
| **Bitcoin (BTC)** | Bitcoin (Native SegWit) | `bc1qnkpm79xsymwn0w6gyq7hthrhd247r9pcysqs2w` |
| **Ethereum (ETH)** | Ethereum / ERC-20 | `0xaaee7cd8a131bca4372ef14823a9dfe12f2108e3` |

Send each coin only to its own address and network.

## Security

Found a vulnerability? Please do not open a public issue; see [SECURITY.md](SECURITY.md).

## Credits

Made by [ElChefZ](https://github.com/ElChefZ). Data from [LOLDrivers](https://github.com/magicsword-io/LOLDrivers), [WindowsSpyBlocker](https://github.com/crazy-max/WindowsSpyBlocker) and [IPsum](https://github.com/stamparm/ipsum); scanning rules by [YARA-X](https://github.com/VirusTotal/yara-x); font [Inter](https://github.com/rsms/inter). Full list: [NOTICE.md](NOTICE.md).

## License

[MIT](LICENSE). Third-party data and components keep their own licenses (see [NOTICE.md](NOTICE.md)).
