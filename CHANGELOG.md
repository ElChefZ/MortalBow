# Changelog

## 0.1.0 (first public release)

First public version of MortalBow, malware protection for Windows 10/11 written in pure Rust.

- Scanner for disguised files, known malware hashes, vulnerable drivers and YARA rules, with results
  ordered by priority and a **Quarantine serious** button.
- Real-time folder watch, quarantine with restore.
- Vulnerable driver shield against BYOVD attacks (LOLDrivers list, new driver service alerts, optional
  automatic network cut).
- Firewall per app on the Windows Filtering Platform (open and strict modes, block lists for Windows
  telemetry and malicious IPs, public Wi-Fi mode, one-click internet cut).
- Behavior alerts, anti-ransomware decoys, camera and microphone alerts, brute-force IP bans.
- Windows Defender detections shown in the history.
- Audits: Windows security score with **Fix everything**, plain-text secrets, browser extensions, DNS in use.
- Interface for non-experts: 10 color themes, moving background, 5 languages following Windows, runs in
  the tray, results can be copied or saved.
- Optional new version notice (off by default): checks GitHub once a day and only shows a link; nothing is downloaded by itself.
- Single installer, `MortalBow-Setup.exe`, with uninstall from Windows Settings.
