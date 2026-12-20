# Device Assessment — realme narzo 30A (RMX3171)

- Model: RMX3171
- Firmware: RMX3171_11_C.13 (Android 11, realme UI 2.0)
- Security patch: 2023-03-05 (outdated; check for official OTA updates)
- Verified boot: green (system intact)
- Bootloader: locked
- OEM unlocking: enabled
- USB debugging: enabled
- RAM: 3 GB | Storage: 32 GB (about 16 GB free in /data)
- Power button: broken (needs Assistive Touch or alternative reboot method)

## Root decision
Deferred. Unlock and flashing require a PC at least once, and no permanent PC is available.
Phases 2 to 5 run unrooted.
- Baseline: factory reset completed before Phase 2 setup (clean state).
- Phase 2 complete (firmware checked, latest official version). Phase 3 (root) deferred. Phase 4 started.
- SSH on port 8022 validated (sshd -t OK, localhost login tested). Key-only login: [done/pending].
- SSH: PasswordAuthentication no confirmed (grep). Port 8022 reachable on hotspot IP 10.27.169.46. Key login: verified.
- SSH hardened: key-only login verified, PasswordAuthentication no, OpenSSH 10.6 on port 8022 confirmed via nmap -sV from hotspot.
- Cron lesson: escape % as \% in crontab lines. Unescaped % silently truncates the command.
