# Serve and Protect

Copyright © 2026 Tonycubed2. All rights reserved. See [LICENSE](LICENSE); third-party libraries keep their own licenses ([THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)).

Serve and Protect is a personal Windows 11 guard that **adds to Microsoft Defender**. It does not replace Defender, it does not register itself with Windows Security Center, and it does not turn real-time protection off permanently.

This is **not 100% protection**. Ransomware can use another process, encrypt files slowly, or finish before a user-mode watcher reacts. Serve and Protect does not ship a kernel driver. Unsigned drivers are blocked on Windows 11, and this project does not pretend otherwise.

## What this version does

| Requirement | This version | Blocked or only detected |
| --- | --- | --- |
| 1, 12. Pause antivirus only while programs the user checked are running | The first-run list is the Windows uninstall registry plus Start menu shortcuts. Nothing is pre-checked, and no game is hardcoded. Real-time protection pauses only while one of those exact executables is running, then turns back on. Mod tools and installers are not exempt unless the user checked that program. | **Attempted block** via `Set-MpPreference`. When Tamper Protection is on (or Defender refuses the pause), real-time protection is left on and Defender gets a temporary process exclusion for just that running program, removed when it closes, on exit, and by the watchdog after a crash. Tamper Protection can refuse a pause, and Defender can turn real-time protection back on by itself. On exit, crash, sign-out, boot, and every five minutes while the guard is not running, a task turns real-time protection back on. |
| 2. Watch a new executable that writes the registry, downloads or installs files, or encrypts files | New startup entries and dropped program files from an unknown publisher are reverted or suspended, then the user is asked. The prompt shows publisher and signature, Mark-of-the-Web download source when Windows recorded one, and what changed. Trust remembers the exact file hash. Living-off-the-land tools such as `msiexec.exe` and `powershell.exe` always ask, so trusting them once cannot bless every later install. | **Detected, then undone or stopped.** A user-mode watcher cannot intercept the write before it hits disk. There is a race. Encryption is not a prompt: it follows the ransomware path below. |
| 3. Stop passwords on fake websites | The browser extension checks the site address before a password form is submitted and cancels the submit when the domain imitates a protected brand. The desktop app answers that check on `127.0.0.1:47831`. If the app is down, the extension uses the same rules. When the address bar can be read and it is a lookalike, keyboard input to that window is discarded. | **Blocked in the browser extension** for form submit. The desktop address-bar check is best-effort. Keys are not recorded. |
| 4. Fake Microsoft sign-in and two-factor windows | A window that asks for a Microsoft password or code is compared with the process that owns it. Microsoft-signed sign-in brokers under Windows are allowed. Anything else is suspended, warned, and blocked until the user says it is theirs. Browser windows are judged by the address instead. The program that opened the window is shown. A generic password title such as WinRAR's "Enter password" is not treated as Microsoft sign-in unless the window also names Microsoft. | **Blocked for a fake owner** when the window is visible on the interactive desktop. A genuine Microsoft sign-in opened by a phishing flow is still Microsoft-signed; the app shows who opened it and does not pretend that approval is safe. Prompts on the secure desktop are not visible to a normal program. |
| Password-locked archive bait | When WinRAR, 7-Zip, PeaZip, Bandizip or a similar archive tool asks for a password, Serve and Protect shows a separate warning: unexpected passwords on downloaded archives are a common fake-movie and malware-evasion scam, and this is not a Microsoft sign-in. The alert names the archive when the command line or window text identifies it, including split parts such as `.7z.001` or `.part1.rar`. | **Warned, with a Delete the archive action** that sends the listed files to the Recycle Bin after closing the archive windows. Keep it if the archive is yours. The archive program is stopped only when a file stays locked during delete. |
| 5. Never allow programs to delete restore points or turn System Restore off | This stays on while a checked program is running and real-time protection is paused. `vssadmin`, `wbadmin`, `diskshadow`, `wmic`, and PowerShell commands that delete shadows or disable System Restore are stopped, including Base64 `-EncodedCommand` scripts. If `DisableSR` or `DisableConfig` is set, Serve and Protect clears it so System Restore stays available. | **Blocked for those user-mode tools.** Windows pruning old restore points when storage is full is not treated as an attack: that work happens inside the Volume Shadow Copy service (`svchost` hosting `swprv`, `vss`, or `srservice`) or signed Disk Cleanup (`cleanmgr.exe`), which do not use those delete commands. If restore points disappear with no such tool, the app logs it and does not kill a Windows service. A 32-bit command line that cannot be read fails closed for `vssadmin.exe` and `diskshadow.exe`. |
| 7. Log an install so a bad program can be undone | While an install-like action is allowed or prompted, the app records files created or changed, Run and Winlogon startup values, services, scheduled tasks, and uninstall keys. The Install journals window can undo that log. | **Logged for what user mode can see.** Critical services, Microsoft scheduled tasks, and files under `System32`, `SysWOW64`, and `WinSxS` are not deleted by undo. |
| 8. Back up every `.exe` and `.dll` before an installer changes it | Before the install continues, the app requests a volume shadow copy and a System Restore point, and it copies an executable when the file is still readable (for example after a rename to a backup name). Undo copies those originals back. | **Best effort.** User mode cannot pause the disk write itself. If the shadow is created after some files already changed, or Windows refuses another restore point (often limited to one every 24 hours), the journal says the backup is incomplete. |
| 9. Protect the hosts file and DNS unless the user changed them | The hosts file and DNS servers are snapshotted at first run. A later change is classified: Windows Settings in the foreground is treated as the user for DNS; an editor or console the user launched is asked; a background program is reverted; an unknown writer is reverted. The user can also restore the usual localhost hosts file from the main window. | **Reverted after the change is seen**, not blocked before it. The hosts file is not something Windows Settings edits, so a Settings window does not by itself authorize a hosts change. If Settings is in front at the same moment a program changes DNS, the change can be accepted. A bad hosts file or DNS server that is already in place at first run becomes the baseline until the user changes it. |
| 10. The name is Serve and Protect | Window titles, scheduled tasks, alerts, and the extension use that name. | — |
| 11. The user does not encrypt files. Stop ransomware, alert, and try to kill it | Canary files are placed in Documents, Desktop, Pictures, Videos, Music, and Downloads. A canary change, a burst of ransomware file names, or a burst of high-entropy overwrites of documents raises an alert, sends email, and terminates the writer when it is not a protected Windows process. Controlled Folder Access is turned on so Defender can block unallowed apps from protected folders. Checked programs are allowed through Controlled Folder Access only while real-time protection is paused for them. | **Blocked when Defender Controlled Folder Access refuses the write, or stopped after the watcher sees the burst.** Not 100%. A protected process such as `svchost.exe` or `explorer.exe` is not killed. Slow encryption and encryption done through another process can be missed. Copying new photos into a folder is not treated as encryption. |
| 13. Run at every boot until uninstall | The installer registers a Windows service (`ServeAndProtect`, LocalSystem, automatic start, restarted by Windows after a failure up to three times) that guards before anyone signs in and after sign-out. A sign-in task starts the tray icon for whoever signs in, and a five-minute watchdog turns Defender real-time protection back on if the service is not running. Uninstall is in Add/Remove Programs (and **Uninstall…** in the tray). | Stopping the service needs administrator rights. |
| Startup entries | Run, RunOnce and 32-bit Run and RunOnce keys (per user and machine) are checked every second, and both Startup folders every 20 seconds. A new entry is moved to a quarantine store (`quarantine\index.json`) and the user is asked; Allow or Trust puts it back. | **Detected, then quarantined.** Entries added while the guard was not running are taken as the new normal at its next start. |
| Windows services | New services and changed program paths or start types. A new or changed service from an unknown program is stopped and set to Disabled, then the user is asked. Signed well-known programs in Windows or Program Files are allowed and logged. Per-user copies Windows makes at sign-in are ignored. | **Detected, then disabled.** Boot and system drivers, and Windows-folder files whose catalog signature this check cannot read, are only reported, because disabling the wrong driver can stop Windows from starting. |
| Local accounts | New local accounts are disabled (not deleted) and new Administrators members are removed from the group, then the user is asked. The signed-in user and built-in accounts are never touched. | **Detected, then disabled.** |
| Defender exclusions and settings | A new path, process or extension exclusion that Serve and Protect did not add is removed, then the user is asked. A weakened Defender setting (behavior monitoring, script scanning, cloud protection, Controlled Folder Access and others) is put back and the user is asked whether it was them. Serve and Protect's own temporary game exclusions are recorded first and never removed by the guard. | **Detected, then undone.** |
| Root certificates | New certificates in the real LocalMachine and CurrentUser Root stores are copied to `quarantine\` and removed, then the user is asked. Microsoft's own root program (AuthRoot), which Windows updates by itself, is not watched. | **Detected, then quarantined.** Putting a CurrentUser root back shows Windows' own confirmation box. |
| Recovery tampering | `bcdedit` recoveryenabled no or bootstatuspolicy ignoreallfailures, `reagentc /disable`, `vssadmin`/`wmic` shadow copy deletion, `wbadmin delete catalog` and `fsutil usn deletejournal` are stopped, including encoded PowerShell. No exceptions, even while a checked program runs. Recovery settings are re-enabled. WMI process-start events catch one-second tools; the one-second poll is the fallback. Recovery state is also re-checked every five minutes. | **Stopped as early as user mode can.** Deleted shadow copies and journals cannot be brought back. |
| Browser extensions | New Chrome, Edge, Brave and Firefox extensions in every profile are reported and listed. | **Alert and list only.** Nothing is removed. |
| Debugger hijacks | New `Debugger` or `GlobalFlag` values under Image File Execution Options (64- and 32-bit) and `MonitorProcess`/`ReportingMode` under SilentProcessExit are removed and saved, then the user is asked. | **Detected, then removed.** |
| Paste-and-run (ClickFix) | PowerShell, cmd, mshta and similar programs started by Explorer (the Win+R box) with an encoded command or a download are stopped and the command is shown. The Run box history is also checked for such commands. A hidden window alone is not enough to stop a program. | **Stopped.** A command pasted into an already open PowerShell window does not start a new process and is not seen. |
| Backups | A weekly reminder with a Create restore point button, plus a Backups page with the newest restore point, File History state, recovery state, a Create restore point now button and a Turn recovery back on button. | The reminder can create a restore point. Windows allows one restore point per 24 hours by default. If System Protection is off, Serve and Protect tries to turn it on and can open System Protection settings. |
| Controlled Folder Access | Setup and the Defender protection page turn it on, show extra protected folders, allowed programs and recent blocks (event 1123), and allow a program. Checked game programs and a found Mod Organizer or Vortex are offered for allowing. | **Blocked by Defender** before the write. |
| Attack surface reduction | Setup and the Defender protection page turn on: lsass credential theft, Office child processes, Office executable content, Office injection, obfuscated scripts, JS/VBS launching downloads, executable content from email, untrusted USB processes, advanced ransomware protection, WMI persistence and vulnerable signed drivers in Block; PSExec/WMI process creation in Audit. Each rule shows Block, Audit or Off with recent blocks (events 1121 and 1122). | **Blocked by Defender.** Uninstall leaves these rules as they are; it turns nothing in Defender off. |
| Tamper Protection | Its state is shown with a button that opens Windows Security. No program can turn it on. | Shown only. |
| 14. Alert email, Gmail or Outlook | First-run setup asks for an address, Gmail or Outlook, and for Outlook which SMTP server. Gmail uses `smtp.gmail.com` port 587 STARTTLS and an app password encrypted with Windows DPAPI. Personal Outlook.com, Hotmail, and Live use `smtp-mail.outlook.com` port 587 STARTTLS. Business Microsoft 365 uses `smtp.office365.com` port 587 STARTTLS. Both Outlook servers use Microsoft sign-in. Alert mail on the main window can change the choice later. | The Gmail app password and the Outlook refresh token stay on this PC. They are not in the repo. Outlook still needs an Entra public client id. A business mailbox will not send if Authenticated SMTP is turned off for that mailbox, even after sign-in succeeds. |

## Install, upgrade and uninstall

Download `ServeAndProtect-Setup-<version>.exe` from [Releases](https://github.com/Tonycubed2/Serve-and-Protect/releases) and run it. It needs the .NET 8 Desktop Runtime (x64). It installs to `C:\Program Files\Serve and Protect`, registers the **Serve and Protect** service and starts it, and adds the tray icon for every user at sign-in.

- **Upgrade:** run a newer installer, or open **Updates…** in the tray (or **Updates** on the main window). With the service installed, automatic background updates are on by default (`[updates] auto_update=true`). The default schedule is every 60 minutes (`schedule_mode=interval`, `interval_minutes=60`); the Updates window can switch to daily or weekly times. The service checks `https://api.github.com/repos/Tonycubed2/Serve-and-Protect/releases`, including pre-releases. It skips drafts and releases that lack `ServeAndProtect-Setup-<version>.exe` plus a `.sha256` file or `SHA256SUMS.txt`, and it never installs a version that is not newer than the one running. The installer is downloaded only over HTTPS from GitHub, staged in `%ProgramData%\ServeAndProtect\updates` (SYSTEM and Administrators write; users can read status), checked against the published SHA-256, then run silently (`/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`). The installer stops the service, replaces the files, migrates `settings.ini` and `config.json` to the current schema (a `.schemaN.bak` copy of the old file is kept), starts the service again, and starts the tray icon for the signed-in user. There is no UAC prompt. Automatic installs wait while a game is running and continue after the game exits. Turn auto-update off in the Updates window or with `[updates] auto_update=false`. A failed install of one version backs off instead of retrying on the next check.
- **Uninstall:** Add/Remove Programs → Serve and Protect, or **Uninstall…** in the tray. It stops and deletes the service, removes the startup tasks, removes the temporary Defender exclusions the app added, the browser policy entries it wrote and its crash-dump settings, and turns Defender real-time protection on. It does not turn any other Defender feature off (Controlled Folder Access, attack surface reduction rules and Tamper Protection stay as they are) and keeps firewall block rules (`SAP-*`) for programs you blocked. It asks whether to keep or delete `C:\ProgramData\ServeAndProtect`; only if you choose delete does it remove that folder and the install snapshots the app itself made. System Restore points and other programs' snapshots are never touched.
- **Tray icon:** **Close tray icon (protection keeps running)** closes only the icon and windows. **Stop protection (administrator)…** stops the service until you start it again or Windows restarts; Defender real-time protection is turned back on.

## Build on Windows 11

Install the .NET 8 SDK. In PowerShell, from this folder:

```powershell
.\build.ps1
```

That runs the tests and publishes the tray app (`ServeAndProtect.exe`) and the service (`ServeAndProtect.Service.exe`) into `publish\`. If Inno Setup 6 is installed, it also builds `installer-output\ServeAndProtect-Setup-<version>.exe` and its `.sha256`. Pushing a tag `v<version>` runs `.github/workflows/release.yml`, which builds, tests and attaches the installer, a zip and `SHA256SUMS.txt` to a GitHub Release.

Running `publish\ServeAndProtect.exe` without the installer still works (portable mode): the guard then runs inside the tray process as before, and **Uninstall…** cleans up in place.

First launch opens setup:

1. The welcome page states that this adds to Defender and is not 100% protection.
2. Choose Gmail, or Outlook, and for Outlook choose personal (`smtp-mail.outlook.com`) or business Microsoft 365 (`smtp.office365.com`).
3. Store a Gmail app password, or sign in to Outlook with a device code or the browser. Alert mail on the main window can change this later.
4. Check the installed programs that may pause real-time protection. Use **Add a program** if a game or tool is missing. Leave the list empty if you do not want any pause.
5. Finish registers the startup tasks. The last page stays usable while that work runs.

Choices are written to `%ProgramData%\ServeAndProtect\settings.ini` as you enter them. Passwords, API keys, and refresh tokens are never written there. If setup is closed and opened again, the same page and fields come back.

The browser extension is what actually cancels a password submit. After it is published to the Chrome Web Store and Edge Add-ons, setup can force-install it through Windows policy (the browser may then say it is managed by this program). Until those store IDs are in the build, use **Open extension folder** and load it unpacked in developer mode. The upload zip is `store/serve-and-protect-extension.zip`. Without the extension, the desktop check only helps when it can read the address bar.

Day to day the window and the notification-area icon show whether Defender real-time protection is on, which checked program paused it, and the latest events. The icon is the blue shield, including at 16×16 and 32×32. The wordmark logo is on the welcome page, the main window, and About. It is not the tray icon.

Right-click the tray icon for Open, Alert email and provider, Programs that pause Defender, Ask AI…, AI accounts, Scheduled tasks, Security guards, AI auto-vet, Undo an install…, Backups, Defender protection, Updates…, About, Uninstall…, Stop protection and Close tray icon. Closing the window hides it. With the service installed, protection keeps running when the tray icon is closed and when nobody is signed in.

Scheduled tasks are checked about every 20 seconds, and once at startup. This is not a block before Task Scheduler writes the task. After a new or changed task appears, Serve and Protect disables it and asks you to allow it or block it. Block deletes the task when that is safe. Tasks that were already present at startup are not deleted automatically; suspicious ones (encoded commands, downloaders, or programs in Temp or Downloads) are shown so you can review them. The Scheduled tasks window lists what Windows reported, and Ask AI sends that task's name and command only after you click. Serve and Protect's own startup tasks and Microsoft's `\Microsoft\` tasks are not treated as attacks when they run from Windows or Program Files.

From a command prompt:

```text
ServeAndProtect.exe --ensure-defender
ServeAndProtect.exe --list-programs [output.txt]
ServeAndProtect.exe --uninstall
ServeAndProtect.exe --post-install
ServeAndProtect.exe --uninstall-cleanup [--purge]
```

`--ensure-defender` is what the watchdog runs. If the service (or the portable guard) is running, it leaves the pause state alone; otherwise it turns real-time protection on. `--post-install` and `--uninstall-cleanup` are run by the installer and uninstaller as administrator.

## Where data lives

`C:\ProgramData\ServeAndProtect`

- `config.json` holds the email address, provider, checked programs, and trusted file hashes. It has no password field.
- `secrets\` holds the DPAPI-protected (machine scope, readable only by SYSTEM and Administrators) Gmail app password, Outlook token cache and AI keys.
- `journals\` and `backups\` hold install logs and executable copies.
- `baselines\hosts` is the hosts file from first run, updated when the user confirms an edit.
- `baselines\guards.json` holds each system guard's first-run baseline, what was accepted or trusted, and recent catches.
- `quarantine\` holds quarantined Startup-folder files and root certificates, and `quarantine\index.json` lists everything that can be restored from a guard window.
- `journals\guards-YYYYMMDD.json` is the daily log of guard events; it shows in the Install journals window.
- `logs\serve-and-protect.log` (tray), `logs\serve-and-protect-service.log` (service) and `logs\ai.log` (every AI request and tool call, without the key) are redacted before they are written. Passwords, bearer tokens, and refresh tokens are not written.
- `ai-decisions.json` lists every AI auto-vet decision with its reason.

## Outlook sign-in for a business mailbox

Both Outlook servers use the same Microsoft sign-in. The authority is `https://login.microsoftonline.com/common`, which accepts a personal account or a work account when the Entra app registration allows that account type.

When you register the public client:

- Supported account types: choose **Accounts in any organizational directory and personal Microsoft accounts** if one app should send from either Outlook.com or Microsoft 365. For a business mailbox only, **Accounts in any organizational directory** is enough. Personal-only is not enough for a work mailbox.
- Platform: add a **Mobile and desktop applications** platform and set the redirect URI to `http://localhost`. Browser sign-in will fail if the app still uses the old out-of-band URI.
- API permissions: Office 365 Exchange Online, delegated `SMTP.Send`. Do not add a client secret. Turn on **Allow public client flows**.
- Paste the application (client) id into setup.

Sign-in can succeed and sending can still fail. Microsoft 365 often has Authenticated SMTP turned off for the organization or the mailbox. Serve and Protect does not turn that on. If SMTP AUTH is disabled, this program cannot claim the business mailbox will send.

## Ask AI, inside the app

Prompts, alerts, guard windows and the tray (**Ask AI…**) open an in-app chat with the AI engine you set up. It is a real conversation: follow-up questions keep the history. While it researches, the AI can call Serve and Protect's read-only tools, `get_file_details` (size, dates, SHA-256, signature and publisher, version info, Mark of the Web; never file contents) and `list_recent_events` (guard events and AI decisions); each tool call shows in the chat. Web search is requested from engines that offer it on their side (Grok, ChatGPT, Claude). **No web browser is ever opened for AI.** If no engine is set up, the chat says so and offers to open **AI accounts**.

The question is built from facts already on the screen, with passwords, OAuth tokens, API keys and file contents stripped. Every request, answer excerpt and tool call is written to `logs\ai.log` without the key.

## AI accounts

The design follows the user's ReSaver Plus AI chat. **AI accounts** (setup page, main window, tray) lists engine presets:

| Engine | API | Base URL | Key |
| --- | --- | --- | --- |
| Grok (xAI) | Responses | `https://api.x.ai/v1` | console.x.ai |
| ChatGPT (OpenAI) | Responses | `https://api.openai.com/v1` | platform.openai.com |
| Claude (Anthropic) | Messages, with prompt caching | `https://api.anthropic.com` | console.anthropic.com |
| Google Gemini | OpenAI-compatible | `https://generativelanguage.googleapis.com/v1beta/openai` | aistudio.google.com |
| OpenRouter | OpenAI-compatible | `https://openrouter.ai/api/v1` | openrouter.ai |
| Ollama (on this PC) | OpenAI-compatible | `http://localhost:11434/v1` | none; nothing leaves the PC |
| LM Studio (on this PC) | OpenAI-compatible | `http://localhost:1234/v1` | none |
| Other | OpenAI-compatible | your server | optional |

The base URL and model are editable. **List models** asks the engine itself (`GET {base}/models`) so you pick a model that really exists; **Automatic** picks one from that list. **Test** sends one short question. The first engine in use (★, **Make default**) answers Ask AI and AI auto-vet. Keys are encrypted with DPAPI under `secrets\` and are never written to `settings.ini`, `config.json`, the logs or alert email. An API key is billed as API usage and is not the same thing as a chat subscription.

## AI auto-vet (off by default)

Turn it on with **AI auto-vet → Let AI vet suspicious finds** in the tray or the main window's Security guards menu, or `[ai] auto_vet=true` in `settings.ini` (`auto_vet_provider` picks an engine, `auto_vet_min_confidence` defaults to 0.80). It runs in the service, so it works without the tray icon.

When a guard finds something suspicious (an unknown program writing program files or startup entries, a scheduled task, a system-guard item, a fake Microsoft sign-in window), the item is neutralized first. Then the engine is asked, with only facts (publisher, signature, hash, path, download source, what changed), to research it and finish by calling `submit_verdict` with `allow_always` or `block`, a confidence and a short reason (engines without tools may answer with that JSON as text).

- `allow_always` with enough confidence: trusted and remembered (only when the item can be remembered).
- `block`: kept neutralized/blocked, and an email goes out even when alerts are set to malware only.
- An API error, timeout (120 s), unreadable answer or low confidence: it stays neutralized and you get the normal prompt.
- Ransomware/decoy trips, System Restore deletion and Defender malware detections are never sent to the AI and never allowed by it. A fake Microsoft sign-in window can be blocked by the AI but only you can let one through.

Every decision is logged with its reason in the guard journal and in **AI decisions…** (tray, and each guard window), where **Restore** undoes an AI block and **Block** undoes an AI allow.

## How the pieces fit

The decisions live in `src/ServeAndProtect.Core` and are covered by unit tests, including the shared phishing cases in `rules/phishing-cases.json`. The same cases are checked against `extension/phishing.js`. The Windows app in `src/ServeAndProtect.App` is the part that talks to Defender, the registry, processes, and the tray UI.

Controlled Folder Access is Defender's own folder protection. Serve and Protect turns it on and does not turn it off when a checked program pauses real-time protection. The checked executable is allowed through only while that pause is active, so a game can still save.

## System guards

Every guard takes a baseline the first time it runs. Anything already on the PC is only reported, never removed. Something new is neutralized where that is safe (quarantined, disabled or removed), a tray notice and the alert email go out, and the user is asked: Block keeps it out of action, Allow once puts it back, Trust puts it back and remembers it. Changes made in a Serve and Protect window are always allowed. Each guard has a list window under the tray menu's **Security guards** item and the main window's **Security guards** button, with an **Ask AI** button for research and a **Restore** button for quarantined items.

## Limits that are not bugs in the wording

- There is no kernel minifilter and no registry callback driver. Writes are seen after they happen, then reverted or the process is suspended or stopped.
- Signature checks do not do a live revocation lookup, so a newly revoked certificate can still look valid offline.
- A purchased code-signing certificate is not treated as trusted. Only a hash the user trusted, a Windows component, or a well-known publisher under Program Files skips the install prompt. Ransomware, hosts, DNS, and System Restore rules still apply.
- The phishing list is a fixed set of brands. A fake site that does not resemble one of them is not blocked. Short names skip fuzzy edit-distance so unrelated sites are not blocked, which also means some short lookalikes are missed.
- The extension override "This site is really mine" is intentional. It is logged and applies to that page only.
- Pausing Defender requires administrator rights and can be refused by Tamper Protection.
