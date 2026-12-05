# Serve and Protect

Serve and Protect is a personal Windows 11 guard that **adds to Microsoft Defender**. It does not replace Defender, it does not register itself with Windows Security Center, and it does not turn real-time protection off permanently.

This is **not 100% protection**. Ransomware can use another process, encrypt files slowly, or finish before a user-mode watcher reacts. Serve and Protect does not ship a kernel driver. Unsigned drivers are blocked on Windows 11, and this project does not pretend otherwise.

## What this version does

| Requirement | This version | Blocked or only detected |
| --- | --- | --- |
| 1, 12. Pause antivirus only while programs the user checked are running | The first-run list is the Windows uninstall registry plus Start menu shortcuts. Nothing is pre-checked, and no game is hardcoded. Real-time protection pauses only while one of those exact executables is running, then turns back on. Mod tools and installers are not exempt unless the user checked that program. | **Attempted block** via `Set-MpPreference`. When Tamper Protection is on (or Defender refuses the pause), real-time protection is left on and Defender gets a temporary process exclusion for just that running program, removed when it closes, on exit, and by the watchdog after a crash. Tamper Protection can refuse a pause, and Defender can turn real-time protection back on by itself. On exit, crash, sign-out, boot, and every five minutes while the guard is not running, a task turns real-time protection back on. |
| 2. Watch a new executable that writes the registry, downloads or installs files, or encrypts files | New startup entries and dropped program files from an unknown publisher are reverted or suspended, then the user is asked. The prompt shows publisher and signature, Mark-of-the-Web download source when Windows recorded one, and what changed. Trust remembers the exact file hash. Living-off-the-land tools such as `msiexec.exe` and `powershell.exe` always ask, so trusting them once cannot bless every later install. | **Detected, then undone or stopped.** A user-mode watcher cannot intercept the write before it hits disk. There is a race. Encryption is not a prompt: it follows the ransomware path below. |
| 3. Stop passwords on fake websites | The browser extension checks the site address before a password form is submitted and cancels the submit when the domain imitates a protected brand. The desktop app answers that check on `127.0.0.1:47831`. If the app is down, the extension uses the same rules. When the address bar can be read and it is a lookalike, keyboard input to that window is discarded. | **Blocked in the browser extension** for form submit. The desktop address-bar check is best-effort. Keys are not recorded. |
| 4. Fake Microsoft sign-in and two-factor windows | A window that asks for a Microsoft password or code is compared with the process that owns it. Microsoft-signed sign-in brokers under Windows are allowed. Anything else is suspended, warned, and blocked until the user says it is theirs. Browser windows are judged by the address instead. The program that opened the window is shown. | **Blocked for a fake owner** when the window is visible on the interactive desktop. A genuine Microsoft sign-in opened by a phishing flow is still Microsoft-signed; the app shows who opened it and does not pretend that approval is safe. Prompts on the secure desktop are not visible to a normal program. |
| 5. Never allow programs to delete restore points or turn System Restore off | This stays on while a checked program is running and real-time protection is paused. `vssadmin`, `wbadmin`, `diskshadow`, `wmic`, and PowerShell commands that delete shadows or disable System Restore are stopped, including Base64 `-EncodedCommand` scripts. If `DisableSR` or `DisableConfig` is set, Serve and Protect clears it so System Restore stays available. | **Blocked for those user-mode tools.** Windows pruning old restore points when storage is full is not treated as an attack: that work happens inside the Volume Shadow Copy service (`svchost` hosting `swprv`, `vss`, or `srservice`) or signed Disk Cleanup (`cleanmgr.exe`), which do not use those delete commands. If restore points disappear with no such tool, the app logs it and does not kill a Windows service. A 32-bit command line that cannot be read fails closed for `vssadmin.exe` and `diskshadow.exe`. |
| 7. Log an install so a bad program can be undone | While an install-like action is allowed or prompted, the app records files created or changed, Run and Winlogon startup values, services, scheduled tasks, and uninstall keys. The Install journals window can undo that log. | **Logged for what user mode can see.** Critical services, Microsoft scheduled tasks, and files under `System32`, `SysWOW64`, and `WinSxS` are not deleted by undo. |
| 8. Back up every `.exe` and `.dll` before an installer changes it | Before the install continues, the app requests a volume shadow copy and a System Restore point, and it copies an executable when the file is still readable (for example after a rename to a backup name). Undo copies those originals back. | **Best effort.** User mode cannot pause the disk write itself. If the shadow is created after some files already changed, or Windows refuses another restore point (often limited to one every 24 hours), the journal says the backup is incomplete. |
| 9. Protect the hosts file and DNS unless the user changed them | The hosts file and DNS servers are snapshotted at first run. A later change is classified: Windows Settings in the foreground is treated as the user for DNS; an editor or console the user launched is asked; a background program is reverted; an unknown writer is reverted. The user can also restore the usual localhost hosts file from the main window. | **Reverted after the change is seen**, not blocked before it. The hosts file is not something Windows Settings edits, so a Settings window does not by itself authorize a hosts change. If Settings is in front at the same moment a program changes DNS, the change can be accepted. A bad hosts file or DNS server that is already in place at first run becomes the baseline until the user changes it. |
| 10. The name is Serve and Protect | Window titles, scheduled tasks, alerts, and the extension use that name. | — |
| 11. The user does not encrypt files. Stop ransomware, alert, and try to kill it | Canary files are placed in Documents, Desktop, Pictures, Videos, Music, and Downloads. A canary change, a burst of ransomware file names, or a burst of high-entropy overwrites of documents raises an alert, sends email, and terminates the writer when it is not a protected Windows process. Controlled Folder Access is turned on so Defender can block unallowed apps from protected folders. Checked programs are allowed through Controlled Folder Access only while real-time protection is paused for them. | **Blocked when Defender Controlled Folder Access refuses the write, or stopped after the watcher sees the burst.** Not 100%. A protected process such as `svchost.exe` or `explorer.exe` is not killed. Slow encryption and encryption done through another process can be missed. Copying new photos into a folder is not treated as encryption. |
| 13. Run at every boot until uninstall | Setup registers three tasks: sign-in for the guard, boot to turn Defender real-time protection back on, and a five-minute watchdog that does the same if the guard is not running. `ServeAndProtect.exe --uninstall` deletes the tasks, removes firewall rules the app added, restores the previous Controlled Folder Access setting, and turns real-time protection on. `--purge` also deletes `C:\ProgramData\ServeAndProtect`. | The sign-in task needs an administrator account. If the task cannot be created, setup shows the error and does not claim it will start at boot. |
| Startup entries | Run, RunOnce and 32-bit Run and RunOnce keys (per user and machine) are checked every second, and both Startup folders every 20 seconds. A new entry is moved to a quarantine store (`quarantine\index.json`) and the user is asked; Allow or Trust puts it back. | **Detected, then quarantined.** Entries added while the guard was not running are taken as the new normal at its next start. |
| Windows services | New services and changed program paths or start types. A new or changed service from an unknown program is stopped and set to Disabled, then the user is asked. Signed well-known programs in Windows or Program Files are allowed and logged. Per-user copies Windows makes at sign-in are ignored. | **Detected, then disabled.** Boot and system drivers, and Windows-folder files whose catalog signature this check cannot read, are only reported, because disabling the wrong driver can stop Windows from starting. |
| Local accounts | New local accounts are disabled (not deleted) and new Administrators members are removed from the group, then the user is asked. The signed-in user and built-in accounts are never touched. | **Detected, then disabled.** |
| Defender exclusions and settings | A new path, process or extension exclusion that Serve and Protect did not add is removed, then the user is asked. A weakened Defender setting (behavior monitoring, script scanning, cloud protection, Controlled Folder Access and others) is put back and the user is asked whether it was them. Serve and Protect's own temporary game exclusions are recorded first and never removed by the guard. | **Detected, then undone.** |
| Root certificates | New certificates in the real LocalMachine and CurrentUser Root stores are copied to `quarantine\` and removed, then the user is asked. Microsoft's own root program (AuthRoot), which Windows updates by itself, is not watched. | **Detected, then quarantined.** Putting a CurrentUser root back shows Windows' own confirmation box. |
| Recovery tampering | `bcdedit` recoveryenabled no or bootstatuspolicy ignoreallfailures, `reagentc /disable`, `vssadmin`/`wmic` shadow copy deletion, `wbadmin delete catalog` and `fsutil usn deletejournal` are stopped, including encoded PowerShell. No exceptions, even while a checked program runs. Recovery settings are re-enabled. WMI process-start events catch one-second tools; the one-second poll is the fallback. Recovery state is also re-checked every five minutes. | **Stopped as early as user mode can.** Deleted shadow copies and journals cannot be brought back. |
| Browser extensions | New Chrome, Edge, Brave and Firefox extensions in every profile are reported and listed. | **Alert and list only.** Nothing is removed. |
| Debugger hijacks | New `Debugger` or `GlobalFlag` values under Image File Execution Options (64- and 32-bit) and `MonitorProcess`/`ReportingMode` under SilentProcessExit are removed and saved, then the user is asked. | **Detected, then removed.** |
| Paste-and-run (ClickFix) | PowerShell, cmd, mshta and similar programs started by Explorer (the Win+R box) with an encoded command or a download are stopped and the command is shown. The Run box history is also checked for such commands. A hidden window alone is not enough to stop a program. | **Stopped.** A command pasted into an already open PowerShell window does not start a new process and is not seen. |
| Backups | A weekly reminder, plus a Backups page with the newest restore point, File History state, recovery state, a Create restore point now button and a Turn recovery back on button. | Reminder only. Windows allows one restore point per 24 hours by default. |
| Controlled Folder Access | Setup and the Defender protection page turn it on, show extra protected folders, allowed programs and recent blocks (event 1123), and allow a program. Checked game programs and a found Mod Organizer or Vortex are offered for allowing. | **Blocked by Defender** before the write. |
| Attack surface reduction | Setup and the Defender protection page turn on: lsass credential theft, Office child processes, Office executable content, Office injection, obfuscated scripts, JS/VBS launching downloads, executable content from email, untrusted USB processes, advanced ransomware protection, WMI persistence and vulnerable signed drivers in Block; PSExec/WMI process creation in Audit. Each rule shows Block, Audit or Off with recent blocks (events 1121 and 1122). | **Blocked by Defender.** Uninstall puts the rules back to how they were. |
| Tamper Protection | Its state is shown with a button that opens Windows Security. No program can turn it on. | Shown only. |
| 14. Alert email, Gmail or Outlook | First-run setup asks for an address, Gmail or Outlook, and for Outlook which SMTP server. Gmail uses `smtp.gmail.com` port 587 STARTTLS and an app password encrypted with Windows DPAPI. Personal Outlook.com, Hotmail, and Live use `smtp-mail.outlook.com` port 587 STARTTLS. Business Microsoft 365 uses `smtp.office365.com` port 587 STARTTLS. Both Outlook servers use Microsoft sign-in. Alert mail on the main window can change the choice later. | The Gmail app password and the Outlook refresh token stay on this PC. They are not in the repo. Outlook still needs an Entra public client id. A business mailbox will not send if Authenticated SMTP is turned off for that mailbox, even after sign-in succeeds. |

## Build and run on Windows 11

Install the .NET 8 SDK (or .NET 9, which can build this project). In PowerShell, from this folder:

```powershell
.\build.ps1
```

That runs the tests and publishes a framework-dependent app to `publish\ServeAndProtect.exe`. The machine needs the .NET 8 desktop runtime. To build a copy that does not need a separate runtime:

```powershell
dotnet publish src/ServeAndProtect.App/ServeAndProtect.App.csproj -c Release -r win-x64 --self-contained true -o publish
```

Run `publish\ServeAndProtect.exe`. Windows asks for administrator approval. The program does not register as an antivirus.

First launch opens setup:

1. The welcome page states that this adds to Defender and is not 100% protection.
2. Choose Gmail, or Outlook, and for Outlook choose personal (`smtp-mail.outlook.com`) or business Microsoft 365 (`smtp.office365.com`).
3. Store a Gmail app password, or sign in to Outlook with a device code or the browser. Alert mail on the main window can change this later.
4. Check the installed programs that may pause real-time protection. Use **Add a program** if a game or tool is missing. Leave the list empty if you do not want any pause.
5. Finish registers the startup tasks. The last page stays usable while that work runs.

Choices are written to `%ProgramData%\ServeAndProtect\settings.ini` as you enter them. Passwords, API keys, and refresh tokens are never written there. If setup is closed and opened again, the same page and fields come back.

The browser extension is what actually cancels a password submit. After it is published to the Chrome Web Store and Edge Add-ons, setup can force-install it through Windows policy (the browser may then say it is managed by this program). Until those store IDs are in the build, use **Open extension folder** and load it unpacked in developer mode. The upload zip is `store/serve-and-protect-extension.zip`. Without the extension, the desktop check only helps when it can read the address bar.

Day to day the window and the notification-area icon show whether Defender real-time protection is on, which checked program paused it, and the latest events. The icon is the blue shield, including at 16×16 and 32×32. The wordmark logo is on the welcome page, the main window, and About. It is not the tray icon.

Right-click the tray icon for Open, Alert email and provider (Gmail or Outlook, and personal versus Microsoft 365), Programs that pause Defender, AI accounts, Scheduled tasks, About, Uninstall, and Exit and turn Defender back on. Closing the window hides it and leaves Serve and Protect running in the tray. Quit from the tray with Exit and turn Defender back on, or Uninstall. Windows shutdown and logoff are still allowed to close it, and real-time protection is turned back on when the guard is not running. It starts again at the next sign-in. Uninstall is the way to stop that.

Scheduled tasks are checked about every 20 seconds, and once at startup. This is not a block before Task Scheduler writes the task. After a new or changed task appears, Serve and Protect disables it and asks you to allow it or block it. Block deletes the task when that is safe. Tasks that were already present at startup are not deleted automatically; suspicious ones (encoded commands, downloaders, or programs in Temp or Downloads) are shown so you can review them. The Scheduled tasks window lists what Windows reported, and Ask AI sends that task's name and command only after you click. Serve and Protect's own startup tasks and Microsoft's `\Microsoft\` tasks are not treated as attacks when they run from Windows or Program Files.

From a command prompt:

```text
ServeAndProtect.exe --ensure-defender
ServeAndProtect.exe --list-programs [output.txt]
ServeAndProtect.exe --uninstall
ServeAndProtect.exe --uninstall --purge
```

`--ensure-defender` is what the boot task and the watchdog run. If the guard is already running, they leave the pause state alone. If it is not running, they turn real-time protection on.

## Where data lives

`C:\ProgramData\ServeAndProtect`

- `config.json` holds the email address, provider, checked programs, and trusted file hashes. It has no password field.
- `secrets\` holds the DPAPI-protected Gmail app password and Outlook token cache.
- `journals\` and `backups\` hold install logs and executable copies.
- `baselines\hosts` is the hosts file from first run, updated when the user confirms an edit.
- `baselines\guards.json` holds each system guard's first-run baseline, what was accepted or trusted, and recent catches.
- `quarantine\` holds quarantined Startup-folder files and root certificates, and `quarantine\index.json` lists everything that can be restored from a guard window.
- `journals\guards-YYYYMMDD.json` is the daily log of guard events; it shows in the Install journals window.
- `logs\serve-and-protect.log` is redacted before it is written. Passwords, bearer tokens, and refresh tokens are not written.

## Outlook sign-in for a business mailbox

Both Outlook servers use the same Microsoft sign-in. The authority is `https://login.microsoftonline.com/common`, which accepts a personal account or a work account when the Entra app registration allows that account type.

When you register the public client:

- Supported account types: choose **Accounts in any organizational directory and personal Microsoft accounts** if one app should send from either Outlook.com or Microsoft 365. For a business mailbox only, **Accounts in any organizational directory** is enough. Personal-only is not enough for a work mailbox.
- Platform: add a **Mobile and desktop applications** platform and set the redirect URI to `http://localhost`. Browser sign-in will fail if the app still uses the old out-of-band URI.
- API permissions: Office 365 Exchange Online, delegated `SMTP.Send`. Do not add a client secret. Turn on **Allow public client flows**.
- Paste the application (client) id into setup.

Sign-in can succeed and sending can still fail. Microsoft 365 often has Authenticated SMTP turned off for the organization or the mailbox. Serve and Protect does not turn that on. If SMTP AUTH is disabled, this program cannot claim the business mailbox will send.

## Ask Grok about an interception

Prompts, alerts, the event list, the hosts and DNS questions, and install journals have an **Ask Grok** link. It does nothing until you click it. The click opens `https://grok.com/?q=` with a question built from facts already on that screen: program name and path, publisher, signature, download source if Windows recorded one, file hash, and what changed. The question asks whether it looks suspicious and asks Grok to check the web for that publisher, hash, or domain.

The question is also copied to the clipboard. Passwords, app passwords, OAuth tokens, and file contents are not included. There is no API key and no background upload.

`?q=` is the parameter Grok reads. Public reports differ on the next step: some sessions ask you to press Send, and some start answering when the page loads. That happens in your browser after the click. If the question is too long for the address, Grok opens without it and the screen says the question was copied so you can paste it.

## Optional AI accounts

First-run setup has a page for API keys. You can check Grok, ChatGPT, Claude, any combination, or none, and you can skip it. **AI accounts** on the main window edits the same keys later. The rest of Serve and Protect runs with no AI account.

A saved key is encrypted with Windows DPAPI, like the Gmail app password, under `C:\ProgramData\ServeAndProtect\secrets\`. It is not written to `config.json`, the log, alert email, or the question text.

On an interception you still click. Each button is one provider:

- If no key is saved, the button opens that provider's website with the question in the address when it fits: `https://grok.com/?q=`, `https://chatgpt.com/?q=`, and `https://claude.ai/new?q=`. The question is also copied. Nothing is posted to an API.
- If a key is saved, the click calls that provider's API and asks it to use its web search tool. The answer is shown in the window. There is no background upload.

The question is the same facts already on the screen, with passwords, OAuth tokens, API keys, and file contents stripped.

All three APIs document a server-side web search tool (xAI `web_search` on `https://api.x.ai/v1/responses`, OpenAI `web_search` on the Responses API, Anthropic `web_search` on the Messages API). This version requests that tool. The model can still answer without searching, and a key that is not allowed to use the tool comes back as an error on screen. This version does not claim a failed call searched the web.

An API key is not the same thing as a chat subscription:

- ChatGPT Plus or Pro is the chat product. The key this app stores is created at `platform.openai.com` and is billed as API usage.
- Claude Pro or Max is the chat product at claude.ai. The key is created in the Anthropic console and is billed separately.
- A Grok chat login is not the value you paste here. Paid Grok plans list API access, but this app stores a key from the xAI console (`console.x.ai`). Web search on that API is billed as tool usage.

The models this version requests are `grok-4.7`, `gpt-6.2-astra`, and `claude-sonnet-4-5`. If the account cannot use that model, the API error is shown and nothing is invented in its place.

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
