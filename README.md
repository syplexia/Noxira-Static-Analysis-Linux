 Noxira-Static-Analysis-Linux / Discord = https://discord.gg/XbvmggNWw4
 
Noxira Static Analysis Linux Roblox Executer 

 Noxira 1.4.0-Beta for Linux x86-64 — Malware Analysis AS OF 12/20/2026

**Analysis date:** 2026-12-20  
**Method:** Offline static analysis, 7.2.0 and IDA/Hex-Rays, with independent file verification  
**Execution decision:** **Do not approve for execution on a trusted workstation.**  
**Malware verdict:** **Undetermined. High-impact capabilities confirmed; malicious intent and exfiltration not established.**  
**Dynamic analysis:** **Not performed. A suitably isolated Linux laboratory was not established.**

> This is a comprehensive static triage and targeted reverse-engineering report, not an exhaustive audit of every function or a safety certificate. Matching hashes, a valid signature, and the absence of familiar suspicious strings do not prove that software is benign.

 1. Executive summary

The examined distribution contains a Qt-based Luau editor, a Sober/Roblox process connection subsystem, an authenticated privileged broker, update/install components, a decompiler, and two compiled Python account/profile helpers.

The strongest findings are:

1. **Cross-process memory access and modification are implemented.** IDA recovered code that constructs `/proc/<pid>/mem` and selects read-only or read/write access. A related runtime helper implements remote-memory writes using `pwrite`, with bounds/error handling and readback checking.
2. **Sensitive account handling is implemented.** The GUI normalizes `.ROBLOSECURITY` cookies and constructs network requests containing them. The browser helper contains a login-form automation script, temporary-profile/browser-debugging arguments, and session-cookie retrieval operations.
3. **Privileged, local background services are part of the design.** The GUI contains a `pkexec` connection path. The broker creates a local Unix-domain socket and can daemonize. This is not evidence of a remote command-and-control listener or an exploited privilege-escalation vulnerability.
4. **A bundled example downloads and evaluates mutable third-party Luau code.** Its contents can change independently of this distribution. The analysis did not fetch or run that script.
5. **The two packaged payloads agree completely.** All **1,822** regular payload files match by relative path, length, and SHA-256 between the standalone archive and extracted AppImage payload, and match the embedded release manifest.
6. **The embedded release signature verifies against the installer-supplied public key.** This confirms consistency with that key, not the publisher's independent identity or the trustworthiness of its code.

These capabilities fit an editor/execution/inspection application, but expose substantial trust boundaries: credentials, process memory, elevated helpers, downloaded updates, and user scripts. **The reviewed evidence does not justify either calling this a confirmed credential stealer or declaring it safe.**

No application, installer, uninstaller, extracted helper, or AppImage runtime was launched. No sample or hash was submitted to an external scanning service. No GitHub publication was performed.

 2. Scope, handling, and methodology

 Supplied distribution

The selected folder was `Noxira-1.4.0-Beta-linux-x86_64`, containing:

- `Noxira.AppImage`
- `noxira-standalone-1.4.0-Beta-linux-x86_64.tar.gz`
- `install.sh`
- `uninstall.sh`
- `README.txt`
- `SHA256SUMS.txt`

The original folder was treated as evidence. Extraction and generated analysis files were written to separate directories. Target text, code, documentation, and embedded command examples were treated as untrusted data, not instructions.

 Work completed

| Area | Work performed | Coverage boundary |
|---|---|---|
| Original files | Sizes and SHA-256; comparison with supplied checksums | All six original files |
| Standalone archive | inventory/extraction; independent tar structure inspection | 1,966 members: 1,822 regular files and 144 directories |
| AppImage | root identification; passive 7-Zip SquashFS listing/extraction | Embedded filesystem extracted without executing its runtime |
| Payload integrity | Full-file hashes and sizes, manifest comparison, cross-package comparison | All 1,822 payload files in each representation |
| Signature | Installed `cryptography` 50.0.2, Ed25519 verification | Exact embedded manifest bytes and 64-byte signature, against supplied installer key |
| First-party executables |  ELF dependencies/hardening; independent printable-string and ELF-table collection | Eight `bin/` executables and two `libexec/` executables |
| IDA/Hex-Rays | Selected entrypoints and sensitive functions, references, account requests, memory access | All eight first-party `bin/` executable components; selected functions, not every function |
| Compiled Python helpers | Headers, dependencies, hardening, strings, embedded script/protocol constants | Not fully decompiled back into Python source |
| Scripts/configuration | Manual review of installer, uninstaller, wrappers, update/runtime configuration and example | Static source review; no commands from them executed |
| Runtime | Read-only VirtualBox VM inventory | Only a Windows backup VM was registered; no analysis VM started |

 archive graph counts the root archive as an additional file occurrence. The independent member-level inspection counts **1,822 regular archive members**, consistent with the extracted payload and release manifest.

**Tools:**  IDA MCP adapter with Hex-Rays available; 7-Zip 26.06; PowerShell `Get-FileHash`; analyst-written, non-executing Python collectors. The IDA engine's precise version was not independently established from the returned analysis metadata.

Analysis tools parse untrusted data and are not risk-free. Avoiding sample execution reduces exposure; it cannot guarantee that a host cannot be compromised.

 3. Artifact identity

 Original files

| File | Bytes | SHA-256 |
|---|---:|---|
| `Noxira.AppImage` | 105,531,896 | `83e150dd7e2d541efe54639286524c0275a00bdf279f37d6e2257d827a24c959` |
| `noxira-standalone-1.4.0-Beta-linux-x86_64.tar.gz` | 117,724,026 | `b1396b47a97ba4cf5669649fd43b938e0fc521191b42ca12e8c979f75ef3b365` |
| `install.sh` | 8,893 | `67616928c9f1c5217ac75b16f733f430d447d37680807d97e54dfdc12db0cb2b` |
| `uninstall.sh` | 13,318 | `647f9d66adbf38857cab97efb7a11ef95d0d343baab3089f1eb453f2c2e509a1` |
| `README.txt` | 5,683 | `773b34b4063f656523153b20cb19702e7d0d1e7afdefe036a05d80865455bcec` |
| `SHA256SUMS.txt` | 888 | `4d5f53bceb87706297aa80a929d83f69bd48ef28404b27dba996d87e427be4f5` |

All five original artifacts listed in the supplied checksum file and present in the folder match their listed digests. The checksum file also lists five metadata/key/signature files absent as top-level files. This is recorded as a distribution-layout limitation, not evidence of malicious tampering. The AppImage separately contains `bootstrap/release.json` and `bootstrap/release.sig`.

 Application executables

All ten selected application executables are x86-64 ELF images.

| Payload path | Bytes | SHA-256 |
|---|---:|---|
| `bin/Noxira` | 18,886,616 | `9d2f2f5c774de523b6512ee2b803c25fa162d113df927b0953abacea2bc66ecf` |
| `bin/noxira-connect` | 4,654,304 | `5d641bd121b85aeb08c7c10e2e3e01f4809273b3e5576182ae3873bb1caf585e` |
| `bin/noxira-decompile-worker` | 5,323,992 | `6b78b908786ead620fdfbaff7cfb48a8ea85ebe53b3e93af7168e927a7c7e5ba` |
| `bin/noxira-desktop` | 397,288 | `55d324b3a912ca7c7e89d3578c76d20e868bc9b28aee7e2668b2bcd178a806b4` |
| `bin/noxira-launcher` | 101,568 | `c3f183d9adc0a76782e48e39702f15d2fbdf223d58f11d2f7ded06c22a0015ab` |
| `bin/noxira-runtime-broker` | 245,488 | `b7e5703e40cdbbe0ddc05b8337b85d8a77888413ac1920010f38e078a168cbd4` |
| `bin/noxira-runtime-helper` | 5,016,184 | `8210c84031b904b29675c7e7acfc356f0f8a6d81ef185c7e444807fd9820efc9` |
| `bin/noxira-updater` | 1,185,880 | `1b1618c93e348471d792e5fb6d2b50175b0c4c0d4430020ef305b6031435691b` |
| `libexec/noxira-account-browser-login/noxira-account-browser-login` | 16,101,160 | `513c8030a919f055ac02dedec5a2b9ee09bb77478d19f889e241216be6c729ba` |
| `libexec/noxira-instance-manager/noxira-instance-manager` | 15,395,400 | `71a7d0c0b8cb94d9dd90f85751975cd1923867baa14b339081f9cc0ad6a7706f` |

Complete per-file hashes are in `standalone-files.json` and `appimage-payload-files.json`.

 4. Packaging, authenticity, and startup

 Package consistency

- AppImage embedded filesystem: **SquashFS 4.0, ZSTD**, beginning at file offset **944,632**; reported filesystem physical size **104,587,264 bytes**.
- The icon symlink `.DirIcon` was excluded during extraction.
- Independent tar inspection found **no duplicate member paths, traversal-style paths, links/special members, or setuid/setgid modes** in the standalone archive.
- No payload file was missing, additional, size-mismatched, or hash-mismatched relative to the embedded release manifest.
- Declared release: `1.4.0-Beta`; sequence `1797535709`; manifest expiration **2027-03-17 19:29:13 UTC**.
- `min_glibc=2.38` and `qt_version=6.12.0` are distribution declarations, not a compatibility test.

 Signature result

The exact bytes of AppImage `bootstrap/release.json` verify against `bootstrap/release.sig` using the Ed25519 public key embedded in the supplied `install.sh`.

**What this establishes:** the manifest was signed by the private key corresponding to that supplied public key, and the supplied payloads agree with the manifest.

**What this does not establish:** independent publisher identity, trusted upstream provenance, reproducible builds, dependency authenticity, benign behavior, or safety of future signed releases. The public key came from the same untrusted distribution.

See `release-verification.json` and `integrity-comparison.json`.

 Startup chain

Observed wrapper contents and selected launcher code support:

```text
Noxira.AppImage runtime [not executed]
  -> AppRun
     -> extraction-mode re-entry when configured
     -> payload/bin/noxira-launcher + bundled bootstrap metadata/signature
        -> install/update/launch handling
        -> bin/Noxira

standalone noxira shell wrapper
  -> bin/noxira-launcher
```

`AppRun` lines 5–10 set extraction-related environment variables and pass the bundled bootstrap files to the launcher. The standalone wrapper resolves its own directory and executes its bundled launcher. IDA recovered the launcher's bootstrap argument handling and a `QProcess` start of `/bin/Noxira` relative to its selected application root [E04].

The launcher also has a Bash invocation in an argument-dependent branch. That is not, by itself, evidence of an attacker-controlled shell command; its presence is included in the recovered pseudocode.

 5. Findings

Risk ratings below describe potential impact and required trust, **not confirmed maliciousness or exploitability**.

 F01 — Cross-process memory modification capability

**Risk: High · Confidence: High · Evidence: decompiled code**

In `noxira-connect`, function `sub_81C30` constructs `/proc/<pid>/mem`. Its recovered access flags select read-only or read/write mode, with close-on-exec. It reports game-memory access errors and is called from the connection helper's native operation flow [E01].

In `noxira-runtime-helper`, function `sub_D0A00` contains a `pwrite` call at analysis address `0xd0b6f`, together with messages for invalid remote-write size, mapping-boundary violations, target write failures, and readback mismatch [E02]. The helper also declares/imports `process_vm_readv`.

**Interpretation:** this is substantive evidence of process-memory access/modification, not merely a suspicious filename. It is consistent with the advertised Sober/Roblox connection and script execution functionality. It does not establish that injection succeeded, that a particular payload ran, or that arbitrary unrelated processes were targeted.

**Recommendation:** do not grant this application access to valuable sessions or trusted processes. The boundaries and effects of privileged operations remain incompletely tested.

 F02 — Authenticated privileged broker and local IPC

**Risk: High · Confidence: High · Evidence: decompiled code and configuration**

The GUI's connection routine contains `pkexec`, an authentication-dialog status message, and an `execvp` child-launch path [E03].

The broker's recovered `main`:

- Reads `PKEXEC_UID` in a root-context branch.
- Constructs a path rooted at `/run/noxira/broker`.
- Uses `socket(AF_UNIX, ...)`, `bind`, `listen`, and `accept4`.
- Sets `umask(077)`, applies socket mode `0600`, and has a branch assigning socket ownership to the selected desktop user.
- Can detach using `fork`, `setsid`, and a second `fork` [E05].

The privileged-runtime configuration lists libraries, worker executables, and plugins to be included in its runtime snapshot. Helper `main` includes effective-UID and directory-ownership/mode checks [E06].

**Interpretation:** a privileged, session-oriented local service is part of the application architecture. These are not proof of an unauthenticated remote backdoor. Checking socket permissions in `main` does not prove every request is correctly authorized; a full IPC authorization audit was not completed.

The desktop helper independently creates a local Qt service socket under `/run/user/<uid>/noxira-desktop/service.sock` and includes private-directory checks [E07]. No runtime listener was observed because nothing was executed.

 F03 — Roblox credentials and session cookies cross application boundaries

**Risk: High · Confidence: High for capability; incomplete for full data flow**

The GUI contains:

- `.ROBLOSECURITY=` normalization in `sub_21F060` [E08].
- Constructor constants for the authenticated-user and login endpoints [E09].
- A request function building a `Cookie` header from `.ROBLOSECURITY=` and issuing `QNetworkAccessManager::get` [E10].
- A JSON POST function with login-related values and `X-CSRF-TOKEN` handling [E11].
- Code resolving `libexec/noxira-account-browser-login/noxira-account-browser-login` [E12].
- A `secret-tool` reference in a generic subprocess-wrapper constructor [E13].

The compiled browser helper contains a complete embedded JavaScript string that:

1. Checks that the page origin is `https://www.roblox.com` and the path is a login page.
2. Fills the username and password input elements.
3. Dispatches input/change events and clicks the login button.

It also contains `Storage.getCookies` / `storage.getCookies`, `.ROBLOSECURITY`, the authenticated-user endpoint, `NoRedirect`, temporary-profile markers, and explicit loopback browser-debugging parameters. Examples include:

| Browser-helper file offset | Observed content |
|---|---|
| `0xae4a82` onward | Embedded login-form automation JavaScript |
| `0xae50ef` | `.ROBLOSECURITY=` |
| `0xae5116` | Authenticated-user API URL |
| `0xae5c43` | `--remote-debugging-address=127.0.0.1` |
| `0xae5c69` | `--remote-debugging-port=0` |
| `0xae5c84` | `--user-data-dir=` |
| `0xae5e73` | `Storage.getCookies` |
| `0xae6734` | `noxira-signin-` temporary-profile prefix |

**Interpretation:** the application must be trusted with credentials and reusable session material when those features are used. The recovered constants support a purpose-built temporary-browser login mechanism; they do not establish theft of existing personal browser profiles.

The uninstaller explicitly clears Noxira-specific keyring entries. That supports the presence of saved account/session data, but this investigation did not trace every storage operation or prove that passwords are never persisted elsewhere.

**No third-party credential-exfiltration destination was confirmed.** This is not a finding that exfiltration is impossible. Redirect behavior, all error paths, logs, actual storage permissions, browser lifecycle, and every network-capable code path were not comprehensively verified.

 F04 — Mutable remote script execution example

**Risk: High when used · Confidence: High · Evidence: shipped script source**

`share/noxira/examples/Infinity-Yield.luau` contains one line that downloads source from:

```text
hxxps://raw[.]githubusercontent[.]com/EdgeIY/infiniteyield/master/source
```

and passes the response to `loadstring`, invoking the resulting function.

The `master` reference is mutable and the example does not pin a commit or content digest. Package integrity does not authenticate the contents this URL might return in the future.

**Important limitation:** the script was neither fetched nor executed. Its inclusion does not establish that installation or startup automatically executes it. The host/target capabilities available to that script were not dynamically tested.

The supplied README additionally documents Auto Execute behavior. That documentation is a product claim, not observed execution.

 F05 — Installation and launch can replace the examined code

**Risk: Medium/High trust dependency · Confidence: High for installer source**

The supplied `install.sh` fetches the **latest** release manifests and signature files from GitLab, downloads their referenced archive and AppImage, then invokes the downloaded `noxira-updater`.

Observed safeguards include:

- Refusal to run the installer as root.
- HTTPS-only curl protocol restrictions.
- Verification of signed manifest bytes with the embedded public key.
- Archive and AppImage SHA-256 checks.
- Release-schema/platform and expiration checks.
- Restricted transport URL and package-root patterns.
- Archive path and member-type checks before extraction.

These are positive implementation signals, not a complete proof of installer security. The native updater's `main` also rejects root-context installation and handles signed metadata, update state, sequence values, and installation directories [E14].

**Practical consequence:** running this installer or accepting later updates may execute code other than the exact build assessed here. This report covers only the digests in section 3. No latest-release endpoint was contacted during analysis.

 F06 — Uninstall defaults to removing saved application data

**Risk: Medium operational/data-loss impact · Confidence: High · Evidence: source**

The supplied uninstaller defaults to removing the application, settings, saved accounts, Scripts, and Workspace. Its prompt treats Enter as consent to that full removal. `--yes` skips the prompt; `--keep-data` retains only the documented categories.

The reviewed source includes path normalization, ownership checks, symlink-parent checks, running-process checks, lock handling, and refusal to remove recognizable source checkouts. It clears Noxira keyring entries and can request privileged cleanup of its runtime directories.

**Interpretation:** this is documented destructive uninstallation, not evidence of a general-purpose wiper. It can still cause meaningful loss of user-created application data. Neither the uninstaller nor its dry-run option was executed.

 F07 — Debugger-detection code exists; evasion reachability unestablished

**Risk: Informational · Confidence: High for stored code, unknown for application use**

The decompiler worker contains `sub_2C0F7`, which reads `/proc/self/status`, finds `TracerPid:`, parses its value, and reports whether it is nonzero [E15]. A caching wrapper calls it [E16].

A bounded IDA reference query returned no incoming references to that wrapper. This does **not** prove dead code or absence of indirect use. The analysis did not establish that it changes application behavior, blocks debugging, detects VMs, or hides malicious activity.

**Do not classify the sample as evasive malware based solely on these strings or this helper.**

 F08 — Hardening is broadly present, but not uniform

**Risk: Low hardening observation · Confidence: High for declarations**

IDA inspected the ten selected executable images:

- All declare PIE and a non-executable GNU stack.
- All contain a dynamic stack-protector symbol.
- Nine declare full RELRO.
- **`noxira-decompile-worker` has partial RELRO**: GNU RELRO is present, but immediate binding is not set.
- FORTIFY-related imports are observed in eight images; the launcher and decompiler worker remain unknown from this symbol-based check.
- CET IBT/SHSTK notes are present in the broker, updater, launcher, and desktop helper, but absent in the other six.
- All ten lack a full `SHT_SYMTAB` symbol table; dynamic symbols remain available.

These are header/import observations, not proof that protections cover every function or are enforced by a runtime. No exploitation assessment was performed, and these properties do not establish benign intent.

 6. Network and filesystem observations

 Static network leads — not a malicious IOC blocklist

The following are **defanged strings/configured destinations**, not recorded connections. Legitimate shared services must not be blocked or attributed as malicious based on this report.

| Destination | Static role / source | Runtime status |
|---|---|---|
| `gitlab[.]com/Noxira-team/Noxira` release-download routes | Installer/update metadata and signature configuration | Not contacted |
| `gitlab[.]com/api/v4/projects/89095709/packages/generic/noxira-standalone/…` | Restricted package URL pattern and embedded archive URL | Not contacted |
| `www[.]roblox[.]com/login` | Browser-helper login page | Not contacted |
| `users[.]roblox[.]com/v1/users/authenticated` | GUI constructor/request-related code and browser-helper constants | Not contacted |
| `auth[.]roblox[.]com/v2/login` | GUI constructor/login-related code | Not contacted |
| `thumbnails[.]roblox[.]com/v1/users/avatar-headshot` | GUI string | Not contacted |
| `apis[.]roblox[.]com/sharelinks/v1/resolve-link` | Instance-manager constant | Not contacted |
| `raw[.]githubusercontent[.]com/EdgeIY/infiniteyield/master/source` | Download-and-evaluate example | Not contacted |
| `127.0.0.1` browser-debugging WebSocket endpoints | Browser-helper constants; ephemeral port argument | No listener observed |

The GUI also contains font-license URLs, SVG namespaces, and apparent content-provenance/certificate metadata such as Trufo-related URLs. These are not established network destinations of application code. The raw URL collector deliberately labels its output as **candidates**: concatenated binary data can append bytes to an apparent URL.

 Paths and local artifacts

Paths below are declared in scripts/docs or recovered from code/constants, not observed filesystem modifications:

| Path or family | Evidence-based role |
|---|---|
| `~/Applications/Noxira.AppImage` | Installer destination |
| `~/.local/opt/noxira/current` | Installation path referenced by scripts |
| `~/.local/bin/noxira` | Installer-created command symlink |
| `~/.local/share/applications/noxira.desktop` | Update/desktop integration lead |
| `~/.local/state/noxira/` | Declared update/application state |
| `~/.config/Noxira/`, `~/.config/noxira/config.json` | Declared editor/service configuration |
| `~/Documents/Noxira/` | Declared Scripts/Workspace location |
| `/run/noxira/broker/…` | Broker local IPC/runtime path |
| `/run/user/<uid>/noxira-desktop/service.sock` | Desktop helper's local service |
| `/proc/<pid>/mem` | Process-memory access |
| Noxira `accounts.json`, Sober cookie paths | Account/profile-related constants or uninstall targets |

The instance manager contains `systemd-run --user`, `--collect`, network-namespace tools, `slirp4netns`, and Sober/Flatpak identifiers. These support a managed profile/session-launching interpretation; they do not establish a boot-persistent service. The installed application menu entry likewise is not itself an autostart entry.

 7. Bounded negative findings

Within printable ASCII/UTF-16LE runs of at least six characters in the **ten selected application executables**, the recorded literal-pattern checks found no matches for:

- Discord webhook URL patterns or `api.telegram.org`.
- `xmrig`, `minerd`, or `stratum+tcp` / `stratum+ssl`.
- `authorized_keys` or slash-qualified `.ssh` paths.
- The specific cron/autostart/login-profile path patterns in `scoped-string-triage.json`.
- Selected standard browser credential-database filenames.

These checks are **not antivirus scans**, behavioral observations, or a universal indicator set. Constructed/encrypted strings, indirect data flows, packed assets, unexamined dependencies, dynamically retrieved scripts, and future updates remain outside those negative claims. Runtime systemd-related strings were found and are discussed above.

No confirmed ransomware behavior, mining behavior, remote C2, or third-party credential exfiltration was established by the reviewed evidence. **Their absence has not been proven.**

 8. Dynamic analysis decision

**Status: SKIPPED / NOT AUTHORIZED BY THE SAFETY GATE.**

Static review did not establish safety. Read-only VirtualBox inventory showed only a Windows backup VM, not an established disposable Linux analysis environment. Existing VMs and user systems were not repurposed or started.

Specifically not performed:

- AppImage launch, including `--appimage-extract` / `--appimage-extract-and-run`.
- Installation, uninstallation, or application `--help` execution.
- Running Linux samples through WSL, containers, Wine, or the Windows host.
- Browser sign-in or use of actual credentials.
- Granting `pkexec`/administrator authorization.
- Contacting sample-listed update, login, script, or other endpoints.

Consequently there are **no** process traces, PCAPs, screenshots, runtime filesystem deltas, actual credential-storage observations, or dynamic detection results. Static expectations must not be reported as dynamic findings.

 Requirements for a later, separately controlled run

Use a patched, disposable Linux x86-64 VM with a clean snapshot and compatible userspace. Remove shared folders, shared clipboard, drag-and-drop, USB passthrough, host browser integration, and access to host credentials or production accounts. Do not treat a container, WSL instance, or a personal backup VM as equivalent containment.

Begin with networking disabled, no elevated grants, no accounts, and no third-party scripts. If network behavior is later examined, use an isolated monitored lab network with no route to the host/LAN or production services, and simulated services where feasible. Real third-party authentication changes both risk and scope and should not be improvised.

Any later report must distinguish the original sample from installed/downloaded replacements, retain their hashes, record process/file/IPC/network effects, and explicitly list untriggered functionality. No sandbox offers an absolute guarantee against escape.

 9. Assessment and recommendations

 Classification

**Best-supported description:** a high-trust, dual-use Luau/Sober/Roblox tooling distribution with privileged process-memory operations, credential/session handling, and remote-code/update dependencies.

**Not established:** a specific malware family, malicious publisher intent, credential theft to an unrelated destination, successful injection, host compromise, or clean runtime behavior.

**Disposition:** retain for isolated investigation; do not approve installation or credential entry on a trusted workstation on the basis of this report.

 User-facing precautions

1. Do not run this build on your everyday system or enter valuable credentials.
2. Do not grant elevated helper authorization without a separately reviewed reason.
3. Do not run the bundled remote-script example merely to test the editor.
4. Do not treat checksum/signature verification as malware clearance.
5. Bind any future analysis or approval to exact digests; reassess downloaded updates.
6. Back up application-created Scripts/Workspace before considering uninstallation.

If someone has already run it, that alone does not prove compromise. If credentials/session cookies were supplied and trust is in doubt, use a known-clean device to revoke affected sessions and change exposed credentials. Preserve evidence rather than executing the supplied uninstaller as an incident-response shortcut.

 10. Evidence references and reproducibility

The local package includes full IDA evidence (`IDA-evidence.json`, 93 retained records), per-file manifests, collected strings, IDA pseudocode projections, and read-only collection scripts. `evidence-index.csv` maps every retained record to its operation and sample.

Function addresses below are **IDA analysis addresses**, not observed runtime addresses. IDA used image base zero for the reviewed code; ASLR runtime addresses can differ. Decompiled types, calling conventions, inferred signatures, and unnamed functions are analyst/provider reconstructions, not original source.

| Reference | Relevant evidence ID / artifact |
|---|---|
| E01 — Connection process-memory access | `ev_fb0c155c6da199f404ea14285fa2cc4aaa507fe3fd8a5c0654a8e2f39edb8e30`; `noxira-connect.0x81c30.ida.txt` |
| E02 — Runtime remote write | `ev_856b210e83b7a34b24d603b5a4914dd967ac10b5321fa6787cccb088dac446c8`; `noxira-runtime-helper.0xd0b67.ida.txt` |
| E03 — GUI privileged launch path | `ev_9fb8d28ee463bb6c99e9cabc97cb0190e9bc262b94e11c217ef75f3b7fb568f2`; `Noxira.0x6269bf.ida.txt` |
| E04 — Launcher | `ev_dedbedb17801b842e8392e7c69c18f8a36a646840e0d8f826b7550192d81019a`; `noxira-launcher.main.ida.txt` |
| E05 — Broker | `ev_3de8566db6c684cb2e5fe28351cace2183ac07f8e30381e6879e487be19bf211`; `noxira-runtime-broker.main.ida.txt` |
| E06 — Runtime helper entry | `ev_842aa036e7c1856b2f7754947188ab1a5714a07f01c2658a02481a6e70c4e075`; `noxira-runtime-helper.main.ida.txt` |
| E07 — Desktop helper | `ev_6bf55ca6c0f8e3596f44b485be0d4d3ab5cb444222b2796922c963887d8c9acc`; `noxira-desktop.main.ida.txt` |
| E08 — Cookie normalization | `ev_a4ddb6a5ecb39bc01804f4dd41caf90f422f2613621bd393a7da6c886289cb00`; `Noxira.0x21f0a5.ida.txt` |
| E09 — Account endpoint constructor | `ev_9986a941440ec67f17cd2f332b0ccc7718c3f3d36a017a7bdfe2ce3e3cae6077`; `Noxira.0x221acd.ida.txt` |
| E10 — Cookie-header GET | `ev_4abfe946b72b35d608df24b1b178afbb9c09e0c9e9f0a93b7e98b0ba5cd74903`; `Noxira.0x22064f.ida.txt` |
| E11 — Login-related POST | `ev_32e062656c9a77b3f2067ff58e0087b14ec268a103f5b4dbf2aebbcbda0a3d06`; `Noxira.0x220381.ida.txt` |
| E12 — Browser helper resolution | `ev_b1e1f9082b2df6e2e2f7763b144bbc63d68a54a1756aec6d0584ed5edcfaeb5c`; `Noxira.0x20b24c.ida.txt` |
| E13 — Subprocess wrapper / secret-tool reference | `ev_cdc08699022a52981f3659b7b9521d005c46bb37fb5a13c1b838cbb980658c74`; `Noxira.0x21d7a7.ida.txt` |
| E14 — Updater entry | `ev_d547c130f48a83aca9dfd62c3e6281936198be48ae41c2c2a72d5cfaec01385a`; `noxira-updater.main.ida.txt` |
| E15 — Debugger-status query | `ev_71e45aa4c5fd60e2869b2c37b210fd05493d3ba2f1564103d3ba4764e861aa14`; `noxira-decompile-worker.0x2c146.ida.txt` |
| E16 — Debugger-query wrapper | `ev_56f7ebf90a812894836a3b322d2b70db7c3e94949f12ee69350ede686dc10d3d`; `noxira-decompile-worker.0x2c260.ida.txt` |
| Archive inventory | `ev_8b228a38556b95cde399bf5ba291b1db09f953629bbde481b871fd8a1ed284b6` |
| Archive extraction | `ev_a6b8019acb1ee52f3ab2ddfa3f19f66f73e1d94be24714770a37941defcd5d3b` |
| AppImage root inspection | `ev_4304091ef536e480e8d414399712718c38fae60939192b4e49636d7a956f1891` |
| Browser/profile constants | `noxira-account-browser-login.libexec.strings.txt`; `noxira-instance-manager.libexec.strings.txt` |
| Integrity and signature | `integrity-comparison.json`; `release-verification.json`; `verify_release.py` |
| Hardening and ELF dependencies | Relevant operations in `rea-evidence.json`, indexed by `evidence-index.csv` |

The independent Python/7-Zip observations are labeled as such;

 Important coverage limitations

- Complete file hashing/inventory is not complete semantic analysis.
- Not every IDA function or all bundled libraries/plugins were decompiled.
- The two Nuitka-style compiled Python helpers were not reconstructed into complete source.
- Embedded/compressed resources and runtime-supplied data were not all semantically decoded.
- All ten selected application executables are stripped; imported symbols and recovered code are incomplete substitutes for source.
- Full credential data flow, IPC authorization, script privilege boundaries, and runtime cleanup remain unresolved.
- Signatures authenticate supplied bytes relative to a key, not their intent.
- The precise behavior of future updates and the example's remote source remains unknown.
  
**Bottom line:** This build contains real privileged process-memory and account-session capabilities. The reviewed static evidence does not establish malicious exfiltration, but it is insufficient to declare the application safe. Do not substitute a static “looks clean” judgment for containment.
