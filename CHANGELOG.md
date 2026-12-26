# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [4.0.0] - 2026-12-25

**Breaking changes.** Follow the [v4 migration guide](docs/v4.md) before replacing an existing deployment.

### Changed
- Ubuntu now requires an SSH public key. Pass a local `.pub` path to `-LinuxSshPublicKeyPath` or supply the path at the prompt. Direct Bicep callers must provide `linuxSshPublicKey`.
- The flow log storage account denies network access by default and allows trusted Azure services.
- Validate custom prefixes and suffixes before deployment. Valid inputs retain their existing resource names.
- The deployer now prompts for a Windows VM password or accepts a supplied `SecureString`. It no longer generates a password or saves `credentials.txt`. Save the password before starting the deployment.

### Added
- The main Bicep template returns `nsgName` and `nsgId`. The PowerShell deployment summary prints both values for lab setup.

## [3.0.1] - 2026-10-07

### Added
- **Linux audit telemetry bootstrap** - `scripts/Install-SysmonLinux.sh` now installs `auditd` and `audispd-plugins` on the Ubuntu endpoint so Linux audit events are available alongside Sysmon telemetry.
- **Linux telemetry validation script** - `scripts/Test-LinuxTelemetry.sh` validates that `auditd` and Sysmon for Linux are active and can generate observable local telemetry.

### Changed
- **Deterministic Sysmon for Linux configuration** - the Linux bootstrap now writes and applies an AdversaryLab Sysmon configuration instead of relying on package/default behavior.

### Fixed
- **Missing Linux audit telemetry** - fresh Ubuntu deployments previously provided Sysmon telemetry but did not install the Linux audit stack, leaving `auditd`/`auditctl`-based telemetry unavailable.
- **Sysmon bootstrap validation** - the installer now fails when required telemetry services are not active instead of masking service startup failures.

## [3.0.0]

### Added
- **Components declare their prerequisites** - `Requires` entries in the component table let `-Action Test` and `-WhatIf` report `skip (needs choco (from Chocolatey))` instead of a bare `absent`. The check probes the capability (is git on PATH?) rather than the providing component's completeness, so a git or Python installed by other means is not reported as blocked. Reporting only: the checks inside each Install remain the real gate.
- **`-Yes` switch** - skips the confirmation prompt without changing any other behaviour. `-Force` also skips it but additionally reinstalls present components and removes ones that pre-dated the script, so unattended runs previously had no way to opt out of the destructive semantics.
- **`-Action Test` verb** - Both tooling scripts can now report whether components are configured *and* whether events are actually being produced, without changing anything. Exits `2` when unhealthy so automation can gate on it.
- **Install manifests** - `C:\ProgramData\AdversaryLab\{blue,red}team-state.json` record what each install actually changed. `-Action Remove` reverses only those changes, restoring prior audit settings and registry values instead of guessing at Windows defaults.
- **Dual-endpoint Azure lab** - the deployment now creates both a Windows 11 endpoint and an Ubuntu 24.04 LTS endpoint, each with Azure Monitor Agent and its own Data Collection Rule.
- **Linux Sysmon bootstrap** - `scripts/Install-SysmonLinux.sh` installs Sysmon for Linux on the validated Ubuntu image and emits events through syslog for AMA collection.
- **Deploy-time telemetry verification** - `adversary_lab_deploy.ps1` probes both AMA instances, checks Heartbeat as an operational signal, validates the configured Windows `Event` and Linux `Syslog` streams, and performs a one-shot Azure Activity check. Validation now reports `PASS`, `PENDING`, or `FAIL` instead of treating asynchronous ingestion as a hard failure. Opt out with `-SkipTelemetryCheck`; tune the heartbeat wait with `-TelemetryTimeoutMinutes`.
- **Plan mode** - `-WhatIf` renders the intended per-component change set before gating every mutation.

### Changed
- **Dual-endpoint networking and access** - the shared NSG now allows RDP 3389 and SSH 22 only from the supplied public IP, with separate public IPs for Windows and Linux.
- **Separate endpoint monitoring paths** - Windows collects Security, PowerShell, Defender, System, Sysmon and performance telemetry through `Microsoft-Event`/`Microsoft-Perf`; Linux collects syslog (including Sysmon for Linux) through `Microsoft-Syslog`.
- **Deployment result semantics** - infrastructure success is now reported separately from telemetry validation. Pending ingestion remains non-fatal, while actual agent/query failures produce a telemetry validation failure.
- **Module installs use `Install-PSResource`** - `AdversaryLab-RedTeam.ps1` now installs PowerShell modules through PSResourceGet (bootstrapping it when absent, falling back to `Install-Module` if that fails). `Az` pulls 102 dependent modules and `Microsoft.Graph` another 39, and PowerShellGet v2 resolved all 141 serially behind a progress bar that `$ProgressPreference` could not suppress, because PackageManagement writes it from a child runspace. The `Az` and `Microsoft.Graph` meta-modules are kept rather than swapped for sub-modules: MicroBurst gates its whole Az function set on `Get-InstalledModule -Name Az`, which matches only the meta-module.
- **Retired modules are opt-in** - `AzureADPreview` and `MSOnline` are skipped unless `-IncludeRetired` is passed. Azure AD Graph is decommissioned, so installing them by default spent minutes on cmdlets that fail at runtime; the script already printed a warning saying so.
- **Blue/Red team scripts merged** - `Install-*`/`Uninstall-*` pairs replaced by `AdversaryLab-BlueTeam.ps1` and `AdversaryLab-RedTeam.ps1`, each with `-Action Install|Remove|Test`. Components declare Test/Install/Remove once in a table; the three verbs are three walks over it, so they cannot drift apart. Red team's Remove walks the table in reverse.
- **Credentials are saved immediately after the VM is created**, not after every subsequent deployment step. Previously a failure in the activity-log, flow-log or budget step lost an auto-generated password permanently, along with access to a VM that was already running.
- **AzureHound is added to the machine PATH** - previously only `$env:Path` was modified, so it was never actually available after a restart despite the installer claiming otherwise.
- **TLS 1.2 is set before the first PSGallery call** rather than midway through installation.
- **CI lint rules tightened** - `PSShouldProcess`, `PSUseShouldProcessForStateChangingFunctions` and `PSUseApprovedVerbs` are now enforced; per-function exceptions use targeted `[SuppressMessageAttribute]` with justifications.

### Fixed
- **Transient Linux DCR table-creation race** - the main deployment retries the known `InvalidOutputTable` / `Microsoft-Syslog` condition that can occur while a brand-new Log Analytics workspace initializes the Syslog table.
- **Heartbeat query failures were reported as zero rows** - Log Analytics query errors are now surfaced as failures rather than silently converted to `0`.
- **Heartbeat delay no longer creates a false deployment failure** - a running agent with no Heartbeat row before the timeout is reported as pending ingestion; the validator also checks the actual `Event` and `Syslog` streams.
- **Unattended Blue Team runs no longer wait forever at `Read-Host`** - non-interactive execution without `-Yes` or `-Force` now fails fast instead of leaving Azure Run Command occupied until timeout.
- **Incomplete Windows Sysmon installation is no longer reported as success** - the Blue Team installer records the pending-reboot state and exits as a failed component until Sysmon is running after reboot/retry.
- **`-Action Remove` deleted an AzureHound it never installed.** Every other component records whether it found the thing already present and leaves it alone on removal; `Install-AzureHoundComponent` returned early without writing state, and `Remove-AzureHoundComponent` deleted the directory unconditionally. It now records `PreExisting`, and removal leaves alone anything with no manifest entry or one marked pre-existing unless `-Force` is passed.
- **The credentials file recorded only the first character of the password** when deploying from macOS or Linux. `Save-CredentialsToFile` decrypted the SecureString with `Marshal::PtrToStringAuto`, which resolves to the ANSI marshaller on .NET Core and stops at the first NUL byte of the UTF-16LE buffer `SecureStringToBSTR` returns. An auto-generated password was therefore unrecoverable, requiring a VMAccess password reset to get into a VM that was already running. Now uses `PtrToStringBSTR`, and frees the buffer with `ZeroFreeBSTR` instead of leaving the plaintext in unmanaged memory.
- **`-Force` was silently ignored** when Sysmon was already running. `if (Test-SysmonRunning -and -not $Force)` binds `-and`/`-not` as arguments to the function and discards the check, so Sysmon could never be reinstalled or reconfigured in place.
- **`-WhatIf` was advertised but not honored** by either installer. Both declared `SupportsShouldProcess` with zero `ShouldProcess` calls, so `-WhatIf` installed a kernel driver and rewrote audit policy while appearing to preview. The blue-team uninstaller also deleted Sysmon driver files outside its `ShouldProcess` guard.
- **`Install-BlueTeamTools` could not run unattended** - the confirmation prompt was not gated by `-Force`, which blocked Custom Script Extension and `Invoke-AzVMRunCommand` use.
- **Array unrolling under StrictMode** - `return @()` unrolls to `$null`, so `.Count` threw and broke `-Action Remove` whenever no state file existed.
- **Remove-then-reinstall deadlock** - a removed-but-locked `Sysmon64.exe` blocked reinstall and aborted the whole run. The existing binary is now reused and its queued reboot-deletion cancelled.
- **One failing component no longer aborts the others** - components are independent; failures are collected and surfaced in the exit code.
- **Elevation used a hardcoded `pwsh.exe`** that does not exist on a fresh Windows 11 image. Now uses the running host.
- **Azure Monitor Agent detection** - AMA does not always register a Windows service; a service-only probe reported a false negative on a healthy agent. Now checks service, processes and extension package, and distinguishes "running" from "installed but not running".
- **Profile and shortcuts targeted the SYSTEM account** under Custom Script Extension / `Invoke-AzVMRunCommand`. `$env:USERPROFILE` resolves to `C:\Windows\system32\config\systemprofile` and `GetFolderPath('Desktop')` returns an empty string, so the install reported success while the interactive admin got nothing. Profiles now target the machine-wide AllUsersAllHosts locations and shortcuts fall back to the all-users desktop.
- **`Test` used a stale PATH** - a freshly spawned host inherits the PATH from whatever started it, so `pip` installed moments earlier appeared missing. The environment is now refreshed before any probe.
- **Nested-array returns** - the `return , @(...)` idiom keeps the array wrapped, so `@(f).Count` returned 1 regardless of contents. This made `-Action Remove` iterate over a single array object instead of each item, and made the empty case report 1 rather than 0.
- **Uninstall no longer removes software it did not install** - `-KeepPython`/`-KeepGit` are unnecessary; pre-existing git, Python and Defender exclusions are left alone.

### Fixed
- **Resource names depended on the deployment name.** `resourceSuffix` was seeded on `uniqueString(resourceGroup().id, deployment().name)`, so deploying the same template under a different deployment name produced an entirely new set of resources rather than updating the existing ones. Confirmed with `what-if` against a live lab: a redeploy proposed creating a parallel VM, VNet, workspace and NIC alongside the running ones. The suffix is now a stable hash of the resource group id, exposed as an overridable `resourceSuffix` parameter (and `-ResourceSuffix` on the deploy script) so an existing deployment can be adopted.
- **NIC and OS disk are now deleted with the VM** (`deleteOption: 'Delete'`). Previously both were orphaned on teardown and kept billing.

### Changed
- **Tags are applied to every resource that supports them**, driven by a single `tags` parameter threaded through all modules. The README advertised Environment/Project/Purpose tagging; only the storage account actually carried tags.
- **`sentinel.bicep` rewritten as a data-driven loop** - 12 near-identical resource blocks became one array plus one resource loop (253 lines to 151). Adding a solution is now a one-line change.

### Removed
- `modules/vm_ama.bicep` and `modules/vm_data_collection.bicep` - unreferenced duplicates of `vm.bicep` and `vm_monitoring.bicep` that CI kept compiling while they drifted. `vm_ama.bicep` additionally enabled an unencrypted WinRM HTTP listener that the live template does not.

### Security
- **Removed the subscription-scoped Contributor grant** to the VM's system-assigned managed identity. Combined with internet-facing RDP, a Defender exclusion, and preinstalled offensive tooling, any code execution on the lab VM became subscription Contributor via a single `Connect-AzAccount -Identity`. The identity is still enabled; it simply holds no role assignments. Attack simulations that need Azure permissions should be granted an explicit, scoped role.

### Removed
- `Install-BlueTeamTools.ps1`, `Uninstall-BlueTeamTools.ps1`, `Install-RedTeamTools.ps1`, `Uninstall-RedTeamTools.ps1` - superseded by the merged scripts.

## [2.0.0] - 2025-12-28

### Added
- **Automated VNet Flow Logs** - Flow logs now deploy automatically via `network_monitoring.bicep` (previously required manual portal configuration)
- **Storage module** - New `storage.bicep` for flow log storage account
- **Blue Team Tools installer** - `Install-BlueTeamTools.ps1` combines Sysmon, PowerShell logging, and Windows audit policies into a single configurable script
- **Red Team Tools installer** - `Install-RedTeamTools.ps1` installs Azure/Entra ID security assessment tools (AADInternals, GraphRunner, AzureHound, etc.)
- **Uninstall scripts** - `Uninstall-BlueTeamTools.ps1` and `Uninstall-RedTeamTools.ps1` for clean removal
- **CONTRIBUTING.md** - Architecture documentation and contributor guidelines
- **CHANGELOG.md** - Version history tracking

### Changed
- **Module reorganization** - All Bicep modules moved to `modules/` directory with clear separation of concerns
- **VM size** - Updated default from `Standard_D2s_v3` to `Standard_D2s_v4`
- **README overhaul** - Cleaner structure, GitHub alert callouts, removed redundant sections
- **Scripts consolidated** - Individual scripts (`Enable-PSLogging.ps1`, `Install-Sysmon.ps1`) replaced by unified BlueTeam/RedTeam installers

### Removed
- **Stratus Red Team** - Removed from deployment and documentation
- **Manual flow log setup** - No longer needed (now automated)
- **Individual setup scripts** - Replaced by consolidated installers

### Fixed
- Network Watcher creation now handled automatically before flow log deployment

## [1.0.0] - 2025-07-29

### Added
- Initial release
- Windows 11 Pro VM with Azure Monitor Agent
- Microsoft Sentinel with 12+ security solutions
- Log Analytics Workspace
- Data Collection Rules for VM monitoring
- Azure Activity Logs integration
- Network Security Groups with RDP restriction
- Auto-shutdown scheduling
- Budget alerts
- Manual setup scripts for Sysmon, PowerShell logging, and Stratus Red Team
