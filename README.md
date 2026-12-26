# AdversaryLab | Azure detection engineering

Deploy Windows 11 Pro and Ubuntu 24.04 LTS into a dedicated Azure lab. Both endpoints send telemetry to one Log Analytics workspace with Microsoft Sentinel enabled. The default deployment also exports the subscription Activity Log and enables VNet flow logs with Traffic Analytics.

**Coming from v3?** Read the [migration guide](docs/v4.md) before running the script. Ubuntu requires an SSH key. You supply and save the Windows password. The storage firewall now restricts direct blob access.

[Prerequisites](#prerequisites) · [Quick start](#quick-start) · [Verify delivery](#verify-end-to-end-telemetry) · [Troubleshooting](docs/v4.md#troubleshooting) · [Cleanup](#cleanup)

Use a dedicated subscription. The lab creates billable resources and public IPs. Its subscription diagnostic setting can send activity from unrelated resource groups to the lab workspace. Review access and [cost controls](#cost-controls) before you deploy.

## Architecture

![AdversaryLab dual-endpoint Azure architecture](img/AdversaryLab-Architecture.png)

The lab uses a shared virtual network and Log Analytics workspace with separate Windows and Linux collection paths. Data Collection Rules configure each Azure Monitor Agent; endpoint telemetry is then delivered to Log Analytics, where Microsoft Sentinel provides detection, investigation, and hunting. Azure Activity and VNet Flow Logs add subscription and network telemetry.

Both endpoints share the same virtual network and NSG. RDP (3389) and SSH (22) are restricted to the public IP supplied during deployment.

## Repository Structure

| Path | Purpose |
|---|---|
| [adversary_lab_deploy.ps1](adversary_lab_deploy.ps1) | Interactive PowerShell entry point |
| [main.bicep](main.bicep), [modules](modules/) | Resources in the lab group |
| [main_subscription.bicep](main_subscription.bicep) | Subscription Activity Log export |
| [network_monitoring.bicep](modules/network_monitoring.bicep) | Subscription deployment targeting NetworkWatcherRG |
| [scripts](scripts/) | Optional endpoint configuration and local tests |
| [Log reference](cheatsheets/Azure_Log_Reference.md) | Log sources, destinations and collection scope |
| [Contributing](CONTRIBUTING.md), [tests](tests/) | Local validation and release checks |

The architecture image shows optional Sysmon tooling. The deployer installs AMA and configures collection. Install Sysmon separately if a lesson needs it. Entra diagnostic settings, analytics rules and incidents are separate exercises.

## What Gets Deployed

### Windows endpoint

Default size: `Standard_D2s_v4`

The Windows DCR collects:

- Security event log
- Microsoft-Windows-PowerShell/Operational
- Microsoft-Windows-Windows Defender/Operational
- System critical/error events
- Microsoft-Windows-Sysmon/Operational
- Selected performance counters

Windows events are sent to the Log Analytics `Event` table.

### Linux endpoint

Default size: `Standard_B2s`

Image:

- Canonical Ubuntu 24.04 LTS
- Offer: `ubuntu-24_04-lts`
- SKU: `server`

The Linux DCR currently collects all Syslog facilities and severities. This broad configuration is intentional for lab validation and should be tuned if ingestion volume becomes excessive.

Linux events are sent to the Log Analytics `Syslog` table.

### Shared services

- Log Analytics workspace
- Microsoft Sentinel and the [solution catalog](modules/sentinel.bicep). Verify connector configuration and incoming records separately.
- Azure Activity diagnostic logs
- VNet Flow Logs
- Storage account for flow logs
- Network Watcher integration
- Monthly budget alert when an email address is supplied
- Daily VM auto-shutdown

## Prerequisites

### Required software

Run PowerShell 7 on the computer you will use for SSH and RDP. The installation examples use Windows. On other platforms, install the same tools and an RDP client. Verify the standalone Bicep executable is on your PATH.

| Software | Installation |
|---|---|
| PowerShell 7 | `winget install --id Microsoft.PowerShell --source winget` |
| Azure PowerShell (Az) | `Install-Module -Name Az -Repository PSGallery -Force` |
| Git | `winget install Git.Git` |
| OpenSSH client | Verify that `ssh` and `ssh-keygen` are on your PATH. |
| Bicep CLI | `winget install -e --id Microsoft.Bicep` |

### Azure requirements

- A lab subscription and a region with quota for both VM families, public IPs and the required images. Confirm Windows client licensing eligibility before deployment.
- Permissions to create the group and deploy its resources, onboard Sentinel, run VM commands and query the workspace. Review subscription deployments, diagnostic settings, Network Watcher and budget permissions with your administrator. Access confined to the lab group cannot complete the defaults.
- Record existing subscription diagnostic settings and regional flow logs before deployment. See [cleanup](#cleanup) for the inventory commands.
- Valid notification email if budget/shutdown notifications are enabled

### Network requirements

- Public IP address for management access
- Outbound internet access from both endpoints
- RDP 3389 restricted to your public IP
- SSH 22 restricted to your public IP

## Quick Start

### 1. Get the deployment files

Open PowerShell 7 in a directory outside your portfolio. Clone the public repository into a new folder. If you already cloned it for Module 02, open that folder and run `git rev-parse HEAD` instead of cloning it again.

```powershell
Get-Command git -ErrorAction Stop
git clone https://github.com/purpleshellsecurity/AdversaryLab.git
if ($LASTEXITCODE -ne 0) { throw "Clone failed. Check Git and use a new folder." }
Set-Location ./AdversaryLab -ErrorAction Stop
git rev-parse HEAD
```

Record the commit ID in your lab notes so you can identify the exact code you deployed. Check the files and commands before spending anything.

```powershell
Get-Command ssh, ssh-keygen, bicep, Connect-AzAccount, New-AzResourceGroupDeployment -ErrorAction Stop
Get-Item ./main.bicep, ./main_subscription.bicep, ./modules/network_monitoring.bicep -ErrorAction Stop
Get-Command ./adversary_lab_deploy.ps1 -Syntax
```

Stop if the syntax lacks `-LinuxSshPublicKeyPath`. Check the repository location and revision before deploying.

### 2. Deploy the lab

Generate a unique password for the Windows VM and save it in your password manager before you deploy. Enter it at the secure prompt. If you already have a `SecureString` from a secret store, pass it with `-AdminPassword` to skip that prompt.

Ubuntu accepts SSH keys only. Use an existing OpenSSH public key (Ed25519 or RSA with at least 2048 bits). If you need a new key, run the following in PowerShell 7 on your computer. Choose a passphrase and decline any prompt to overwrite an existing key.

```powershell
New-Item -ItemType Directory -Force -Path "$HOME/.ssh" | Out-Null
ssh-keygen -t ed25519 -f "$HOME/.ssh/adversarylab"
```

Keep the private key on your computer. Pass only the **.pub** file path to the deployer. Omit `-LinuxSshPublicKeyPath` to enter that path when prompted. Direct Bicep deployments require `linuxSshPublicKey` (the single-line public key text). This change targets fresh labs. Existing Ubuntu VMs may require recreation. Verify key access before retiring any existing login method.

In PowerShell 7, confirm your Azure context and review the subscription and resource group before approving changes. The deployment creates billable resources.

```powershell
$tenant = Read-Host 'Lab tenant ID'
$sub = Read-Host 'Lab subscription ID'
Connect-AzAccount -Tenant $tenant -Subscription $sub
Get-AzContext | Format-List Account, Tenant, Subscription
$pub = "$HOME/.ssh/adversarylab.pub"
ssh-keygen -lf $pub
./adversary_lab_deploy.ps1 -SubscriptionId $sub -LinuxSshPublicKeyPath $pub
```

Use a new dedicated group. Compare the subscription, both VM sizes, SSH fingerprint and your public IPv4 address before confirming. The deployer offers IP detection through ipify. Supply `-MyIP` to skip that lookup. Cloud Shell and VPN addresses may differ from your workstation. Answer **n** if anything is wrong.

The default prefix remains `adversarylab` followed immediately by a stable four-character suffix. For a custom `-NamePrefix`, use one or more ASCII letters or digits. A pinned `-ResourceSuffix` takes 3–6 letters or digits. Together they can contain up to 55 characters. The deployer rejects invalid names before creating the resource group.

The script prompts for missing inputs and offers notification settings.

- Resource group
- Azure region
- Subscription ID
- Administrator username, Linux SSH public key path and Windows password
- Public IP allowed through the NSG
- Optional notification email

After provisioning, the summary includes the following.

- Windows VM name and public IP
- Linux VM name and public IP
- RDP command
- SSH command
- Log Analytics workspace
- Network security group name and resource ID
- Workspace overview link labeled Sentinel URL. Confirm Sentinel onboarding separately.

The deployment outputs `nsgName` and `nsgId` identify the network security group. If your lab setup asks for `nsgResourceId`, use the full `nsgId` and verify that it belongs to your lab resource group.

> [!IMPORTANT]
> The deployer no longer generates a password or writes `credentials.txt`. Older files remain on disk. If you used an earlier version, verify that you have the password saved before removing the old file.

## Connect to the Endpoints

### Windows

Use the Windows public IP and the administrator name you entered. Start Remote Desktop on Windows or use your RDP client. Sign in with the saved Windows password and verify the VM name. An open port alone does not prove sign-in.

```text
mstsc /v:<WINDOWS_PUBLIC_IP>
```

### Linux

From the Ubuntu VM's **Run command** pane, use RunShellScript to read the host fingerprint with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Compare that fingerprint with the host key shown by SSH. If it differs, stop and verify the VM and IP. Your personal key fingerprint is separate.

```bash
ssh -o HostKeyAlgorithms=ssh-ed25519 -o IdentitiesOnly=yes -i "$HOME/.ssh/adversarylab" <ADMIN_USERNAME>@<LINUX_PUBLIC_IP>
```

A local passphrase unlocks the private key. Ubuntu account passwords are disabled. In the guest, run `hostname` and compare it with the VM's computer name, which may differ from its resource name.

## Windows Blue Team Setup

For these optional steps, copy the `scripts` folder from your clone to the Windows guest and open an elevated PowerShell session in its parent directory. Review the scripts before running them.

`AdversaryLab-BlueTeam.ps1` manages:

- Sysmon
- PowerShell script block logging
- PowerShell module logging
- PowerShell transcription
- Windows audit policy
- Command-line capture for process creation events

### Interactive install

Run on the Windows VM as Administrator:

```powershell
.\scripts\AdversaryLab-BlueTeam.ps1 -Action Install
```

Install only Sysmon:

```powershell
.\scripts\AdversaryLab-BlueTeam.ps1 -Action Install -Component Sysmon
```

### Unattended install

Use `-Yes` to skip the confirmation prompt without forcing a reinstall:

```powershell
.\scripts\AdversaryLab-BlueTeam.ps1 -Action Install -Yes
```

Use `-Force` when you intentionally want to skip the prompt and reinstall selected components even if they are already present:

```powershell
.\scripts\AdversaryLab-BlueTeam.ps1 -Action Install -Component Sysmon -Force
```

This distinction matters when using `Invoke-AzVMRunCommand`: a run-command execution cannot answer an interactive `Read-Host` prompt.

### Verify locally

```powershell
.\scripts\AdversaryLab-BlueTeam.ps1 -Action Test
```

For Sysmon specifically:

```powershell
Get-Service Sysmon*

Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    StartTime = (Get-Date).AddMinutes(-30)
} |
Select-Object -First 10 TimeCreated, Id, ProviderName
```

### Windows Sysmon reboot note

On Windows 11, Sysmon installation can occasionally require one reboot before the service and event channel are fully available. If the Blue Team script reports that Sysmon did not start and requires a reboot, complete any Windows first-run setup that is blocking normal sign-in, reboot the VM, and rerun:

```powershell
.\scripts\AdversaryLab-BlueTeam.ps1 -Action Install -Component Sysmon
```

Do not treat this condition as an Azure Monitor or DCR failure. Verify Sysmon locally first.

## Linux Sysmon Setup

The Linux installer supports Ubuntu 24.04 and 22.04. Ubuntu 24.04 is the validated lab image.

Run `scripts/Install-SysmonLinux.sh` on the Linux VM as root. The Azure Run Command example runs from the cloned repository on your signed-in workstation.

Example through Azure Run Command:

```powershell
Invoke-AzVMRunCommand `
    -ResourceGroupName '<RESOURCE_GROUP>' `
    -VMName '<LINUX_VM_NAME>' `
    -CommandId 'RunShellScript' `
    -ScriptPath './scripts/Install-SysmonLinux.sh'
```

The script installs:

- Microsoft package repository
- `sysinternalsebpf`
- `sysmonforlinux` with a lab configuration
- `auditd` and `audispd-plugins`

It then enables the `sysmon` systemd service and prints recent local Sysmon events.

### Verify locally

```bash
systemctl status sysmon --no-pager
journalctl -u sysmon --no-pager -n 20
grep -i sysmon /var/log/syslog | tail -n 20
```

For an optional local test, review and copy [Test-LinuxTelemetry.sh](scripts/Test-LinuxTelemetry.sh) to the disposable Linux VM. Confirm `/tmp/adversarylab-linux-telemetry` is unused before running `sudo bash ./Test-LinuxTelemetry.sh`. The test removes that directory on exit. Local audit records require their own collection path if you need them in Log Analytics.

Sysmon for Linux writes XML-formatted events through syslog. AMA then forwards those records through the Linux DCR into the Log Analytics `Syslog` table.

## Verify End-to-End Telemetry

Run each check in the lab workspace. Substitute the full Azure VM IDs from the deployment outputs (`vmResourceId` and `linuxVmResourceId`). Use a time range covering the test. Confirm that the last record is newer than the action you are verifying.

### Both agents

```kusto
Heartbeat
| where TimeGenerated > ago(30m)
| where _ResourceId in~ ("<WINDOWS_VM_ID>", "<LINUX_VM_ID>")
| summarize LastSeen=max(TimeGenerated) by _ResourceId, Computer
```

Expect a recent row for each VM. Check event delivery separately.

### Windows base events

```kusto
Event
| where TimeGenerated > ago(30m)
| where _ResourceId =~ "<WINDOWS_VM_ID>"
| summarize Count=count(), LastSeen=max(TimeGenerated)
```

### Windows Sysmon

```kusto
Event
| where TimeGenerated > ago(30m)
| where _ResourceId =~ "<WINDOWS_VM_ID>"
| where Source == "Microsoft-Windows-Sysmon"
| summarize Count=count(), LastSeen=max(TimeGenerated)
```

### Linux base Syslog

```kusto
Syslog
| where TimeGenerated > ago(30m)
| where _ResourceId =~ "<LINUX_VM_ID>"
| summarize Count=count(), LastSeen=max(TimeGenerated)
```

### Linux Sysmon

```kusto
Syslog
| where TimeGenerated > ago(30m)
| where _ResourceId =~ "<LINUX_VM_ID>"
| where ProcessName =~ "sysmon"
| summarize Count=count(), LastSeen=max(TimeGenerated)
```

### Parse Sysmon for Linux XML

```kusto
Syslog
| where TimeGenerated > ago(30m)
| where _ResourceId =~ "<LINUX_VM_ID>"
| where ProcessName =~ "sysmon"
| where SyslogMessage contains "<EventID>"
| extend EventID = toint(extract(@"<EventID>(\d+)</EventID>", 1, SyslogMessage))
| extend User = extract(@"<Data Name=""User"">([^<]+)</Data>", 1, SyslogMessage)
| extend Image = extract(@"<Data Name=""Image"">([^<]+)</Data>", 1, SyslogMessage)
| extend CommandLine = extract(@"<Data Name=""CommandLine"">([^<]+)</Data>", 1, SyslogMessage)
| extend ParentImage = extract(@"<Data Name=""ParentImage"">([^<]+)</Data>", 1, SyslogMessage)
| project TimeGenerated, Computer, EventID, User, Image, CommandLine, ParentImage
| order by TimeGenerated desc
```

### Azure Activity

[Activity Log events](https://learn.microsoft.com/azure/azure-monitor/logs/data-ingestion-time) usually appear within 3–20 minutes. A [new diagnostic setting](https://learn.microsoft.com/azure/azure-monitor/data-collection/diagnostic-settings) may take up to 90 minutes to start forwarding data. Widen the query and time picker if your test falls outside the last hour.

```kusto
AzureActivity
| where TimeGenerated > ago(1h)
| where SubscriptionId =~ "<SUBSCRIPTION_ID>" and ResourceGroup =~ "<LAB_GROUP>"
| summarize Count=count(), LastSeen=max(TimeGenerated)
```

### VNet flow logs

Generate a connection to your own lab VM and record the UTC time. In Network Watcher, confirm the VNet ID, destination storage account and Traffic Analytics workspace. Look for a new blob under `insights-logs-flowlogflowevent` from an authorized network path. The template sets a ten-minute processing interval. Allow additional ingestion time.

```kusto
NTANetAnalytics
| where TimeGenerated > ago(2h)
| where FlowLogResourceId endswith "/<FLOW_LOG_NAME>"
| summarize Records=count(), LastSeen=max(TimeGenerated) by FlowLogResourceId
```

A missing table or empty result leaves delivery unverified. Check the [Traffic Analytics schema](https://learn.microsoft.com/azure/network-watcher/traffic-analytics-schema) and the flow log's workspace before retrying. The deployer does not test this table.

> [!NOTE]
> Azure Monitor ingestion is asynchronous. A DCR, DCR association, and running AMA prove configuration state; the queries above prove data-plane delivery. Initial heartbeat or event ingestion can lag behind resource deployment.

## Data Sources

### Windows

| Source | Destination |
|---|---|
| Security | `Event` |
| PowerShell Operational | `Event` |
| Windows Defender Operational | `Event` |
| System critical/error | `Event` |
| Sysmon Operational | `Event` |
| Performance counters | `Perf` |

### Linux

| Source | Destination |
|---|---|
| Syslog | `Syslog` |
| Sysmon for Linux through syslog | `Syslog` |

## Entra ID Logs

Configure Microsoft Entra diagnostic settings separately. [Initial delivery](https://learn.microsoft.com/entra/identity/monitoring-health/howto-configure-diagnostic-settings) can take up to three days after you configure the export. Verify the category and target workspace before waiting.

To add them manually:

1. Open **Microsoft Entra ID**
2. Open **Diagnostic settings**
3. Create a diagnostic setting
4. Select the desired logs, such as:
   - `AuditLogs`
   - `SignInLogs` (query `SigninLogs`)
   - `MicrosoftGraphActivityLogs`
5. Send them to the AdversaryLab Log Analytics workspace

## Cost Controls

The lab includes:

- Daily auto-shutdown for both VMs
- A monthly budget resource when a notification email is configured
- Configurable Log Analytics retention
- Separate VM sizes for Windows and Linux

Defaults:

| Resource | Default |
|---|---|
| Windows VM | `Standard_D2s_v4` |
| Linux VM | `Standard_B2s` |
| Auto-shutdown | 23:30 Eastern |
| Log Analytics retention | 30 days |
| Budget amount | 50 units of billing currency per month for the lab group, only with an email |
| Budget notification | 80% of configured budget |

The optional shutdown email applies to Windows only. Both machines have shutdown schedules by default. A budget sends alerts and does not cap spending. Deallocate both VMs between sessions and check disks, public IPs, storage and ingestion charges.

Actual Azure cost depends heavily on region, runtime, and Log Analytics ingestion volume. The Linux DCR currently collects all syslog facilities and severities, and the optional Windows tooling can enable broad PowerShell module logging, so telemetry volume should be reviewed if the lab is left running for long periods.

Use the Azure Pricing Calculator for current pricing rather than relying on a static monthly estimate.

## Security Considerations

- RDP and SSH are restricted to the public IP supplied during deployment
- Both VMs use system-assigned managed identities
- The flow log storage firewall denies unmatched network traffic. It allows the trusted Azure services exception for Network Watcher. This exception covers other trusted services too. The RDP/SSH IP is not added to the storage firewall. Direct blob browsing from your laptop can therefore fail even with a valid identity.
- After deployment, generate network traffic and verify fresh flow logs and Traffic Analytics data. Verify that a client outside the firewall cannot read blobs using otherwise valid authorization.
- Both endpoints have public IP addresses for lab accessibility
- This is a security testing environment, not a production reference architecture
- Offensive tooling should only be installed and used in environments you own or are explicitly authorized to test

## Cleanup

Before deployment and again before removal, check the subscription and list shared settings. Replace the region with the one you used. Save the original names privately.

```powershell
Get-AzContext
$region = Read-Host 'Azure region name, for example eastus'
Get-AzSubscriptionDiagnosticSetting | Format-Table Name, WorkspaceId
Get-AzNetworkWatcherFlowLog -NetworkWatcherName "NetworkWatcher_$region" -ResourceGroupName NetworkWatcherRG |
    Format-Table Name, TargetResourceId, StorageId
```

If no watcher exists yet, record that and check again after deployment. If a lookup fails for permissions, get help verifying ownership before deletion.

1. Save evidence and compare the lab group's inventory with the resources you created. This also applies after a failed deployment.
2. In the subscription Activity Log diagnostic settings, match the new `AzureActivity-Sentinel-…` entry to the **full lab workspace ID**. Remove only the dedicated export you created. Review any separate Entra export the same way. Preserve shared destinations.
3. In Network Watcher → Flow logs, match the new `<vnet-name>-flowlog` by **target VNet ID and storage account ID**. Delete only that flow log. Leave the watcher and `NetworkWatcherRG` in place.
4. Once every resource in the dedicated group is disposable, review the preview, then run the removal command separately and confirm the exact group.

```powershell
$group = Read-Host 'Dedicated lab group name'
Get-AzResource -ResourceGroupName $group | Format-Table Name, ResourceType
Remove-AzResourceGroup -Name $group -WhatIf
```

```powershell
Remove-AzResourceGroup -Name $group -Confirm
```

Verify the group disappears, repeat the shared settings inventory and compare it to your baseline. Check Cost Management again when billing data updates. Retire a lab-only key only after confirming no other VM depends on it.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for architecture and contribution guidance.

Useful contribution areas include:

- Additional Windows and Linux detections
- DCR tuning
- Detection validation scenarios
- Sysmon configuration improvements
- Attack simulation scripts
- Cost optimization
- Documentation

## Additional Resources

- [Microsoft Sentinel documentation](https://learn.microsoft.com/azure/sentinel/)
- [Azure Monitor Agent overview](https://learn.microsoft.com/azure/azure-monitor/agents/azure-monitor-agent-overview)
- [KQL quick reference](https://learn.microsoft.com/kusto/query/kql-quick-reference)
- [Windows security auditing](https://learn.microsoft.com/windows/security/threat-protection/auditing/security-auditing-overview)

> [!NOTE]
> Ready to start building detections? Join [Adversary Lab](https://www.skool.com/adversarylab/about).

## License

This project is licensed under the [MIT License](LICENSE).

> [!WARNING]
> This project is provided as-is for educational and authorized security testing only. Do not deploy or use it in a tenant or environment without permission.
