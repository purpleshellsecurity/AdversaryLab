# Contributing to Adversary Lab

Thanks for your interest in contributing! This document covers the architecture and guidelines for making changes.

## Architecture Overview

The lab is a dual-endpoint Azure environment orchestrated by `adversary_lab_deploy.ps1`.

```text
adversary_lab_deploy.ps1
    │
    ├── main.bicep                         # Resource-group scope
    │   ├── networking.bicep              # VNet, NSG, Windows/Linux public IPs
    │   ├── storage.bicep                 # Flow-log storage
    │   ├── log_analytics.bicep           # Shared Log Analytics workspace
    │   ├── vm.bicep                      # Windows 11 endpoint
    │   ├── linux_vm.bicep                # Ubuntu 24.04 endpoint
    │   ├── vm_monitoring.bicep           # Windows AMA + DCR
    │   ├── linux_vm_monitoring.bicep     # Linux AMA + Syslog DCR
    │   └── sentinel.bicep                # Microsoft Sentinel
    │
    ├── main_subscription.bicep           # Azure Activity diagnostic settings
    │
    └── modules/network_monitoring.bicep  # Subscription-scope flow-log orchestration
        └── network_monitoring_flowlog.bicep
            # Flow-log resource in NetworkWatcherRG
```

The endpoint monitoring paths are intentionally separate:

- Windows AMA uses a Windows DCR and sends `Microsoft-Event` and `Microsoft-Perf` to Log Analytics.
- Linux AMA uses a Linux DCR and sends `Microsoft-Syslog` to Log Analytics.
- Sysmon for Linux is collected through syslog.
- Azure Activity is configured at subscription scope.
- VNet Flow Logs are hosted under Network Watcher and use the lab storage account plus Traffic Analytics.

## Module Dependency Layers

```text
Layer 4: Cost Management
  └── Budget alert

Layer 3: Monitoring
  ├── sentinel.bicep ───────────────► log_analytics
  ├── vm_monitoring.bicep ──────────► Windows VM + log_analytics
  ├── linux_vm_monitoring.bicep ────► Linux VM + log_analytics
  └── network_monitoring.bicep ─────► VNet + storage + log_analytics

Layer 2: Compute
  ├── vm.bicep ─────────────────────► networking
  └── linux_vm.bicep ───────────────► networking

Layer 1: Foundation
  ├── networking.bicep
  ├── storage.bicep
  └── log_analytics.bicep
```

### Layer Rules

| Layer | Can Depend On | Examples |
|-------|---------------|----------|
| 1 | Nothing | VNet, storage, Log Analytics |
| 2 | Layer 1 | Windows/Linux VMs |
| 3 | Layers 1-2 | AMA, DCRs, Sentinel, flow logs |
| 4 | Layers 1-3 | Cost controls and alerting |

## Adding a New Module

### 1. Determine the layer

Ask: "What existing resources does this need?"
- Needs nothing → Layer 1
- Needs networking/storage → Layer 2
- Needs VM or workspace → Layer 3

### 2. Create the module

```
modules/
└── your_module.bicep
```

Standard module structure:
```bicep
// Layer N: Category - Description
// Dependencies: list what it needs

param location string
param namePrefix string
// ... other params

// Resources
resource myResource 'Microsoft.Something/resource@version' = {
  // ...
}

// Outputs (anything other modules or the user needs)
output resourceId string = myResource.id
```

### 3. Wire it up in main.bicep

```bicep
module yourModule 'modules/your_module.bicep' = {
  name: 'your-module-${resourceSuffix}'
  params: {
    location: location
    namePrefix: uniqueNamePrefix
    // Pass outputs from dependencies
    someDependency: otherModule.outputs.something
  }
}
```

### 4. Add outputs if needed

If the deployment script or users need values from your module, add them to the outputs section in `main.bicep`.

## Subscription-Scope Resources

Some resources must deploy at subscription scope. Azure Activity diagnostic settings are deployed by `main_subscription.bicep`; VNet Flow Logs are orchestrated separately through `modules/network_monitoring.bicep`, which targets `NetworkWatcherRG`.

Example: `network_monitoring.bicep` deploys to NetworkWatcherRG, so it's called as a separate subscription-level deployment in `adversary_lab_deploy.ps1`.

## Scripts Guidelines

The optional scripts run inside the appropriate guest after infrastructure deployment. Review them before use.

### Script Organization
- `AdversaryLab-BlueTeam.ps1` owns Windows defensive tooling lifecycle with `-Action Install|Remove|Test`.
- `AdversaryLab-RedTeam.ps1` owns offensive-tool lifecycle with the same action model.
- `Install-SysmonLinux.sh` bootstraps Sysmon for Linux and auditd on the Ubuntu endpoint.
- `Test-LinuxTelemetry.sh` exercises local collection on a disposable Linux guest. Verify workspace ingestion separately.

### Script Standards
- Include comment-based help (`.SYNOPSIS`, `.DESCRIPTION`, `.PARAMETER`, `.EXAMPLE`)
- Support `-WhatIf` for destructive operations
- Require administrator access for changes inside Windows guests. Keep local validation runnable without elevation.
- Use consistent status output functions

## Testing Changes

From the repository root, run these checks in PowerShell 7 with standalone Bicep and OpenSSH on PATH. The tests read compiled JSON next to the modules. Keep generated JSON out of commits.

```powershell
$templates = Get-Item ./main.bicep, ./main_subscription.bicep
$templates += Get-ChildItem ./modules/*.bicep
foreach ($file in $templates) {
    bicep build $file.FullName
    if ($LASTEXITCODE) { throw "Build failed for $file" }
}
./tests/Test-DeploymentInputs.ps1
if ($LASTEXITCODE) { throw 'Deployment input test failed' }
```

For an Azure preview, use an existing disposable group after checking your Az context. Supply a dedicated public key and the single management IPv4 address. This preview covers only group scope.

```powershell
$preview = @{
    ResourceGroupName = Read-Host 'Test group'
    TemplateFile = './main.bicep'
    adminUsername = Read-Host 'Lab username'
    adminPassword = Read-Host 'Windows password' -AsSecureString
    linuxSshPublicKey = (Get-Content "$HOME/.ssh/adversarylab.pub" -Raw).Trim()
    myIP = Read-Host 'Management IPv4'
}
New-AzResourceGroupDeployment @preview -WhatIf
Remove-Variable preview
```

## Pull request and release checklist

- [ ] Keep module dependencies explicit. Document new inputs, outputs and scope in the README and [migration guide](docs/v4.md).
- [ ] Check the [workflow](.github/workflows/validate.yaml) at the proposed commit. Review the Checkov report separately because the scan uses soft fail.
- [ ] Follow the [quick start](README.md#quick-start) in an isolated subscription. Verify both logins, NSG outputs, the storage firewall, scoped telemetry and cleanup. Separate pending or untested results from passes.
- [ ] Check links and examples, update [CHANGELOG.md](CHANGELOG.md) and flag incompatible changes. Exclude secrets and private test results.
- [ ] After merge, verify main CI and target the tested commit when creating a release. The validation workflow does not publish tags.
- [ ] Extract the tagged source archive in an empty directory. Confirm the PowerShell entry point, both templates, all modules and optional scripts are present. Test any separate course package against the same revision.
