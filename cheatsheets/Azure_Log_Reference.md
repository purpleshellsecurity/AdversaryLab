# Azure and Microsoft Entra log reference

Use the table name in the workspace query editor. An Azure diagnostic category, a product name and a Log Analytics table can have different names. Use the [v4 architecture](../img/AdversaryLab-Architecture.png) for this release. Older diagrams in this repository illustrate previous designs and use shorthand labels.

## What the deployment collects

| Scope | Configuration | Workspace table | First check |
|---|---|---|---|
| Both VMs | Azure Monitor Agent | `Heartbeat` | Match each VM resource ID and time. |
| Windows | Event channels selected by the Windows DCR | `Event` | Check EventLog, Source and EventID. Security events on this path land in Event. |
| Windows | Performance counters | `Perf` | Inspect ObjectName and CounterName. |
| Ubuntu | All Syslog facilities and severities | `Syslog` | Match Computer, ProcessName and SyslogMessage. |
| Subscription | Activity Log export enabled by default | `AzureActivity` | Match SubscriptionId, ResourceGroup, OperationNameValue and ActivityStatusValue. |
| VNet | Flow log to storage, Traffic Analytics enabled by default | `NTANetAnalytics` | Match FlowLogResourceId and time. Raw flow logs stay in storage. |

Sysmon installation is optional. Check the guest first and then verify the event in `Event` or `Syslog`. The deployment's health checks do not validate every source. See [delivery checks](../README.md#verify-end-to-end-telemetry).

## Microsoft Entra ID

Configure the tenant export separately. Select only categories required by your exercise and allowed by your tenant and license. Confirm the destination workspace before generating a test event.

| Diagnostic category | Query table | Evidence |
|---|---|---|
| AuditLogs | `AuditLogs` | Directory changes, initiator, target objects and result |
| SignInLogs | `SigninLogs` | Interactive user authentication |
| NonInteractiveUserSignInLogs | `AADNonInteractiveUserSignInLogs` | Background authentication on behalf of users |
| ServicePrincipalSignInLogs | `AADServicePrincipalSignInLogs` | Application authentication |
| ManagedIdentitySignInLogs | `AADManagedIdentitySignInLogs` | Azure managed identity authentication |
| ProvisioningLogs | `AADProvisioningLogs` | Provisioning operations and outcomes |
| MicrosoftGraphActivityLogs | `MicrosoftGraphActivityLogs` | Microsoft Graph requests and responses |

For a directory change, compare the operation, target object ID, initiator, result and UTC time with the tenant audit record. A role assignment at subscription or resource group scope is an Azure control-plane operation. Look in AzureActivity for that change.

See [Microsoft Entra diagnostic settings](https://learn.microsoft.com/entra/identity/monitoring-health/howto-configure-diagnostic-settings) and the [Azure Monitor table reference](https://learn.microsoft.com/azure/azure-monitor/reference/tables-index) for additional categories, including risk, federation and network access.

## Azure Activity Logs (Resource/Subscription Level)

Azure Activity Logs capture control plane operations and events at the Azure resource and subscription level. These logs are crucial for operational monitoring and governance.

| Category | Description | Primary Use Cases |
|----------|-------------|-------------------|
| **Administrative** | Control plane operations including resource creation, updates, deletions, and configuration changes | Track resource changes, compliance auditing, change management, operational monitoring |
| **Security** | Security-related events, alerts, and security center notifications | Security monitoring, threat detection, compliance reporting, incident response |
| **ServiceHealth** | Azure service health notifications, planned maintenance, and service incidents | Service availability monitoring, incident response planning, SLA tracking, maintenance scheduling |
| **Alert** | Azure Monitor alert activations, resolutions, and state changes | Alert management, performance monitoring, automated response tracking, alert effectiveness analysis |
| **Recommendation** | Azure Advisor recommendations for cost, performance, security, and reliability | Cost optimization initiatives, performance improvements, security hardening, operational excellence |
| **Policy** | Azure Policy evaluation results, compliance states, and enforcement actions | Compliance monitoring, governance enforcement, policy effectiveness measurement, regulatory reporting |
| **Autoscale** | Azure autoscale operations, scaling decisions, and capacity adjustments | Performance optimization, cost management, capacity planning, scaling effectiveness analysis |
| **ResourceHealth** | Resource-specific health events, availability status, and degradation alerts | Resource availability monitoring, proactive troubleshooting, maintenance planning, SLA monitoring |

## Check the destination

Open the subscription Activity Log export and compare its workspace resource ID with the lab. Use the tenant's own diagnostic settings for identity logs. Follow the VM's DCR association for operating system events. For VNet traffic, inspect both the storage destination and the Traffic Analytics workspace. Record the test time and source ID before checking delivery. Preserve shared settings during [cleanup](../README.md#cleanup).
