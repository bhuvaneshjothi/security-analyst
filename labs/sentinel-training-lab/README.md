# Microsoft Sentinel Training Lab: Setup Notes for Beginners

## Status

Setup is complete. The lab data is loaded and the first security incident is visible. Exercise 1 is in progress.

## Summary

This lab records the setup of the Microsoft Sentinel Training Lab in a personal Azure account that uses free credit. The notes are written for readers who are new to Microsoft 365 and Azure security tools. Each term is explained in the glossary below. Screenshots are stored in the `assets` folder.

## Plain-Language Overview

A company produces a large amount of activity records: who signed in, which files were opened, which network connections were made. A **SIEM** is a tool that collects these records in one place, searches them, and raises an alert when something looks like an attack.

Microsoft Sentinel is Microsoft's SIEM. The Training Lab fills a Sentinel workspace with practice data and ready-made detection rules. A learner can then practise the daily work of a security analyst: reading incidents, searching data, and tuning rules, without using a real company's data.

## Glossary

| Term | Plain meaning |
|---|---|
| **Azure** | Microsoft's cloud platform. It rents computers, storage, and tools by usage. |
| **Subscription** | The billing account in Azure. All resources belong to one subscription. |
| **Resource group** | A folder that holds related Azure resources, so they can be managed and deleted together. |
| **Tenant** | The organisation's identity space in Microsoft's cloud. User accounts live here. |
| **Log Analytics workspace** | A database in Azure that stores log records and can be searched. |
| **Microsoft Sentinel** | The SIEM. It is switched on inside a Log Analytics workspace. |
| **Microsoft Defender portal** | Microsoft's security website (security.microsoft.com). Sentinel is moving into it from the Azure portal. |
| **Defender XDR** | A Microsoft service that joins alerts from many security products into one view. |
| **Alert** | One warning that a detection rule produced. |
| **Incident** | A group of related alerts that describe one possible attack. |
| **Detection rule** | A saved search that runs on a schedule and raises an alert when it finds a match. |
| **KQL** | Kusto Query Language. The language used to search logs in Sentinel. |
| **Telemetry** | Raw activity records from systems, such as sign-in events or firewall logs. |
| **Watchlist** | A saved list, for example known bad IP addresses, that rules can compare against. |
| **Workbook** | A dashboard of charts and tables built from log data. |
| **Playbook** | An automatic response, built as an Azure Logic App, that runs when an incident appears. |
| **Automation account / runbook** | A service that runs scripts on a schedule. The lab uses it to load the sample data. |
| **Managed identity** | An account that an Azure service uses to sign in to other services, with no password to store. |
| **Role (RBAC)** | A set of permissions. A role is assigned to a user or service at a chosen scope. |
| **Deployment template** | A file that describes many Azure resources, so they can all be created in one step. |
| **Cloud Shell** | A command line that runs inside the Azure portal in a browser. |

## Environment

- Azure free account with credit
- One Log Analytics workspace with Microsoft Sentinel switched on, in one region
- The workspace connected to the Defender portal as the primary workspace

## Setup Steps

1. **Connected the workspace to the Defender portal.** Microsoft is retiring the Sentinel pages in the Azure portal, so the workspace was connected under the Defender portal settings and marked as the primary workspace.

   ![Workspace listed as Connected and Primary in the Defender portal](assets/01-workspace.png)
   *Figure 1. The workspace is connected and marked as the primary workspace.*

2. **Created a managed identity for the detection rules.** The lab creates its custom detection rules through a Microsoft service called Graph. The identity needed one permission, named `CustomDetection.ReadWrite.All`. The permission was granted with Azure CLI commands in Cloud Shell, and then checked.
3. **Deployed the lab from its template.** The lab is no longer installed from the Content hub. It is deployed from a template linked in the lab's own Onboarding guide.
4. **Confirmed the detection rules.** The rules named "Lab Stage ..." appeared in the Defender portal and were enabled.

   ![List of custom detection rules named Lab Stage](assets/08-detection-rules.png)
   *Figure 2. The lab's custom detection rules appear in the Defender portal and are enabled.*

5. **Loaded the sample data.** A runbook in the Automation account loads about 10 MB of practice data. The job finished with the status Completed.
6. **Checked the data.** A search across all tables showed new tables for Okta, GCP, MailGuard, CrowdStrike, and others.

   ![Query results listing the new lab tables](assets/19-deployement-succeed.png)
   *Figure 3. After the data load, the workspace lists new tables such as MailGuard, Okta, GCP, and CrowdStrike.*

7. **Gave the playbook permission.** The playbook's managed identity received the role Microsoft Sentinel Contributor on the resource group, so the playbook can read and change incidents.

   ![Role assignment list showing Microsoft Sentinel Contributor for the playbook](assets/22-new-logic-app.png)
   *Figure 4. The playbook's managed identity holds the role Microsoft Sentinel Contributor on the resource group.*

8. **Viewed the first incident.** The Incidents page listed a multi-stage incident that combined persistence and defense-evasion alerts.

   ![Incidents page with one multi-stage incident](assets/21-new-events.png)
   *Figure 5. The Incidents page lists a multi-stage incident that combines persistence and defense-evasion alerts.*


## What Went Wrong and How It Was Solved

### 1. The workspace name was rejected

- **What happened:** The first deployment failed at workspace creation.
- **Why:** The name field held text copied from the portal list, which included spaces and brackets. Azure allows only letters, numbers, and hyphens.
- **Fix:** The plain workspace name was entered.

![Top part of the deployment form with the workspace name containing spaces and brackets](assets/03-sentinel-project-creation.png)
*Figure 6. The deployment form. The workspace name field holds spaces and brackets.*

![Lower part of the deployment form](assets/04-sentinel-update.png)
*Figure 7. The rest of the same form, with the schedule times and the identity field.*

![Deployment error stating that the workspace name may contain only letters, numbers, and hyphens](assets/05-failed-dep.png)
*Figure 8. Azure rejected the workspace name.*

![Deployment form with the corrected workspace name](assets/16-retry-automaton-account.png)
*Figure 9. The form after the workspace name was corrected.*

### 2. The setup script reported a tenant mismatch

- **What happened:** The onboarding script stopped with a "tenant mismatch" message.
- **Why:** The script could not read the identity's tenant value, although both tenant IDs matched.
- **Fix:** The permission was granted with manual commands and then verified with a second command.

![Cloud Shell output of the onboarding script ending with a tenant mismatch message](assets/02-training-lab-extract.png)
*Figure 10. The onboarding script stopped at the tenant check.*

### 3. The sample data step failed: "Only one account is allowed per region"

- **What happened:** The data-loading step failed, even though the other steps worked.
- **Why:** The template creates two Automation accounts: one for the detection rules and one for the data loading. The free-credit subscription allowed only one Automation account in a region.

![Deployment with four of five steps succeeded and the data-loading step failed](assets/06-error-report.png)
*Figure 11. Four steps succeeded. The data-loading step, named ingestEvents, failed.*

**Checking whether any lab data had loaded.** A query in Advanced hunting returned no results. The same check on the workspace Logs page listed only two tables, both created by Azure itself.

![Advanced hunting page with the lab workspace selected](assets/07-search-query.png)
*Figure 12. Advanced hunting in the Defender portal, with the lab workspace selected.*

![Usage query in Advanced hunting with no results](assets/09-advanced-search.png)
*Figure 13. A usage query in Advanced hunting returned no results.*

![Workspace Logs page listing only AzureActivity and Usage](assets/10-ingestion-confirmation.png)
*Figure 14. Before the data load, the workspace held only the AzureActivity and Usage tables.*

**Reading the template.** The template was downloaded and checked in Cloud Shell. Two conditions explained how the steps depend on each other.

![Template check showing the data-loading step depends on the enable-ingestion setting](assets/11-sentinel-verification.png)
*Figure 15. The data-loading step runs only when ingestion is enabled, and it takes its region from the workspace location.*

![Template check showing the detection-rules step runs only when the identity field is not empty](assets/12-deployement-rules.png)
*Figure 16. The detection-rules step runs only when the identity field is not empty.*

**Wrong turn.** The first Automation account was deleted to free the space. The account was still present in the Automation Accounts list afterward, so the regional limit was still in effect.

![Resource group listing with one Automation account](assets/13-availbale-resources.png)
*Figure 17. The resource group held one Automation account.*

![Automation account selected for deletion](assets/14-restoring-automation-account.png)
*Figure 18. The Automation account was selected for deletion to free the regional limit.*

**Redeployment attempts.** The deployment was repeated with the identity field left empty, so the detection-rules step was skipped. The data-loading step still failed with the same message.

![Deployment form with the identity field empty and future start times](assets/15-redeployment.png)
*Figure 19. The form with the identity field empty and the schedule times set in the future.*

![Redeployment with the data-loading step failed and the detection-rules step absent](assets/17-depoyment-failed.png)
*Figure 20. The detection-rules step no longer appears, and the data-loading step failed again.*

![Error text stating that only one account is allowed per subscription and region](assets/18-redeployment-failure.png)
*Figure 21. The error text.*

- **Fix:** The existing account was reused. A copy of the template was made with the data-loading account name changed to the existing account's name. The deployment was then run with the detection-rules identity field left empty. The data-loading job then ran inside the existing account.

> **Important lesson:** Do not delete the Automation account that the first deployment creates. On a free account, it is the only one allowed in the region. Reuse it for the second deployment.

### 4. The wrong role was picked for the playbook

- **What happened:** The first role choice was Microsoft Sentinel Automation Contributor.
- **Why:** The lab's guide calls for Microsoft Sentinel Contributor, which lets the playbook read and update incidents.
- **Fix:** The role was changed and the assignment list was checked.

![Role assignment page with the Automation Contributor role and the playbook selected as member](assets/20-creation-of-logic-app.png)
*Figure 22. The role assignment page. The role shown here was replaced with Microsoft Sentinel Contributor.*

The commands used for the fixes are in [`artifacts/setup-commands.md`](artifacts/setup-commands.md), with account-specific values replaced by placeholders.

## Lessons Learned

- Portal menus change often. Older tutorials may not match the current screen.
- A green check in a form field shows that the field is filled in. It does not show that the value is correct.
- The top-level deployment error is general. The real cause is in the nested deployment.
- Reading the template made a safe fix possible. A condition in the template showed which parameter skips a step.
- Free accounts have limits on how many resources of one type can exist. Check existing resources before deleting any.
- Schedule start times must be in the future when a deployment runs.

## Cost and Cleanup Notes

- The lab data is small, and the lab itself costs little.
- A virtual machine in the same account is the largest cost. It should be stopped (deallocated) when it is not used.
- The free credit expires 30 days after the account was created. After that, services are disabled unless the account is upgraded.

## Exercises

| Exercise | Status | Notes |
|---|---|---|
| 1. Exploration: hunting across the data | In progress | [exercises/exercise-01-exploration.md](exercises/exercise-01-exploration.md) |
| 2 onward | Not started | |

## References

- Microsoft Sentinel Training Lab (Azure-Sentinel repository, Tools folder)
- Microsoft Learn: connect Microsoft Sentinel to the Microsoft Defender portal
- Microsoft Learn: upgrade an Azure free account
