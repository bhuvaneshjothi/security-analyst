# Exercise 1 — Exploration: Hunting Across Your Data

**Platform:** Microsoft Sentinel with the Microsoft Defender XDR portal and Advanced Hunting  
**Level:** Beginner  
**Status:** Completed  
**Evidence:** `../../assets/exercise-01/`  
**KQL library:** `../../queries/exercise-01/`

## 1. Objective

The objective was to become familiar with the security telemetry ingested into the lab workspace, investigate endpoint, network, identity, and cloud events, combine selected events into a cross-source timeline, and turn a hunting pattern into a scheduled custom detection rule.

This exercise follows a practical SOC workflow:

1. Discover what telemetry is available.
2. Explore each security data source and understand its events.
3. Identify patterns that merit further investigation.
4. Correlate selected events across sources.
5. Convert a repeatable pattern into a detection rule.
6. Validate that the rule creates alerts and associates them with affected devices.

> **Interpretation note:** The lab uses pre-recorded telemetry. The findings are evidence of patterns in the training dataset. They are not, by themselves, proof of a real compromise or proof that all events were caused by one actor.

## 2. Environment and prerequisites

Before starting Exercise 1, the following were verified:

- The Azure subscription and lab resource group were available.
- The Microsoft Sentinel Training Lab deployment completed.
- The Microsoft Defender portal and Advanced Hunting query editor were accessible.
- Training tables were present and contained events.
- The Log Analytics workspace was onboarded to Microsoft Defender XDR and configured as the primary workspace.
- The user-assigned managed identity `SentinelDetectionRulesIdentity` existed.
- Its Microsoft Graph application permission `CustomDetection.ReadWrite.All` was verified.
- The lab operator had the Owner role on the target resource group.

Microsoft Sentinel Data Lake was **deferred** because it was not required for this exercise. The `CommonSecurityLog` table was observed on the Analytics tier with 90 days of retention.

The Advanced Hunting time selector needed to be set to **Last 90 days** for the historical training events to appear in the exploratory queries. The multi-tactic historical hunt later used an explicit 1004-hour filter because the original four-hour hunt window did not include the pre-recorded events.

## 3. Evidence and query index

All screenshot files belong in `../../assets/exercise-01/`. KQL scripts are stored separately in `../../queries/exercise-01/`.

| Step | Activity | Screenshot |
|---|---|---|
| 1 | Discover tables | `01-discover-tables.png` |
| 2.1 | CrowdStrike alert summary | `02-crowdstrike-alert-summary.png` |
| 2.2 | CrowdStrike device timeline | `03-crowdstrike-device-timeline.png` |
| 3.1 | Palo Alto traffic overview | `04-palo-alto-traffic-overview.png` |
| 3.2 | Palo Alto blocked traffic | `05-palo-alto-blocked-traffic.png` |
| 4.1 | Okta event overview | `06-okta-event-overview.png` |
| 4.2 | Okta failed-login hunt | `07-okta-failed-logins.png` |
| 5 | AWS CloudTrail overview | `08-aws-cloudtrail-overview.png` |
| 6 | Cross-source timeline | `09-cross-source-attack-timeline-1.png`, `09-cross-source-attack-timeline-02.png` |
| 7 | Multi-tactic historical hunt query | `10-multi-tactic-detection-query.png` |
| 7 | Four-device hunt results | `11-multi-tactic-detection-results.png` |
| 8 | Detection rule configuration | `12-custom-detection-rule-configuration-01.png`, `12-custom-detection-rule-configuration-02.png` |
| 8 | Alert settings and entity mapping | `13-alert-settings-entity-mapping.png` |
| 8 | Incident settings | `14-incident-settings.png` |
| 8 | Automated actions | `15-automated-actions.png` |
| 8 | Detection scope | `16-detection-rule-scope.png` |
| 8 | Final review | `17-review-and-create.png` |
| 9 | Created rule and triggered alerts | `18-custom-detection-rule-created.png` |

### Step 1 — Discover available tables

**Query:** [01-discover-tables.kql](../../queries/exercise-01/01-discover-tables.kql)

```kusto
search *
| summarize EventCount = count() by $table
| sort by EventCount desc
```

The query searched the available data and counted events by table. It returned **37 tables with events**, confirming that the deployed lab contained telemetry to investigate.

**KQL concepts:** `search *` searches across tables; `summarize` aggregates rows; `count()` counts records; `$table` identifies the table; `sort` orders the results.

![Table discovery](../../assets/exercise-01/01-discover-tables.png)

### Step 2 — Explore CrowdStrike endpoint data

#### Step 2.1 — Alert summary

**Query:** [02-crowdstrike-alert-summary.kql](../../queries/exercise-01/02-crowdstrike-alert-summary.kql)

The query grouped CrowdStrike alerts by alert name, severity, and MITRE ATT&CK tactic. It returned **nine grouped result rows**. High-severity activity and the Defense Evasion tactic were among the observed results.

This is an initial triage view: an analyst can see which alert types and tactics appear most often before drilling into individual devices. A grouped row is not a separate table or necessarily a single alert.

![CrowdStrike alert summary](../../assets/exercise-01/02-crowdstrike-alert-summary.png)

#### Step 2.2 — Device timeline

**Query:** [03-crowdstrike-device-timeline.kql](../../queries/exercise-01/03-crowdstrike-device-timeline.kql)

The query extracted a `DeviceName` value from `DisplayName`, grouped the data by device, and calculated:

- `AlertCount` — number of alerts per device.
- `Tactics` — distinct tactics observed for the device.
- `FirstAlert` and `LastAlert` — earliest and latest event timestamps in the group.

With the Advanced Hunting time selector set to **Last 90 days**, the query returned **eight device rows** in the lab session.

This type of endpoint-level aggregation helps analysts prioritize devices with repeated or varied security alerts. Multiple tactics on one device are a reason to investigate further, not an automatic verdict that the device is compromised.

![CrowdStrike device timeline](../../assets/exercise-01/03-crowdstrike-device-timeline.png)

### Step 3 — Explore Palo Alto firewall traffic

#### Step 3.1 — Traffic overview

**Query:** [04-palo-alto-traffic-overview.kql](../../queries/exercise-01/04-palo-alto-traffic-overview.kql)

The query filtered `CommonSecurityLog` to Palo Alto Networks events and summarized the number of events and distinct source and destination IP addresses by `Activity`.

Observed activity counts:

| Activity | Events |
|---|---:|
| `drop` | 125 |
| `end` | 23 |
| `spyware` | 1 |

The `drop` activity was the most frequent in the returned results. This is useful for a first look at firewall outcomes and traffic categories. The event count alone does not identify whether the blocked traffic was malicious.

![Palo Alto traffic overview](../../assets/exercise-01/04-palo-alto-traffic-overview.png)

#### Step 3.2 — Blocked traffic by source IP

**Query:** [05-palo-alto-blocked-traffic.kql](../../queries/exercise-01/05-palo-alto-blocked-traffic.kql)

The query filtered Palo Alto events to `drop`, `deny`, and `reset-both`, then grouped the results by `SourceIP`. It counted blocked events and distinct destination ports per source and returned the top ten sources.

The lab query returned **one source-IP result row**. This indicates that only one source IP appeared in the matching result set for the selected data and time range. It does not, on its own, establish scanning or malicious intent.

![Palo Alto blocked traffic](../../assets/exercise-01/05-palo-alto-blocked-traffic.png)

### Step 4 — Explore Okta identity events

#### Step 4.1 — Event overview

**Query:** [06-okta-event-overview.kql](../../queries/exercise-01/06-okta-event-overview.kql)

The query grouped Okta records by `EventOriginalType` and `OriginalOutcomeResult`.

Two results explicitly observed during the lab were:

| Event type | Outcome | Count |
|---|---|---:|
| `user.authentication.auth_via_mfa` | `SUCCESS` | 10 |
| `policy.evaluate_sign_on` | `ALLOW` | 9 |

This provides a quick view of authentication and policy activity. `SUCCESS` and `ALLOW` are different source outcome values and should be interpreted in the context of their respective event types.

![Okta event overview](../../assets/exercise-01/06-okta-event-overview.png)

#### Step 4.2 — Failed authentication hunt

**Query:** [07-okta-failed-logins.kql](../../queries/exercise-01/07-okta-failed-logins.kql)

The query filtered for `OriginalOutcomeResult == "FAILURE"`, grouped by `ActorUsername`, and calculated failed attempt counts, distinct source IPs, and observed countries.

**Result:** No matching records were returned in the selected 90-day time range. This is a valid negative finding: the query did not identify failed authentication events matching this exact filter. It does not prove that the identity environment had no suspicious activity. The later cross-source timeline included MFA factor reset, update, and deactivation events.

![Okta failed-login hunt](../../assets/exercise-01/07-okta-failed-logins.png)

### Step 5 — Explore AWS CloudTrail

**Query:** [08-aws-cloudtrail-overview.kql](../../queries/exercise-01/08-aws-cloudtrail-overview.kql)

The query grouped CloudTrail events by `EventName` and `EventSource`, sorted them by frequency, and returned the top 15 event types.

The 15 displayed event types accounted for **29 events** in total:

| Event name | AWS service | Count |
|---|---|---:|
| `ConsoleLogin` | `signin.amazonaws.com` | 7 |
| `GetObject` | `s3.amazonaws.com` | 4 |
| `DescribeInstances` | `ec2.amazonaws.com` | 3 |
| `DescribeSecurityGroups` | `ec2.amazonaws.com` | 2 |
| `PutObject` | `s3.amazonaws.com` | 2 |
| `ListUsers` | `iam.amazonaws.com` | 2 |
| `ListBuckets` | `s3.amazonaws.com` | 1 |
| `CreateUser` | `iam.amazonaws.com` | 1 |
| `AttachUserPolicy` | `iam.amazonaws.com` | 1 |
| `AuthorizeSecurityGroupIngress` | `ec2.amazonaws.com` | 1 |
| `CreateAccessKey` | `iam.amazonaws.com` | 1 |
| `StopLogging` | `cloudtrail.amazonaws.com` | 1 |
| `DescribeTrails` | `cloudtrail.amazonaws.com` | 1 |
| `RunInstances` | `ec2.amazonaws.com` | 1 |
| `GetBucketAcl` | `s3.amazonaws.com` | 1 |

Operations such as `CreateUser`, `AttachUserPolicy`, and `CreateAccessKey` deserve review because they change identity or credential state. `StopLogging` is particularly important to investigate because it changes CloudTrail logging. `AuthorizeSecurityGroupIngress` also merits review because it modifies inbound network access.

These API calls are not automatically malicious. A real investigation would validate the caller identity, source address, request parameters, approved change records, and surrounding activity.

**Not performed:** The separate AWS failed-operations query using `ErrorCode` was skipped and is not claimed as a completed investigation.

![AWS CloudTrail overview](../../assets/exercise-01/08-aws-cloudtrail-overview.png)

### Step 6 — Build a cross-source timeline with `union`

**Query:** [09-cross-source-attack-timeline.kql](../../queries/exercise-01/09-cross-source-attack-timeline.kql)

The query combined selected records from four independent tables:

1. CrowdStrike high- and critical-severity alerts.
2. Palo Alto events classified as `THREAT`.
3. Okta MFA or deactivation-related events.
4. Selected AWS IAM and CloudTrail administrative operations.

Each subquery used `project` to return a common set of columns: `TimeGenerated`, `Source`, `Activity`, and `Severity`. The final `sort by TimeGenerated asc` placed the combined records in chronological order.

**Observed result:** The query returned **62 events** and included all four sources. The displayed activity ran from approximately **7:45:03 PM to 7:47:42 PM on December 26, 2026**.

Selected events visible in the timeline included:

| Approx. time | Source | Activity observed |
|---|---|---|
| 7:45:03 PM | Okta | MFA authentication, factor reset, factor update, and factor deactivation events |
| 7:47:08 PM | AWS | `CreateAccessKey`, `AttachUserPolicy`, `StopLogging`, and `CreateUser` |
| 7:47:25 PM | Palo Alto | `spyware` |
| 7:47:42 PM | CrowdStrike | Credential dumping, malicious PowerShell, security-tool tampering, C2, ransomware, and lateral-movement alerts |

#### Why use `union` in a SOC investigation?

The Kusto `union` operator appends rows from two or more tabular expressions into a combined result. It is useful when telemetry is stored in separate tables but an analyst wants a common view of selected activity.

In this exercise:

- `union` combined the four sources.
- `where` restricted each source to events of interest.
- `project` standardized the output fields.
- `sort` created the chronological view.

A unified timeline is useful during incident triage and threat hunting when an analyst needs to compare endpoint, firewall, identity, and cloud activity around the same period.

**Important limitation:** `union` does not prove that the events are related, identify a common actor, or perform entity correlation automatically. The events in this lab appeared close together in time, but stronger correlation would require common identifiers such as user, host, IP address, cloud principal, or event/session IDs. The `Severity` column also retained source-native values (`INFO`, `WARN`, numeric values, `High`, `Critical`); it was not normalized to a common severity scale.

![Cross-source timeline, part 1](../../assets/exercise-01/09-cross-source-attack-timeline-1.png)

![Cross-source timeline, part 2](../../assets/exercise-01/09-cross-source-attack-timeline-02.png)

### Step 7 — Build the multi-tactic historical hunting query

**Query:** [10-multi-tactic-detection-hunt.kql](../../queries/exercise-01/10-multi-tactic-detection-hunt.kql)

The initial four-hour hunting filter returned no historical records. Because the training data was pre-recorded, the hunt window was expanded to `ago(1004h)` to include the historical events. This was a lab-specific investigation window of approximately 41 days and 20 hours.

The query:

- Filters to Critical and High CrowdStrike alerts.
- Derives a device name from `DisplayName`.
- Groups by `DeviceName` and `AgentId`.
- Counts distinct tactics with `dcount(Tactic)`.
- Collects distinct tactics and up to ten alert names with `make_set()`.
- Calculates first and last alert timestamps.
- Keeps devices with at least three distinct tactics.
- Projects a timestamp and a generated `ReportId` value.

**Observed result:** Four devices matched the query. For `win11a`, the result showed **24 alerts** across **five tactics**:

- Execution
- Credential Access
- Command and Control
- Defense Evasion
- Impact

The alert names included User Execution: Malicious File, Credential Dumping via LSASS, NetworkConnect C2, C2 Beacon Detected, Security Tool Tamper Attempt, Malicious PowerShell Execution, and Ransomware Behavior.

The `FirstSeen` and `LastSeen` values shown for `win11a` were both December 26, 2026, 7:47:42 PM. This reflects the timestamps returned by the lab data; it should not be expanded into an unsupported multi-minute sequence.

`dcount()` is an approximate distinct-count aggregation. `make_set()` returns an array of distinct values; its ordering is not guaranteed. The `ReportId` in this lab query is generated by hashing the device name and first-seen timestamp, giving the aggregated result a repeatable identifier for that grouping. It is not the original CrowdStrike event ID.

![Multi-tactic detection query](../../assets/exercise-01/10-multi-tactic-detection-query.png)

![Multi-tactic detection results](../../assets/exercise-01/11-multi-tactic-detection-results.png)

### Step 8 — Create the custom detection rule

**Saved rule query:** [11-multi-tactic-detection-rule.kql](../../queries/exercise-01/11-multi-tactic-detection-rule.kql)

The historical hunt and the scheduled rule were intentionally kept separate:

- The historical hunt used `TimeGenerated > ago(1004h)` to find older training records.
- The scheduled detection query omitted that explicit historical filter. The wizard was configured for an hourly frequency and a four-hour lookback.
- The wizard indicated that the new rule would query 30 days of data on its initial run.

The rule was configured as follows:

| Setting | Configuration |
|---|---|
| Detection name | `Lab Stage E1 - Multi-Tactic Compromise on Single Device` |
| Description | Detects when a single endpoint has CrowdStrike alerts spanning three or more MITRE ATT&CK tactics |
| Workspace | Training Log Analytics workspace |
| Frequency | Every hour |
| Lookback | 4 hours |
| Severity | High |
| MITRE ATT&CK tactics | Command and Control, Credential Access, Defense Evasion, Execution, Impact |
| Impacted asset | Device, with the `DeviceName` query column mapped to the HostName identifier |
| Event grouping | Trigger an alert for each event |
| Incident correlation | Included in correlation |
| Alert grouping | No additional alert grouping configured |
| Automated actions | None configured |
| Sentinel scope | No scoping applied |

The query retained `TimeGenerated` (set to `FirstSeen`) and a generated `ReportId` in the projected result. The rule's initial evaluation successfully generated alerts for the historical lab data.

![Detection rule configuration, part 1](../../assets/exercise-01/12-custom-detection-rule-configuration-01.png)

![Detection rule configuration, part 2](../../assets/exercise-01/12-custom-detection-rule-configuration-02.png)

![Alert settings and entity mapping](../../assets/exercise-01/13-alert-settings-entity-mapping.png)

![Incident settings](../../assets/exercise-01/14-incident-settings.png)

![Automated actions](../../assets/exercise-01/15-automated-actions.png)

![Detection rule scope](../../assets/exercise-01/16-detection-rule-scope.png)

![Final rule review](../../assets/exercise-01/17-review-and-create.png)

### Step 9 — Verify the rule and triggered alerts

The rule was created successfully and the rule details page showed four High-severity alerts, each associated with a device:

| Device | Alert severity | Initial status shown |
|---|---|---|
| `win11a` | High | New |
| `dev-ws01` | High | New |
| `win11d` | High | New |
| `srv-file01` | High | New |

This validated the end-to-end workflow: the query matched grouped endpoint activity, the custom rule ran its initial evaluation, and Defender generated separate alerts associated with the impacted devices.

The rule details view initially displayed four tactic labels in its alert summary. The final rule configuration was subsequently checked and confirmed to include the fifth tactic, Impact. The hunting result for `win11a` showed five tactics. Keep this distinction in mind when reviewing screenshots captured at different points in the configuration process.

![Created custom detection rule and triggered alerts](../../assets/exercise-01/18-custom-detection-rule-created.png)

## 4. Key KQL concepts learned

| KQL operator/function | How it was used |
|---|---|
| `search *` | Discover tables with available events |
| `where` | Filter records by vendor, severity, activity, outcome, or time |
| `extend` | Create a calculated `DeviceName` column |
| `summarize` | Aggregate events into groups |
| `count()` | Count records in each group |
| `dcount()` | Estimate distinct values, such as tactics, IPs, or ports |
| `make_set()` | Collect distinct values into an array |
| `project` | Select and rename columns for output or correlation |
| `union` | Append rows from multiple data sources |
| `sort` | Order results, including chronological ordering |
| `take` | Limit the number of returned rows |
| `ago()` | Express a relative time window |
| `hash_sha256()` | Generate a hash-based identifier for an aggregated result |

## 5. Where this scenario is used in practice

This exercise represents several common SOC activities:

- **Initial triage:** Discover which tables and data sources are available before investigating an alert.
- **Endpoint threat hunting:** Identify devices with alerts spanning multiple tactics or repeated high-severity activity.
- **Network investigation:** Review firewall outcomes, blocked sources, destination ports, and threat events.
- **Identity investigation:** Review authentication outcomes and changes to MFA factors.
- **Cloud security monitoring:** Investigate IAM changes, access-key creation, security-group changes, and audit-logging changes.
- **Cross-platform investigation:** Create a common timeline from multiple telemetry sources, then enrich the investigation with shared entities and identifiers.
- **Detection engineering:** Convert a repeatable hunt into a scheduled rule that produces alerts for analyst review.

## 6. Lessons learned and limitations

1. **Time range matters.** The exploratory queries needed the Advanced Hunting selector set to Last 90 days. The original four-hour historical hunt did not include the pre-recorded event timestamps, so the investigative query was expanded to 1004 hours.
2. **Do not confuse hunting and scheduled detection windows.** The 1004-hour filter was used to discover historical lab activity. The saved rule used an hourly frequency and four-hour lookback, with a 30-day initial evaluation as shown by the wizard.
3. **A negative query result is still a finding.** The Okta failed-login query returned no matching records, while other MFA-related events appeared in the cross-source timeline.
4. **A timeline is not proof of causation.** `union` combines rows; it does not establish a common attacker or causal relationship. Additional entity correlation is needed.
5. **Severity values were source-native.** The cross-source query standardized the column name, not the meaning or scale of each source's severity field.
6. **Alert counts need context.** A high count or multiple tactics should trigger investigation, not an automatic incident conclusion.
7. **Detection output should be tested.** The custom detection was verified by confirming that four High-severity alerts were created and associated with devices.
8. **Automation was deliberately left out.** The exercise focused on detecting and investigating activity, not automatically isolating or remediating devices.

## 7. Completion summary

Exercise 1 demonstrated a complete introductory workflow from telemetry discovery to scheduled detection:

- 37 tables with events discovered.
- CrowdStrike, Palo Alto, Okta, and AWS data explored.
- 62 cross-source events displayed in one chronological timeline.
- Four endpoints matched the multi-tactic hunting query.
- A scheduled High-severity custom detection rule was created.
- Four High-severity alerts were generated for `win11a`, `dev-ws01`, `win11d`, and `srv-file01`.

The AWS failed-operations query was not performed, and Microsoft Sentinel Data Lake was deferred. Neither is represented as completed work in this report.

## 8. References

- [Microsoft Defender XDR Advanced Hunting overview](https://learn.microsoft.com/defender-xdr/advanced-hunting-overview)
- [Kusto `union` operator](https://learn.microsoft.com/kusto/query/union-operator)
- [Kusto `summarize` operator](https://learn.microsoft.com/kusto/query/summarize-operator)
- [Kusto `dcount()` aggregation](https://learn.microsoft.com/kusto/query/dcount-aggregation-function)
- [Kusto `make_set()` aggregation](https://learn.microsoft.com/kusto/query/make-set-aggregation-function)
- [Create custom detection rules in Microsoft Defender XDR](https://learn.microsoft.com/defender-xdr/custom-detection-rules)
