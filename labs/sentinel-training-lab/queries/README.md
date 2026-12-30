# KQL query library

Exercise-specific KQL is stored in a subfolder under `queries/`. The scripts are intended to be opened and run in the relevant Microsoft Defender XDR Advanced Hunting environment. Table names and columns depend on the lab's data connectors and schema.

## Exercise 1 — Exploration

| # | Query | Purpose |
|---|---|---|
| 01 | [Discover tables](exercise-01/01-discover-tables.kql) | Inventory tables that contain events |
| 02 | [CrowdStrike alert summary](exercise-01/02-crowdstrike-alert-summary.kql) | Group alerts by name, severity, and tactic |
| 03 | [CrowdStrike device timeline](exercise-01/03-crowdstrike-device-timeline.kql) | Aggregate alerts and tactics by device |
| 04 | [Palo Alto traffic overview](exercise-01/04-palo-alto-traffic-overview.kql) | Summarize traffic by firewall activity |
| 05 | [Palo Alto blocked traffic](exercise-01/05-palo-alto-blocked-traffic.kql) | Identify top source IPs in blocked traffic |
| 06 | [Okta event overview](exercise-01/06-okta-event-overview.kql) | Group identity events by type and outcome |
| 07 | [Okta failed logins](exercise-01/07-okta-failed-logins.kql) | Hunt failed authentication by user |
| 08 | [AWS CloudTrail overview](exercise-01/08-aws-cloudtrail-overview.kql) | Summarize common AWS API operations |
| 09 | [Cross-source timeline](exercise-01/09-cross-source-attack-timeline.kql) | Union selected events from four sources |
| 10 | [Multi-tactic historical hunt](exercise-01/10-multi-tactic-detection-hunt.kql) | Find endpoints with at least three tactics in the historical dataset |
| 11 | [Multi-tactic detection rule](exercise-01/11-multi-tactic-detection-rule.kql) | Query saved in the scheduled custom detection |

The AWS failed-operations query from the original exercise was **not run** and is therefore not included as a completed query. The historical hunt and scheduled detection are separate files because they use different time-window behaviour and serve different purposes.
