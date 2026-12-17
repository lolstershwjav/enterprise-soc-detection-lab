# Evaluation and tuning

## Method

The corpus contains 126 fictional records across 33 labeled scenarios, generated deterministically in `data/generate.py`. Twenty positive cases exercise one intended rule each; twelve negative cases represent ordinary activity, including approved service deployment and remote support; one additional positive case represents slow login guessing. The labels are separated from the engine. No network traffic or real account data is included.

A case is marked positive if at least one alert references an event belonging to the case. Rule-specific coverage additionally checks each declared expected rule. There are no train/test splits because this is a deterministic rule regression suite, not a learned classifier. The author-designed scenarios are not representative of production base rates.

| Metric | Result |
|---|---:|
| True positive cases | 20 |
| False positives | 2 |
| True negatives | 10 |
| False negatives | 1 |
| Precision | 90.91% |
| Recall | 95.24% |
| F1 | 93.02% |
| False-positive rate | 16.67% |

## Tuning decisions

- Authentication threshold: 5 events within 300 seconds on the same host, user and source IP. Duplicate event IDs cannot inflate counts. A separate distinct-user rule catches 4 usernames in 300 seconds from one source on one host.
- Context-aware rules: group modifications are limited to privileged groups; the Office-child rule requires a command interpreter; the downloads rule requires an executable file extension.
- The approved service deployment and remote support remain false positives. Suppressing all such events would hide unauthorized events too. A production refinement should join a trusted change calendar, asset role, support ticket and verified identity rather than suppress on filename or IP alone.
- The slow-auth case remains a false negative; add a separate long-window baseline and evaluate wider telemetry in a future revision.
- Event-level metrics would be misleading for multi-record threshold cases; the report uses case-level results. Synthetic results must not be quoted as production detection efficacy.

## Limitations

Offline replay sorts all records in memory; correlation retains group state and is not designed for continuous ingestion. The adapter covers selected sources only; source records without a parseable kind are skipped. A short time window cannot catch all authentication misuse. ATT&CK mappings are potential behaviors and some low-confidence contextual detections deliberately have no ATT&CK ID. Native Sigma/Wazuh rule compatibility, detection latency in live systems, packet capture analysis and enterprise load are not verified.
