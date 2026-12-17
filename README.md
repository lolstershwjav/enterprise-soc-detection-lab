# Enterprise SOC Detection Lab

**Detection engineering · Endpoint telemetry · SIEM integration · Alert triage**

A reproducible cybersecurity portfolio project that turns Windows and Linux security telemetry into evidence-linked alerts. It combines an explainable Python detection engine, an offline Wazuh archive adapter, a curated MITRE ATT&CK mapping, and analyst-ready incident reviews.

[![Detection regression](https://github.com/lolstershwjav/enterprise-soc-detection-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/lolstershwjav/enterprise-soc-detection-lab/actions/workflows/ci.yml)

## Results at a glance

| 20 | 126 | 33 | 25 |
|---:|---:|---:|---:|
| Custom detection rules | Fictional events replayed | Labeled scenarios | Automated tests passed locally |

| Case-level precision | Case-level recall | F1 | False-positive rate |
|---:|---:|---:|---:|
| 90.91% | 95.24% | 93.02% | 16.67% |

**Evaluation scope:** 20 true positives, 2 false positives, 10 true negatives and 1 false negative on an explicitly synthetic, author-designed corpus. All 20 rules fired in their intended positive cases. These figures demonstrate reproducibility, not real-world detection effectiveness.

## See it in action

![Actual synthetic replay evaluation results](reports/evaluation.png)

The analyst queue includes severity, host, source evidence IDs, potential ATT&CK mappings, and suggested triage actions. The chart is generated from the actual synthetic replay metrics. Open the generated dashboard locally to review the full analyst queue.

- [Detection catalog and ATT&CK coverage](docs/coverage.md)
- [Five analyst investigations](docs/triage-playbook.md)
- [Evaluation, false positives and coverage gaps](docs/evaluation.md)
- [Wazuh / Sysmon integration guide](docs/lab-deployment.md)

## Architecture

```mermaid
flowchart LR
  W[Windows Security / Sysmon] --> M[Wazuh JSON export]
  L[Linux auth / FIM] --> M
  M --> N[Archive normalization]
  A[Fictional replay dataset] --> E[Python detection engine]
  N --> E
  R[20 declarative rules] --> E
  E --> Q[Evidence-linked alerts]
  Q --> D[HTML analyst dashboard]
  Q --> I[Evaluation and incident review]
```

The demonstrated execution path runs entirely offline. Wazuh/Sysmon deployment instructions and synthetic archive examples are provided, but no live lab deployment has been verified.

## Run locally in under a minute

Requirements: Python 3.10+; **no external Python packages**.

```bash
git clone https://github.com/lolstershwjav/enterprise-soc-detection-lab.git
cd enterprise-soc-detection-lab
python -m unittest discover -s tests -v
python -m soc --labels data/labels.json
```

Open `out/dashboard.html` in your browser. Review `out/alerts.json` for evidence references and `out/metrics.json` for case-level results.

Replay the synthetic Wazuh archive example:

```bash
python -m soc --format wazuh --input integrations/wazuh/example.jsonl --output out/wazuh
```

For reproducibility, `python data/generate.py` rebuilds the fixture corpus; the CI workflow runs tests and checks that the committed reports regenerate without changes.

## Detection engineering highlights

| Use case | Approach |
|---|---|
| Credential guessing | Rolling 5-event, 5-minute correlation by source, account and host |
| Password spraying | Distinct-user correlation from one source and host |
| Identity and privilege changes | Windows account events, Linux user changes and privileged groups |
| Suspicious execution | Sysmon process lineage and encoded PowerShell indicator |
| Persistence signals | Scheduled task, service installation and registry Run key events |
| Audit and integrity | Audit log/policy changes and critical identity file monitoring |
| Network triage | Unusual destination port, PowerShell connection and remote logon |

Exact duplicates are ignored, conflicting duplicate IDs are rejected, and timestamps are sorted before replay. Labels are never supplied to matching logic. Each alert contains original event IDs and a concise investigation prompt. Two experimental Sigma examples illustrate potential portable equivalents; native backend conversion is not verified.

## Repository layout

```text
soc/                   Python CLI, normalization, detection and HTML reporting
rules/                 Detection catalog and experimental Sigma examples
data/                  Deterministic fictional events, generator and case labels
tests/                 Automated regression and edge-case tests
integrations/wazuh/    Example archive records and agent configuration fragments
docs/                  Architecture, coverage, evaluation and triage
reports/               Reproducible alerts, metrics, dashboard and evaluation chart
.github/workflows/     Automated regression workflow
```

## Engineering trade-offs

The current batch architecture is transparent and deterministic but not intended as a production streaming SIEM. An approved service deployment and remote support generated false positives; slow authentication failures were missed. The appropriate next step is contextual enrichment and long-window baseline evaluation on authorized lab logs, not suppressing every matching event. See the [evaluation report](docs/evaluation.md) for methodology and limitations.

## Responsible use

All included data is fictional. No live malware, real credentials, infrastructure exposure, or attack traffic is required. Use only systems and log exports you are authorized to analyze. The project is a portfolio demonstration and is not affiliated with Wazuh or MITRE.

**Portfolio:** Abhijoy Sarkar · Cybersecurity and AI, Purdue University
