# SOC analyst triage playbook

1. Validate event origin and timestamps; resolve every alert evidence ID against the source JSONL.
2. Enrich the host role, account owner, source IP, and approved-change or remote-support records.
3. Pivot to relevant events on the same host/account around the alert time. A single unusual event is not sufficient to declare compromise.
4. Assign a disposition: expected activity, suspicious/unconfirmed, confirmed incident, or insufficient evidence.
5. Escalate a credible high-severity incident according to an authorized response policy. Preserve evidence, document decision rationale, and request approval before making changes to a real environment.
6. Close with a finding, confidence, impact, missing evidence and next action; feed recurrent benign findings into rule tuning.

## Evidence-based case studies

All cases are synthetic; these reports describe exactly what was replayed, not real incidents.

| Case | Evidence | Result | Analyst disposition |
|---|---|---|---|
| C01 | C01-01 through C01-05: Windows failures from 192.0.2.12 on one account | SOC-001, medium | Suspicious pattern; no proof of successful access. Check nearby success events and source ownership. |
| C03 | C03-01 through C03-04: four distinct usernames, same source and host | SOC-003, high | Suspected spraying pattern. Validate against authorized authentication testing and identify affected users. |
| C09 | C09-01: Office process as parent of command interpreter | SOC-009, high | Suspicious process relationship, not execution intent. Review process lineage, file provenance and script records. |
| N09 | N09-01: approved fictional print-service installation | SOC-012, medium | Benign positive given scenario's change context. Verify change ticket; tune with trusted inventory rather than suppressing all services. |
| G01 | G01-01 through G01-05: failures separated by six minutes | No alert; false negative | Coverage gap: 5-minute window never reaches threshold. Investigate longer-window correlation and authentication baselines. |

Further review: [alerts.json](../reports/alerts.json), [metrics.json](../reports/metrics.json) and [labeled corpus](../data/labels.json).
