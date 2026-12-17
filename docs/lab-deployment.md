# Connect an isolated Windows/Linux lab

The supported workflow is **offline export → normalized replay**. Wazuh is a telemetry source, not the runtime for this repository's custom rules. An existing Wazuh manager and enrolled agents are prerequisites for live collection. The main demo does not require either.

## Collection architecture

```mermaid
flowchart LR
  W[Windows: Security and Sysmon] --> M[Wazuh manager]
  L[Ubuntu: auth logs and FIM] --> M
  M --> A[Local JSON archive export]
  A --> N[Python normalization]
  N --> R[20 detection rules]
  R --> E[Evidence-linked alert queue]
  E --> D[HTML dashboard / incident reports]
  F[Provided fictional fixtures] --> R
```

## Prerequisites and checklist

1. Use isolated VMs on a private virtual network. Install a Wazuh manager/indexer/dashboard and enroll a Windows endpoint and Ubuntu endpoint by following the version-matched vendor instructions. Do not expose the manager to the internet.
2. On Windows, configure Security auditing for logon, account management, task creation and audit-policy events; install Microsoft Sysmon using a reviewed configuration that enables the required process, network, registry and file events. Check Event Viewer for records before enabling forwarding. System service installations originate in the System channel.
3. Review the existing Wazuh agent configuration. Windows Security/System channels may already be present. Add the Sysmon block in [windows-agent.xml](../integrations/wazuh/windows-agent.xml) only if absent. On Ubuntu, only add the example auth file block if this file exists and is not collected already; journal-based installations need a corresponding collection approach. Configure Wazuh FIM to monitor the permitted lab files.
4. Review Wazuh documentation for enabling JSON archives and storage overhead, then enable `logall_json` only if appropriate for the isolated lab. Archive collection can grow significantly; restrict access, retain minimally, and disable when no longer needed.
5. Copy a small authorized, sanitized archive subset into the ignored `private/` directory. Preserve source timestamps, event IDs and source channel; pseudonymize account/host values consistently.
6. Replay locally:
   ```bash
   python -m soc --format wazuh --input private/archives.jsonl --output out/live
   ```
7. Review dropped record counts, inspect alerts, and compare them against the original Wazuh records. Use routine, authorized actions such as intentional login mistakes in a lab account, creating a disposable test user, and reviewing known harmless processes. Do not clear real logs or weaken a production system; represent those scenarios with fixtures.
8. Record manager/agent versions, configuration, sample counts, actual results, screenshots, and any adapter mismatches. Restore snapshots or remove disposable test accounts when done.

## Validation status

Provided synthetic archive records exercise the adapter for Windows Security, Sysmon, Linux SSH and Wazuh FIM. The XML fragments have been parsed locally but **not installed into a manager or agent**. No live VM, Sysmon, Wazuh dashboard, network capture or agent enrollment has been performed by this repository. Authentication, registry and file field names can differ between Wazuh versions or providers; unsupported records are deliberately skipped. Use the event schema documented below for additional sources.

## References

- [Wazuh archive/event logging](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html)
- [Wazuh OS log collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuring-log-collection/configuration.html)
- [Microsoft Sysmon telemetry](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)

## Event schema

JSON Lines, one object per record. Required: `id` (stable unique string), `timestamp` (ISO-8601 with offset), `host`, `source`, `kind`. Optional fields include `user`, `src_ip`, `group`, `image` and `parent` (base filename), `command`, `dest_port` (integer), `target`, `directory`, `extension`, and `logon_type` (integer). `case` is only for evaluating fictional datasets. Normalized inputs are never treated as proof of a compromise.
