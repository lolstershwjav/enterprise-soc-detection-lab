# Detection coverage

ATT&CK links identify a behavior that the evidence may suggest, not confirmation of an adversary technique. Unmapped rules are useful contextual leads.

| ID | Detection | Severity | Potential ATT&CK |
|---|---|---|---|
| SOC-001 | Windows repeated logon failures | medium | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| SOC-002 | Linux repeated SSH failures | medium | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| SOC-003 | Multi-account authentication failures | high | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| SOC-004 | Windows account created | medium | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) |
| SOC-005 | Linux account created | medium | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) |
| SOC-006 | Windows administrators membership changed | high | [T1098](https://attack.mitre.org/techniques/T1098/) |
| SOC-007 | Linux privileged group membership changed | high | [T1098](https://attack.mitre.org/techniques/T1098/) |
| SOC-008 | PowerShell encoded command indicator | high | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) |
| SOC-009 | Office child command interpreter | high | [T1059](https://attack.mitre.org/techniques/T1059/) |
| SOC-010 | Windows audit log cleared | high | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) |
| SOC-011 | Scheduled task created | medium | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) |
| SOC-012 | Windows service installed | medium | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) |
| SOC-013 | Registry Run key modification | high | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) |
| SOC-014 | Executable created in user downloads | medium | Context only |
| SOC-015 | Connection to unusual destination port | low | Context only |
| SOC-016 | PowerShell network connection | medium | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) |
| SOC-017 | Linux sudo failure | medium | Context only |
| SOC-018 | Critical Linux identity file changed | high | Context only |
| SOC-019 | Windows audit policy changed | high | [T1562.002](https://attack.mitre.org/techniques/T1562/002/) |
| SOC-020 | Windows remote interactive logon | low | [T1021.001](https://attack.mitre.org/techniques/T1021/001/) |
