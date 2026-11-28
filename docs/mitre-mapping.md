# MITRE ATT&CK mapping notes

The project maps synthetic scenario families to a small selection of ATT&CK techniques for defensive investigation context.

| Synthetic family | Technique | Name | Tactic context |
|---|---|---|---|
| Brute force | T1110 | Brute Force | Credential Access |
| Port scan | T1046 | Network Service Discovery | Discovery |
| DoS-like traffic | T1498 | Network Denial of Service | Impact |
| C2-like periodic sessions | T1071.001 | Web Protocols | Command and Control |
| Large outbound transfer | T1041 | Exfiltration Over C2 Channel | Exfiltration |

These are plausible technique associations for the simulated behaviours, not proof that a real actor used a technique. The project does not perform adversary attribution. Consult the linked MITRE ATT&CK technique pages for authoritative definitions and sub-technique details.
