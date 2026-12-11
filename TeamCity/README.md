# JetBrains TeamCity On-Premises Detection Ruleset (CVE-2026-136858)

**NixWarden Golden Ruleset** for detecting exploitation and post-exploitation of **JetBrains TeamCity Build Agent Auth Bypass (`CVE-2026-136858`)** [CISA KEV] using native TeamCity server/auth logs, HTTP access logs, and Wazuh FIM.

> [!TIP]
> **Wazuh 5.0 (RC) Support Available:**
> Looking for the **Sigma YAML** and **Wazuh Common Schema (WCS)** implementation for Wazuh 5.0?
> See [`wazuh-5.0/TeamCity/README.md`](../wazuh-5.0/TeamCity/README.md).

---

## Vulnerability Overview

- **CVE-2026-136858** (CWE-639): Unauthenticated attackers can spoof a build agent registration request supplying an existing agent ID and a mismatched/non-empty `authorizationToken`, hijacking an authorized agent channel to intercept builds, steal CI/CD secrets, and tamper with build artifacts.
- **Namespace:** `100,120 - 100,128` (Containers & CI/CD Security `100,101 - 100,150`).

---

## Rule Catalog

| Rule ID | Level | Vector / Stage | Description | Kill Chain | MITRE ATT&CK |
|---|---|---|---|---|---|
| `100120` | 0 | TeamCity Log / Base | Grouping rule for `teamcity-server` decoder | — | — |
| `100121` | 12 | TeamCity Log / Exploit | Existing agent registered with mismatched/non-empty `authorizationToken` | `kill_chain_exploitation` | `T1190`, `T1078` |
| `100122` | 7 | TeamCity Log / Delivery | Build agent registration or authorization token mismatch | `kill_chain_delivery` | `T1190` |
| `100123` | 10 | TeamCity Log / Recon | Repeated agent auth mismatches ($\ge 5$ in 60s) | `kill_chain_reconnaissance` | `T1190` |
| `100124` | 5 | Access Log / Delivery | HTTP `401`/`403`/`500` on `/RPC2` or `/app/agents*` | `kill_chain_delivery` | `T1190` |
| `100125` | 9 | Access Log / Recon | Burst HTTP probing on agent endpoints ($\ge 10$ in 60s) | `kill_chain_reconnaissance` | `T1190` |
| `100126` | 7 | TeamCity Log / Actions | Agent authorization or access token modified | `kill_chain_actions_on_objectives` | `T1552` |
| `100127` | 10 | FIM / Installation | Critical TeamCity config (`buildAgent.properties`, `auth-config.xml`, etc.) changed | `kill_chain_installation` | `T1078` |
| `100128` | 14 | Chained Escalation | Token/config tampering following `CVE-2026-136858` hijack or probing | `kill_chain_actions_on_objectives` | `T1190`, `T1552` |

---

## Deployment & Remediation

1. Copy [`decoders/100120-teamcity_decoder.xml`](./decoders/100120-teamcity_decoder.xml) to `/var/ossec/etc/decoders/`.
2. Copy [`100120-teamcity_agent_auth_bypass.xml`](./100120-teamcity_agent_auth_bypass.xml) to `/var/ossec/etc/rules/`.
3. Validate and restart: `/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager`.
4. Distribute [`agent.conf`](./agent.conf) (adjusting `/opt/TeamCity/` if installed elsewhere).
5. **Remediation:** Upgrade TeamCity On-Premises to **2026.1.7**, **2026.2.3**, **2026.3+**, or apply JetBrains' security patch plugin, and rotate all CI/CD secrets and build agent tokens if exposure is suspected.
