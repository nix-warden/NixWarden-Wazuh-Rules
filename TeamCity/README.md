# JetBrains TeamCity On-Premises Detection Ruleset (CVE-2026-136858)

**NixWarden Golden Ruleset** for detecting exploitation and post-exploitation of **JetBrains TeamCity Build Agent Auth Bypass (`CVE-2026-136858`)** [CISA KEV] using native TeamCity server/auth logs, HTTP access logs, and Wazuh FIM.

> [!TIP]
> **Wazuh 5.0 (RC) Support Available:**
> Looking for the **Sigma YAML** and **Wazuh Common Schema (WCS)** implementation for Wazuh 5.0?
> See [`wazuh-5.0/TeamCity/README.md`](../wazuh-5.0/TeamCity/README.md).

---

## Vulnerability Overview

- **CVE-2026-136858** (CWE-639): Unauthenticated attackers spoof a build agent registration request supplying an existing agent ID/name and a different, non-empty `authorization token`, hijacking an authorized build agent channel on the attacker's machine to intercept jobs, steal CI/CD secrets, and tamper with build artifacts.
- **Namespace:** `100,120 - 100,131` (Containers & CI/CD Security `100,101 - 100,150`).

---

## Rule Catalog

| Rule ID | Level | Vector / Stage | Description | Kill Chain | MITRE ATT&CK |
|---|---|---|---|---|---|
| `100120` | 0 | TeamCity Log / Base | Grouping rule for `teamcity-server` decoder (standard & threaded Log4j) | — | — |
| `100121` | 12 | TeamCity Log / Exploit | Existing agent connected with `different authorization token "<non-empty>"` | `kill_chain_exploitation` | `T1190`, `T1078` |
| `100122` | 7 | TeamCity Log / Delivery | Build agent registration or authorization token mismatch | `kill_chain_delivery` | `T1190` |
| `100123` | 10 | TeamCity Log / Recon | Repeated agent auth mismatches ($\ge 5$ in 60s) | `kill_chain_reconnaissance` | `T1190` |
| `100124` | 5 | Access Log / Delivery | HTTP `401`/`403`/`500` on `/RPC2` or `/app/agents*` | `kill_chain_delivery` | `T1190` |
| `100125` | 9 | Access Log / Recon | Burst HTTP probing on agent endpoints ($\ge 10$ in 60s) | `kill_chain_reconnaissance` | `T1190` |
| `100127` | 3 | Access Log / Triage | HTTP `200 OK` on `/RPC2` or `/app/agents*` (compare against CDB allowlist of runner IPs) | `kill_chain_delivery` | `T1190` |
| `100126` | 6 | TeamCity Log / Actions | Agent lifecycle churn (`unregistered`/`registered`/`has been registered with id`/`address changed`) or token reset | `kill_chain_actions_on_objectives` | `T1552` |
| `100131` | 3 | TeamCity Log / Feeder | Routine `Starting build` / `Build started on agent` (post-exploit feeder for `100128`) | `kill_chain_actions_on_objectives` | `T1190` |
| `100129` | 10 | TeamCity Log / Actions | Rapid lifecycle/IP churn on same agent ID ($\ge 2$ in 120s, excluding normal builds) | `kill_chain_actions_on_objectives` | `T1078` |
| `100130` | 9 | FIM / Installation | Optional defense-in-depth: `buildAgent.properties` or Data Directory (`datadir`/`.BuildServer`) config modified | `kill_chain_installation` | `T1078` |
| `100128` | 14 | Chained Escalation | Build execution or agent churn following `CVE-2026-136858` hijack or probing | `kill_chain_actions_on_objectives` | `T1190`, `T1552` |

---

## Deployment, Allowlisting & Remediation

1. Copy [`decoders/100120-teamcity_decoder.xml`](./decoders/100120-teamcity_decoder.xml) to `/var/ossec/etc/decoders/`.
2. Copy [`100120-teamcity_agent_auth_bypass.xml`](./100120-teamcity_agent_auth_bypass.xml) to `/var/ossec/etc/rules/`.
3. Validate and restart: `/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager`.
4. Distribute [`agent.conf`](./agent.conf) (set Data Directory path, e.g. `/data/teamcity_server/datadir/config`).
5. **Recommended CDB Allowlist (`100127`):** Populate `/var/ossec/etc/lists/teamcity-build-agents` with authorized runner IPs and add an override rule in `local_rules.xml` matching `<if_sid>100127</if_sid>` + `<list field="srcip" lookup="not_address_match_key">etc/lists/teamcity-build-agents</list>` at Level `10` to catch rogue agent connections returning `200 OK`.
6. **Remediation:** Upgrade TeamCity On-Premises to **2026.1.7**, **2026.2.3**, **2026.3+**, or apply JetBrains' security patch plugin, and rotate all CI/CD secrets and build agent tokens if exposure is suspected.


---

## 🔗 References & Advisories

- **NVD Vulnerability Entry:** [CVE-2026-136858](https://nvd.nist.gov/vuln/detail/CVE-2026-136858) — JetBrains TeamCity On-Premises Build Agent Authentication Bypass
- **CISA Known Exploited Vulnerabilities (KEV) Catalog:** [cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- **Vendor Advisory & Telemetry:**
  - JetBrains TeamCity On-Premises Security Advisory (fixed in `2026.1.7`, `2026.2.3`, `2026.3+`)
  - Native `teamcity-server.log`, `teamcity-auth.log`, Tomcat HTTP access logs (`/RPC2`, `/app/agents*`), and `buildAgent.properties` / `auth-config.xml` FIM monitoring
