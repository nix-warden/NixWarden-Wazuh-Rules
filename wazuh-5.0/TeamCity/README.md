# NixWarden — JetBrains TeamCity Detection Suite for Wazuh 5.0 (RC)

Detection and correlation suite for **JetBrains TeamCity Build Agent Auth Bypass (`CVE-2026-136858`)** built natively for **Wazuh 5.0 (Sigma YAML / Wazuh Common Schema - WCS)**.

> [!NOTE]
> Looking for Wazuh 4.x XML decoders, rules, and `agent.conf`? See [`TeamCity/`](../../TeamCity/README.md).

---

## 1. Rule Catalog & 4.x Mapping Matrix

### Atomic Sigma Rules (`wazuh-5.0/TeamCity/rules/`)

| 4.x SID | Wazuh 5.0 File | Sigma UUID | Kill Chain Phase | MITRE ATT&CK | Level |
| :---: | :--- | :--- | :--- | :--- | :---: |
| `100121` | `exploit_teamcity_agent_token_hijack.yml` | `920c3b4b-...` | `ckc.exploitation` | `T1190`, `T1078` | Critical |
| `100122` | `delivery_teamcity_agent_auth_mismatch.yml` | `18ca946a-...` | `ckc.delivery` | `T1190` | Medium |
| `100124` | `delivery_teamcity_http_agent_endpoint_err.yml` | `a455c842-...` | `ckc.delivery` | `T1190` | Low |
| `100127` | `delivery_teamcity_http_agent_200_ok.yml` | `f8b7a932-...` | `ckc.delivery` | `T1190` | Low |
| `100126`, `100129` | `actions_teamcity_agent_token_change.yml` | `58d9a415-...` | `ckc.actions_on_objectives` | `T1552` | Medium |
| `100131` | `actions_teamcity_build_started.yml` | `a640f1fa-...` | `ckc.actions_on_objectives` | `T1190` | Low |
| `100130` | `install_teamcity_config_fim.yml` | `a77ad1b9-...` | `ckc.installation` | `T1078` | High |

### Engine WCS Decoder (`wazuh-5.0/TeamCity/decoders/`)
- [`teamcity_wcs_decoder.yaml`](./decoders/teamcity_wcs_decoder.yaml): Normalizes `teamcity-server.log` (both standard non-threaded Log4j lines and threaded lines) to `service.name: teamcity`, `log.level`, `source.ip`, `teamcity.agent_id`, and `message`.

### Sigma Correlation Rules (`wazuh-5.0/TeamCity/correlations/`)

| 4.x SID | Correlation File | Type | Window | Group By | Level |
| :---: | :--- | :---: | :---: | :--- | :---: |
| `100123` | `recon_teamcity_agent_mismatch_burst.yml` | `event_count` ($\ge 5$) | 60s | `host.name` | High |
| `100125` | `recon_teamcity_http_agent_probe_burst.yml` | `event_count` ($\ge 10$) | 60s | `source.ip` | Medium |
| `100128` | `correlation_teamcity_hijack_to_config_tamper.yml` | `temporal` (SEP #198) | 15m | `host.name` | Critical |
| *New* | `correlation_teamcity_full_killchain.yml` | `temporal_ordered` | 30m | `host.name` | Critical |

---

## 2. WCS Field Mapping

| Field Name | Telemetry Source | Purpose |
| :--- | :--- | :--- |
| `message` | `teamcity-server.log`, `teamcity-auth.log` | Matches `authorizationToken` bypass, auth mismatches, and token mutations |
| `http.response.status_code`, `url.path` | Tomcat / Proxy Access Logs | Tracks HTTP `401`/`403`/`500` probes against `/RPC2` and `/app/agents*` |
| `file.path`, `event.action` | Wazuh FIM (Syscheck) | Monitors `buildAgent.properties`, `auth-config.xml`, `internal.properties` |
| `host.name`, `source.ip` | All sources | Correlation grouping keys |


---

## 🔗 References & Advisories

- **NVD Vulnerability Entry:** [CVE-2026-136858](https://nvd.nist.gov/vuln/detail/CVE-2026-136858) — JetBrains TeamCity On-Premises Build Agent Authentication Bypass
- **CISA Known Exploited Vulnerabilities (KEV) Catalog:** [cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- **Vendor Advisory & Telemetry:** JetBrains TeamCity Security Advisory (`2026.1.7`, `2026.2.3`, `2026.3+`), `teamcity-server.log` / `teamcity-auth.log`, HTTP `/RPC2` & `/app/agents*` endpoints, and Wazuh FIM
