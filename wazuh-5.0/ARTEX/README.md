# NixWarden — ARTEX Detection Suite for Wazuh 5.0 (RC)

Detection and role-separated behavioral correlation suite for **ARTEX** (LLM-driven autonomous offensive and pentest framework, including `jiwoochris/artex-global`) built natively for **Wazuh 5.0 (Sigma YAML / Wazuh Common Schema - WCS)**.

> [!NOTE]
> Looking for Wazuh 4.14 XML rules? See [`ARTEX/`](../../ARTEX/README.md).

---

## 1. Rule Catalog & 4.14 Mapping Matrix (Role-Separated)

### Atomic Sigma Rules (`wazuh-5.0/ARTEX/rules/`)

| 4.x SID | Role | Wazuh 5.0 File | Sigma UUID | Kill Chain Phase | MITRE ATT&CK | Level |
| :---: | :---: | :--- | :--- | :--- | :--- | :---: |
| `100251` | Victim | `recon_artex_user_agents.yml` | `deb14d4b-...` | `ckc.reconnaissance` | `T1595`, `T1071` | High |
| `100265` | Victim | `recon_artex_campaign_custom_ua.yml` | `b73c0610-...` | `ckc.reconnaissance` | `T1595`, `T1071` | Medium |
| `100252` | Victim | `recon_artex_probe_artifacts.yml` | `edd2ac58-...` | `ckc.reconnaissance` | `T1595`, `T1190` | High |
| `100261` | Victim | `recon_artex_go_client_fuzzing.yml` | `306adb0f-...` | `ckc.reconnaissance` | `T1595` | Low |
| `100266` | Victim | `recon_artex_worker_scanner_fuzzing.yml` | `e1df5208-...` | `ckc.reconnaissance` | `T1595` | Low |
| `100262` | Victim | `actions_artex_victim_web_shell_exec.yml` | `7e2b41db-...` | `ckc.exploitation` | `T1059`, `T1190` | High |
| `100263` | Victim | `install_artex_victim_webroot_fim.yml` | `d7aa5cab-...` | `ckc.installation` | `T1505`, `T1190` | High |
| `100254` | Operator | `c2_artex_exposed_console.yml` | `d58a471c-...` | `ckc.command_and_control` | `T1071`, `T1190` | High |
| `100255` | Operator | `host_artex_binary_execution.yml` | `ee9d6ddb-...` | `ckc.exploitation` | `T1059`, `T1588` | High |
| `100256` | Operator | `host_artex_docker_deployment.yml` | `7db2eeca-...` | `ckc.installation` | `T1610`, `T1588` | High |
| `100257` | Operator | `host_artex_worker_automation.yml` | `d5842d33-...` | `ckc.exploitation` | `T1595`, `T1059` | Medium |
| `100259` | Operator | `install_artex_filesystem_artifacts.yml` | `d2ef1927-...` | `ckc.installation` | `T1074`, `T1588` | High |
| `100268` | Operator | `install_artex_windows_artx5v_fim.yml` | `3b1a9ab9-...` | `ckc.installation` | `T1074`, `T1588` | High |
| `100269`, `100275`, `100276`, `100277` | Operator | `host_artex_cloud_and_cli_markers.yml` | `3aec122f-...` | `ckc.exploitation` | `T1059`, `T1078.004` | High |
| `100270` | Victim | `recon_artex_corvid_fork.yml` | `b0ef68d2-...` | `ckc.reconnaissance` | `T1595`, `T1588` | Low |
| `100271` | IoC | `install_vapor_panda_sideload_fim.yml` | `e20e3a2d-...` | `ckc.installation` | `T1574.002`, `T1036.005` | High |
| `100272` | IoC | `install_vapor_panda_ioc_hashes.yml` | `65d8a6b3-...` | `ckc.installation` | `T1574.002`, `T1036.005` | Critical |
| `100273`, `100274` | IoC | `c2_vapor_panda_ioc_infra.yml` | `d4dd6357-...` | `ckc.command_and_control` | `T1071.001` | High |

### Sigma Correlation Rules (`wazuh-5.0/ARTEX/correlations/`)

| 4.x SID | Role | Correlation File | Type | Window | Group By | Level |
| :---: | :---: | :--- | :---: | :---: | :--- | :---: |
| `100253`, `100267` | Victim | `recon_artex_burst_probing.yml` | `event_count` ($\ge 15$) | 30s | `source.ip` | High |
| *5.0 Native* | Victim | `recon_artex_ua_rotation_burst.yml` | `value_count` ($\ge 3$ `user_agent.original`) | 1m | `source.ip` | High |
| `100260` | Victim | `correlation_artex_victim_compromise.yml` | `temporal` (SEP #198) | 15m | `host.name` | Critical |
| `100258` | Operator | `correlation_artex_agentic_surge.yml` | `event_count` ($\ge 5$) | 30s | `host.name` | High |
| `100264` | Operator | `correlation_artex_operator_killchain.yml` | `temporal` (SEP #198) | 15m | `host.name` | Critical |

---

## 2. WCS Field Mapping

| Field Name | Purpose |
| :--- | :--- |
| `user_agent.original` | Detects `norma/*`, `artex-*`, `antifox-*`, `scopeweaver`, `spa-api-recon`, `ReconProbe/*`, `azure-toolkit/*`, `Go-http-client`, worker scanners, and truncated `Mozilla/5.0` |
| `url.path` / `message` | Captures `artex-probe-*`, `X-Artex-Auth`, and `/api/health` |
| `destination.port` | Identifies management/proxy consoles on `8787`, `8788`, `8790` |
| `process.executable` / `process.command_line` | Tracks ARTEX binaries, Docker/Compose launches, headless Playwright workers, and offensive recon tools (`nmap`, `nuclei`, `ffuf`, `sqlmap`, `subfinder`, `httpx`, `katana`) |
| `user.effective.id` | Tracks web-service user (`33`, `48`, `82`) shell/tool spawning on victim web servers |
| `file.path` / `event.action` | Monitors `artex.db`, `.artex_sessions`, `/cmd-output/output-*`, `/artex*/drafts/*`, `artex-db-*.sql.gz`, and victim webroot drops via FIM |

---

## 3. Deployment via Wazuh 5.0 API

```bash
WAZUH_API="https://wazuh-manager.example.com:55000"
TOKEN="YOUR_AUTH_BEARER_TOKEN"

for rule in wazuh-5.0/ARTEX/rules/*.yml; do
  curl -k -X POST "$WAZUH_API/api/v1/content/rules" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/yaml" \
    --data-binary "@$rule"
done

for corr in wazuh-5.0/ARTEX/correlations/*.yml; do
  curl -k -X POST "$WAZUH_API/api/v1/content/correlations" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/yaml" \
    --data-binary "@$corr"
done
```


---

## 🔗 References & Threat Intelligence

- **SOC Prime:** [ARTEX Detection: Hunting the AI Pentest Framework Turned Attack Platform](https://socprime.com/blog/artex-detection-hunting-the-ai-pentest-framework-turned-attack-platform/)
- **ThreatDefence:** [ARTEX Agentic Attack Framework: Detection and Hunting](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting) & [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
- **Community Forks & Ecosystem (Trellix, Dec 9, 2026):** [jiwoochris/artex-global](https://github.com/jiwoochris/artex-global), `BaaRai/ARTEX`, `ScopeWeaver`, `AntiFox`, `CORVID` (bare `TEST` excluded from regex rules). Adjacent ecosystem: `CyberStrikeAI`, `PentAGI`, `Cairn`, `Dhunter`, `AutoHunter`, `HexStrike AI`.
- **Advisories & Field Telemetry:** FBI `FLASH-20261113-001`, FBI `I-120526-PSA`, [CrowdStrike Blog](https://www.crowdstrike.com/en-us/blog/) (*VAPOR PANDA*, *BLOODALCHEMY*), [Fortinet Threat Research](https://www.fortinet.com/blog/threat-research), [Trellix Research](https://www.trellix.com/blogs/research/) (*"ARTEX and the Rise of Agentic AI Exploitation Frameworks"*, Dec 2026), Microsoft, Elastic Security Labs, Corelight, Datadog, Wiz, Dragos, Eye Security, Manifold
