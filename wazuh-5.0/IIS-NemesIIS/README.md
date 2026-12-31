# NixWarden — Microsoft IIS & ASP.NET Detection Suite for Wazuh 5.0 (RC)

Detection and correlation suite for **NemesIIS (`CVE-2026-142748`)**, **IIS Path Equivalence (`CVE-2026-105519`)**, and **IIS2bleed (`CVE-2026-145705`)** built natively for **Wazuh 5.0 (Sigma YAML / Wazuh Common Schema - WCS)**.

> [!NOTE]
> Looking for Wazuh 4.x XML rules and `agent.conf`? See [`IIS-NemesIIS/`](../../IIS-NemesIIS/README.md).

---

## 1. Rule Catalog & 4.x Mapping Matrix

### Atomic Sigma Rules (`wazuh-5.0/IIS-NemesIIS/rules/`)

| 4.x SID | Wazuh 5.0 File | Sigma UUID | Kill Chain Phase | MITRE ATT&CK | Level |
| :---: | :--- | :--- | :--- | :--- | :---: |
| `100220` | `exploit_iis_nemesiis_uri.yml` | `eb99d569-...` | `ckc.exploitation` | `T1190` | Critical |
| `100221` | `exploit_iis_path_equivalence_bypass.yml` | `1796a8f6-...` | `ckc.exploitation` | `T1190` | High |
| `100222` | `delivery_iis_range_206_precursor.yml` | `f4a167eb-...` | `ckc.delivery` | `T1190` | Low |
| `100224` | `delivery_iis_aspx_post_500.yml` | `e3d14bb7-...` | `ckc.delivery` | `T1190` | Low |
| `100226` | `delivery_aspnet_viewstate_failure.yml` | `36328768-...` | `ckc.delivery` | `T1190` | Medium |
| `100228` | `exploit_aspnet_compile_exception.yml` | `d6d0b568-...` | `ckc.exploitation` | `T1190` | Medium |
| `100229` | `install_iis_webshell_or_config_fim.yml` | `4874fba1-...` | `ckc.installation` | `T1505` | High |
| `100231`, `100237` | `delivery_w3wp_compiler_spawn.yml` | `a5b27b31-...` | `ckc.delivery` | `T1059` | Low |
| `100233` | `actions_w3wp_shell_lolbin_spawn.yml` | `c392bf68-...` | `ckc.actions_on_objectives` | `T1059` | High |
| `100234` | `actions_w3wp_metadata_or_machinekey_access.yml` | `6dd69d0a-...` | `ckc.actions_on_objectives` | `T1059` | Critical |
| `100235`, `100238` | `actions_w3wp_discovery_spawn.yml` | `ae2e7470-...` | `ckc.actions_on_objectives` | `T1059` | High |
| `100239`, `100240`, `100303` | `actions_godpotato_execution.yml` | `cc3ef3bd-...` | `ckc.actions_on_objectives` | `T1068`, `T1134` | Critical |
| `100301` | `c2_powershell_trycloudflare_generic.yml` | `4974b66d-...` | `ckc.command_and_control` | `T1572`, `T1059.001` | Medium |
| `100241`, `100305` | `c2_w3wp_powershell_trycloudflare.yml` | `f715ed6e-...` | `ckc.command_and_control` | `T1572`, `T1105`, `T1059.001` | Critical |
| `100242` | `install_nemesiis_winhost_pikabot_fim.yml` | `6469d689-...` | `ckc.installation` | `T1574.002`, `T1074` | High |
| `100243`, `100300` | `actions_nemesiis_winhost_pikabot_exec.yml` | `e0e9ab46-...` | `ckc.installation` | `T1574.002`, `T1053.005` | Critical |
| `100244`, `100304` | `actions_sorry_msbuild_execution.yml` | `a496ac86-...` | `ckc.actions_on_objectives` | `T1127.001`, `T1486` | Critical |
| `100245` | `actions_sorry_compiler_schtasks_chain.yml` | `8c24f315-...` | `ckc.actions_on_objectives` | `T1027.004`, `T1070` | High |
| `100246` | `install_sorry_devicehealth_fim.yml` | `5d19beac-...` | `ckc.installation` | `T1074`, `T1486` | Critical |
| `100247` | `actions_sorry_db_service_shutdown.yml` | `42550802-...` | `ckc.actions_on_objectives` | `T1489` | High |
| `100248`, `100306` | `exploit_iis_x_cmd_header.yml` | `9aa66ba2-...` | `ckc.exploitation` | `T1190`, `T1059.005` | High |
| `100249` | `recon_nemesiis_rce_marker.yml` | `0dc4eca0-...` | `ckc.reconnaissance` | `T1595.002`, `T1190` | High |
| `100250`, `100302` | `c2_sorry_ioc_ip.yml` | `bc8a8a8d-...` | `ckc.command_and_control` | `T1071.001` | High |

> [!IMPORTANT]
> **Native IIS W3C Enhanced Logging vs. WAF/JSON Logs (`X-Cmd`):** Native IIS W3C Enhanced Logging records `X-Cmd` only in the `#Fields:` header line, outputting raw header values without the `X-Cmd:` prefix. `exploit_iis_x_cmd_header.yml` matches structured `http.request.headers.x-cmd`, WAF/JSON/custom logs emitting `X-Cmd: ...`, and `?x-cmd=` queries.

### Sigma Correlation Rules (`wazuh-5.0/IIS-NemesIIS/correlations/`)

| 4.x SID | Correlation File | Type | Window | Group By | Level |
| :---: | :--- | :---: | :---: | :--- | :---: |
| `100223` | `recon_iis2bleed_range_burst.yml` | `event_count` ($\ge 15$) | 30s | `source.ip` | Medium |
| `100225` | `exploit_iis_post_500_burst.yml` | `event_count` ($\ge 5$) | 60s | `source.ip` | High |
| `100227` | `exploit_aspnet_viewstate_burst.yml` | `event_count` ($\ge 5$) | 120s | `host.name` | High |
| `100232` | `correlation_exploit_to_compiler_spawn.yml` | `temporal` (SEP #198) | 5m | `host.name` | Critical |
| `100230` | `correlation_exploit_to_webshell_install.yml` | `temporal` (SEP #198) | 10m | `host.name` | Critical |
| `100236` | `correlation_exploit_to_w3wp_execution.yml` | `temporal` (SEP #198) | 15m | `host.name` | Critical |
| *New* | `correlation_iis_full_killchain.yml` | `temporal_ordered` | 30m | `host.name` | Critical |

---

## 2. WCS Field Mapping

| Field Name | Telemetry Source | Purpose |
| :--- | :--- | :--- |
| `url.original`, `url.path` | IIS W3C Access Logs | Matches NemesIIS traversal/WinSxS/Unicode URIs and `CVE-2026-105519` path-equivalence bypasses |
| `http.request.method`, `http.response.status_code` | IIS W3C Access Logs | Tracks HTTP `206` range bursts and `POST` HTTP `500` on `.aspx` endpoints |
| `event.provider`, `event.code`, `message` | Windows Application Log | Detects ASP.NET ViewState MAC (`1309`/`1316`) and `HttpCompileException` (`1309`/`1310`) |
| `file.path`, `event.action` | Wazuh FIM (Syscheck) | Monitors `inetpub` web shells, binaries, and `web.config` changes |
| `process.parent.executable`, `process.executable`, `process.command_line` | Windows Security `4688` | Tracks `w3wp.exe` spawning `vbc.exe`/`csc.exe`, shells, LOLBins, discovery tools, and metadata/key reads |
| `host.name`, `source.ip` | All sources | Correlation grouping keys |

---

## 3. Deployment via Wazuh 5.0 (RC)

Sigma detection rules and findings run on the **Wazuh Indexer / Ruleset Management / Security Analytics** layer (`wazuh-findings-v5-*`), where temporal correlations can be imported or mapped to Security Analytics correlation rules / OpenSearch Alerting bucket monitors. Verify exact RC REST endpoint paths against your running Wazuh 5.0 Dashboard/Indexer build before automating `curl` imports:

```bash
# Example (verify endpoint paths against your target 5.0 RC build)
WAZUH_API="https://wazuh-manager.example.com:55000"
TOKEN="YOUR_AUTH_BEARER_TOKEN"

for rule in wazuh-5.0/IIS-NemesIIS/rules/*.yml; do
  curl -k -X POST "$WAZUH_API/api/v1/content/rules" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/yaml" \
    --data-binary "@$rule"
done

for corr in wazuh-5.0/IIS-NemesIIS/correlations/*.yml; do
  curl -k -X POST "$WAZUH_API/api/v1/content/correlations" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/yaml" \
    --data-binary "@$corr"
done
```


---

## 🔗 References & Threat Intelligence

- **CISA Known Exploited Vulnerabilities (KEV) Catalog:** [cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (`CVE-2026-142748`, `CVE-2026-105519`)
- **NVD Vulnerability Entries:**
  - [CVE-2026-142748](https://nvd.nist.gov/vuln/detail/CVE-2026-142748) — *NemesIIS* (ASP.NET dynamic compilation `/.../` VB.NET code injection)
  - [CVE-2026-145705](https://nvd.nist.gov/vuln/detail/CVE-2026-145705) — *IIS2bleed* (`http.sys` OOB read -> `machineKey` disclosure -> `ViewState` deserialization RCE)
  - [CVE-2026-105519](https://nvd.nist.gov/vuln/detail/CVE-2026-105519) — Microsoft IIS out-of-band path equivalence auth bypass / RCE
- **Technical Research & Field Telemetry (Dec 2026):** VulnCheck (NemesIIS PoC), HWG Sababa / Equixly (IIS2bleed `ViewState` chain), [Sophos News](https://news.sophos.com/) (`.sorry` / `FileEncryptor20.dll`), [Huntress Blog](https://www.huntress.com/blog) (GodPotato, Cloudflare Quick Tunnels), [SANS ISC](https://isc.sans.edu/) (`NEMESIIS-RCE`, `X-Cmd`), GreyNoise / CERT-FR / CERT-EU
