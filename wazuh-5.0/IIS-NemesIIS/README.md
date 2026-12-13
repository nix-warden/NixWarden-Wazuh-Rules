# NixWarden — Microsoft IIS & ASP.NET Detection Suite for Wazuh 5.0 (RC)

Detection and correlation suite for **NemesIIS (`CVE-2026-142748`)**, **IIS Path Equivalence (`CVE-2026-105519`)**, and **IIS2bleed (`CVE-2026-145705`)** built natively for **Wazuh 5.0 (Sigma YAML / Wazuh Common Schema - WCS)** with zero Sysmon dependency.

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
- **Technical Research & Field Telemetry:** VulnCheck (NemesIIS PoC), HWG Sababa / Equixly (IIS2bleed `ViewState` chain), GreyNoise / Huntress / CERT-FR / CERT-EU (in-the-wild exploitation)
