# Microsoft IIS & ASP.NET Security Ruleset (NemesIIS, Path Equivalence, IIS2bleed)

**NixWarden Golden Ruleset** for detecting exploitation and post-exploitation of **NemesIIS (`CVE-2026-142748`)**, **IIS Path Equivalence / Forms Auth Bypass (`CVE-2026-105519`)**, and **IIS2bleed (`CVE-2026-145705` Stage 1 probing & Stage 2 ViewState/`machineKey` abuse)** using strictly native Windows and Wazuh telemetry.

> [!TIP]
> **Wazuh 5.0 (RC) Support Available:**
> Looking for the **Sigma YAML** and **Wazuh Common Schema (WCS)** implementation for Wazuh 5.0?
> See [`wazuh-5.0/IIS-NemesIIS/README.md`](../wazuh-5.0/IIS-NemesIIS/README.md).

---

## Vulnerability Scope & CISA KEV Triage

| Vulnerability | CVE | CISA KEV | Detection Strategy |
|---|---|---|---|
| **NemesIIS** | `CVE-2026-142748` | **Yes** | Crafted ASP.NET dynamic compilation URIs (`GET`/`POST`/`HEAD`/`PUT`/`OPTIONS`/`DELETE`), `HttpCompileException`, `w3wp.exe -> vbc/csc/VBCSCompiler/shell` (`4688`), FIM web roots |
| **IIS Path Equivalence** | `CVE-2026-105519` | **Yes** | Cookieless ASP.NET token + path-equivalence tricks (`/([a-z](...))/../`, `/./`, `;`, trailing dots/spaces) in IIS W3C logs + `w3wp.exe` post-exploitation |
| **IIS2bleed** | `CVE-2026-145705` | **No** | Stage 1: HTTP `206` range-request bursts on small static/cached assets (`100222`/`100223`). Stage 2: ViewState/`machineKey` failures (`1309`/`1316`) + `w3wp.exe` RCE |

---

## Key Wazuh 4.x Engine Pitfalls Solved

1. **Bypassing Stock Rule `31108` Silent Drops on IIS W3C Logs:**
   Wazuh's `web-accesslog-iis-default` decoder extracts `url` as `<cs-uri-stem> <cs-uri-query>` (space-separated). Stock rule `31108` (`level="0"`, `is_simple_http_request`) matches `2xx`/`3xx` IIS requests first and silently drops them before children of `31100` or `31104` run. Every IIS W3C rule in this suite explicitly chains from `<if_sid>31100, 31101, 31102, 31104, 31106, 31108, 31120, 31122, 31123</if_sid>`.
2. **Attaching Event ID `4688` to Stock Rule `67027`:**
   Stock `0955-WEF-baseline_rules.xml` defines rule `67027` (`level="3"`) for `Microsoft-Windows-Security-Auditing` Event ID `4688`. Attaching directly to `60103` gets shadowed by `67027`, so rules `100231`–`100235` inherit from `<if_sid>67027</if_sid>`. *(If you prefer Sysmon Event ID 1, adapt `<if_sid>67027</if_sid>` to `61603` and `parentProcessName`/`newProcessName` to `parentImage`/`image`.)*
3. **Double-Escaped Windows Backslashes:**
   Wazuh EventChannel and FIM paths may arrive with single (`\`) or double (`\\`) backslashes depending on agent/forwarder settings. All path patterns use `\\+` in PCRE2.
4. **HTTP `HEAD`/`PUT`/`OPTIONS`/`DELETE` Requests in IIS W3C Logs:**
   Stock `0380-windows_decoders.xml` (`web-accesslog-iis-default`) only matches `GET` and `POST`. Deploy [`decoders/100220-iis_head_decoder.xml`](./decoders/100220-iis_head_decoder.xml) so `HEAD`, `PUT`, `OPTIONS`, and `DELETE` probes carrying NemesIIS payloads still decode and trigger `100220`/`100221`.
5. **Known Blind Spots & 4.x Correlation Scope:**
   - *IIS2bleed Valid `machineKey` Forgery:* Once an attacker leaks the real `machineKey` via `HTTP.sys` OOB read, a properly signed `__VIEWSTATE` passes MAC verification on the first attempt (`1316` / `4009` only fire during malformed or brute-forced attempts). Monitor `HTTP_RANGE` in IIS W3C custom fields and System Event ID `1001`/`41` (`HTTP.sys` BugCheck `0x3B`) if full `HTTP.sys` visibility is needed.
   - *Wazuh 4.x Cross-Source Correlation:* Rules `100230`, `100232`, and `100236` use pack-scoped groups (`iis_exploit_precursor`, `iis_compromise_precursor`) with `frequency="2"`. Because `<same_location />` only matches identical log files, 4.x cross-source chains evaluate manager-wide; per-host (`host.name`) isolation is provided natively in [`wazuh-5.0/IIS-NemesIIS/`](../wazuh-5.0/IIS-NemesIIS/README.md).

---

## Rule Catalog (`100,220 - 100,250`, `100,300 - 100,306`)

| Rule ID | Level | Vector / Stage | Description | Kill Chain | MITRE ATT&CK |
|---|---|---|---|---|---|
| `100220` | 12 | IIS W3C / Exploit | NemesIIS (`CVE-2026-142748`) dynamic compilation URI (`GET`/`POST`/`HEAD`) | `kill_chain_exploitation` | `T1190` |
| `100221` | 11 | IIS W3C / Exploit | IIS path equivalence (`CVE-2026-105519`) cookieless/normalization bypass | `kill_chain_exploitation` | `T1190` |
| `100222` | 5 | IIS W3C / Delivery | IIS2bleed (`CVE-2026-145705`) HTTP `206` triage on small static/cached assets | `kill_chain_delivery` | `T1190` |
| `100223` | 8 | IIS W3C / Recon | High-frequency HTTP `206` range burst ($\ge 15$ in 30s) | `kill_chain_reconnaissance` | `T1190` |
| `100224` | 5 | IIS W3C / Delivery | `POST` HTTP `500` on `.aspx` endpoint | `kill_chain_delivery` | `T1190` |
| `100225` | 9 | IIS W3C / Exploit | Repeated `POST` HTTP `500` on `.aspx` ($\ge 5$ in 60s) | `kill_chain_exploitation` | `T1190` |
| `100226` | 6 | App Event / Delivery | ASP.NET ViewState MAC / verification failure (`1309`/`1316`) | `kill_chain_delivery` | `T1190` |
| `100227` | 11 | App Event / Exploit | Repeated ViewState failures on host ($\ge 5$ in 120s, `machineKey` abuse) | `kill_chain_exploitation` | `T1190` |
| `100228` | 7 | App Event / Exploit | ASP.NET `HttpCompileException` (`1309`/`1310`) | `kill_chain_exploitation` | `T1190` |
| `100229` | 10 | FIM / Install | Script, binary, or `web.config` created/modified in IIS web roots | `kill_chain_installation` | `T1505` |
| `100230` | 13 | FIM / Escalation | Web shell or `web.config` changed after `iis_exploit_precursor` | `kill_chain_installation` | `T1505`, `T1190` |
| `100231` | 5 | Security `4688` / Delivery | `w3wp.exe` spawned `vbc`, `csc`, `VBCSCompiler`, or `cvtres` | `kill_chain_delivery` | `T1059` |
| `100237` | 8 | Security `4688` / Delivery | High-priority NemesIIS indicator: `w3wp.exe` spawned `vbc.exe` | `kill_chain_delivery` | `T1059` |
| `100232` | 13 | Security `4688` / Exploit | `w3wp.exe -> compiler` following `iis_exploit_precursor` | `kill_chain_exploitation` | `T1190`, `T1059` |
| `100233` | 12 | Security `4688` / Actions | `w3wp.exe` or compiler spawned shell or LOLBin | `kill_chain_actions_on_objectives` | `T1059` |
| `100234` | 13 | Security `4688` / Actions | `w3wp.exe` child accessing cloud metadata or `web.config`/`machineKey` | `kill_chain_actions_on_objectives` | `T1059` |
| `100238` | 12 | Security `4688` / Actions | `w3wp.exe` spawned shell running native discovery commands (`commandLine`, incl. `route print`) | `kill_chain_actions_on_objectives` | `T1059` |
| `100235` | 10 | Security `4688` / Actions | `w3wp.exe` or compiler directly spawned discovery utility | `kill_chain_actions_on_objectives` | `T1059` |
| `100236` | 14 | Security `4688` / Escalation | `w3wp.exe` child execution following `iis_compromise_precursor` | `kill_chain_actions_on_objectives` | `T1059`, `T1190` |
| `100239` | 13 | Security `4688` / Actions | GodPotato privilege escalation binary executed (`godpotato*.exe`) | `kill_chain_actions_on_objectives` | `T1068`, `T1134` |
| `100240` | 13 | Security `4688` / Actions | Named GodPotato command-line invocation (`godpotato* -cmd/-p/-l`, any parent) | `kill_chain_actions_on_objectives` | `T1068`, `T1134` |
| `100303` | 13 | Security `4688` / Actions | Renamed Potato-style bare `-cmd` invocation spawned directly by `w3wp.exe` | `kill_chain_actions_on_objectives` | `T1068`, `T1134` |
| `100301` | 9 | Security `4688` / C2 | Triage: any PowerShell (`powershell.exe`/`pwsh.exe`) referencing `trycloudflare.com` | `kill_chain_command_and_control` | `T1059.001`, `T1572` |
| `100305` | 13 | Security `4688` / C2 | `w3wp.exe` spawning PowerShell referencing `trycloudflare.com` (parity with 5.0 `Critical`) | `kill_chain_command_and_control` | `T1059.001`, `T1105`, `T1572` |
| `100241` | 13 | Security `4688` / C2 | High-confidence PowerShell `trycloudflare.com` stager (`IEX`, `DownloadString`, `irm`, `iwr`, `.txt`, any parent) | `kill_chain_command_and_control` | `T1059.001`, `T1105`, `T1572` |
| `100242` | 12 | FIM / Install | `C:\ProgramData\WinHost\**`, non-system `mrmcoreR.dll`/`mcbuilder.exe` (anchored `^[a-z]:\Windows\`), or `datacheck.js` (Pikabot) | `kill_chain_installation` | `T1574.002`, `T1074` |
| `100243` | 13 | Security `4688` / Install | `WinHost\**`, `datacheck.js`, or `UpdateIntegrity` task (`schtasks` / `Register-ScheduledTask`) | `kill_chain_installation` | `T1574.002`, `T1053.005` |
| `100300` | 13 | Security `4688` / Install | `mcbuilder.exe` executed outside `^[a-z]:\Windows\(System32|SysWOW64)\` (Pikabot DLL sideloading) | `kill_chain_installation` | `T1574.002` |
| `100244` | 14 | Security `4688` / Execution | `.sorry` (`FileEncryptor20.dll`): `MSBuild.exe` compiling `DeviceHealth_*\project.xml` | `kill_chain_execution`, `kill_chain_actions_on_objectives` | `T1127.001`, `T1486` |
| `100304` | 14 | Security `4688` / Execution | `.sorry`: `MSBuild.exe` as `SYSTEM` (`S-1-5-18`) with `/nologo /v:q /nr:false /m:1` building `ProgramData\` payload | `kill_chain_execution`, `kill_chain_actions_on_objectives` | `T1127.001`, `T1486` |
| `100245` | 12 | Security `4688` / Actions | `.sorry`: `csc.exe`/`cvtres.exe` from `C:\Windows\TEMP\` (incl. random subdir, `.0.cs`, `.tmp`) or `schtasks /Delete` `DeviceHealth` | `kill_chain_actions_on_objectives` | `T1027.004`, `T1070` |
| `100246` | 13 | FIM / Install | `.sorry`: `\Microsoft\Windows\DeviceHealth\**`, `DeviceHealth_marker_*.txt`, `payload.dat`/`task.xml`/`project.xml` | `kill_chain_installation` | `T1074`, `T1486` |
| `100247` | 12 | Security `4688` / Actions | `.sorry`: Database service shutdown (`net stop` / `wmic ... call stopservice` for MSSQL/`SQL Server (MSSQLSERVER)`/MySQL/MariaDB) | `kill_chain_actions_on_objectives` | `T1489` |
| `100248` | 12 | WAF/Proxy/Query / Exploit | NemesIIS **`X-Cmd`** header/query injection in text/syslog/query logs (placed above `100230`/`100232`/`100236`) | `kill_chain_exploitation` | `T1190`, `T1059.005` |
| `100306` | 12 | JSON WAF/Proxy / Exploit | NemesIIS **`X-Cmd`** header in raw JSON WAF/proxy logs (`decoded_as: json`; placed above `100230`/`100232`/`100236`) | `kill_chain_exploitation` | `T1190`, `T1059.005` |
| `100249` | 10 | IIS W3C / Syslog / Recon | Scanner probe/response marker **`NEMESIIS-RCE`** | `kill_chain_reconnaissance` | `T1595.002`, `T1190` |
| `100250` | 10 | IoC (`100250-sorry_iocs.xml`) | `.sorry` C2 beacon IP `198.211.104.54` (`GET /favicon.ico`, `Host: google.com`, `User-Agent: Chrome-*`) | `kill_chain_c2` | `T1071.001` |
| `100302` | 10 | IoC (`100250-sorry_iocs.xml`) | Windows `4688` command line referencing `.sorry` C2 beacon IP `198.211.104.54` | `kill_chain_c2` | `T1071.001`, `T1059` |

> [!IMPORTANT]
> **Logging Requirement for `X-Cmd` (`100248`, `100306`):** Native **IIS W3C Enhanced Logging** writes the header name `X-Cmd` only in the `#Fields:` header line — data rows contain only the header *value* without an `X-Cmd:` prefix. Rule `100248` targets **syslog/text WAF, ModSecurity, and custom reverse-proxy logs** (plus `?x-cmd=` queries), while `100306` handles **raw JSON WAF/proxy logs** (`<decoded_as>json</decoded_as>`). For native IIS Enhanced Logging, ingest via custom Nginx/IIS JSON log format or a child decoder mapping that column.
>
> **FIM Coverage for Pikabot Artifacts (`100242`):** By default `agent.conf` monitors `C:\inetpub\wwwroot` and `C:\ProgramData\WinHost`. Detecting `mrmcoreR.dll`, `mcbuilder.exe`, or `datacheck.js` dropped into arbitrary directories (e.g., `C:\Users\Public`, `C:\ProgramData`) requires adding those `<directories>` entries with appropriate AV/EDR exclusions.
>
> **Optional CDB List (`lists/sorry_ransomware_iocs`):** The companion list [`lists/sorry_ransomware_iocs`](./lists/sorry_ransomware_iocs) contains pure `<indicator>:<label>` entries (no `#` comments, compatible with `Lists_OP_MakeCDB`). Beacon context: `198.211.104.54` (`GET /favicon.ico`, `Host: google.com`, `User-Agent: Chrome-*`, Dec 2026). Rules `100250`/`100302` use native PCRE2 so they load without modifying `ossec.conf`. For Suricata/Zeek/JSON DNS telemetry (`86600+`), add matching child rules.

---

## Prerequisites & Deployment

### 1. Enable Windows Event ID 4688 + Command-Line Auditing
On IIS Windows Servers (via GPO or local policy):
- Enable **Audit Process Creation** (`Success`):
  ```cmd
  auditpol /set /subcategory:"Process Creation" /success:enable
  ```
- Enable **Include command line in process creation events** (required for `100234`):
  - GPO: *Computer Configuration -> Administrative Templates -> System -> Audit Process Creation -> Include command line in process creation events = Enabled*.

### 2. Deploy Decoders, Ruleset & Agent Config
1. Copy [`decoders/100220-iis_head_decoder.xml`](./decoders/100220-iis_head_decoder.xml) to `/var/ossec/etc/decoders/` and [`100220-iis_nemesiis_suite.xml`](./100220-iis_nemesiis_suite.xml) plus [`100250-sorry_iocs.xml`](./100250-sorry_iocs.xml) to `/var/ossec/etc/rules/` on the Wazuh Manager (`chown root:wazuh`, `chmod 640`).
2. Validate syntax and reload:
   ```bash
   /var/ossec/bin/wazuh-analysisd -t
   systemctl restart wazuh-manager
   ```
3. Distribute [`agent.conf`](./agent.conf) to your Windows IIS agent group (e.g., `/var/ossec/etc/shared/windows-iis/agent.conf`).

---

## False Positive Tuning

- **Planned Deployments / CI/CD:** During scheduled `.aspx` / `web.config` deployments, `w3wp.exe` legitimately spawns `csc.exe`/`vbc.exe` (`100231`, Level 5) and FIM fires (`100229`). Chained escalation (`100230`, `100232`, `100236`) only triggers when preceded by an exploitation indicator.
- **Range-Request Noise (`100222`/`100223`):** If static downloads or media proxies generate frequent `206` responses on root paths, narrow `100222` to ASP.NET extensions only or exclude trusted health-check/CDN IPs in `local_rules.xml`.
- **Remediation:** Apply Microsoft's December 2026 `.NET Framework` and `Windows / HTTP.sys` security updates, reboot IIS hosts, and rotate ASP.NET `machineKey` values if exposure is suspected.


---

## 🔗 References & Threat Intelligence

- **CISA Known Exploited Vulnerabilities (KEV) Catalog:** [cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (`CVE-2026-142748`, `CVE-2026-105519`)
- **NVD Vulnerability Entries:**
  - [CVE-2026-142748](https://nvd.nist.gov/vuln/detail/CVE-2026-142748) — *NemesIIS* (ASP.NET dynamic compilation `/.../` VB.NET code injection, CWE-94)
  - [CVE-2026-145705](https://nvd.nist.gov/vuln/detail/CVE-2026-145705) — *IIS2bleed* (`http.sys` HTTP/2 & HTTP/3 range-request OOB read leading to `web.config` / `machineKey` disclosure and `ViewState` RCE)
  - [CVE-2026-105519](https://nvd.nist.gov/vuln/detail/CVE-2026-105519) — Microsoft IIS out-of-band path equivalence auth bypass / RCE
- **Technical Research & Field Telemetry:**
  - **VulnCheck:** Technical analysis & PoC for NemesIIS (`/..../` ASP.NET dynamic compilation path injection)
  - **HWG Sababa / Equixly:** `http.sys` range-calculation OOB read (`IIS2bleed`) and `ViewState` deserialization chain analysis
  - **Public Research Portals (Dec 2026):** [Sophos News](https://news.sophos.com/) (`CVE-2026-142748` / `FileEncryptor20.dll` `.sorry` ransomware), [Huntress Blog](https://www.huntress.com/blog) (GodPotato, Cloudflare Quick Tunnels, post-exploitation), [SANS ISC](https://isc.sans.edu/) (scanning telemetry, `NEMESIIS-RCE`, `X-Cmd` bypass), GreyNoise, CERT-FR, CERT-EU
  - **SOCFortress:** Analysis of Wazuh stock rule `31108` silently dropping `2xx`/`3xx` IIS access log events
