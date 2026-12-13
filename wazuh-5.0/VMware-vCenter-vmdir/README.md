# NixWarden — VMware vCenter vmdir Detection Suite for Wazuh 5.0 (RC)

Detection and correlation suite for **VMware vCenter `vmdir` Auth Bypass (`CVE-2026-123890` / VMSA-2026-0009)** built natively for **Wazuh 5.0 (Sigma YAML / Wazuh Common Schema - WCS)**.

> [!NOTE]
> Looking for Wazuh 4.x XML decoders, rules, and ingestion config? See [`VMware-vCenter-vmdir/`](../../VMware-vCenter-vmdir/README.md).

---

## 1. Rule Catalog & 4.x Mapping Matrix

### Atomic Sigma Rules (`wazuh-5.0/VMware-vCenter-vmdir/rules/`)

| 4.x SID | Wazuh 5.0 File | Sigma UUID | Kill Chain Phase | MITRE ATT&CK | Level |
| :---: | :--- | :--- | :--- | :--- | :---: |
| `100401` | `exploit_vcenter_vmdir_remote_db_transfer.yml` | `12d868b5-...` | `ckc.exploitation` | `T1190`, `T1552` | Critical |
| `100402` | `exploit_vcenter_vmdir_srp_anomaly.yml` | `789948ef-...` | `ckc.exploitation` | `T1190` | High |
| `100403` | `delivery_vcenter_port_2012_access.yml` | `7bc85ee3-...` | `ckc.delivery` | `T1190` | Medium |
| `100405` | `install_vcenter_vapi_local_account.yml` | `f12b4b67-...` | `ckc.installation` | `T1136` | High |
| `100406` | `install_vcenter_vapi_ssh_shell_enable.yml` | `e841b3c2-...` | `ckc.installation` | `T1136` | High |
| `100407` | `install_vcenter_sso_admin_addition.yml` | `518bbe05-...` | `ckc.installation` | `T1136` | High |
| `100408` | `delivery_vcenter_vapi_cis_session.yml` | `3a19405d-...` | `ckc.delivery` | `T1552` | Medium |

### Engine WCS Decoder (`wazuh-5.0/VMware-vCenter-vmdir/decoders/`)
- [`vcenter_vmdir_wcs_decoder.yaml`](./decoders/vcenter_vmdir_wcs_decoder.yaml): Normalizes VCSA local/remote `vmdird` syslog, Java `vmware-identity-sts.log`, and `endpoint-access.log` pipe-delimited records into `service.name`, `source.ip`, `http.request.method`, `url.path`, `http.response.status_code`, and `message` (cleaning `_tmp_*` variables).

### Sigma Correlation Rules (`wazuh-5.0/VMware-vCenter-vmdir/correlations/`)

| 4.x SID | Correlation File | Type | Window | Group By | Level |
| :---: | :--- | :---: | :---: | :--- | :---: |
| `100404` | `recon_vcenter_port_2012_burst.yml` | `event_count` ($\ge 10$) | 60s | `source.ip` | High |
| `100409` | `correlation_vcenter_vmdir_to_persistence.yml` | `temporal` (SEP #198) | 15m | `host.name` | Critical |
| *New* | `correlation_vcenter_full_killchain.yml` | `temporal` (SEP #198) | 30m | `host.name` | Critical |

---

## 2. WCS Field Mapping

| Field Name | Telemetry Source | Purpose |
| :--- | :--- | :--- |
| `message` | VCSA `vmdird` / SSO syslog | Matches `Remote DB transfer (data.mdb) granted`, SRP anomalies, and `vsphere.local` admin changes |
| `destination.port` | Firewall logs | Detects DCE/RPC traffic targeting TCP port `2012` |
| `http.request.method`, `url.path` | `endpoint-access.log` | Tracks vAPI local account creation, SSH/shell enablement, and CIS session calls |
| `host.name`, `source.ip` | All sources | Correlation grouping keys |


---

## 🔗 References & Advisories

- **NVD Vulnerability Entry:** [CVE-2026-123890](https://nvd.nist.gov/vuln/detail/CVE-2026-123890) — VMware vCenter Directory Service (`vmdir`) SRP-6a Authentication Bypass
- **CISA Known Exploited Vulnerabilities (KEV) Catalog:** [cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- **Vendor Advisory:** Broadcom / VMware Security Advisory **VMSA-2026-0009**
- **Threat Context:** TCP/`2012` SRP-6a auth bypass, SSO administrator creation (`vsphere.local`), SAML signing key exfiltration, and `data.mdb` replication abuse
