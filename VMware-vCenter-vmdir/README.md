# VMware vCenter Server vmdir Auth Bypass Detection Ruleset (CVE-2026-123890)

**NixWarden Golden Ruleset** for detecting exploitation and post-exploitation of **VMware vCenter `vmdir` SRP-6a Authentication Bypass (`CVE-2026-123890` / VMSA-2026-0009)** [CISA KEV] using native VCSA syslog, vAPI access logs, and perimeter/host firewall logs.

> [!TIP]
> **Wazuh 5.0 (RC) Support Available:**
> See [`wazuh-5.0/VMware-vCenter-vmdir/README.md`](../wazuh-5.0/VMware-vCenter-vmdir/README.md).

---

## Vulnerability Overview

- **CVE-2026-123890:** Unauthenticated SRP-6a session-key disclosure in `vmdir` over DCE/RPC (**TCP port 2012**) allowing attackers to log in as `administrator@vsphere.local`, trigger remote `data.mdb` exports (`vmdirdbcp`), steal SAML signing keys, create rogue SSO/local accounts, and enable SSH/shell access.
- **Namespace:** `100,400 - 100,412` (Virtualization & Infrastructure Security `100,400 - 100,449`).
- **Real Log Formats & Blind Spots:**
  - `decoders/100400-vcenter_vmdir_decoder.xml` decodes remote `vmdird` syslog, local `vmdird-syslog.log` (`TIMESTAMP severity vmdird t@tid:`), `endpoint-access.log` (`TIMESTAMP | vAPI-I/O dispatcher-X | uuid | <ip> ...`), and Java-formatted `vmware-identity-sts.log` (version strings like `8.0.3.0` are excluded from `srcip` extraction).
  - *Vendor NGFWs & Lateral Movement:* Rules `100403`/`100404` target `4100`/`4101` (vendor NGFWs use separate decoders). Golden SAML / ESXi lateral movement by ARMORY CASTLE / `BONESAW` can occur without enabling SSH; enable optional `vpxd-audit.log` and `vmware-sts-idmd.log` in [`agent.conf`](./agent.conf).

---

## Rule Catalog

| Rule ID | Level | Vector / Stage | Description | Kill Chain | MITRE ATT&CK |
|---|---|---|---|---|---|
| `100400` | 0 | Syslog / Base | Grouping rule for remote `vmdird` syslog (`vmware-*` uses `19101`) | — | — |
| `100410` | 0 | Local Log / Base | Grouping rule for local `vmdird-syslog.log` (`severity vmdird t@tid:`) | — | — |
| `100411` | 0 | vAPI Log / Base | Grouping rule for `endpoint-access.log` (`vAPI-I/O dispatcher` pipe prefix) | — | — |
| `100412` | 0 | Java Log / Base | Grouping rule for `vmware-identity-sts.log` | — | — |
| `100401` | 13 | Syslog / Exploit | `Remote DB transfer (/storage/db/vmware-vmdir/data.mdb) granted` | `kill_chain_exploitation` | `T1190`, `T1552` |
| `100402` | 10 | Syslog / Exploit | `vmdirdbcp`, `VmDirSrp`, `RpcVmDir`, or `SASL` RPC anomaly | `kill_chain_exploitation` | `T1190` |
| `100403` | 8 | Firewall / Delivery | Host/generic firewall event targeting vmdir TCP port `2012` | `kill_chain_delivery` | `T1190` |
| `100404` | 10 | Firewall / Recon | Repeated TCP `2012` attempts ($\ge 10$ in 60s) | `kill_chain_reconnaissance` | `T1190` |
| `100405` | 12 | vAPI Log / Install | `POST /(api\|rest)/appliance/local-accounts` (vCenter 8.x/9.x & legacy) | `kill_chain_installation` | `T1136` |
| `100406` | 11 | vAPI Log / Install | `PUT /(api\|rest)/appliance/access/ssh` or `shell` | `kill_chain_installation` | `T1136` |
| `100407` | 11 | Syslog / Install | Account created/added to `vsphere.local` Administrators or STS signing cert access | `kill_chain_installation` | `T1136` |
| `100408` | 7 | vAPI Log / Delivery | `POST /api/session` or `/rest/com/vmware/cis/session` | `kill_chain_delivery` | `T1552` |
| `100409` | 14 | Chained Escalation | Persistence (`100405`–`100407`) following `vmdir`/`2012` precursor (`100408` excluded) | `kill_chain_actions_on_objectives` | `T1190`, `T1136`, `T1552` |

---

## Deployment, Allowlisting & Remediation

1. Copy [`decoders/100400-vcenter_vmdir_decoder.xml`](./decoders/100400-vcenter_vmdir_decoder.xml) to `/var/ossec/etc/decoders/`.
2. Copy [`100400-vcenter_vmdir_auth_bypass.xml`](./100400-vcenter_vmdir_auth_bypass.xml) to `/var/ossec/etc/rules/`.
3. Validate and restart manager: `/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager`.
4. **False Positive Tuning:** Exclude legitimate Enhanced Linked Mode (ELM) replication partner IPs from `100401`/`100403` in `local_rules.xml`, and restrict TCP port `2012` to trusted management/vCenter subnets only.
5. **Remediation:** Apply Broadcom **VMSA-2026-0009** patches (**vCenter `9.1.1.0200`**, **`9.0.2.0200`**, **`8.0 U3m+`**) and audit `cn=Administrators,cn=Builtin,dc=vsphere,dc=local`.


---

## 🔗 References & Advisories

- **NVD Vulnerability Entry:** [CVE-2026-123890](https://nvd.nist.gov/vuln/detail/CVE-2026-123890) — VMware vCenter Directory Service (`vmdir`) SRP-6a Authentication Bypass
- **CISA Known Exploited Vulnerabilities (KEV) Catalog:** [cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- **Vendor Advisory:** Broadcom / VMware Security Advisory **VMSA-2026-0009** (patching vCenter `9.1.1.0200`, `9.0.2.0200`, `8.0 U3m+`). Related CVEs covered in `VMSA-2026-0009`: `CVE-2026-123891`, `CVE-2026-123892`, and `CVE-2026-123893` (SDDC Manager — out of scope for this vCenter `vmdir` ruleset).
- **Threat Context:** In-the-wild exploitation over TCP port `2012` (including ARMORY CASTLE activity: passwordless admin session, SSO admin creation, SAML token signing key theft, and `data.mdb` / `vmdir` replication abuse)
