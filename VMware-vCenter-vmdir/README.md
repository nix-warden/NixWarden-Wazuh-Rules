# VMware vCenter Server vmdir Auth Bypass Detection Ruleset (CVE-2026-123890)

**NixWarden Golden Ruleset** for detecting exploitation and post-exploitation of **VMware vCenter `vmdir` SRP-6a Authentication Bypass (`CVE-2026-123890` / VMSA-2026-0009)** [CISA KEV] using native VCSA syslog, vAPI access logs, and perimeter/host firewall logs.

> [!TIP]
> **Wazuh 5.0 (RC) Support Available:**
> See [`wazuh-5.0/VMware-vCenter-vmdir/README.md`](../wazuh-5.0/VMware-vCenter-vmdir/README.md).

---

## Vulnerability Overview

- **CVE-2026-123890:** Unauthenticated SRP-6a session-key disclosure in `vmdir` over DCE/RPC (**TCP port 2012**) allowing attackers to log in as `administrator@vsphere.local`, trigger remote `data.mdb` exports (`vmdirdbcp`), steal SAML signing keys, create rogue SSO/local accounts, and enable SSH/shell access.
- **Namespace:** `100,400 - 100,409` (Virtualization & Infrastructure Security `100,400 - 100,449`).

---

## Rule Catalog

| Rule ID | Level | Vector / Stage | Description | Kill Chain | MITRE ATT&CK |
|---|---|---|---|---|---|
| `100400` | 0 | Syslog / Base | Grouping rule for bare `vmdird` syslog (`vmware-*` uses `19101`) | — | — |
| `100401` | 13 | Syslog / Exploit | `Remote DB transfer (/storage/db/vmware-vmdir/data.mdb) granted` | `kill_chain_exploitation` | `T1190`, `T1552` |
| `100402` | 10 | Syslog / Exploit | `vmdirdbcp` or `SRP-6a` RPC anomaly | `kill_chain_exploitation` | `T1190` |
| `100403` | 8 | Firewall / Delivery | Firewall event targeting vmdir TCP port `2012` | `kill_chain_delivery` | `T1190` |
| `100404` | 10 | Firewall / Recon | Repeated TCP `2012` attempts ($\ge 10$ in 60s) | `kill_chain_reconnaissance` | `T1190` |
| `100405` | 12 | vAPI Log / Install | `POST /rest/appliance/local-accounts/` | `kill_chain_installation` | `T1136` |
| `100406` | 11 | vAPI Log / Install | `PUT /rest/appliance/access/ssh` or `shell` | `kill_chain_installation` | `T1136` |
| `100407` | 11 | Syslog / Install | Account created/added to `vsphere.local` Administrators | `kill_chain_installation` | `T1136` |
| `100408` | 7 | vAPI Log / Delivery | `POST /rest/com/vmware/cis/session` | `kill_chain_delivery` | `T1552` |
| `100409` | 14 | Chained Escalation | Persistence or vAPI session following `vmdir`/`2012` precursor | `kill_chain_actions_on_objectives` | `T1190`, `T1136`, `T1552` |

---

## Deployment, Allowlisting & Remediation

1. Copy [`decoders/100400-vcenter_vmdir_decoder.xml`](./decoders/100400-vcenter_vmdir_decoder.xml) to `/var/ossec/etc/decoders/`.
2. Copy [`100400-vcenter_vmdir_auth_bypass.xml`](./100400-vcenter_vmdir_auth_bypass.xml) to `/var/ossec/etc/rules/`.
3. Validate and restart manager: `/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager`.
4. **False Positive Tuning:** Exclude legitimate Enhanced Linked Mode (ELM) replication partner IPs from `100401`/`100403` in `local_rules.xml`, and restrict TCP port `2012` to trusted management/vCenter subnets only.
5. **Remediation:** Apply Broadcom **VMSA-2026-0009** patches (**vCenter `9.1.1.0200`**, **`9.0.2.0200`**, **`8.0 U3m+`**) and audit `cn=Administrators,cn=Builtin,dc=vsphere,dc=local`.
