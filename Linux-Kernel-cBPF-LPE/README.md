# Linux Kernel cBPF Reuseport LPE Detection Ruleset (CVE-2026-52910)

**NixWarden Golden Ruleset** for detecting exploitation attempts and local privilege escalation via **Linux Kernel `cBPF` `reuseport` UAF (`CVE-2026-52910`)** [CISA KEV] using native kernel syslog and Linux Auditd (zero Sysmon for Linux dependency).

> [!TIP]
> **Wazuh 5.0 (RC) Support Available:**
> See [`wazuh-5.0/Linux-Kernel-cBPF-LPE/README.md`](../wazuh-5.0/Linux-Kernel-cBPF-LPE/README.md).

---

## Vulnerability Overview & Detection Realism

- **CVE-2026-52910:** Race condition when detaching/replacing a classic BPF (`cBPF`) selector attached to a UDP `SO_REUSEPORT` socket group (`reuseport_select_sock` / `sk_reuseport_prog_free`) without waiting for an RCU grace period, yielding a kernel use-after-free (UAF) and local privilege escalation to `root`.
- **Detection Strategy:** Clean race wins may leave no kernel oops if KASAN is disabled, whereas failed race attempts produce kernel oops/GPF/KASAN traces. Pairing kernel fault telemetry (`decoded_as kernel`) with Auditd (`euid=0` anomalies and `/tmp`/`/dev/shm` execution) provides practical, low-noise coverage without auditing global `setsockopt` calls.
- **Namespace:** `100,350 - 100,358` (Linux Kernel & LPE `100,350 - 100,399`).

---

## Rule Catalog

| Rule ID | Level | Vector / Stage | Description | Kill Chain | MITRE ATT&CK |
|---|---|---|---|---|---|
| `100350` | 12 | Kernel / Exploit | `reuseport_select_sock` / `sock_reuseport.c` / `sk_reuseport_prog_free` trace | `kill_chain_exploitation` | `T1068` |
| `100351` | 10 | Kernel / Exploit | KASAN UAF, network GPF, or fatal IRQ panic | `kill_chain_exploitation` | `T1068` |
| `100352` | 7 | Kernel / Delivery | Kernel NULL dereference, Oops, or BPF/UDP RIP fault | `kill_chain_delivery` | `T1068` |
| `100353` | 11 | Kernel / Exploit | Repeated kernel Oops/faults ($\ge 3$ in 120s) | `kill_chain_exploitation` | `T1068` |
| `100354` | 8 | Auditd / Delivery | Binary executed from `/tmp`, `/dev/shm`, or `/var/tmp` | `kill_chain_delivery` | `T1059` |
| `100355` | 12 | Auditd / Actions | Non-root UID executing with `euid=0` outside standard setuid helpers | `kill_chain_actions_on_objectives` | `T1068`, `T1059` |
| `100356` | 11 | Auditd / Actions | Root process (`euid=0`) executed from volatile directory | `kill_chain_actions_on_objectives` | `T1068`, `T1059` |
| `100357` | 13 | Auditd / Exploit | Volatile binary executed following kernel fault/oops | `kill_chain_exploitation` | `T1068`, `T1059` |
| `100358` | 14 | Auditd / Escalation | Confirmed root LPE following kernel fault or volatile staging | `kill_chain_actions_on_objectives` | `T1068`, `T1059` |

---

## Deployment & Remediation

1. Copy [`100350-linux_cbpf_reuseport_lpe.xml`](./100350-linux_cbpf_reuseport_lpe.xml) to `/var/ossec/etc/rules/` and verify `/var/ossec/etc/lists/audit-keys` contains `audit-wazuh-c:command`.
2. Deploy [`auditd.rules`](./auditd.rules) to `/etc/audit/rules.d/wazuh-cbpf-lpe.rules` and run `augenrules --load`.
3. Validate and restart manager: `/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager`.
4. **Remediation:** Update Linux kernels to patched stable branches (`6.1.176+`, `6.6.143+`, `6.12.94+`, `6.18.36+` or distribution-backported security kernels) and reboot hosts.
