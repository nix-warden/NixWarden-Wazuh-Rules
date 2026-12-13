# Linux Kernel cBPF Reuseport LPE Detection Ruleset (CVE-2026-52910)

**NixWarden Golden Ruleset** for detecting exploitation attempts and local privilege escalation via **Linux Kernel `cBPF` `reuseport` UAF (`CVE-2026-52910`)** [CISA KEV] using native kernel syslog and Linux Auditd (zero Sysmon for Linux dependency).

> [!TIP]
> **Wazuh 5.0 (RC) Support Available:**
> See [`wazuh-5.0/Linux-Kernel-cBPF-LPE/README.md`](../wazuh-5.0/Linux-Kernel-cBPF-LPE/README.md).

---

## Vulnerability Overview & Detection Realism

- **CVE-2026-52910:** Race condition when detaching/replacing a classic BPF (`cBPF`) selector attached to a UDP `SO_REUSEPORT` socket group (`reuseport_select_sock` / `sk_reuseport_prog_free`) without waiting for an RCU grace period, yielding a kernel use-after-free (UAF) and local privilege escalation to `root`.
- **Detection Strategy:** Clean race wins leave zero kernel oops if KASAN is disabled, so [`auditd.rules`](./auditd.rules) uses **kernel-space syscall argument filtering** (`-S setsockopt -F a1=1 -F a2=51` and `a2=68`, `-F uid!=0`) to detect `SO_ATTACH_REUSEPORT_CBPF` / `SO_DETACH_REUSEPORT_BPF` (`100359`) with zero global `setsockopt` noise. Pairing that with kernel fault single-line rules (`100350`–`100353`), interactive session escalation (`euid=0` with `auid>=1000` outside setuid helpers, `100355`), and root/volatile execution (`100356`) detects both clean and noisy LPE attempts. Note `<log_format>audit</log_format>` in [`agent.conf`](./agent.conf) is mandatory for stitching `SYSCALL`+`EXECVE` records.
- **Namespace:** `100,350 - 100,361` (Linux Kernel & LPE `100,350 - 100,399`).

---

## Rule Catalog

| Rule ID | Level | Vector / Stage | Description | Kill Chain | MITRE ATT&CK |
|---|---|---|---|---|---|
| `100350` | 12 | Kernel / Exploit | `reuseport_select_sock`, `sock_reuseport.c`, `sk_reuseport_prog_free`, or BPF/UDP `RIP:` | `kill_chain_exploitation` | `T1068` |
| `100351` | 10 | Kernel / Exploit | Single-line KASAN UAF, non-canonical GPF, or NULL pointer dereference | `kill_chain_exploitation` | `T1068` |
| `100352` | 7 | Kernel / Delivery | Single per-Oops header line (`Oops: [0-9a-f]{4}`) | `kill_chain_delivery` | `T1068` |
| `100353` | 11 | Kernel / Exploit | Repeated kernel Oops/faults ($\ge 3$ in 120s) | `kill_chain_exploitation` | `T1068` |
| `100359` | 12 | Auditd / Exploit | Non-root `setsockopt(SOL_SOCKET=1, SO_ATTACH_REUSEPORT_CBPF=0x33/0x44)` (`ignore=10`) | `kill_chain_exploitation` | `T1068` |
| `100354` | 8 | Auditd / Delivery | Binary executed from `/tmp/`, `/dev/shm/`, `/var/tmp/`, or `/?memfd:` | `kill_chain_delivery` | `T1059` |
| `100355` | 3 | Auditd / Feeder | Interactive session (`auid>=1000`, `!=4294967295`) spawning root shell/interpreter (`euid=0`) | `kill_chain_actions_on_objectives` | `T1068`, `T1059` |
| `100356` | 11 | Auditd / Actions | Root process (`euid=0`) executed from volatile path or `/?memfd:` (`modprobe_path` coverage) | `kill_chain_actions_on_objectives` | `T1068`, `T1059` |
| `100360` | 8 | Auditd / Delivery | In-memory `memfd:` execution with ` (deleted)` space or hex-encoded `exe=` | `kill_chain_delivery` | `T1059` |
| `100361` | 11 | Auditd / Actions | Root (`euid=0`) `memfd:` execution with ` (deleted)` space or hex-encoded `exe=` | `kill_chain_actions_on_objectives` | `T1068`, `T1059` |
| `100357` | 13 | Auditd / Exploit | Volatile/`memfd:` binary executed following `cbpf_exploit_precursor` | `kill_chain_exploitation` | `T1068`, `T1059` |
| `100358` | 14 | Auditd / Escalation | Confirmed root LPE following `cbpf_lpe_precursor` | `kill_chain_actions_on_objectives` | `T1068`, `T1059` |

---

## Deployment & Remediation

1. Copy [`100350-linux_cbpf_reuseport_lpe.xml`](./100350-linux_cbpf_reuseport_lpe.xml) to `/var/ossec/etc/rules/` and verify `/var/ossec/etc/lists/audit-keys` contains `audit-wazuh-c:command`.
2. Deploy [`auditd.rules`](./auditd.rules) to `/etc/audit/rules.d/wazuh-cbpf-lpe.rules` and run `augenrules --load`. Configure global `auditctl` buffer and rate limits (e.g., `-b 8192 -r 200` in base rules) so tight `setsockopt` race loops do not overwhelm `auditd`; rule `100359` applies `ignore="10"` to throttle alert storms on the manager side (note: `ignore` throttles manager-wide across all agents; replace with a `<same_location />` frequency aggregation if per-agent throttling is required).
3. Validate and restart manager: `/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager`.
4. **Remediation:** Update Linux kernels to patched stable branches (`6.1.176+`, `6.6.143+`, `6.12.94+`, `6.18.36+` or distribution-backported security kernels) and reboot hosts.


---

## 🔗 References & Advisories

- **NVD Vulnerability Entry:** [CVE-2026-52910](https://nvd.nist.gov/vuln/detail/CVE-2026-52910) — Linux Kernel `cBPF` `reuseport_detach_prog` Use-After-Free Local Privilege Escalation (`LPE -> root`)
- **CISA Known Exploited Vulnerabilities (KEV) Catalog:** [cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- **Kernel & Telemetry Basis:**
  - `net/core/sock_reuseport.c` (`SO_ATTACH_REUSEPORT_CBPF=51` / `SO_DETACH_REUSEPORT_BPF=68` race condition)
  - Native kernel fault/KASAN/Oops logs (`dmesg` / `syslog`) correlated with targeted Linux `auditd` `setsockopt`, `memfd:` execution, and `auid>=1000` -> `euid=0` escalation
