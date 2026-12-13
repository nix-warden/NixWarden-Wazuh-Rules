# NixWarden — Linux Kernel cBPF LPE Suite for Wazuh 5.0 (RC)

Detection and correlation suite for **Linux Kernel `cBPF` `reuseport` UAF LPE (`CVE-2026-52910`)** built natively for **Wazuh 5.0 (Sigma YAML / Wazuh Common Schema - WCS)**.

> [!NOTE]
> Looking for Wazuh 4.x XML rules, `auditd.rules`, and `agent.conf`? See [`Linux-Kernel-cBPF-LPE/`](../../Linux-Kernel-cBPF-LPE/README.md).

---

## 1. Rule Catalog & 4.x Mapping Matrix

### Atomic Sigma Rules (`wazuh-5.0/Linux-Kernel-cBPF-LPE/rules/`)

| 4.x SID | Wazuh 5.0 File | Sigma UUID | Kill Chain Phase | MITRE ATT&CK | Level |
| :---: | :--- | :--- | :--- | :--- | :---: |
| `100350` | `exploit_kernel_cbpf_reuseport_uaf.yml` | `af32d7e5-...` | `ckc.exploitation` | `T1068` | Critical |
| `100351` | `exploit_kernel_kasan_gpf_network.yml` | `271c20e8-...` | `ckc.exploitation` | `T1068` | High |
| `100352` | `delivery_kernel_softirq_oops.yml` | `2f0860e2-...` | `ckc.delivery` | `T1068` | Medium |
| `100359` | `exploit_auditd_cbpf_reuseport_setsockopt.yml` | `7a14e2b9-...` | `ckc.exploitation` | `T1068` | Critical |
| `100354`, `100360` | `delivery_auditd_volatile_exec.yml` | `3f34adf0-...` | `ckc.delivery` | `T1059` | Medium |
| `100355` | `actions_auditd_nonroot_uid_to_euid0.yml` | `65d9383c-...` | `ckc.actions_on_objectives` | `T1068`, `T1059` | Low |
| `100356`, `100361` | `actions_auditd_root_exec_volatile.yml` | `2e2455e2-...` | `ckc.actions_on_objectives` | `T1068`, `T1059` | High |

### Sigma Correlation Rules (`wazuh-5.0/Linux-Kernel-cBPF-LPE/correlations/`)

| 4.x SID | Correlation File | Type | Window | Group By | Level |
| :---: | :--- | :---: | :---: | :--- | :---: |
| `100353` | `exploit_kernel_oops_retry_burst.yml` | `event_count` ($\ge 3$) | 120s | `host.name` | High |
| `100357` | `correlation_kernel_fault_to_volatile_exec.yml` | `temporal` (SEP #198) | 10m | `host.name` | Critical |
| `100358` | `correlation_cbpf_lpe_confirmed_root.yml` | `temporal` (SEP #198) | 15m | `host.name` | Critical |
| *New* | `correlation_cbpf_full_killchain.yml` | `temporal_ordered` | 30m | `host.name` | Critical |

---

## 2. WCS Field Mapping

| Field Name | Telemetry Source | Purpose |
| :--- | :--- | :--- |
| `message`, `event.original` | Kernel syslog / `dmesg` / Auditd `SYSCALL` | Matches `reuseport_select_sock`, KASAN/GPF, Oops headers, and `setsockopt` `a1=1 a2=33/44` |
| `process.executable` | Linux Auditd | Tracks volatile path / `memfd:` execution and excludes standard setuid helpers |
| `user.effective.id`, `user.id` (`keyword`) | Linux Auditd (`decoder/auditd/0`) | Identifies interactive LPE (`euid='0'` + `auid >= 1000`, `!='4294967295'`) and non-root `setsockopt` |
| `host.name` | All sources | Correlation grouping key |


---

## 🔗 References & Advisories

- **NVD Vulnerability Entry:** [CVE-2026-52910](https://nvd.nist.gov/vuln/detail/CVE-2026-52910) — Linux Kernel `cBPF` `reuseport_detach_prog` Use-After-Free Local Privilege Escalation
- **CISA Known Exploited Vulnerabilities (KEV) Catalog:** [cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- **Kernel & Telemetry Basis:** `SO_ATTACH_REUSEPORT_CBPF` (`51`) / `SO_DETACH_REUSEPORT_BPF` (`68`) race condition, KASAN/Oops telemetry, and `auditd` `euid='0'` / `memfd:` post-exploitation
