# NixWarden-Wazuh-Rules 🛡️

## 📖 The Golden Ruleset for Wazuh SIEM

**NixWarden-Wazuh-Rules** is a curated and hardened repository of detection rules for Wazuh. Unlike standard community forks, this repository follows the **"Golden Ruleset" philosophy**: every rule is filtered, syntax-validated, and mapped to the **MITRE ATT&CK framework**.

## 🧠 Rule ID Strategy & Namespace Management

To prevent `Wazuh-Manager` service failures due to duplicate Rule IDs, this repository strictly adheres to a custom ID namespace.

### The Namespace Convention

- **0 - 99,999:** Reserved for standard, default Wazuh rules. **DO NOT USE.**
- **100,000 - 199,999:** Reserved for **NixWarden-Wazuh-Rules** (custom & adapted detections).
    - **100,000 - 100,029:** Reserved for **local_rules.xml**
    - **100,030 - 100,100:** Reserved for **Custom AWS rules**
    - **100,101 - 100,150:** Reserved for **Containers & CI/CD rules** (Docker, Podman, Jenkins, TeamCity)
    - **100,200 - 100,250:** Reserved for **Web Application Security & CVE Exploits** (PHP2Shell, IIS/NemesIIS, Apache, Nginx)
    - **100,251 - 100,299:** Reserved for **AI & Agentic Offensive Frameworks** (ARTEX)
    - **100,350 - 100,399:** Reserved for **Linux Kernel & Privilege Escalation (LPE)** (cBPF reuseport, Auditd)
    - **100,400 - 100,449:** Reserved for **Virtualization & Infrastructure Security** (VMware vCenter)
- **200,000+:** Reserved for custom/local overrides and enterprise extensions.

### Out-of-the-Box Exceptions (> 100,000)

Wazuh includes several default rule ranges that exceed the standard `99,999` limit. To prevent collisions, the following ranges are reserved by Wazuh and **must not be used**:

- **150,100 - 150,150:** Reserved for Wazuh FireEye rules.
- **182,013 - 185,000:** Reserved for Wazuh Sysmon rules.
- **184,665 - 184,777:** Reserved for Wazuh Sysmon rules.
- **500,000 - 500,102:** Reserved for Wazuh Unbound rules.

### ⚠️ Rule ID Customization & Collision Avoidance

Wazuh strictly mandates unique Rule IDs across the entire manager instance. If duplicate IDs exist without an explicit `overwrite="yes"`, `wazuh-analysisd` will fail syntax verification (`wazuh-analysisd -t`) or crash during startup:

- **Reassigning IDs:** You are free (and encouraged) to reassign rule IDs from this repository to any free range in your environment (such as `200,000+`) to match your organization's internal numbering schema and avoid conflicts with existing custom rules.
- **Rule Overwriting:** If you want to intentionally override an existing rule rather than define a new one, use the `overwrite="yes"` attribute within the `<rule>` tag.

_Before deploying, always check your `/var/ossec/etc/rules/` directory to ensure no local collisions exist._

## 📦 Detection Packs

| Pack | Threat / Domain | Wazuh 4.x (XML) | Wazuh 5.0 RC (Sigma / WCS) |
| :--- | :--- | :--- | :--- |
| **TeamCity** | JetBrains TeamCity On-Prem agent auth bypass (`CVE-2026-136858`) | [`TeamCity/`](TeamCity/README.md) (`100120–100131`) | [`wazuh-5.0/TeamCity/`](wazuh-5.0/TeamCity/README.md) |
| **PHP2Shell** | PHP engine OOM/memory corruption RCE (`CVE-2026-109618`, `CVE-2026-109619`) | [`PHP2Shell/`](PHP2Shell/README.md) (`100200–100219`) | [`wazuh-5.0/PHP2Shell/`](wazuh-5.0/PHP2Shell/README.md) |
| **IIS / NemesIIS** | ASP.NET dynamic compilation RCE, path equivalence, ViewState Stage-2, Pikabot & `.sorry` ransomware (`CVE-2026-142748`, `CVE-2026-105519`, `CVE-2026-145705`; `X-Cmd` requires WAF/JSON/custom header logging — native IIS W3C omits header key names) | [`IIS-NemesIIS/`](IIS-NemesIIS/README.md) (`100220–100250`, `100300–100306`) | [`wazuh-5.0/IIS-NemesIIS/`](wazuh-5.0/IIS-NemesIIS/README.md) |
| **ARTEX** | Autonomous LLM pentest & agentic attack platform (`artex-global`, `CORVID`, `VAPOR PANDA` / `BLOODALCHEMY` IoCs, `FLASH-20261113-001`, `I-120526-PSA`) | [`ARTEX/`](ARTEX/README.md) (`100251–100277`) | [`wazuh-5.0/ARTEX/`](wazuh-5.0/ARTEX/README.md) |
| **Linux cBPF LPE** | Kernel `cBPF` `reuseport_detach_prog` UAF privilege escalation (`CVE-2026-52910`) | [`Linux-Kernel-cBPF-LPE/`](Linux-Kernel-cBPF-LPE/README.md) (`100350–100361`) | [`wazuh-5.0/Linux-Kernel-cBPF-LPE/`](wazuh-5.0/Linux-Kernel-cBPF-LPE/README.md) |
| **VMware vCenter** | vCenter `vmdir` SRP-6a authentication bypass & SSO/vAPI abuse (`CVE-2026-123890`, `VMSA-2026-0009`) | [`VMware-vCenter-vmdir/`](VMware-vCenter-vmdir/README.md) (`100400–100412`) | [`wazuh-5.0/VMware-vCenter-vmdir/`](wazuh-5.0/VMware-vCenter-vmdir/README.md) |
| **AWS** | Amazon CloudWatch & SSM Agent telemetry | [`AWS/`](AWS/) (`100030–100048`) | — |
| **Containers** | Docker/containerd ephemeral `veth` noise reduction | [`Containers/`](Containers/) (`100110`) | — |
| **Wazuh Inventory** | Agent inventory checks | [`Wazuh Inventory/`](Wazuh%20Inventory/) (`200900`) | — |

## 🚀 Key Features

- **Dual-Engine Architecture (Wazuh 4.x & 5.0):**
    - **Wazuh 4.x:** Native OSSEC XML rulesets (`PHP2Shell/`, `0245-web_rules.xml`, etc.) built on strict ID namespaces and standard decoders.
    - **Wazuh 5.0 (RC):** Next-generation **Sigma YAML** rules and **Sigma Correlation Detectors** residing in `wazuh-5.0/`, mapped natively to the **Wazuh Common Schema (WCS)**.
- **Dec 2026 CTI Sources:** Updated using public reporting from CrowdStrike, Fortinet, Trellix, Huntress, SANS ISC, Sophos CTU, F5 Labs, and Fastly — see the References / Attribution section in each pack's README (`IIS-NemesIIS/`, `ARTEX/`, `PHP2Shell/`).
- **MITRE ATT&CK & Cyber Kill Chain Mapping:** Every rule includes `<mitre>` or `attack.*` and `ckc.*` tags for end-to-end kill chain tracking.
- **Clean Room Design:** We don't blindly copy-paste; we adapt logic to ensure performance optimization for high-load environments.
    

## ⚖️ Compliance & Attribution

This repository is a curated collection. While we write original rules, we also adapt and optimize community-driven detection logic.

- **Source Attribution:** This project incorporates detection logic inspired by [SOCFortress](https://github.com/socfortress/Wazuh-Rules) and other community contributors. We acknowledge their foundational work in the open-source SIEM community.
    
- **License:** This repository is released under the **MIT License**. Note that while our structural work and custom rules are MIT, individual rule adaptations remain subject to their respective original licenses where applicable. See LICENSE.md for details.
    

_Contributions are welcome. Please open an issue or pull request to suggest new detections._
