#!/usr/bin/env python3
"""
NixWarden-Wazuh-Rules CI runner for Wazuh 4.x (XML/Decoders/Auditd/AgentConf)
and Wazuh 5.0 RC (Sigma YAML, Correlations, WCS Decoders, and JSON Event Tests).
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
TESTS_50_DIR = REPO_ROOT / "tests" / "wazuh-5.0"

PACK_TEST_MAP = {
    "ARTEX": "tests_artex.json",
    "IIS-NemesIIS": "tests_iis.json",
    "Linux-Kernel-cBPF-LPE": "tests_cbpf.json",
    "PHP2Shell": "tests_php2shell.json",
    "TeamCity": "tests_teamcity.json",
    "Tetragon": "tests_tetragon.json",
    "VMware-vCenter-vmdir": "tests_vcenter.json",
}


def git_tracked_files(prefix: str | None = None) -> list[str]:
    """Return NUL-delimited tracked file paths safely (handles spaces in names)."""
    cmd = ["git", "-C", str(REPO_ROOT), "ls-files", "-z"]
    if prefix:
        cmd.append(prefix)
    raw = subprocess.check_output(cmd)
    return [p for p in raw.decode("utf-8").split("\x00") if p]


def check_4x() -> int:
    """Validate all tracked Wazuh 4.x rules, decoders, auditd rules, and agent.conf files."""
    tracked = git_tracked_files()
    ignored_roots = {"wazuh-5.0", "scripts", "tests", ".github", "scratch", ".agents"}

    rules_xml: list[str] = []
    decoders_xml: list[str] = []
    auditd_files: list[str] = []
    agent_confs: list[str] = []

    for rel in sorted(tracked):
        parts = Path(rel).parts
        if parts[0] in ignored_roots:
            continue
        if rel.endswith(".xml"):
            if "decoders" in parts:
                decoders_xml.append(rel)
            else:
                rules_xml.append(rel)
        elif rel.endswith(".rules"):
            auditd_files.append(rel)
        elif Path(rel).name == "agent.conf":
            agent_confs.append(rel)

    cmd = [sys.executable, str(SCRIPTS_DIR / "validate_wazuh4_xml.py")]
    if rules_xml:
        cmd.extend(["--rules", *rules_xml])
    if decoders_xml:
        cmd.extend(["--decoders", *decoders_xml])
    if auditd_files:
        cmd.extend(["--auditd", *auditd_files])
    if agent_confs:
        cmd.extend(["--agent-conf", *agent_confs])

    res = subprocess.run(cmd, cwd=str(REPO_ROOT))
    if res.returncode != 0:
        return res.returncode

    # Global Rule ID uniqueness check across all tracked 4.x XML rule files
    rule_id_map: dict[str, list[str]] = {}
    for rel in rules_xml:
        content = (REPO_ROOT / rel).read_text(encoding="utf-8")
        for m in re.finditer(r'<rule\s+[^>]*\bid="(\d+)"', content):
            rid = m.group(1)
            rule_id_map.setdefault(rid, []).append(rel)

    dups = {rid: files for rid, files in rule_id_map.items() if len(files) > 1}
    print(f"\n=== GLOBAL 4.X RULE ID CHECK ===")
    print(f"Unique tracked Rule IDs: {len(rule_id_map)} | Collisions: {len(dups)}")
    if dups:
        for rid, files in sorted(dups.items()):
            print(f"  [ERROR] Duplicate Rule ID {rid}: {files}", file=sys.stderr)
        return 1
    return 0


def check_50() -> int:
    """Validate all tracked Wazuh 5.0 RC packs and check RC2 schema constraints."""
    tracked_50 = git_tracked_files("wazuh-5.0")
    packs = sorted({Path(p).parts[1] for p in tracked_50 if len(Path(p).parts) >= 3})

    if not packs:
        print("[ERROR] No tracked packs found under wazuh-5.0/", file=sys.stderr)
        return 1

    for pack in packs:
        pack_dir = REPO_ROOT / "wazuh-5.0" / pack
        test_name = PACK_TEST_MAP.get(pack, f"tests_{pack.lower()}.json")
        test_file = TESTS_50_DIR / test_name

        cmd = [
            sys.executable,
            str(SCRIPTS_DIR / "validate_wazuh5_sigma.py"),
            str(pack_dir),
            "--global-root",
            str(REPO_ROOT / "wazuh-5.0"),
        ]
        if test_file.is_file():
            cmd.extend(["--tests", str(test_file)])
            print(f"\n>>> Running 5.0 RC validation for {pack} (with {test_file.name})")
        else:
            print(f"\n>>> Running 5.0 RC validation for {pack} (no JSON fixture found)")

        res = subprocess.run(cmd, cwd=str(REPO_ROOT))
        if res.returncode != 0:
            return res.returncode

    # Wazuh 5.0 RC2 schema compatibility guardrails
    import yaml

    errors = 0
    for rel in sorted(tracked_50):
        if not (rel.endswith(".yml") or rel.endswith(".yaml")):
            continue
        content = (REPO_ROOT / rel).read_text(encoding="utf-8")
        if "parse|event.original" in content and "- regex:" in content:
            print(f"  [ERROR] {rel}: unsupported RC2 syntax 'parse|event.original: - regex:'", file=sys.stderr)
            errors += 1
        if "user.audit.id" in content:
            print(f"  [ERROR] {rel}: non-existent RC2 schema field 'user.audit.id'", file=sys.stderr)
            errors += 1
        if re.search(r"to_int\([^)]*uid", content):
            print(f"  [ERROR] {rel}: RC2 schema defines user.id as keyword, do not wrap uid in to_int()", file=sys.stderr)
            errors += 1
        if rel.endswith(".yml"):
            doc = yaml.safe_load(content)
            det = doc.get("detection", {}) if isinstance(doc, dict) else {}
            if isinstance(det, dict):
                for block in det.values():
                    if not isinstance(block, dict):
                        continue
                    for fld in ("user.id", "user.effective.id"):
                        if fld in block:
                            vals = block[fld] if isinstance(block[fld], list) else [block[fld]]
                            for val in vals:
                                if isinstance(val, int):
                                    print(
                                        f"  [ERROR] {rel}: '{fld}' must be keyword string, got integer {val}",
                                        file=sys.stderr,
                                    )
                                    errors += 1

    print(f"\n=== WAZUH 5.0 RC2 SCHEMA GUARDRAILS ===")
    print(f"Checked {len([p for p in tracked_50 if p.endswith(('.yml', '.yaml'))])} YAML file(s) | Errors: {errors}")
    return 1 if errors else 0


def stage_4x_bundle(out_dir: Path) -> int:
    """Copy tracked 4.x rules and decoders into flat <out_dir>/{rules,decoders} for container testing."""
    rules_out = out_dir / "rules"
    decoders_out = out_dir / "decoders"
    rules_out.mkdir(parents=True, exist_ok=True)
    decoders_out.mkdir(parents=True, exist_ok=True)

    ignored_roots = {"wazuh-5.0", "scripts", "tests", ".github", "scratch", ".agents"}
    copied_rules = 0
    copied_decoders = 0

    for rel in sorted(git_tracked_files()):
        parts = Path(rel).parts
        if parts[0] in ignored_roots or not rel.endswith(".xml"):
            continue
        safe_name = Path(rel).name.replace(" ", "_")
        src = REPO_ROOT / rel
        if "decoders" in parts:
            shutil.copy2(src, decoders_out / safe_name)
            copied_decoders += 1
        else:
            shutil.copy2(src, rules_out / safe_name)
            copied_rules += 1

    print(f"Staged {copied_rules} rule file(s) and {copied_decoders} decoder file(s) into {out_dir}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NixWarden CI validation runner")
    parser.add_argument(
        "--mode",
        choices=["all", "4x", "50", "stage-4x"],
        default="all",
        help="Validation suite to execute",
    )
    parser.add_argument("--stage-dir", type=Path, help="Output directory when --mode stage-4x is used")
    args = parser.parse_args()

    if args.mode == "stage-4x":
        if not args.stage_dir:
            parser.error("--stage-dir is required with --mode stage-4x")
        return stage_4x_bundle(args.stage_dir)

    rc = 0
    if args.mode in ("all", "4x"):
        rc |= check_4x()
    if args.mode in ("all", "50"):
        rc |= check_50()
    return rc


if __name__ == "__main__":
    sys.exit(main())
