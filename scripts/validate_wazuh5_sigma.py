#!/usr/bin/env python3
"""
Validate Wazuh 5.0 RC Sigma YAML rules, Sigma Correlations v2, WCS Engine decoders,
and positive/negative WCS event test suites.
"""

from __future__ import annotations

import argparse
import fnmatch
import glob
import ipaddress
import json
import os
import re
import sys

try:
    import yaml
except ImportError:
    print(
        "[ERROR] PyYAML is required to run validate_wazuh5_sigma.py. "
        "Install it in your environment (e.g. `pip install pyyaml`).",
        file=sys.stderr,
    )
    sys.exit(2)

UUIDV4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
RULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
UUID_IN_TEXT_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
VALID_STATUS = {"experimental", "test", "stable", "deprecated", "unsupported"}
VALID_CORR_TYPES = {
    "event_count",
    "value_count",
    "temporal",
    "temporal_ordered",
    "temporal_extended",
    "extended",
}
VALID_CKC_TAGS = {
    "ckc.reconnaissance",
    "ckc.weaponization",
    "ckc.delivery",
    "ckc.exploitation",
    "ckc.installation",
    "ckc.command_and_control",
    "ckc.actions_on_objectives",
}
VALID_ATTACK_TACTICS = {
    "attack.reconnaissance",
    "attack.resource_development",
    "attack.initial_access",
    "attack.execution",
    "attack.persistence",
    "attack.privilege_escalation",
    "attack.defense_evasion",
    "attack.credential_access",
    "attack.discovery",
    "attack.lateral_movement",
    "attack.collection",
    "attack.command_and_control",
    "attack.exfiltration",
    "attack.impact",
}
ATTACK_TECH_RE = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$")
LEGACY_4X_FIELDS = {
    "srcip",
    "dstip",
    "srcport",
    "dstport",
    "audit.exe",
    "audit.euid",
    "audit.uid",
    "audit.auid",
    "syscheck.path",
    "file",
}
VALID_SIGMA_MODIFIERS = {
    "contains",
    "startswith",
    "endswith",
    "all",
    "re",
    "i",
    "m",
    "s",
    "cased",
    "cidr",
    "gt",
    "gte",
    "lt",
    "lte",
    "exists",
    "base64",
    "base64offset",
    "utf16",
    "utf16le",
    "utf16be",
    "wide",
    "windash",
    "expand",
}
REGEX_FLAG_MODIFIERS = {"i", "m", "s"}


class Report:
    def __init__(self) -> None:
        self.errors = 0

    def ok(self, label: str, detail: str = "") -> None:
        print(f"  [PASS] {label}: {detail}" if detail else f"  [PASS] {label}")

    def fail(self, label: str, err: str) -> None:
        self.errors += 1
        print(f"  [FAIL] {label}: {err}")


def check_tags(
    tags: list,
    scope: str,
    allowed_mitre: set[str] | None,
    allow_no_ckc: bool,
    report: Report,
) -> None:
    if not isinstance(tags, list) or not tags:
        report.fail(scope, "'tags' must be a non-empty list")
        return

    attack_count = 0
    ckc_count = 0
    for tag in tags:
        if not isinstance(tag, str):
            report.fail(scope, f"Non-string tag: {tag!r}")
            continue
        if tag.startswith("attack."):
            attack_count += 1
            if not (tag in VALID_ATTACK_TACTICS or ATTACK_TECH_RE.match(tag)):
                report.fail(scope, f"Invalid MITRE ATT&CK tag format: {tag!r}")
            if allowed_mitre is not None and tag not in allowed_mitre:
                report.fail(scope, f"Tag {tag!r} not in --allowed-mitre set")
        elif tag.startswith("ckc."):
            ckc_count += 1
            if tag not in VALID_CKC_TAGS:
                report.fail(scope, f"Invalid Cyber Kill Chain tag: {tag!r}")

    if attack_count < 1:
        report.fail(scope, "Rule must include at least one 'attack.*' MITRE ATT&CK tag")
    if not allow_no_ckc and ckc_count != 1:
        report.fail(scope, f"Rule must include exactly one 'ckc.*' Kill Chain tag (found {ckc_count})")


def check_detection_fields(detection: dict, scope: str, report: Report) -> None:
    if not isinstance(detection, dict) or "condition" not in detection:
        report.fail(scope, "'detection' must be a mapping containing 'condition'")
        return

    for sel_name, sel_body in detection.items():
        if sel_name == "condition":
            continue
        if isinstance(sel_body, list) and all(not isinstance(x, (dict, list)) for x in sel_body):
            continue
        blocks = sel_body if isinstance(sel_body, list) else [sel_body]
        for blk in blocks:
            if not isinstance(blk, dict):
                report.fail(scope, f"Selection '{sel_name}' must contain mappings or keyword scalars")
                continue
            for key, expected in blk.items():
                parts = key.split("|")
                field = parts[0]
                mods = parts[1:]
                if field in LEGACY_4X_FIELDS or field.startswith(("win.eventdata.", "win.system.")):
                    report.fail(scope, f"Legacy Wazuh 4.x field '{field}' used instead of WCS field")
                for mod in mods:
                    if mod not in VALID_SIGMA_MODIFIERS:
                        report.fail(scope, f"Unknown Sigma modifier '|{mod}' in {sel_name}.{key}")
                bad_flags = [m for m in mods if m in REGEX_FLAG_MODIFIERS]
                if bad_flags and "re" not in mods:
                    report.fail(
                        scope,
                        f"Regex flag modifier(s) {bad_flags} in {sel_name}.{key} require '|re'",
                    )
                if "re" in mods:
                    patterns = expected if isinstance(expected, list) else [expected]
                    for pat in patterns:
                        try:
                            re.compile(str(pat))
                        except re.error as exc:
                            report.fail(scope, f"Invalid regex in {sel_name}.{key} ({exc}): {pat!r}")


def lookup_wcs_field(event: dict, dotted_field: str) -> tuple[bool, object]:
    """Resolve either flat dotted key ('source.ip') or nested WCS dict ({'source': {'ip': ...}})."""
    if dotted_field in event:
        return True, event[dotted_field]
    cur: object = event
    for part in dotted_field.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def collect_leaf_strings(obj: object) -> list[str]:
    if isinstance(obj, dict):
        out: list[str] = []
        for v in obj.values():
            out.extend(collect_leaf_strings(v))
        return out
    if isinstance(obj, list):
        out = []
        for item in obj:
            out.extend(collect_leaf_strings(item))
        return out
    if obj is None:
        return []
    return [str(obj)]


def sigma_wildcard_match(val_str: str, pattern_str: str, cased: bool) -> bool:
    """Match Sigma wildcards (* and ?) against full string value."""
    s = val_str if cased else val_str.lower()
    p = pattern_str if cased else pattern_str.lower()
    rx_parts = ["^"]
    i = 0
    while i < len(p):
        if p[i] == "\\" and i + 1 < len(p) and p[i + 1] in ("*", "?", "\\"):
            rx_parts.append(re.escape(p[i + 1]))
            i += 2
        elif p[i] == "*":
            rx_parts.append(".*")
            i += 1
        elif p[i] == "?":
            rx_parts.append(".")
            i += 1
        else:
            rx_parts.append(re.escape(p[i]))
            i += 1
    rx_parts.append("$")
    return bool(re.match("".join(rx_parts), s, re.DOTALL))


def match_single_target(val: object, target: object, mods: list[str]) -> bool:
    cased = "cased" in mods
    if "re" in mods:
        flags = 0
        if "i" in mods:
            flags |= re.IGNORECASE
        if "m" in mods:
            flags |= re.MULTILINE
        if "s" in mods:
            flags |= re.DOTALL
        return bool(re.search(str(target), str(val), flags))
    if "contains" in mods:
        sval = str(val) if cased else str(val).lower()
        tval = str(target) if cased else str(target).lower()
        return tval in sval
    if "startswith" in mods:
        sval = str(val) if cased else str(val).lower()
        tval = str(target) if cased else str(target).lower()
        return sval.startswith(tval)
    if "endswith" in mods:
        sval = str(val) if cased else str(val).lower()
        tval = str(target) if cased else str(target).lower()
        return sval.endswith(tval)
    if "cidr" in mods:
        try:
            return ipaddress.ip_address(str(val)) in ipaddress.ip_network(str(target), strict=False)
        except ValueError:
            return False
    if any(m in mods for m in ("gt", "gte", "lt", "lte")):
        try:
            nval = float(val)  # type: ignore[arg-type]
            ntar = float(target)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return False
        if "gt" in mods and not (nval > ntar):
            return False
        if "gte" in mods and not (nval >= ntar):
            return False
        if "lt" in mods and not (nval < ntar):
            return False
        if "lte" in mods and not (nval <= ntar):
            return False
        return True

    if isinstance(target, str):
        return sigma_wildcard_match(str(val), target, cased=cased)
    return val == target


def match_block(block: object, event: dict) -> bool:
    if isinstance(block, list):
        if all(not isinstance(x, (dict, list)) for x in block):
            found_msg, msg_val = lookup_wcs_field(event, "message")
            if found_msg and msg_val is not None:
                haystacks = [str(msg_val)]
            else:
                haystacks = collect_leaf_strings(event)
            return any(str(kw).lower() in h.lower() for kw in block for h in haystacks)
        return any(match_block(sub, event) for sub in block)

    if not isinstance(block, dict):
        return False

    for key, expected in block.items():
        parts = key.split("|")
        field = parts[0]
        mods = parts[1:]
        found, val = lookup_wcs_field(event, field)

        if "exists" in mods:
            want_exists = bool(expected)
            if (found and val is not None) != want_exists:
                return False
            continue

        if not found or val is None:
            return False

        targets = expected if isinstance(expected, list) else [expected]
        if isinstance(val, list):
            if "all" in mods:
                if not all(any(match_single_target(item, t, mods) for item in val) for t in targets):
                    return False
            else:
                if not any(match_single_target(item, t, mods) for t in targets for item in val):
                    return False
        else:
            matcher = all if "all" in mods else any
            if not matcher(match_single_target(val, t, mods) for t in targets):
                return False
    return True


def tokenize_condition(cond: str) -> list[str]:
    # Capture unknown non-whitespace chars as single tokens (|\S) so invalid syntax like '!sel' never drops silently
    return re.findall(
        r"\(|\)|\b1 of [A-Za-z0-9_*.-]+|\ball of [A-Za-z0-9_*.-]+|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_*.-]+|\S",
        cond,
    )


def resolve_wildcard_selections(pattern: str, detection: dict) -> list[str]:
    sel_keys = [k for k in detection if k != "condition"]
    if pattern == "them":
        return sel_keys
    return [k for k in sel_keys if fnmatch.fnmatchcase(k, pattern)]


def eval_condition(
    cond: str,
    detection: dict,
    event: dict | None = None,
    dry_run: bool = False,
) -> tuple[bool, set[str]]:
    if not isinstance(cond, str) or not cond.strip():
        raise ValueError("Empty or non-string condition")

    tokens = tokenize_condition(cond)
    if not tokens:
        raise ValueError(f"Could not tokenize condition {cond!r}")
    pos = 0
    referenced: set[str] = set()

    def consume(expected: str | None = None) -> str:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError(f"Unexpected end of condition {cond!r}")
        tok = tokens[pos]
        if expected is not None and tok != expected:
            raise ValueError(f"Expected {expected!r}, got {tok!r} in condition {cond!r}")
        pos += 1
        return tok

    def parse_expr() -> bool:
        return parse_or()

    def parse_or() -> bool:
        val = parse_and()
        while pos < len(tokens) and tokens[pos] == "or":
            consume("or")
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_not()
        while pos < len(tokens) and tokens[pos] == "and":
            consume("and")
            rhs = parse_not()
            val = val and rhs
        return val

    def parse_not() -> bool:
        if pos < len(tokens) and tokens[pos] == "not":
            consume("not")
            return not parse_not()
        return parse_atom()

    def parse_atom() -> bool:
        tok = consume()
        if tok == "(":
            val = parse_expr()
            consume(")")
            return val
        if tok in ("and", "or", ")"):
            raise ValueError(f"Unexpected operator/token {tok!r} in condition {cond!r}")
        if tok.startswith("1 of "):
            pat = tok[5:]
            names = resolve_wildcard_selections(pat, detection)
            if not names:
                raise ValueError(f"'{tok}' matches zero selections in condition {cond!r}")
            referenced.update(names)
            if dry_run:
                return True
            return any(match_block(detection[n], event or {}) for n in names)
        if tok.startswith("all of "):
            pat = tok[7:]
            names = resolve_wildcard_selections(pat, detection)
            if not names:
                raise ValueError(f"'{tok}' matches zero selections in condition {cond!r}")
            referenced.update(names)
            if dry_run:
                return True
            return all(match_block(detection[n], event or {}) for n in names)
        if tok not in detection or tok == "condition":
            raise ValueError(f"Unknown selection or invalid token '{tok}' in condition {cond!r}")
        referenced.add(tok)
        if dry_run:
            return True
        return match_block(detection[tok], event or {})

    result = parse_expr()
    if pos != len(tokens):
        raise ValueError(f"Unexpected trailing token {tokens[pos]!r} in condition {cond!r}")
    return result, referenced


def validate_engine_decoder(ddata: object, fname: str, report: Report) -> None:
    if not isinstance(ddata, dict):
        report.fail(fname, "Decoder YAML must be a mapping")
        return
    for req in ("name", "metadata", "normalize"):
        if req not in ddata:
            report.fail(fname, f"Missing required decoder key '{req}'")

    def check_engine_expr(expr: object, ctx: str) -> None:
        if isinstance(expr, list):
            for item in expr:
                check_engine_expr(item, ctx)
            return
        if isinstance(expr, str):
            if "!= null" in expr or "== null" in expr:
                report.fail(fname, f"Engine {ctx} uses '!= null'/'== null' ({expr!r}); use Wazuh Engine `exists($field)`")
            if re.search(r"\s(?:and|or)\s", expr):
                report.fail(fname, f"Engine {ctx} uses lowercase 'and'/'or' ({expr!r}); Wazuh Engine requires uppercase `AND`/`OR`")

    if "check" in ddata:
        check_engine_expr(ddata["check"], "top-level check")

    norm = ddata.get("normalize")
    if isinstance(norm, list):
        for idx, block in enumerate(norm, 1):
            if not isinstance(block, dict):
                report.fail(fname, f"normalize[{idx}] must be a mapping")
                continue
            if "check" in block:
                check_engine_expr(block["check"], f"normalize[{idx}].check")
            map_entries = block.get("map")
            if isinstance(map_entries, list):
                seen_targets: set[str] = set()
                for entry in map_entries:
                    if isinstance(entry, dict):
                        for target_field in entry.keys():
                            if target_field in seen_targets:
                                report.fail(
                                    fname,
                                    f"Duplicate target WCS field '{target_field}' inside normalize[{idx}].map (split into conditional normalize blocks)",
                                )
                            seen_targets.add(target_field)


def load_yaml_file(path: str) -> object:
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate Wazuh 5.0 RC Sigma rules, correlations, and WCS decoders."
    )
    parser.add_argument("pack_dir", help="Path to wazuh-5.0/<Pack> directory")
    parser.add_argument("--global-root", help="Optional wazuh-5.0 root to verify global UUID uniqueness")
    parser.add_argument("--tests", help="Optional JSON file with positive/negative WCS test events")
    parser.add_argument("--allowed-mitre", help="Optional comma-separated whitelist of attack.* tags")
    parser.add_argument("--allow-no-ckc", action="store_true", help="Allow utility rules without ckc.* tags")
    args = parser.parse_args()

    report = Report()
    allowed_mitre = (
        {t.strip() for t in args.allowed_mitre.split(",") if t.strip()}
        if args.allowed_mitre
        else None
    )

    pack_dir = os.path.abspath(args.pack_dir)
    if not os.path.isdir(pack_dir):
        print(f"[FAIL] Pack directory not found: {pack_dir}")
        return 1

    # 1. Global UUID uniqueness check (only Sigma rules/correlations)
    seen_uuids: dict[str, str] = {}
    if args.global_root:
        print(f"\n=== 1. GLOBAL UUID UNIQUENESS ({args.global_root}) ===")
        global_ymls = sorted(
            glob.glob(os.path.join(args.global_root, "**", "*.yml"), recursive=True)
            + glob.glob(os.path.join(args.global_root, "**", "*.yaml"), recursive=True)
        )
        for yf in global_ymls:
            parts = set(os.path.normpath(yf).split(os.sep))
            if parts & {"decoders", "tracingpolicies", "tracing-policies"}:
                continue
            try:
                data = load_yaml_file(yf)
            except Exception as exc:
                report.fail(os.path.relpath(yf, args.global_root), f"YAML parse error: {exc}")
                continue
            if not isinstance(data, dict) or not ("detection" in data or "correlation" in data):
                continue
            uid = str(data.get("id", ""))
            rel = os.path.relpath(yf, args.global_root)
            if not UUIDV4_RE.match(uid):
                report.fail(rel, f"Invalid UUIDv4 id: {uid!r}")
            elif uid in seen_uuids:
                report.fail(rel, f"Duplicate UUID {uid} (also in {seen_uuids[uid]})")
            else:
                seen_uuids[uid] = rel
        report.ok("Global UUID scan", f"Checked {len(seen_uuids)} unique Sigma UUID(s)")

    # 2. Atomic Sigma rules
    rules_dir = os.path.join(pack_dir, "rules")
    rule_files = sorted(glob.glob(os.path.join(rules_dir, "*.yml")) + glob.glob(os.path.join(rules_dir, "*.yaml")))
    print(f"\n=== 2. ATOMIC SIGMA RULES ({len(rule_files)} file(s)) ===")
    atomic_rules: dict[str, dict] = {}
    local_uuids: dict[str, str] = {}
    local_names: dict[str, str] = {}

    if not rule_files:
        report.fail("rules/", f"No Sigma rule files found in {rules_dir}")

    for rf in rule_files:
        fname = os.path.basename(rf)
        before_err = report.errors
        try:
            data = load_yaml_file(rf)
        except Exception as exc:
            report.fail(fname, f"YAML parse error: {exc}")
            continue
        if not isinstance(data, dict):
            report.fail(fname, "Rule YAML must be a mapping")
            continue

        for req in ("title", "id", "status", "description", "logsource", "detection", "level", "tags"):
            if req not in data:
                report.fail(fname, f"Missing required key '{req}'")

        uid = str(data.get("id", ""))
        if not UUIDV4_RE.match(uid):
            report.fail(fname, f"Invalid UUIDv4: {uid!r}")
        elif uid in local_uuids:
            report.fail(fname, f"Duplicate UUID {uid} within pack (also in {local_uuids[uid]})")
        else:
            local_uuids[uid] = fname

        if data.get("level") not in VALID_LEVELS:
            report.fail(fname, f"Invalid level: {data.get('level')!r}")
        if data.get("status") not in VALID_STATUS:
            report.fail(fname, f"Invalid status: {data.get('status')!r}")
        if not isinstance(data.get("logsource"), dict) or not data.get("logsource"):
            report.fail(fname, "'logsource' must be a non-empty mapping")

        check_tags(data.get("tags"), fname, allowed_mitre, args.allow_no_ckc, report)
        det = data.get("detection")
        check_detection_fields(det, fname, report)

        if isinstance(det, dict) and "condition" in det:
            try:
                _, referenced = eval_condition(det["condition"], det, dry_run=True)
                defined = {k for k in det if k != "condition"}
                unused = sorted(defined - referenced)
                if unused:
                    report.fail(fname, f"Unreferenced selection(s) in detection: {unused}")
            except Exception as exc:
                report.fail(fname, f"Invalid detection.condition: {exc}")

        if uid:
            atomic_rules[uid] = data
        if "name" in data:
            rname = str(data.get("name", ""))
            if not RULE_NAME_RE.match(rname):
                report.fail(fname, f"Invalid rule 'name': {rname!r}")
            elif rname in local_names:
                report.fail(fname, f"Duplicate rule name {rname!r} within pack (also in {local_names[rname]})")
            else:
                local_names[rname] = fname
        if report.errors == before_err:
            report.ok(fname, f"[{str(data.get('level', '')).upper()}] {uid[:8]}")

    # 3. Correlation rules
    corr_dir = os.path.join(pack_dir, "correlations")
    corr_files = sorted(glob.glob(os.path.join(corr_dir, "*.yml")) + glob.glob(os.path.join(corr_dir, "*.yaml")))
    print(f"\n=== 3. SIGMA CORRELATION RULES ({len(corr_files)} file(s)) ===")
    corr_cache: list[tuple[str, dict]] = []
    all_pack_ids = set(atomic_rules.keys()) | set(local_names.keys())
    corr_dups: set[str] = set()
    corr_name_dups: set[str] = set()

    for cf in corr_files:
        fname = os.path.basename(cf)
        try:
            cdata = load_yaml_file(cf)
        except Exception as exc:
            report.fail(fname, f"YAML parse error: {exc}")
            continue
        if not isinstance(cdata, dict):
            report.fail(fname, "Correlation YAML must be a mapping")
            continue
        uid = str(cdata.get("id", ""))
        if UUIDV4_RE.match(uid):
            if uid in local_uuids:
                corr_dups.add(fname)
            else:
                local_uuids[uid] = fname
                all_pack_ids.add(uid)
        if "name" in cdata:
            cname = str(cdata.get("name", ""))
            if RULE_NAME_RE.match(cname):
                if cname in local_names:
                    corr_name_dups.add(fname)
                else:
                    local_names[cname] = fname
                    all_pack_ids.add(cname)
        corr_cache.append((fname, cdata))

    for fname, data in corr_cache:
        before_err = report.errors
        uid = str(data.get("id", ""))
        if not UUIDV4_RE.match(uid):
            report.fail(fname, f"Invalid UUIDv4: {uid!r}")
        elif fname in corr_dups:
            report.fail(fname, f"Duplicate UUID {uid} within pack")
        if "name" in data:
            cname = str(data.get("name", ""))
            if not RULE_NAME_RE.match(cname):
                report.fail(fname, f"Invalid correlation 'name': {cname!r}")
            elif fname in corr_name_dups:
                report.fail(fname, f"Duplicate rule name {cname!r} within pack")

        for req in ("title", "id", "status", "description", "correlation", "level", "tags"):
            if req not in data:
                report.fail(fname, f"Missing required key '{req}'")
        if data.get("level") not in VALID_LEVELS:
            report.fail(fname, f"Invalid level: {data.get('level')!r}")
        if data.get("status") not in VALID_STATUS:
            report.fail(fname, f"Invalid status: {data.get('status')!r}")
        check_tags(data.get("tags"), fname, allowed_mitre, args.allow_no_ckc, report)

        corr = data.get("correlation", {})
        if not isinstance(corr, dict):
            report.fail(fname, "'correlation' must be a mapping")
            continue
        ctype = corr.get("type")
        if ctype not in VALID_CORR_TYPES:
            report.fail(fname, f"Invalid correlation.type: {ctype!r}")
        for sub in ("rules", "group-by", "timespan"):
            if sub not in corr or not corr[sub]:
                report.fail(fname, f"Missing or empty correlation.{sub}")
        if "aliases" in corr:
            aliases_val = corr.get("aliases")
            if isinstance(aliases_val, dict) and (
                "rule" in aliases_val
                or any(UUIDV4_RE.match(str(v)) or UUIDV4_RE.match(str(k)) for k, v in aliases_val.items())
            ):
                report.fail(
                    fname,
                    "Sigma 'aliases:' is for field mapping only; SEP #198 references rule 'name:' directly in rules/condition without rule-ID aliases",
                )
        if ctype in ("event_count", "value_count"):
            cond_map = corr.get("condition")
            if not isinstance(cond_map, dict):
                report.fail(fname, f"correlation.condition mapping (e.g. gte/lte) required for type={ctype}")
            elif ctype == "value_count" and not cond_map.get("field"):
                report.fail(fname, "correlation.condition.field is required for type=value_count")
        if ctype in ("temporal", "temporal_ordered") and isinstance(corr.get("condition"), list):
            report.fail(
                fname,
                f"Sigma Correlations v2 does not allow list-wrapped boolean expressions in 'condition' under type={ctype}; use SEP #198 string condition referencing rule names",
            )

        declared_refs = set()
        for ref_id in corr.get("rules", []) or []:
            sref = str(ref_id)
            declared_refs.add(sref)
            if sref not in all_pack_ids:
                report.fail(fname, f"Dangling reference in correlation.rules: {sref}")

        if ctype in ("temporal", "temporal_ordered") and isinstance(corr.get("condition"), str):
            cond_str = corr["condition"].strip()
            if not cond_str:
                report.fail(fname, "correlation.condition string cannot be empty")
            else:
                tokens = re.findall(r"\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_.-]+|\S", cond_str)
                for tok in tokens:
                    if tok in ("(", ")", "and", "or", "not"):
                        continue
                    if tok not in all_pack_ids:
                        report.fail(fname, f"Dangling rule reference '{tok}' in correlation.condition")
                    elif tok not in declared_refs:
                        report.fail(fname, f"Rule '{tok}' used in correlation.condition is missing from correlation.rules")

        if "condition" in corr and isinstance(corr["condition"], (list, str)):
            cond_items = corr["condition"] if isinstance(corr["condition"], list) else [corr["condition"]]
            for cond_item in cond_items:
                for found_uuid in UUID_IN_TEXT_RE.findall(str(cond_item)):
                    if found_uuid not in all_pack_ids:
                        report.fail(fname, f"Dangling UUID in correlation.condition: {found_uuid}")
                    elif found_uuid not in declared_refs:
                        report.fail(fname, f"UUID {found_uuid} used in correlation.condition is missing from correlation.rules")

        if report.errors == before_err:
            report.ok(fname, f"[{ctype}] window={corr.get('timespan')} group={corr.get('group-by')}")

    # 4. Optional Engine WCS Decoders
    dec_dir = os.path.join(pack_dir, "decoders")
    dec_files = sorted(glob.glob(os.path.join(dec_dir, "*.yml")) + glob.glob(os.path.join(dec_dir, "*.yaml")))
    if dec_files:
        print(f"\n=== 4. WAZUH 5.0 ENGINE WCS DECODERS ({len(dec_files)} file(s)) ===")
        for df in dec_files:
            fname = os.path.basename(df)
            before_err = report.errors
            try:
                ddata = load_yaml_file(df)
            except Exception as exc:
                report.fail(fname, f"YAML parse error: {exc}")
                continue
            validate_engine_decoder(ddata, fname, report)
            if report.errors == before_err:
                report.ok(fname, str((ddata or {}).get("name", "")))

    # 5. Optional WCS event simulation tests (enforces 100% atomic rule coverage)
    if args.tests:
        print(f"\n=== 5. WCS EVENT MATCHING SIMULATION ({args.tests}) ===")
        try:
            with open(args.tests, "r", encoding="utf-8") as tfh:
                raw_tests = json.load(tfh)
        except (OSError, json.JSONDecodeError) as exc:
            report.fail(args.tests, f"Failed to load tests JSON: {exc}")
            raw_tests = None

        if raw_tests is not None:
            cases = raw_tests.get("cases", raw_tests) if isinstance(raw_tests, dict) else raw_tests
            covered_pos: set[str] = set()
            covered_neg: set[str] = set()

            for case in cases:
                rid = case.get("rule_id") or case.get("id")
                cname = case.get("name", rid)
                if rid not in atomic_rules:
                    report.fail(str(cname), f"Rule ID {rid} not found in pack atomic rules")
                    continue
                det = atomic_rules[rid]["detection"]
                cond = det["condition"]

                pos_events = case.get("positive", [])
                if isinstance(pos_events, dict):
                    pos_events = [pos_events]
                neg_events = case.get("negative", [])
                if isinstance(neg_events, dict):
                    neg_events = [neg_events]

                for idx, pev in enumerate(pos_events):
                    covered_pos.add(rid)
                    try:
                        matched, _ = eval_condition(cond, det, pev)
                    except Exception as exc:
                        report.fail(f"{cname} [pos#{idx}]", str(exc))
                        continue
                    if not matched:
                        report.fail(f"{cname} [pos#{idx}]", f"Expected match, got False for {pev}")
                    else:
                        report.ok(f"{cname} [pos#{idx}]", f"Matched {rid[:8]}")

                for idx, nev in enumerate(neg_events):
                    covered_neg.add(rid)
                    try:
                        matched, _ = eval_condition(cond, det, nev)
                    except Exception as exc:
                        report.fail(f"{cname} [neg#{idx}]", str(exc))
                        continue
                    if matched:
                        report.fail(f"{cname} [neg#{idx}]", f"Negative control matched unexpectedly for {nev}")
                    else:
                        report.ok(f"{cname} [neg#{idx}]", "Negative control rejected")

            for rid, rdata in sorted(atomic_rules.items()):
                if rid not in covered_pos:
                    report.fail("Test coverage", f"Atomic rule {rid} ({rdata.get('title', '')}) has no positive test event")
                if rid not in covered_neg:
                    report.fail("Test coverage", f"Atomic rule {rid} ({rdata.get('title', '')}) has no negative test event")

    print("\n=== SUMMARY ===")
    if report.errors == 0:
        print(f"ALL CHECKS PASSED (0 errors, {len(atomic_rules)} atomic rules, {len(corr_cache)} correlations).")
        return 0
    print(f"FAILED WITH {report.errors} ERROR(S).")
    return 1


if __name__ == "__main__":
    sys.exit(main())
