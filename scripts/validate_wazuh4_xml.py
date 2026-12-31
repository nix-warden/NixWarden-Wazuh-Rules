#!/usr/bin/env python3
"""
Validate Wazuh 4.x OSSEC XML rules, custom XML decoders, Linux auditd rules,
and agent.conf / ossec.conf ingestion configurations.
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys
import xml.etree.ElementTree as ET

# Constructs that require type="pcre2" (not supported in native OS_Regex).
# Character classes [...] are evaluated separately by has_pcre2_char_class()
# so literal brackets like [error] or [warn] in OS_Regex do not false-positive.
PCRE2_ONLY_RE = re.compile(
    r"(?:"
    r"\(\?(?:[:imsx=!<-])"
    r"|(?<!\\)\{\d+(?:,\d*)?\}"
    r"|(?<!\\)[+*?]\?"
    r"|(?<!\\)\([^()]*\|[^()]*\)"
    r"|(?<!\\)\\(?:b|B|z|Z|K|Q|R|h|H)"
    r")"
)

# Regex constructs invalid in OS_Match (<match> without type="pcre2").
# OS_Match treats [...] as literal text.
OS_MATCH_INVALID_RE = re.compile(
    r"(?:"
    r"\(\?(?:[:imsx=!<-])"
    r"|(?<!\\)\{\d+(?:,\d*)?\}"
    r"|(?<!\\)[+*?]\?"
    r"|(?<!\\)\([^()]*\|[^()]*\)"
    r"|(?<!\\)\\(?:d|D|w|W|s|S|b|B|z|Z|K|Q|R|h|H)"
    r")"
)

MITRE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
RESERVED_RANGES = [
    (150100, 150150, "Wazuh FireEye reserved range"),
    (182013, 185000, "Wazuh Sysmon reserved range"),
    (500000, 500102, "Wazuh Unbound reserved range"),
]
NOISY_SYSCALLS = {
    "setsockopt",
    "openat",
    "socket",
    "connect",
    "read",
    "write",
    "recvfrom",
    "sendto",
}
AUDITCTL_CONTROL_PREFIXES = ("-D", "-b", "-f", "-e", "-r", "-i", "-c", "-q", "--backlog_wait_time")
CORRELATION_SCOPE_TAGS = {
    "same_source_ip",
    "same_srcip",
    "same_location",
    "same_field",
    "same_user",
    "same_id",
    "same_dstip",
    "same_dstport",
    "same_srcport",
}
UNSUPPORTED_XPATH_FUNCS_RE = re.compile(
    r"\b(?:contains|starts-with|ends-with|matches|normalize-space)\s*\(", re.IGNORECASE
)
HIGH_CHURN_FIM_RE = re.compile(r"Temporary ASP\.NET Files", re.IGNORECASE)


class ValidationReport:
    def __init__(self, strict: bool = False):
        self.strict = strict
        self.errors = 0
        self.warnings = 0

    def pass_msg(self, scope: str, msg: str) -> None:
        print(f"  [PASS] {scope}: {msg}")

    def warn(self, scope: str, msg: str) -> None:
        if self.strict:
            self.fail(scope, f"[strict] {msg}")
        else:
            self.warnings += 1
            print(f"  [WARN] {scope}: {msg}")

    def fail(self, scope: str, msg: str) -> None:
        self.errors += 1
        print(f"  [FAIL] {scope}: {msg}")


def display_path(path: str) -> str:
    try:
        rel = os.path.relpath(path)
        return rel if not rel.startswith("..") else path
    except ValueError:
        return path


def parse_wazuh_xml(path: str) -> ET.Element:
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read()
    raw_stripped = re.sub(r"^\s*<\?xml[^>]+\?>", "", raw, count=1)
    wrapped = f"<wazuh_root>\n{raw_stripped}\n</wazuh_root>"
    return ET.fromstring(wrapped)


def expand_paths(
    inputs: list[str],
    extensions: tuple[str, ...],
    kind: str | None = None,
) -> list[str]:
    files: list[str] = []
    dir_roots = [os.path.abspath(i) for i in (inputs or []) if os.path.isdir(i)]

    for item in inputs or []:
        if os.path.isdir(item):
            for ext in extensions:
                for cand in sorted(glob.glob(os.path.join(item, "**", f"*{ext}"), recursive=True)):
                    parts = set(os.path.normpath(cand).split(os.sep))
                    if kind == "rules" and "decoders" in parts:
                        continue
                    if kind == "auditd" and (
                        os.path.basename(cand) in ("agent.conf", "ossec.conf")
                        or not cand.endswith(".rules")
                    ):
                        continue
                    files.append(cand)
        elif os.path.isfile(item):
            files.append(item)
        else:
            matched = sorted(glob.glob(item))
            files.extend(p for p in matched if os.path.isfile(p))

    seen = set()
    unique: list[str] = []
    for f in files:
        ap = os.path.abspath(f)
        if ap in seen:
            continue
        seen.add(ap)
        from_dir = any(ap == r or ap.startswith(r + os.sep) for r in dir_roots)
        if from_dir and kind in ("rules", "decoders", "agent_conf"):
            try:
                root = parse_wazuh_xml(f)
                has_rules = bool(root.findall(".//rule"))
                has_decs = bool(root.findall(".//decoder"))
                has_agent = bool(root.findall(".//agent_config") or root.findall(".//ossec_config"))
                if kind == "rules" and not has_rules and (has_decs or has_agent):
                    continue
                if kind == "decoders" and not has_decs and (has_rules or has_agent):
                    continue
                if kind == "agent_conf" and not has_agent and (has_rules or has_decs):
                    continue
            except ET.ParseError:
                pass
        unique.append(f)
    return unique


def split_csv(text: str | None) -> list[str]:
    if not text:
        return []
    return [part.strip() for part in text.split(",") if part.strip()]


def has_pcre2_char_class(text: str) -> bool:
    """
    Detect genuine PCRE2 character classes ([a-z], [0-9], [^...], [\\d\\s], [[:digit:]])
    while allowing literal brackets ([error], [warn], [crit], [pool www]) in OS_Regex.
    """
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == "[":
            j = i + 1
            if j < n and text[j] == "^":
                j += 1
            if j < n and text[j] == "]":
                j += 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "]":
                    inner = text[i + 1 : j]
                    if inner.startswith("^"):
                        return True
                    if re.search(r"\\(?:d|D|w|W|s|S|h|H)", inner):
                        return True
                    if re.search(r"\[:[a-z]+:\]", inner):
                        return True
                    if re.search(r"(?:^|[^a-zA-Z0-9])(?:a-z|A-Z|0-9|a-f|A-F)(?:$|[^a-zA-Z0-9])", inner):
                        return True
                    if re.match(r"^(?:[a-z]-[a-z]|[A-Z]-[A-Z]|[0-9]-[0-9]|_|-)+$", inner):
                        for m in re.finditer(r"([a-zA-Z0-9])-([a-zA-Z0-9])", inner):
                            if ord(m.group(1)) < ord(m.group(2)):
                                return True
                    i = j
                    break
                j += 1
        i += 1
    return False


def pcre2_to_python_shadow(pattern: str) -> tuple[str, bool]:
    """
    Translate PCRE2-only valid constructs (\\z, \\K, \\R, \\h, \\H, \\Q..\\E,
    mid-pattern (?i) toggles, possessive ++) into Python `re`-compatible
    equivalents while preserving syntax error detection.
    """
    out: list[str] = []
    used_z = False
    in_class = False
    class_first = False
    i = 0
    n = len(pattern)

    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if not in_class and nxt == "Q":
                end = pattern.find(r"\E", i + 2)
                if end != -1:
                    out.append(re.escape(pattern[i + 2 : end]))
                    i = end + 2
                else:
                    out.append(re.escape(pattern[i + 2 :]))
                    break
                continue
            if nxt == "z":
                used_z = True
                if not in_class:
                    out.append("$")
                i += 2
                class_first = False
                continue
            if nxt == "Z":
                if not in_class:
                    out.append("$")
                i += 2
                class_first = False
                continue
            if nxt == "K":
                i += 2
                class_first = False
                continue
            if nxt == "R":
                out.append(r"\r\n" if in_class else r"(?:\r\n|\r|\n)")
                i += 2
                class_first = False
                continue
            if nxt == "h":
                out.append(r" \t" if in_class else r"[ \t]")
                i += 2
                class_first = False
                continue
            if nxt == "H":
                out.append(r"\H" if not in_class else r" ")
                if not in_class:
                    out[-1] = r"[^ \t]"
                i += 2
                class_first = False
                continue
            out.append(ch + nxt)
            i += 2
            class_first = False
            continue

        if not in_class and ch == "[":
            in_class = True
            class_first = True
            out.append(ch)
            if i + 1 < n and pattern[i + 1] == "^":
                out.append("^")
                i += 2
            else:
                i += 1
            continue

        if in_class:
            if ch == "]" and not class_first:
                in_class = False
            class_first = False
            out.append(ch)
            i += 1
            continue

        # Strip mid-pattern PCRE2 flag toggles like (?i), (?-i), (?im) when i > 0
        if ch == "(" and i > 0 and pattern[i : i + 2] == "(?":
            m_flag = re.match(r"^\(\?[imsxU-]+\)", pattern[i:])
            if m_flag:
                i += len(m_flag.group(0))
                continue

        if ch in ("+", "*", "?", "}") and i + 1 < n and pattern[i + 1] == "+":
            out.append(ch)
            i += 2
            continue

        out.append(ch)
        i += 1

    return "".join(out), used_z


def check_regex(
    report: ValidationReport,
    scope: str,
    tag_name: str,
    text: str,
    rtype: str | None,
) -> None:
    if not text:
        return
    if rtype == "pcre2":
        shadow, used_z = pcre2_to_python_shadow(text)
        if used_z:
            report.warn(
                scope,
                f"<{tag_name}> uses \\z; prefer $ for consistency with Wazuh 4.x PCRE2 rules",
            )
        try:
            re.compile(shadow)
        except re.error as exc:
            report.fail(scope, f"<{tag_name} type=\"pcre2\"> invalid regex ({exc}): {text}")
    else:
        if tag_name == "match":
            if OS_MATCH_INVALID_RE.search(text):
                report.fail(
                    scope,
                    f"<match> contains regex syntax ({text!r}); <match> uses OS_Match, move pattern to <regex type=\"pcre2\"> or <field type=\"pcre2\">",
                )
        else:
            if PCRE2_ONLY_RE.search(text) or has_pcre2_char_class(text):
                report.fail(
                    scope,
                    f"<{tag_name}> uses PCRE2-only constructs without type=\"pcre2\": {text!r}",
                )


def validate_rules(files: list[str], report: ValidationReport) -> None:
    print(f"\n=== WAZUH 4.X XML RULES VALIDATION ({len(files)} file(s)) ===")
    seen_ids: dict[int, str] = {}
    xml_entity_re = re.compile(r"&(?:amp|lt|gt|quot|apos);")
    entity_tag_re = re.compile(
        r"<(regex|field|url|match)(?:\s[^>]*)?>([^<]*&(?:amp|lt|gt|quot|apos);[^<]*)</\1>",
        re.DOTALL,
    )

    for path in files:
        dpath = display_path(path)
        before_err = report.errors
        with open(path, "r", encoding="utf-8") as fh:
            raw_xml = fh.read()
        if "\\</" in raw_xml:
            for lineno, line in enumerate(raw_xml.splitlines(), 1):
                if "\\</" in line:
                    report.fail(
                        f"{dpath}:line:{lineno}",
                        "Trailing backslash before closing tag ('\\</') breaks Wazuh os_xml parser (treated as escaped '<')",
                    )
        for m in entity_tag_re.finditer(raw_xml):
            ent = xml_entity_re.search(m.group(2))
            if ent:
                lineno = raw_xml[: m.start()].count("\n") + 1
                report.fail(
                    f"{dpath}:line:{lineno}",
                    f"XML entity {ent.group(0)!r} inside <{m.group(1)}> is NOT decoded by Wazuh os_xml; use hex escapes (\\x26, \\x3c, \\x3e) in PCRE2",
                )
        try:
            root = parse_wazuh_xml(path)
        except ET.ParseError as exc:
            report.fail(dpath, f"XML syntax error: {exc}")
            continue

        file_rules = 0
        emitted_groups_so_far: set[str] = set()
        rule_levels_in_file: dict[int, int] = {}

        for grp_elem in root.findall(".//group"):
            outer_groups = set(split_csv(grp_elem.attrib.get("name", "")))
            for rule in grp_elem.findall("rule"):
                file_rules += 1
                rid_str = rule.attrib.get("id")
                lvl_str = rule.attrib.get("level")
                overwrite = rule.attrib.get("overwrite", "").lower() == "yes"
                scope = f"{dpath}:rule:{rid_str or '?'}"

                if not rid_str or not rid_str.isdigit():
                    report.fail(scope, f"Invalid or missing numeric rule id={rid_str!r}")
                    continue
                rid = int(rid_str)

                if lvl_str is None or not lvl_str.isdigit() or not (0 <= int(lvl_str) <= 16):
                    report.fail(scope, f"Invalid or missing rule level={lvl_str!r}")
                    continue
                level = int(lvl_str)
                rule_levels_in_file[rid] = level

                if not overwrite:
                    if rid in seen_ids:
                        report.fail(scope, f"Duplicate rule ID {rid} (already defined in {seen_ids[rid]})")
                    seen_ids[rid] = dpath

                    if rid < 100000:
                        report.fail(scope, f"Rule ID {rid} is in default Wazuh range (<100000) without overwrite=\"yes\"")
                    for lo, hi, reason in RESERVED_RANGES:
                        if lo <= rid <= hi:
                            report.fail(scope, f"Rule ID {rid} collides with {reason} ({lo}-{hi})")

                desc_elem = rule.find("description")
                if desc_elem is None or not (desc_elem.text or "").strip():
                    report.fail(scope, "Missing or empty <description>")

                for bad_tag in ("timeframe", "frequency"):
                    if rule.find(bad_tag) is not None:
                        report.fail(
                            scope,
                            f"Invalid inner <{bad_tag}> child tag; must be an attribute on <rule {bad_tag}=\"...\">",
                        )

                for tag_name in ("regex", "field", "url", "match", "id", "dstport", "srcport", "user"):
                    for elem in rule.findall(tag_name):
                        txt = (elem.text or "").strip()
                        rtype = elem.attrib.get("type")
                        check_regex(report, scope, tag_name, txt, rtype)

                        field_name = elem.attrib.get("name", "")
                        if rtype == "pcre2" and (
                            field_name.startswith("win.eventdata.")
                            or "inetpub" in txt.lower()
                            or re.search(r"\.(?:exe|dll|aspx)\b", txt, re.IGNORECASE)
                        ):
                            # Strip character classes [...] before checking so negated [^\\] does not warn
                            txt_no_classes = re.sub(r"\[(?:\\.|[^\]])*\]", "", txt)
                            if re.search(r"(?<!\\)\\\\(?![+*?\\])", txt_no_classes):
                                report.warn(
                                    scope,
                                    f"Windows path pattern in <{tag_name}> uses '\\\\' instead of '\\\\+'; EventChannel/FIM may emit single or double backslashes",
                                )

                if_sids: list[int] = []
                for elem in rule.findall("if_sid"):
                    for s in split_csv(elem.text):
                        if s.isdigit():
                            if_sids.append(int(s))
                        else:
                            report.fail(scope, f"Non-numeric SID in <if_sid>: {s!r}")

                rule_blob = ET.tostring(rule, encoding="unicode")
                if 60103 in if_sids and any(
                    tok in rule_blob for tok in ("4688", "newProcessName", "parentProcessName")
                ):
                    report.warn(
                        scope,
                        "Attaches Windows Event 4688 rule to 60103; stock 0955-WEF-baseline_rules.xml shadows it under 67027 (<if_sid>67027</if_sid>)",
                    )

                if 31100 in if_sids and 31108 not in if_sids:
                    id_texts = " ".join((e.text or "") for e in rule.findall("id"))
                    has_url_or_regex = bool(rule.findall("url") or rule.findall("regex"))
                    only_error_codes = bool(id_texts) and all(
                        c.startswith(("4", "5")) for c in re.findall(r"\b([1-5]\d\d)\b", id_texts)
                    )
                    if has_url_or_regex and not only_error_codes:
                        report.warn(
                            scope,
                            "Chains from 31100 without 31108; stock rule 31108 silently drops 2xx/3xx IIS & simple web requests before children of 31100 run",
                        )

                has_img = False
                has_ims = bool(rule.findall("if_matched_sid"))
                for img in rule.findall("if_matched_group"):
                    has_img = True
                    raw_grp = (img.text or "").strip()
                    if "," in raw_grp:
                        report.fail(
                            scope,
                            f"<if_matched_group> contains comma-separated groups ({raw_grp!r}); analysisd expects a SINGLE group name",
                        )
                    elif raw_grp.startswith("kill_chain_"):
                        report.fail(
                            scope,
                            f"<if_matched_group> references global shared group '{raw_grp}'; use a unique pack-scoped precursor group",
                        )
                    elif raw_grp and raw_grp not in emitted_groups_so_far:
                        report.warn(
                            scope,
                            f"<if_matched_group>{raw_grp}</if_matched_group> has no preceding rule emitting '{raw_grp}' in {dpath} (check single-pass load order)",
                        )

                if has_img or has_ims:
                    if "frequency" not in rule.attrib or "timeframe" not in rule.attrib:
                        report.fail(
                            scope,
                            "Stateful correlation (<if_matched_group>/<if_matched_sid>) requires both frequency=\"...\" and timeframe=\"...\" attributes on <rule>",
                        )
                    has_scope = any(rule.find(tag) is not None for tag in CORRELATION_SCOPE_TAGS)
                    if has_img and not has_scope:
                        report.warn(
                            scope,
                            "<if_matched_group> without <same_source_ip />/<same_location />/<same_field> correlates manager-wide across all agents (cross-host FP risk)",
                        )

                if has_img and if_sids:
                    for psid in if_sids:
                        if psid in rule_levels_in_file and level <= rule_levels_in_file[psid]:
                            report.warn(
                                scope,
                                f"Chained escalation rule level={level} is not strictly greater than parent rule {psid} level={rule_levels_in_file[psid]}",
                            )

                for mid in rule.findall("./mitre/id"):
                    mval = (mid.text or "").strip()
                    if not MITRE_ID_RE.match(mval):
                        report.fail(scope, f"Malformed MITRE ATT&CK ID: {mval!r}")

                inner_groups: set[str] = set()
                for ge in rule.findall("group"):
                    gtxt = (ge.text or "").strip()
                    if gtxt and not gtxt.endswith(","):
                        report.warn(scope, f"<group> list should end with a trailing comma: {gtxt!r}")
                    inner_groups.update(split_csv(gtxt))

                emitted_groups_so_far.update(outer_groups)
                emitted_groups_so_far.update(inner_groups)

        orphan_rules = list(root.findall("rule"))
        if orphan_rules:
            report.warn(dpath, f"Found {len(orphan_rules)} <rule> element(s) outside a <group> wrapper")

        if file_rules == 0:
            report.warn(dpath, "No <rule> elements found in file")
        elif report.errors == before_err:
            report.pass_msg(dpath, f"Parsed {file_rules} rule(s)")


def count_capturing_groups(pattern: str) -> int:
    count = 0
    i = 0
    in_class = False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[" and not in_class:
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        elif ch == "(" and not in_class:
            if pattern[i : i + 2] != "(?":
                count += 1
        i += 1
    return count


def validate_decoders(files: list[str], report: ValidationReport) -> None:
    print(f"\n=== WAZUH 4.X XML DECODERS VALIDATION ({len(files)} file(s)) ===")
    seen_root_decoders: dict[str, str] = {}

    for path in files:
        dpath = display_path(path)
        before_err = report.errors
        try:
            root = parse_wazuh_xml(path)
        except ET.ParseError as exc:
            report.fail(dpath, f"XML syntax error: {exc}")
            continue

        decs = root.findall(".//decoder")
        if not decs:
            report.warn(dpath, "No <decoder> elements found")
            continue

        for dec in decs:
            dname = dec.attrib.get("name", "")
            has_parent = dec.find("parent") is not None
            scope = f"{dpath}:decoder:{dname or '?'}"
            if not dname:
                report.fail(scope, "Decoder missing name attribute")
                continue

            if not has_parent:
                if dname in seen_root_decoders:
                    report.fail(
                        scope,
                        f"Duplicate root decoder name '{dname}' (already in {seen_root_decoders[dname]})",
                    )
                seen_root_decoders[dname] = dpath

            for tag_name in ("prematch", "program_name", "regex"):
                for elem in dec.findall(tag_name):
                    check_regex(report, scope, tag_name, (elem.text or "").strip(), elem.attrib.get("type"))

            regex_elem = dec.find("regex")
            order_elem = dec.find("order")
            if regex_elem is not None and order_elem is not None:
                pat = (regex_elem.text or "").strip()
                fields = split_csv(order_elem.text)
                cap_groups = count_capturing_groups(pat)
                if cap_groups != len(fields):
                    report.warn(
                        scope,
                        f"<regex> has {cap_groups} capturing group(s) while <order> lists {len(fields)} field(s)",
                    )
            elif regex_elem is not None and order_elem is None:
                report.warn(scope, "<regex> present without <order> field mapping")

        if report.errors == before_err:
            report.pass_msg(dpath, f"Validated {len(decs)} decoder(s)")


def validate_auditd(files: list[str], report: ValidationReport) -> None:
    print(f"\n=== LINUX AUDITD RULES VALIDATION ({len(files)} file(s)) ===")
    for path in files:
        dpath = display_path(path)
        before_err = report.errors
        with open(path, "r", encoding="utf-8") as fh:
            raw_lines = [ln.strip() for ln in fh if ln.strip() and not ln.strip().startswith("#")]

        lines = [
            ln for ln in raw_lines
            if not any(ln == p or ln.startswith(p + " ") or ln.startswith(p + "=") for p in AUDITCTL_CONTROL_PREFIXES)
        ]
        if not lines:
            report.warn(dpath, "No active auditd rules found")
            continue

        b64_signatures: set[str] = set()
        b32_signatures: set[str] = set()
        has_audit_wazuh_c = False

        for idx, line in enumerate(lines, 1):
            scope = f"{dpath}:line:{idx}"
            has_wazuh_key = bool(re.search(r"(?:-k\s+audit-wazuh-c\b|-F\s+key=audit-wazuh-c\b)", line))
            has_any_key = bool(re.search(r"(?:-k\s+\S+|-F\s+key=\S+)", line))
            if has_wazuh_key:
                has_audit_wazuh_c = True
            elif not has_any_key:
                report.warn(scope, "Audit rule has no -k <key> or -F key=<key> tag")

            s_matches = re.findall(r"-S\s+(\S+)", line)
            if s_matches:
                syscalls: set[str] = set()
                for grp in s_matches:
                    syscalls.update(grp.split(","))
                if "execve" in syscalls and "execveat" not in syscalls:
                    report.warn(scope, "Audits execve without execveat (include execve,execveat)")

                line_without_meta = re.sub(r"-F\s+(?:arch|key)=\S+", "", line)
                has_substantive_filter = bool(re.search(r"-F\s+\S+", line_without_meta))
                noisy_hit = syscalls & NOISY_SYSCALLS
                if noisy_hit and not has_substantive_filter:
                    report.warn(
                        scope,
                        f"High-volume syscall(s) {sorted(noisy_hit)} lack a substantive -F argument/UID/path filter",
                    )

                if "arch=b64" in line:
                    b64_signatures.add(re.sub(r"arch=b64", "arch=ARCH", line))
                elif "arch=b32" in line:
                    b32_signatures.add(re.sub(r"arch=b32", "arch=ARCH", line))

        if b64_signatures != b32_signatures:
            report.warn(dpath, "Mismatch between arch=b64 and arch=b32 syscall rules (cover both ABIs)")
        if not has_audit_wazuh_c:
            report.warn(
                dpath,
                "No rule uses -k audit-wazuh-c or -F key=audit-wazuh-c (required for stock Wazuh rule 80792 unless custom audit-keys added)",
            )

        if report.errors == before_err:
            report.pass_msg(dpath, f"Checked {len(lines)} active auditd rule(s)")


def validate_agent_conf(files: list[str], report: ValidationReport) -> None:
    print(f"\n=== WAZUH AGENT.CONF VALIDATION ({len(files)} file(s)) ===")
    for path in files:
        dpath = display_path(path)
        before_err = report.errors
        try:
            root = parse_wazuh_xml(path)
        except ET.ParseError as exc:
            report.fail(dpath, f"XML syntax error: {exc}")
            continue

        configs = root.findall(".//agent_config") + root.findall(".//ossec_config")
        if not configs:
            report.warn(dpath, "No <agent_config> or <ossec_config> blocks found")
            continue

        for idx, lf in enumerate(root.findall(".//localfile"), 1):
            scope = f"{dpath}:localfile#{idx}"
            lf_fmt = (lf.findtext("log_format") or "").strip().lower()
            loc = (lf.findtext("location") or "").strip()
            query = (lf.findtext("query") or "").strip()

            if lf_fmt == "auditd":
                report.fail(
                    scope,
                    f"Invalid <log_format>auditd</log_format> for '{loc}'; Wazuh logcollector requires <log_format>audit</log_format>",
                )

            if query and UNSUPPORTED_XPATH_FUNCS_RE.search(query):
                report.fail(
                    scope,
                    f"Unsupported XPath function in EventChannel <query> ({query!r}); Windows EvtSubscribe fails with ERROR_EVT_INVALID_QUERY (filter by EventID in <query> and provider in rules)",
                )

        for d_elem in root.findall(".//syscheck/directories"):
            dtxt = (d_elem.text or "").strip()
            if d_elem.attrib.get("realtime", "").lower() == "yes" and HIGH_CHURN_FIM_RE.search(dtxt):
                report.warn(
                    f"{dpath}:syscheck",
                    f"Realtime FIM on high-churn directory ({dtxt!r}); prefer Event 4688/audit monitoring",
                )

        if report.errors == before_err:
            report.pass_msg(dpath, f"Validated {len(configs)} agent config block(s)")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate Wazuh 4.x XML rules, decoders, auditd.rules, and agent.conf."
    )
    parser.add_argument("--rules", nargs="*", default=[], help="Wazuh 4.x rule XML files or directories")
    parser.add_argument("--decoders", nargs="*", default=[], help="Wazuh 4.x decoder XML files or directories")
    parser.add_argument("--auditd", nargs="*", default=[], help="Linux auditd.rules files or directories")
    parser.add_argument("--agent-conf", nargs="*", default=[], help="Wazuh agent.conf / ossec.conf files or directories")
    parser.add_argument("--strict", action="store_true", help="Treat warnings as errors")
    args = parser.parse_args()

    if not (args.rules or args.decoders or args.auditd or args.agent_conf):
        parser.print_help()
        return 2

    report = ValidationReport(strict=args.strict)

    rule_files = expand_paths(args.rules, (".xml",), kind="rules")
    decoder_files = expand_paths(args.decoders, (".xml",), kind="decoders")
    auditd_files = expand_paths(args.auditd, (".rules",), kind="auditd")
    agent_conf_files = expand_paths(args.agent_conf, (".conf", ".xml"), kind="agent_conf")

    if rule_files:
        validate_rules(rule_files, report)
    if decoder_files:
        validate_decoders(decoder_files, report)
    if auditd_files:
        validate_auditd(auditd_files, report)
    if agent_conf_files:
        validate_agent_conf(agent_conf_files, report)

    print("\n=== SUMMARY ===")
    print(f"Errors: {report.errors} | Warnings: {report.warnings}")
    return 1 if report.errors > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
