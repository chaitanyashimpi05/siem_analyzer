"""
Sigma rule support: loads Sigma YAML rules and evaluates them against parsed
log events in Python.

Supported subset of the Sigma specification
-------------------------------------------
- Search identifiers as field maps (AND), lists of maps (OR), and keyword
  lists (OR; case-insensitive substring search of the raw log line)
- Values: strings with * and ? wildcards (and \\*, \\?, \\\\ escapes),
  numbers, null, lists (OR, or AND with |all)
- Modifiers: contains, startswith, endswith, all, re (with i/m/s), cidr,
  cased, exists, lt, lte, gt, gte
- Conditions: and, or, not, parentheses, "1 of X", "N of X", "all of X",
  "any of X", where X is an identifier, a wildcard pattern (selection_*) or
  "them" (identifiers starting with "_" are excluded from "them")
- Log sources this SIEM collects: category webserver (Apache access logs),
  product linux (auth.log + syslog), product linux with service sshd, sudo,
  clamav, cron, auth or syslog

Anything else (aggregations such as "| count() > 5", correlation rules,
unsupported modifiers, fields our parsers don't extract, log sources we
don't collect) makes the rule *skipped with a reason* at load time. A rule
is never run partially.
"""

import fnmatch
import ipaddress
import os
import re
from dataclasses import dataclass, field
from typing import Callable

import yaml

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SIGMA_DIR = os.getenv("SIGMA_RULES_DIR", os.path.join(BASE_DIR, "rules", "sigma"))

LEVEL_TO_SEVERITY = {"informational": "LOW", "low": "LOW", "medium": "MEDIUM",
                     "high": "HIGH", "critical": "CRITICAL"}

# Sigma tactic tags (attack.<tactic>) -> ATT&CK display names
TACTIC_NAMES = {
    "reconnaissance": "Reconnaissance", "resource-development": "Resource Development",
    "initial-access": "Initial Access", "execution": "Execution", "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation", "defense-evasion": "Defense Evasion",
    "stealth": "Stealth", "credential-access": "Credential Access", "discovery": "Discovery",
    "lateral-movement": "Lateral Movement", "collection": "Collection",
    "command-and-control": "Command and Control", "exfiltration": "Exfiltration", "impact": "Impact",
}

# Names for techniques used by the bundled rules (others show the rule title)
TECHNIQUE_NAMES = {
    "T1068": "Exploitation for Privilege Escalation", "T1070.003": "Clear Command History",
    "T1083": "File and Directory Discovery", "T1098": "Account Manipulation",
    "T1136.001": "Local Account", "T1189": "Drive-by Compromise",
    "T1190": "Exploit Public-Facing Application", "T1221": "Template Injection",
    "T1505.003": "Web Shell", "T1059.004": "Unix Shell", "T1565.001": "Stored Data Manipulation",
    "T1588.001": "Malware",
}

# Sigma field name -> parsed event key, per log source family
WEB_FIELDS = {
    "cs-method": "method", "cs-uri-query": "url", "cs-uri": "url", "c-uri": "url",
    "cs-uri-stem": "path", "sc-status": "status_code", "cs-user-agent": "user_agent",
    "c-useragent": "user_agent", "cs-referer": "referer", "c-ip": "ip", "src_ip": "ip",
    "cs-username": "username",
}
LINUX_FIELDS: dict[str, str] = {}   # Linux builtin rules are keyword-only

SERVICE_PROCESSES = {
    "sshd": {"sshd"}, "sudo": {"sudo"}, "clamav": {"clamd", "clamav", "clamscan", "freshclam"},
    "cron": {"cron", "crond"},
}
SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s",
                       "cidr", "cased", "exists", "lt", "lte", "gt", "gte"}
EMPTY_VALUES = (None, "", "-", "N/A")


class SigmaError(Exception):
    """The rule uses something this engine does not support."""


@dataclass
class SigmaRule:
    id: str
    title: str
    description: str
    author: str
    level: str
    severity: str
    status: str
    tags: list
    logsource: dict
    path: str
    technique_id: str | None
    tactic: str | None
    falsepositives: list
    applies_to: Callable[[dict], bool] = field(repr=False)
    matches: Callable[[dict], bool] = field(repr=False)


@dataclass
class SkippedRule:
    path: str
    title: str
    reason: str


# ── values and fields ────────────────────────────────────────────────────────

def _wildcard_regex(value: str) -> str:
    """Sigma wildcard string -> regex body. * and ? are wildcards; a backslash
    escapes *, ? or a backslash and is literal before anything else."""
    out, i = [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    return "".join(out)


def _strip_outer_wildcards(value: str) -> str:
    value = value.lstrip("*")
    while value.endswith("*"):
        backslashes = len(value[:-1]) - len(value[:-1].rstrip("\\"))
        if backslashes % 2:       # \* is a literal asterisk
            break
        value = value[:-1]
    return value


def _event_value(event: dict, key: str):
    if key == "path":
        url = event.get("url")
        return url.split("?", 1)[0] if url else None
    value = event.get(key)
    return None if value in EMPTY_VALUES else str(value)


def _compile_value(value, mods: set[str]) -> Callable[[str | None], bool]:
    """One value -> predicate over the event's field value (str or None)."""
    if value is None:
        return lambda v: v is None
    if "exists" in mods:
        want = bool(value)
        return lambda v: (v is not None) == want
    if mods & {"lt", "lte", "gt", "gte"}:
        limit = float(value)
        op = next(m for m in ("lt", "lte", "gt", "gte") if m in mods)
        cmp = {"lt": float.__lt__, "lte": float.__le__, "gt": float.__gt__, "gte": float.__ge__}[op]

        def numeric(v):
            try:
                return v is not None and cmp(float(v), limit)
            except ValueError:
                return False
        return numeric
    if "cidr" in mods:
        net = ipaddress.ip_network(str(value), strict=False)

        def in_net(v):
            try:
                return v is not None and ipaddress.ip_address(v) in net
            except ValueError:
                return False
        return in_net
    if "re" in mods:
        flags = (re.IGNORECASE if "i" in mods else 0) | (re.MULTILINE if "m" in mods else 0) \
            | (re.DOTALL if "s" in mods else 0)
        rx = re.compile(str(value), flags)
        return lambda v: v is not None and rx.search(v) is not None

    body = _wildcard_regex(str(value))
    if "contains" in mods:
        body = f".*{body}.*"
    elif "startswith" in mods:
        body = f"{body}.*"
    elif "endswith" in mods:
        body = f".*{body}"
    rx = re.compile(body, re.DOTALL | (0 if "cased" in mods else re.IGNORECASE))
    return lambda v: v is not None and rx.fullmatch(v) is not None


def _compile_field(spec: str, value, field_map: dict, source_label: str) -> Callable[[dict], bool]:
    name, *mods = spec.split("|")
    unknown = set(mods) - SUPPORTED_MODIFIERS
    if unknown:
        raise SigmaError(f"modifier '{'|'.join(sorted(unknown))}' is not supported")
    if name not in field_map:
        raise SigmaError(f"field '{name}' is not extracted from {source_label} events")
    key, modset = field_map[name], set(mods)
    values = value if isinstance(value, list) else [value]
    preds = [_compile_value(v, modset) for v in values]
    if "all" in modset:
        return lambda ev: all(p(_event_value(ev, key)) for p in preds)
    return lambda ev: any(p(_event_value(ev, key)) for p in preds)


def _compile_keywords(values: list) -> Callable[[dict], bool]:
    """Keyword search: any value occurs in the raw line (case-insensitive)."""
    if not values:
        raise SigmaError("empty keyword list")
    # A search already matches anywhere, so outer * add nothing, and a leading
    # .* makes an unanchored search quadratic in the line length.
    bodies = [_wildcard_regex(_strip_outer_wildcards(str(v))) for v in values]
    rx = re.compile("|".join(f"(?:{b})" for b in bodies), re.IGNORECASE | re.DOTALL)
    return lambda ev: rx.search(ev.get("raw") or "") is not None


def _compile_search(name: str, definition, field_map: dict, source_label: str) -> Callable[[dict], bool]:
    if isinstance(definition, dict):
        preds = [_compile_field(k, v, field_map, source_label) for k, v in definition.items()]
        return lambda ev: all(p(ev) for p in preds)
    if isinstance(definition, (str, int, float)):
        return _compile_keywords([definition])
    if isinstance(definition, list):
        keywords = [d for d in definition if isinstance(d, (str, int, float))]
        maps = [d for d in definition if isinstance(d, dict)]
        if len(keywords) + len(maps) != len(definition):
            raise SigmaError(f"search '{name}' has an unsupported structure")
        preds = [_compile_search(name, m, field_map, source_label) for m in maps]
        if keywords:
            preds.append(_compile_keywords(keywords))
        return lambda ev: any(p(ev) for p in preds)
    raise SigmaError(f"search '{name}' has an unsupported structure")


# ── condition ────────────────────────────────────────────────────────────────

_TOKEN = re.compile(r"\(|\)|[^\s()]+")


def _compile_condition(condition: str, searches: dict) -> Callable[[dict], bool]:
    if "|" in condition:
        raise SigmaError("aggregation conditions (e.g. '| count() > 5') are not supported")
    tokens = _TOKEN.findall(condition)
    pos = 0

    def peek():
        return tokens[pos].lower() if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def resolve(target: str) -> list:
        if target.lower() == "them":
            names = [n for n in searches if not n.startswith("_")]
        else:
            names = [n for n in searches if fnmatch.fnmatchcase(n, target)]
        if not names:
            raise SigmaError(f"condition refers to unknown search '{target}'")
        return [searches[n] for n in names]

    def primary():
        tok = peek()
        if tok is None:
            raise SigmaError("condition ends unexpectedly")
        if tok == "(":
            take()
            node = or_expr()
            if peek() != ")":
                raise SigmaError("unbalanced parentheses in condition")
            take()
            return node
        if pos + 1 < len(tokens) and tokens[pos + 1].lower() == "of":
            quant = take().lower()
            take()  # of
            if peek() is None:
                raise SigmaError("'of' needs a target")
            preds = resolve(take())
            if quant == "all":
                return lambda ev: all(p(ev) for p in preds)
            need = 1 if quant == "any" else int(quant) if quant.isdigit() else None
            if need is None:
                raise SigmaError(f"unsupported quantifier '{quant}'")
            return lambda ev: sum(1 for p in preds if p(ev)) >= need
        if tok in ("and", "or", ")"):
            raise SigmaError(f"unexpected '{tok}' in condition")
        name = take()
        if name not in searches:
            raise SigmaError(f"condition refers to unknown search '{name}'")
        return searches[name]

    def not_expr():
        if peek() == "not":
            take()
            inner = not_expr()
            return lambda ev: not inner(ev)
        return primary()

    def and_expr():
        node = not_expr()
        while peek() == "and":
            take()
            left, right = node, not_expr()
            node = (lambda l, r: lambda ev: l(ev) and r(ev))(left, right)
        return node

    def or_expr():
        node = and_expr()
        while peek() == "or":
            take()
            left, right = node, and_expr()
            node = (lambda l, r: lambda ev: l(ev) or r(ev))(left, right)
        return node

    tree = or_expr()
    if pos != len(tokens):
        raise SigmaError(f"unexpected '{tokens[pos]}' in condition")
    return tree


# ── log source ───────────────────────────────────────────────────────────────

def _compile_logsource(ls: dict) -> tuple[Callable[[dict], bool], dict, str]:
    category, product, service = ls.get("category"), ls.get("product"), ls.get("service")
    if category == "webserver" and not service:
        return (lambda ev: ev.get("source") == "access.log"), WEB_FIELDS, "web server"
    if product == "linux" and not category:
        if not service:
            return (lambda ev: ev.get("source") in ("auth.log", "syslog")), LINUX_FIELDS, "Linux"
        if service == "auth":
            return (lambda ev: ev.get("source") == "auth.log"), LINUX_FIELDS, "Linux auth"
        if service == "syslog":
            return (lambda ev: ev.get("source") == "syslog"), LINUX_FIELDS, "Linux syslog"
        if service in SERVICE_PROCESSES:
            procs = SERVICE_PROCESSES[service]
            return (lambda ev: ev.get("source") in ("auth.log", "syslog") and ev.get("process") in procs), \
                LINUX_FIELDS, f"Linux {service}"
    described = ", ".join(f"{k}={v}" for k, v in ls.items() if k in ("category", "product", "service"))
    raise SigmaError(f"log source ({described or 'none'}) is not collected by this SIEM")


# ── rules ────────────────────────────────────────────────────────────────────

def compile_rule(doc: dict, path: str = "<string>") -> SigmaRule:
    if not isinstance(doc, dict) or "detection" not in doc:
        raise SigmaError("not a Sigma detection rule")
    if "correlation" in doc or doc.get("action"):
        raise SigmaError("correlation rules and rule collections are not supported")
    detection = dict(doc["detection"])
    condition = detection.pop("condition", None)
    if detection.pop("timeframe", None) is not None:
        raise SigmaError("timeframe/aggregation is not supported")
    if not condition:
        raise SigmaError("rule has no condition")
    conditions = condition if isinstance(condition, list) else [condition]

    applies_to, field_map, source_label = _compile_logsource(doc.get("logsource") or {})
    searches = {name: _compile_search(name, d, field_map, source_label) for name, d in detection.items()}
    trees = [_compile_condition(str(c), searches) for c in conditions]
    matches = trees[0] if len(trees) == 1 else (lambda ev: any(t(ev) for t in trees))

    tags = [str(t).lower() for t in (doc.get("tags") or [])]
    technique = next((t.split(".", 1)[1].upper() for t in tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)), None)
    tactic = next((TACTIC_NAMES.get(t.split(".", 1)[1].replace("_", "-")) for t in tags
                   if t.split(".", 1)[1].replace("_", "-") in TACTIC_NAMES), None)
    level = str(doc.get("level", "medium")).lower()
    author = doc.get("author") or "unknown author"

    return SigmaRule(
        id=str(doc.get("id") or os.path.basename(path)),
        title=str(doc.get("title") or os.path.basename(path)),
        description=" ".join(str(doc.get("description") or "").split()),
        author=str(author),
        level=level,
        severity=LEVEL_TO_SEVERITY.get(level, "MEDIUM"),
        status=str(doc.get("status") or ""),
        tags=tags,
        logsource=doc.get("logsource") or {},
        path=path,
        technique_id=technique,
        tactic=tactic,
        falsepositives=[str(f) for f in (doc.get("falsepositives") or [])],
        applies_to=applies_to,
        matches=matches,
    )


@dataclass
class RuleSet:
    rules: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    directory: str = SIGMA_DIR


def load_rules(directory: str = SIGMA_DIR) -> RuleSet:
    ruleset = RuleSet(directory=directory)
    if not os.path.isdir(directory):
        return ruleset
    for root, _dirs, files in os.walk(directory):
        for name in sorted(files):
            if not name.endswith((".yml", ".yaml")):
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, directory).replace("\\", "/")
            title = rel
            try:
                with open(path, encoding="utf-8") as fh:
                    docs = [d for d in yaml.safe_load_all(fh) if d is not None]
                if len(docs) != 1:
                    raise SigmaError("multi-document rule files are not supported")
                title = str(docs[0].get("title") or rel)
                ruleset.rules.append(compile_rule(docs[0], rel))
            except (SigmaError, yaml.YAMLError, re.error, ValueError, TypeError) as exc:
                ruleset.skipped.append(SkippedRule(path=rel, title=title, reason=str(exc)))
    ruleset.rules.sort(key=lambda r: r.title.lower())
    return ruleset


_ruleset: RuleSet | None = None


def get_ruleset() -> RuleSet:
    global _ruleset
    if _ruleset is None:
        _ruleset = load_rules()
    return _ruleset


def reload_ruleset(directory: str | None = None) -> RuleSet:
    global _ruleset
    _ruleset = load_rules(directory or SIGMA_DIR)
    return _ruleset


def sigma_enabled() -> bool:
    return os.getenv("SIGMA_ENABLED", "true").strip().lower() not in ("0", "false", "no")


# ── evaluation ───────────────────────────────────────────────────────────────

ACTOR_EVENTS = ("SUCCESSFUL_LOGIN", "PRIVILEGE_ESCALATION")


def run_sigma(events: list, ruleset: RuleSet | None = None) -> list:
    """One alert per (rule, source IP), timestamped at the first matching event."""
    ruleset = ruleset or get_ruleset()
    alerts = []
    for rule in ruleset.rules:
        groups: dict[str, list] = {}
        for ev in events:
            if rule.applies_to(ev) and rule.matches(ev):
                groups.setdefault(ev.get("ip") or "N/A", []).append(ev)
        for ip, matched in groups.items():
            first = matched[0]
            actor = first.get("username") if first.get("event_type") in ACTOR_EVENTS else None
            alerts.append({
                "attack_type": rule.title[:100],
                "severity": rule.severity,
                "timestamp": first.get("timestamp"),
                "source_ip": ip,
                "destination_ip": "N/A",
                "description": (f"{rule.description} Matched {len(matched)} event(s). "
                                f"Sigma rule \"{rule.title}\" ({rule.id}) by {rule.author}, "
                                f"licensed under DRL 1.1."),
                "log_source": first.get("source", "sigma"),
                "raw_log": first.get("raw", ""),
                "mitre_technique_id": rule.technique_id or "",
                "mitre_technique_name": TECHNIQUE_NAMES.get(rule.technique_id or "", rule.title)[:100],
                "mitre_tactic": rule.tactic or "",
                "recommendation": ("Known false positives: " + "; ".join(rule.falsepositives) + ".")
                                  if rule.falsepositives else "Investigate the matching log lines.",
                "username": actor,
                "rule_id": f"sigma:{rule.id}",
            })
    return alerts
