#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Free to run and read. Anyone may download, run and read this checker,
# including inside a company, at no charge. Redistribution, resale,
# hosting as a service, and embedding in a paid product need a written
# OVIA licence. Licensed estate coverage, updated builds and triage
# across a full estate are paid. Copyright OVIA. All other rights
# reserved.
"""SAM / MCP gateway checker.

Checks a Google OSS Agent Mesh (SAM, now google/agentmesh) deployment
against two critical vulnerabilities published on 2026-10-19:

- CVE-2026-102503 -- /libp2p-http ingress skipped Biscuit token and
  mesh enrollment checks. Affected: 0.1.0-alpha.1 through alpha.2.
  Fixed: alpha.3.
- CVE-2026-103091 -- MCP proxy and OIDC enrollment flow allowed
  self-enrollment with a wildcard default policy.
  Affected: 0.1.0-alpha.1 through alpha.8. Fixed: alpha.9.

Two modes:

- Version mode: supply a SAM version and the checker reports which
  CVEs apply and the exact fixed version to move to.
- Config-audit mode: supply a local config or policy file (JSON, or a
  simple YAML-style key/value file) and the checker flags the dangerous
  patterns described in the CVE records.

Standard library only. No network access. Nothing leaves the machine.
"""

import argparse
import json
import re
import sys


# ---------------------------------------------------------------------------
# Version handling
# ---------------------------------------------------------------------------

_VERSION_RE = re.compile(
    r"^v?(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)"
    r"(?:-?(?P<label>alpha|beta|rc)\.?(?P<num>\d+))?$",
    re.IGNORECASE,
)

# Ordering rank for prerelease labels on the same base version.
# A plain release ranks after every prerelease of the same base.
_LABEL_RANK = {"alpha": 0, "beta": 1, "rc": 2}


def parse_version(text):
    """Parse a version string into a comparable tuple.

    Returns (major, minor, patch, label_rank, label_num, is_release).
    Raises ValueError on an unrecognised format.
    """
    cleaned = str(text).strip()
    match = _VERSION_RE.match(cleaned)
    if not match:
        raise ValueError(
            "Unrecognised version format: %r. Expected a form such as "
            "0.1.0-alpha.2, v0.1.0-alpha.9 or 0.1.1." % cleaned
        )
    major = int(match.group("major"))
    minor = int(match.group("minor"))
    patch = int(match.group("patch"))
    label = match.group("label")
    if label is None:
        # Plain release: ranks after alpha/beta/rc of the same base.
        return (major, minor, patch, 3, 0, True)
    return (
        major,
        minor,
        patch,
        _LABEL_RANK[label.lower()],
        int(match.group("num")),
        False,
    )


def _alpha_num(parsed):
    """Return the alpha number for a 0.1.0-alpha.N version, else None.

    Returns a large sentinel for versions known to sit after the whole
    0.1.0 alpha line (later bases and plain releases), so range checks
    read cleanly.
    """
    major, minor, patch, label_rank, label_num, is_release = parsed
    base = (major, minor, patch)
    if base > (0, 1, 0):
        return 10 ** 9
    if base < (0, 1, 0):
        return 0
    # Base is exactly 0.1.0.
    if is_release:
        return 10 ** 9
    if label_rank == 0:  # alpha
        return label_num
    # beta / rc of 0.1.0 sit after the alpha line.
    return 10 ** 9


def check_version(text):
    """Return a list of finding dicts for a supplied version string."""
    parsed = parse_version(text)
    alpha = _alpha_num(parsed)
    findings = []

    if 1 <= alpha <= 2:
        findings.append(
            {
                "id": "CVE-2026-102503",
                "status": "FLAG",
                "detail": (
                    "Version %s sits in the affected range "
                    "0.1.0-alpha.1 through alpha.2. The /libp2p-http "
                    "ingress on affected builds skipped Biscuit token "
                    "and mesh enrollment checks, so an unauthenticated "
                    "peer could invoke arbitrary registered backend "
                    "services, including command/stdio-backed MCP "
                    "servers, A2A endpoints and inference endpoints. "
                    "Move to 0.1.0-alpha.3 or later; alpha.9 or later "
                    "clears both CVEs covered here." % str(text).strip()
                ),
                "fixed": "0.1.0-alpha.3",
            }
        )
    else:
        findings.append(
            {
                "id": "CVE-2026-102503",
                "status": "PASS",
                "detail": (
                    "Version %s sits outside the affected range "
                    "0.1.0-alpha.1 through alpha.2 for the /libp2p-http "
                    "ingress bypass." % str(text).strip()
                ),
                "fixed": "0.1.0-alpha.3",
            }
        )

    if 1 <= alpha <= 8:
        findings.append(
            {
                "id": "CVE-2026-103091",
                "status": "FLAG",
                "detail": (
                    "Version %s sits in the affected range "
                    "0.1.0-alpha.1 through alpha.8. On affected builds "
                    "the MCP proxy and OIDC flow allowed a remote "
                    "attacker holding any valid token to self-enrol "
                    "into the mesh and, under the shipped default "
                    "policy, invoke arbitrary tools across all "
                    "connected MCP backend nodes. Move to "
                    "0.1.0-alpha.9 or later, which enforces a "
                    "fail-closed default policy, explicit policy "
                    "binding on enrollment, and ban checks."
                    % str(text).strip()
                ),
                "fixed": "0.1.0-alpha.9",
            }
        )
    else:
        findings.append(
            {
                "id": "CVE-2026-103091",
                "status": "PASS",
                "detail": (
                    "Version %s sits outside the affected range "
                    "0.1.0-alpha.1 through alpha.8 for the MCP proxy "
                    "and OIDC enrollment flaw." % str(text).strip()
                ),
                "fixed": "0.1.0-alpha.9",
            }
        )

    return findings


def recommended_target(findings):
    """Return the highest fixed version named by flagged findings."""
    flagged = [f for f in findings if f["status"] == "FLAG"]
    if not flagged:
        return None
    # alpha.9 clears both CVEs, so any flag leads to the alpha.9 floor
    # as the safe recommendation, even when alpha.3 alone would clear
    # the narrower ingress flaw.
    return "0.1.0-alpha.9"


# ---------------------------------------------------------------------------
# Config loading: JSON first, then a simple YAML-style parser
# ---------------------------------------------------------------------------

def _yaml_scalar(raw):
    value = raw.strip().strip('"').strip("'")
    low = value.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "none", "~", ""):
        return None
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_yaml_scalar(part) for part in inner.split(",")]
    try:
        return int(value)
    except ValueError:
        return value


def parse_simple_yaml(text):
    """Parse a deliberately small subset of YAML.

    Supports nested maps by indentation, scalar values, inline lists
    such as [a, b] and dash lists. Enough for flat SAM-style policy
    and config files; JSON remains the precise option.
    """
    root = {}
    # Stack of (indent, container) pairs.
    stack = [(-1, root)]
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        raw_line = lines[idx]
        idx += 1
        if not raw_line.strip() or raw_line.strip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if stripped.startswith("- "):
            item = stripped[2:].strip()
            if isinstance(parent, list):
                parent.append(_yaml_scalar(item))
            continue

        if ":" not in stripped:
            continue
        key, _, rest = stripped.partition(":")
        key = key.strip().strip('"').strip("'")
        rest = rest.strip()
        if not isinstance(parent, dict):
            continue
        if rest == "":
            # Decide map vs list by peeking at the next content line.
            child = {}
            for nxt in lines[idx:]:
                if not nxt.strip() or nxt.strip().startswith("#"):
                    continue
                if nxt.strip().startswith("- "):
                    child = []
                break
            parent[key] = child
            stack.append((indent, child))
        else:
            parent[key] = _yaml_scalar(rest)
    return root


def load_config_text(text):
    """Load config text as a dict. Tries JSON, then simple YAML."""
    stripped = text.strip()
    if stripped.startswith("{"):
        data = json.loads(stripped)
        if not isinstance(data, dict):
            raise ValueError("Top level of a JSON config must be an object.")
        return data
    return parse_simple_yaml(text)


def load_config_file(path):
    with open(path, "r", encoding="utf-8") as handle:
        return load_config_text(handle.read())


def flatten(data, prefix=""):
    """Flatten nested dicts/lists into (dotted_key, value) pairs."""
    pairs = []
    if isinstance(data, dict):
        for key, value in data.items():
            dotted = "%s.%s" % (prefix, key) if prefix else str(key)
            pairs.extend(flatten(value, dotted))
    elif isinstance(data, list):
        for pos, value in enumerate(data):
            dotted = "%s[%d]" % (prefix, pos)
            pairs.extend(flatten(value, dotted))
        # Also expose the list itself for membership checks.
        pairs.append((prefix, data))
    else:
        pairs.append((prefix, data))
    return pairs


def _norm(text):
    return re.sub(r"[^a-z0-9]+", "_", str(text).lower()).strip("_")


def _keys_matching(pairs, *fragments):
    out = []
    for key, value in pairs:
        norm_key = _norm(key)
        if any(fragment in norm_key for fragment in fragments):
            out.append((key, value))
    return out


def _truthy(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "on", "1", "enabled")
    return False


def _falsy_or_missing(values):
    return not values or all(not _truthy(v) for _, v in values)


def _string_values(pairs):
    texts = []
    for key, value in pairs:
        texts.append(str(key))
        if isinstance(value, list):
            texts.extend(str(item) for item in value)
        elif value is not None:
            texts.append(str(value))
    return texts


# ---------------------------------------------------------------------------
# Config audit checks -- one per dangerous pattern in the CVE records
# ---------------------------------------------------------------------------

def check_wildcard_services(pairs):
    """Wildcard service binding for authenticated principals."""
    texts = _string_values(pairs)
    joined = " ".join(texts)
    has_auth_principal = "sam:system:authenticated" in joined or bool(
        _keys_matching(pairs, "authenticated")
    )
    service_hits = _keys_matching(pairs, "service")
    wildcard = any(
        (isinstance(v, list) and "*" in [str(x).strip() for x in v])
        or (isinstance(v, str) and v.strip() == "*")
        for _, v in service_hits
    )
    if has_auth_principal and wildcard:
        return (
            "FLAG",
            "An authenticated principal is bound to wildcard services "
            "(\"*\"). Under CVE-2026-103091 that binding gave every "
            "enrolled member access to every service in the mesh. "
            "Replace the wildcard with an explicit list of named "
            "services per principal.",
        )
    return (
        "PASS",
        "No wildcard service binding for an authenticated principal "
        "was found. Keep service bindings explicit and named.",
    )


def check_wildcard_targets(pairs):
    """Wildcard target binding for authenticated principals."""
    texts = _string_values(pairs)
    joined = " ".join(texts)
    has_auth_principal = "sam:system:authenticated" in joined or bool(
        _keys_matching(pairs, "authenticated")
    )
    target_hits = _keys_matching(pairs, "target")
    wildcard = any(
        (isinstance(v, list) and "*" in [str(x).strip() for x in v])
        or (isinstance(v, str) and v.strip() == "*")
        for _, v in target_hits
    )
    if has_auth_principal and wildcard:
        return (
            "FLAG",
            "An authenticated principal is bound to wildcard targets "
            "(\"*\"). Combined with wildcard services, every enrolled "
            "member can reach every backend node. Replace the "
            "wildcard with explicit, named targets per principal.",
        )
    return (
        "PASS",
        "No wildcard target binding for an authenticated principal "
        "was found. Keep target bindings explicit and named.",
    )


def check_auto_enrollment_claim_filter(pairs):
    """Auto-enrollment without claim filtering."""
    enroll_hits = _keys_matching(
        pairs, "auto_enroll", "autoenroll", "self_enroll", "enrollment"
    )
    auto_on = any(_truthy(v) for _, v in enroll_hits) or any(
        "register" in _norm(k) and _truthy(v) for k, v in pairs
    )
    filter_hits = _keys_matching(
        pairs, "claim_filter", "claimfilter", "allowed_claim", "claim_check"
    )
    filter_on = any(
        _truthy(v) or (isinstance(v, (list, dict)) and len(v) > 0)
        or (isinstance(v, str) and v.strip().lower() not in ("", "none"))
        for _, v in filter_hits
    )
    if auto_on and not filter_on:
        return (
            "FLAG",
            "Enrollment appears open while no claim filtering was "
            "found. CVE-2026-103091 turned on POST /register "
            "auto-enrolling any valid token holder without claim "
            "filtering. Add explicit claim filtering so only tokens "
            "carrying approved claims can enrol, or close "
            "auto-enrollment.",
        )
    if auto_on and filter_on:
        return (
            "PASS",
            "Auto-enrollment is paired with claim filtering. Keep "
            "the approved claim set explicit and reviewed.",
        )
    return (
        "PASS",
        "No open auto-enrollment without claim filtering was found.",
    )


def check_ban_check(pairs):
    """Missing ban check on enrollment."""
    enroll_hits = _keys_matching(pairs, "enrollment", "register", "auto_enroll")
    enroll_present = bool(enroll_hits)
    ban_hits = _keys_matching(pairs, "ban_check", "bancheck", "banned", "denylist", "deny_list", "blocklist")
    ban_on = any(_truthy(v) for _, v in ban_hits)
    if enroll_present and not ban_on:
        return (
            "FLAG",
            "An enrollment flow is present while no ban check was "
            "found. The alpha.9 fix for CVE-2026-103091 added ban "
            "checks on enrollment. Add a ban / denylist check that "
            "runs before a credential is issued, so a removed member "
            "cannot simply re-enrol.",
        )
    return (
        "PASS",
        "A ban check is present alongside enrollment, or no "
        "enrollment flow was found in the supplied file.",
    )


def check_default_policy(pairs):
    """Fail-open default policy."""
    hits = _keys_matching(pairs, "default_policy", "defaultpolicy", "default")
    fail_open_words = ("allow", "open", "fail_open", "failopen", "permit", "wildcard")
    fail_closed_words = ("deny", "closed", "fail_closed", "failclosed", "deny_all")
    for _, value in hits:
        if not isinstance(value, str):
            continue
        low = _norm(value)
        if any(word in low for word in fail_closed_words):
            return (
                "PASS",
                "Default policy reads fail-closed (deny by default). "
                "Access then comes only from explicit bindings, "
                "matching the alpha.9 fix.",
            )
        if any(word in low for word in fail_open_words):
            return (
                "FLAG",
                "Default policy reads fail-open. CVE-2026-103091 "
                "shipped a default that bound authenticated members "
                "to wildcard services and targets. Set the default "
                "policy to fail-closed / deny, and grant access only "
                "through explicit policy bindings.",
            )
    # No recognisable default policy statement at all also matters:
    # silence in the file cannot be read as fail-closed.
    return (
        "FLAG",
        "No fail-closed default policy statement was found in the "
        "supplied file. State the default explicitly as fail-closed "
        "/ deny, so an unlisted principal receives no access by "
        "default.",
    )


def check_info_disclosure(pairs):
    """Unauthenticated /info disclosure of OIDC configuration."""
    info_hits = _keys_matching(pairs, "info")
    risky = False
    risky_markers = (
        "public",
        "unauthenticated",
        "anonymous",
        "disclos",
        "exposed",
        "open_access",
    )
    for key, value in info_hits:
        low_key = _norm(key)
        if any(marker in low_key for marker in risky_markers) and _truthy(value):
            risky = True
        if isinstance(value, str) and value.strip().lower() in (
            "public",
            "unauthenticated",
            "anonymous",
            "open",
        ):
            risky = True
    # Also catch explicit public/unauthenticated markers near info keys.
    texts = _string_values(pairs)
    joined = " ".join(texts).lower()
    if "get /info" in joined and "unauthenticated" in joined:
        risky = True
    if risky:
        return (
            "FLAG",
            "The /info endpoint appears reachable without "
            "authentication, or OIDC configuration appears publicly "
            "disclosed. CVE-2026-103091 began with GET /info "
            "publicly disclosing OIDC configuration, which fed the "
            "enrollment flow. Require authentication on /info, or "
            "remove OIDC configuration from the response.",
        )
    return (
        "PASS",
        "No unauthenticated /info disclosure was found. Keep OIDC "
        "configuration behind authentication.",
    )


CONFIG_CHECKS = [
    ("Wildcard service binding", check_wildcard_services),
    ("Wildcard target binding", check_wildcard_targets),
    ("Auto-enrollment claim filtering", check_auto_enrollment_claim_filter),
    ("Enrollment ban check", check_ban_check),
    ("Default policy posture", check_default_policy),
    ("Unauthenticated /info disclosure", check_info_disclosure),
]


def check_config(data):
    """Run every config check against a parsed config dict."""
    pairs = flatten(data)
    results = []
    for name, func in CONFIG_CHECKS:
        status, detail = func(pairs)
        results.append({"check": name, "status": status, "detail": detail})
    return results


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def render_report(version_findings=None, config_results=None, target=None):
    lines = []
    lines.append("SAM / MCP gateway check")
    lines.append("=" * 60)
    total = 0
    flagged = 0

    if version_findings is not None:
        lines.append("")
        lines.append("Version mode")
        lines.append("-" * 60)
        for finding in version_findings:
            total += 1
            if finding["status"] == "FLAG":
                flagged += 1
            lines.append("[%s] %s" % (finding["status"], finding["id"]))
            lines.append("       %s" % finding["detail"])
        if target:
            lines.append("")
            lines.append(
                "Recommended target: move to %s or later." % target
            )

    if config_results is not None:
        lines.append("")
        lines.append("Config-audit mode")
        lines.append("-" * 60)
        for result in config_results:
            total += 1
            if result["status"] == "FLAG":
                flagged += 1
            lines.append("[%s] %s" % (result["status"], result["check"]))
            lines.append("       %s" % result["detail"])

    lines.append("")
    lines.append("-" * 60)
    passed = total - flagged
    lines.append(
        "Score: %d of %d checks passed, %d flagged." % (passed, total, flagged)
    )
    if flagged:
        lines.append(
            "Overall: FLAG -- action is needed on every flagged line "
            "before the deployment can be treated as clear of the "
            "two CVEs covered here."
        )
    else:
        lines.append(
            "Overall: PASS -- no flagged pattern was found in the "
            "supplied input. A pass covers only the supplied version "
            "and file; unexamined nodes and files remain unexamined."
        )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Check a SAM (Google OSS Agent Mesh) version and/or a "
            "local config/policy file against CVE-2026-102503 and "
            "CVE-2026-103091."
        )
    )
    parser.add_argument(
        "--version",
        dest="version",
        default=None,
        help="SAM version to check, for example 0.1.0-alpha.2",
    )
    parser.add_argument(
        "--config",
        dest="config",
        default=None,
        help="Path to a local JSON or simple YAML-style config/policy file",
    )
    args = parser.parse_args(argv)

    if not args.version and not args.config:
        parser.print_help(sys.stderr)
        print(
            "\nSupply --version and/or --config.",
            file=sys.stderr,
        )
        return 2

    version_findings = None
    target = None
    config_results = None

    try:
        if args.version:
            version_findings = check_version(args.version)
            target = recommended_target(version_findings)
        if args.config:
            data = load_config_file(args.config)
            config_results = check_config(data)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2

    print(render_report(version_findings, config_results, target))

    any_flag = False
    for group in (version_findings or [], config_results or []):
        for item in group:
            if item["status"] == "FLAG":
                any_flag = True
    return 1 if any_flag else 0


if __name__ == "__main__":
    sys.exit(main())
