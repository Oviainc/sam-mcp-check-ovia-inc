# SAM / MCP Check, an OVIA original

Check Google OSS Agent Mesh (SAM) and MCP deployments against CVE-2026-102503 and CVE-2026-103091, two critical authentication vulnerabilities scored 9.3.

Sample output, version mode on an affected build:

```text
[FLAG] CVE-2026-102503
[FLAG] CVE-2026-103091
Recommended target: move to 0.1.0-alpha.9 or later.
Score: 0 of 2 checks passed, 2 flagged.
```

Run it: `python3 sam_mcp_check.py --version 0.1.0-alpha.2`

## OVIA Inc Studio Lab

OVIA is a studio and a lab that designs, builds and runs technology for anyone, in any domain: systems that answer, learn, create, immerse, secure and last, all of it managed end to end.

This repository carries the SAM / MCP gateway checker, built by OVIA from the CVE watch: a local, offline checker for Google OSS Agent Mesh (SAM, now google/agentmesh) against two critical vulnerabilities published on October 19, 2026, in a version mode and a config-audit mode, printing a scored report with a PASS or FLAG line per check. Nothing supplied to the checker leaves the machine.

This checker is the free front door. Licensed estate coverage, with updated builds and triage across a full estate, is the paid layer behind it.

## Story

Agent infrastructure carries its own exposure surface, and the two SAM vulnerabilities, both scored 9.3, landed squarely on the OVIA agent operations shelf. The nightly CVE watch verified the pair, and the checker was built on November 19, 2026 beside the Java4Shell checker: version facts and local config files in, plain-language verdicts out, no network access at any point.

# SAM / MCP Gateway Checker

A local, offline checker for Google OSS Agent Mesh (SAM, now
google/agentmesh) against two critical vulnerabilities published on
2026-10-19. Python 3, standard library only, no network access.
Nothing supplied to the checker leaves the machine.

The checker runs in two modes, separately or together, and prints a
scored report with a PASS or FLAG line per check, in plain language.

## Usage

Version mode — supply a SAM version:

```bash
python3 sam_mcp_check.py --version 0.1.0-alpha.2
python3 sam_mcp_check.py --version v0.1.0-alpha.9
```

Config-audit mode — supply a local config or policy file
(JSON, or a simple YAML-style key/value file):

```bash
python3 sam_mcp_check.py --config samples/wildcard-config.json
python3 sam_mcp_check.py --config samples/fail-closed-config.json
python3 sam_mcp_check.py --config path/to/policy.yaml
```

Both modes together:

```bash
python3 sam_mcp_check.py --version 0.1.0-alpha.5 --config path/to/config.json
```

Exit codes: `0` when every check passes, `1` when any check flags,
`2` on a usage or input error.

Sample output, version mode on an affected build:

```text
[FLAG] CVE-2026-102503
[FLAG] CVE-2026-103091
Recommended target: move to 0.1.0-alpha.9 or later.
Score: 0 of 2 checks passed, 2 flagged.
```

## The two CVEs

Both records carry CVSS 4.0 base score 9.3, Critical. The matching
GitHub advisories carry CVSS 3.1 base score 9.8, Critical. No
confirmed exploitation in the wild appears on record; the CISA ADP
entry marks exploitation as proof-of-concept. No claim of active
exploitation belongs in any report based on the checker.

### CVE-2026-102503 — ingress that skipped the checks

- Affected: SAM 0.1.0-alpha.1 through 0.1.0-alpha.2
- Fixed: 0.1.0-alpha.3
- Advisory: GHSA-r6hp-67wp-c7jx
- Weaknesses: missing authentication for a critical function
  (CWE-306) and missing authorization (CWE-862)
- Detail: the `/libp2p-http` ingress server routed requests
  straight to backend service handlers without verifying a Biscuit
  token or mesh enrollment, while the parallel MCP protocol stream
  handler enforced both checks. An unauthenticated remote peer
  could invoke arbitrary registered backend services, including
  command/stdio-backed MCP servers, A2A endpoints and inference
  endpoints.

### CVE-2026-103091 — open enrollment, wildcard default

- Affected: SAM 0.1.0-alpha.1 through 0.1.0-alpha.8
- Fixed: 0.1.0-alpha.9
- Advisory: GHSA-cgmg-9xf6-rrgw
- Weaknesses: missing authorization (CWE-862) and initialization
  of a resource with an insecure default (CWE-1188)
- Detail: `GET /info` publicly disclosed OIDC configuration, and
  `POST /register` auto-enrolled any holder of a valid OIDC token
  with no claim filtering and no ban check. The shipped default
  policy then bound `sam:system:authenticated` to wildcard
  services and targets, giving an enrolled attacker full read,
  write and execution access across all connected MCP backend
  nodes through the MCP proxy.

## What config-audit mode flags

Config-audit mode looks for the dangerous patterns from the CVE
records in a supplied local file:

1. **Wildcard service binding** — an authenticated principal bound
   to services `["*"]`.
2. **Wildcard target binding** — an authenticated principal bound
   to targets `["*"]`.
3. **Auto-enrollment claim filtering** — enrollment open while no
   claim filtering appears in the file.
4. **Enrollment ban check** — an enrollment flow present while no
   ban / denylist check appears in the file.
5. **Default policy posture** — a default policy that reads
   fail-open, or no fail-closed default statement at all.
6. **Unauthenticated /info disclosure** — a public or
   unauthenticated `/info` marker, or public OIDC configuration.

Recognised keys include `default_policy`, `auto_enroll`,
`claim_filter`, `ban_check`, `services`, `targets` and
`oidc_info_public`, in JSON or in the simple YAML-style subset the
parser supports (nested maps by indentation, scalars, inline
lists, dash lists). A worked flagged example lives at
`samples/wildcard-config.json`; a worked clean example lives at
`samples/fail-closed-config.json`.

A PASS covers only the supplied version and file. Unexamined nodes,
files and runtime behaviour remain unexamined, and pattern matching
on a file is not a live probe of a running mesh.

## Remediation

- Move every SAM node to **0.1.0-alpha.9 or later**. Alpha.3 alone
  clears CVE-2026-102503 but leaves CVE-2026-103091 in place on
  builds through alpha.8.
- Set the default policy to fail-closed / deny. Grant access only
  through explicit policy bindings, with named services and named
  targets per principal — never wildcards for
  `sam:system:authenticated`.
- Add claim filtering to enrollment, so only tokens carrying
  approved claims can enrol, and add a ban check that runs before
  a credential is issued.
- Require authentication on `GET /info`, or remove OIDC
  configuration from the response.
- Re-run dependency scanners against the SAM Go module after
  upgrading, because the CVE records postdate the September fixes
  and earlier scans had no CVE entry to match.
- Audit enrolled members after an upgrade from an affected build:
  enrollment gained under the flawed flow does not become
  trustworthy because the binary changed.

## Tests

Offline unit tests cover version ranges (alpha.2 flagged for both
CVEs, alpha.5 flagged for CVE-2026-103091 only, alpha.9 and later
clean), the sample wildcard config (flagged on every config check)
and the sample fail-closed config (clean), in JSON and in the
simple YAML-style form, plus CLI exit codes:

```bash
python3 -m unittest test_sam_mcp_check -v
```

## Sources

- NVD — CVE-2026-102503: https://nvd.nist.gov/vuln/detail/CVE-2026-102503
- NVD — CVE-2026-103091: https://nvd.nist.gov/vuln/detail/CVE-2026-103091
- Tenable — CVE-2026-102503: https://www.tenable.com/cve/CVE-2026-102503
- Tenable — CVE-2026-103091: https://www.tenable.com/cve/CVE-2026-103091
- GitHub advisory GHSA-r6hp-67wp-c7jx (CVE-2026-102503): https://github.com/google/agentmesh/security/advisories/GHSA-r6hp-67wp-c7jx
- GitHub advisory GHSA-cgmg-9xf6-rrgw (CVE-2026-103091): https://github.com/google/agentmesh/security/advisories/GHSA-cgmg-9xf6-rrgw

Got questions?

## The checker fleet

Twelve single-purpose checkers, each one free to run and read, each one the front door of a managed OVIA review:

- [agent-skill-vet](https://github.com/Oviainc/agent-skill-vet-ovia-inc): vet an agent skill before install, without running it.
- [java4shell-check](https://github.com/Oviainc/java4shell-check-ovia-inc): find Log4Shell exposure in Java estates.
- [sam-mcp-check](https://github.com/Oviainc/sam-mcp-check-ovia-inc): check an MCP server configuration before it is trusted.
- [fuxa-check](https://github.com/Oviainc/fuxa-check-ovia-inc): check a FUXA SCADA deployment for exposed surfaces.
- [gt13-checkpoint-check](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc): check Check Point gateway posture.
- [nfs2root-check](https://github.com/Oviainc/nfs2root-check-ovia-inc): find NFS exports that hand out root.
- [checkout-skimmer-scan](https://github.com/Oviainc/checkout-skimmer-scan-ovia-inc): scan a checkout page for skimmer injections.
- [cicd-posture-check](https://github.com/Oviainc/cicd-posture-check-ovia-inc): check CI/CD pipeline posture.
- [pqc-inventory-check](https://github.com/Oviainc/pqc-inventory-check-ovia-inc): inventory cryptography for the post-quantum move.
- [router-exposure-check](https://github.com/Oviainc/router-exposure-check-ovia-inc): check router exposure from the outside.
- [netscaler-check](https://github.com/Oviainc/netscaler-check-ovia-inc): check NetScaler posture against current advisories.
- [estate-posture-check](https://github.com/Oviainc/estate-posture-check-ovia-inc): score a whole estate security posture from an operator-supplied inventory.

Licensing: Free to run and read. Anyone may download, run and read this checker, including inside a company, at no charge. Redistribution, resale, hosting as a service, and embedding in a paid product need a written OVIA licence. Licensed estate coverage, updated builds and triage across a full estate are paid. Copyright OVIA. All other rights reserved.
