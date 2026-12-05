# Attack Path Mapper

[![CI](https://github.com/rumaiiis/attack-path-mapper/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/attack-path-mapper/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![CodeQL](https://github.com/rumaiiis/attack-path-mapper/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/attack-path-mapper/actions/workflows/codeql.yml)

Feed it AD exports, Azure/Entra role assignments, or AWS IAM data. It builds an identity graph. Then it finds every path from a compromised account to Domain Admin, Global Administrator, or whatever else you mark as high-value.

Think of it as a quick offline BloodHound alternative for assessments where you can't (or don't want to) run a full collector.

```bash
pip install -e .
attack-path mock -o ./samples           # generate synthetic AD data
attack-path analyze --input ./samples    # find attack paths
attack-path report --input ./samples -o ./output   # HTML report
```

## Sample output

```text
$ attack-path analyze --input ./samples

[*] Loaded 45 users, 12 groups, 8 computers, 94 ACL entries
[*] Built identity graph: 65 nodes, 187 edges
[*] Target: Domain Admins (CN=Domain Admins,CN=Users,DC=corp,DC=test)

Attack paths found: 7

Path 1 (risk: 92/100, 3 hops):
  svc-backup@corp.test
    --[GenericAll]--> YOURDC01.corp.test
    --[DCSync]--> Domain Admins
  Why: Service account with unconstrained GenericAll on the DC

Path 2 (risk: 78/100, 4 hops):
  j.helpdesk@corp.test
    --[MemberOf]--> IT-Support
    --[WriteDacl]--> Server-Admins
    --[MemberOf]--> Domain Admins
  Why: Nested group chain with WriteDacl pivot

Path 3 (risk: 71/100, 2 hops):
  web-app$@corp.test
    --[Unconstrained Delegation]--> TGT cache
    --[Pass-the-Ticket]--> Domain Admins
  Why: Machine account with unconstrained delegation

[!] Kerberoastable accounts: 3 (svc-sql, svc-backup, svc-web)
[!] Unconstrained delegation: 2 (web-app$, file-srv$)

Summary: 7 paths, 3 critical, 2 high, 2 medium
HTML report saved to output/attack_paths_report.html
```

## What it finds

**Kerberoasting** -- users with SPNs set, flagged higher if they're in admin groups (T1558.003).

**Unconstrained delegation** -- machines and accounts caching TGTs (T1550.003).

**Constrained delegation to DCs** -- delegation targets pointing at LDAP/CIFS on domain controllers.

**Dangerous ACLs** -- GenericAll, GenericWrite, WriteDacl, WriteOwner over high-value targets (T1222.001).

**Nested group chains** -- transitive group membership that quietly reaches admin groups (T1069.002).

**Path discovery** uses BFS for shortest path and DFS for all paths (with depth limits). Edges are risk-scored: GenericAll and WriteDacl rank higher than plain MemberOf.

## Data sources

Works with JSON or CSV exports:

- AD users, groups, computers (PowerView, ADExplorer, or manual export)
- Azure/Entra role assignments and app registrations
- AWS IAM users, roles, and policies

A built-in mock generator creates synthetic data so you can test without any real environment.

## Limitations

Static analysis only. It reads exports, not live environments. No session collection like BloodHound does. ACL data needs a proper export (standard LDAP dumps usually skip it).

Zero external dependencies. Python 3.8+ stdlib only.

## See also

- [entra-posture-audit](https://github.com/rumaiiis/entra-posture-audit) -- Entra ID security posture checks
- [cloud-audit-toolkit](https://github.com/rumaiiis/cloud-audit-toolkit) -- AWS security audit with CIS mapping
- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- ATT&CK detection coverage mapping
- [attack-simulation-framework](https://github.com/rumaiiis/attack-simulation-framework) -- adversary emulation with ATT&CK playbooks

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT

## Docker

```bash
docker build -t rumaiiis/attack-path-mapper .
docker run --rm rumaiiis/attack-path-mapper --help
```
