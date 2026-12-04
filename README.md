# Attack Path Mapper

[![CI](https://github.com/rumaiiis/attack-path-mapper/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/attack-path-mapper/actions/workflows/ci.yml)

Feed it AD exports, Azure/Entra role assignments, or AWS IAM data. It builds an identity graph. Then it finds every path from a compromised account to Domain Admin, Global Administrator, or whatever else you mark as high-value.

Think of it as a quick offline BloodHound alternative for assessments where you can't (or don't want to) run a full collector.

```bash
pip install -e .
attack-path mock -o ./samples           # generate synthetic AD data
attack-path analyze --input ./samples    # find attack paths
attack-path report --input ./samples -o ./output   # HTML report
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

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
