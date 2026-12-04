# Attack Path Mapper

[![CI](https://github.com/rumaiiis/attack-path-mapper/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/attack-path-mapper/actions/workflows/ci.yml)

> **Status:** v0.1.0 -- AD + cloud identity graph, attack path discovery, privilege escalation analysis

Map attack paths through Active Directory and cloud identity environments. Build a directed graph from AD exports, Azure/Entra role assignments, or AWS IAM data, then find privilege escalation chains and generate HTML reports.

Lightweight alternative to full BloodHound for quick assessments and red team planning.

## Overview

Security assessments and purple team engagements need visibility into how a compromised low-privilege account can reach Domain Admin or Global Administrator. This tool automates:

1. **Identity graph construction** from AD, Azure/Entra, and AWS IAM exports
2. **Attack path discovery** via BFS/DFS shortest path to high-value targets
3. **Privilege escalation detection** -- Kerberoastable SPNs, unconstrained delegation, dangerous ACLs, nested group chains
4. **HTML reporting** with path visualization and risk scoring

## Features

### Identity Graph
- Parse AD user/group/computer exports (JSON or CSV)
- Parse Azure/Entra role assignments and app registrations
- Parse AWS IAM users, roles, and policies
- Automatic high-value target marking (Domain Admins, Enterprise Admins, Global Administrator, etc.)

### Attack Path Analysis
- BFS shortest path from compromised account to any high-value target
- DFS all-paths discovery with configurable depth limit
- Risk scoring based on edge types (GenericAll, WriteDacl, delegation rank higher)
- Human-readable path descriptions

### Privilege Escalation Detection
- **Kerberoasting** -- accounts with SPNs set, especially admin-group members
- **Unconstrained delegation** -- accounts and computers that cache TGTs
- **Constrained delegation** -- delegation to sensitive SPNs (LDAP, CIFS on DCs)
- **Dangerous ACLs** -- GenericAll, GenericWrite, WriteDacl, WriteOwner on high-value targets
- **Nested group chains** -- transitive membership reaching admin groups
- **Excessive admin membership** -- groups with too many direct members

### Reporting
- Dark-themed HTML report with findings and attack paths
- Severity-coded findings (critical, high, medium, low)
- MITRE ATT&CK technique references
- Remediation guidance per finding

## Architecture

```mermaid
graph TD
    subgraph "Data Sources"
        AD[AD Export<br/>Users/Groups/Computers] --> P1[AD Parser]
        AZ[Azure/Entra<br/>Role Assignments] --> P2[Azure Parser]
        AWS[AWS IAM<br/>Users/Roles/Policies] --> P3[AWS Parser]
        MOCK[Mock Generator] --> P1
    end

    P1 --> G[(Identity Graph)]
    P2 --> G
    P3 --> G

    G --> PF[Path Finder<br/>BFS/DFS]
    G --> PE[Priv Esc<br/>Detector]
    G --> KB[Kerberoast<br/>Scanner]
    G --> DL[Delegation<br/>Analyzer]

    PF --> R[HTML Reporter]
    PE --> R
    KB --> R
    DL --> R
```

## Installation

```bash
git clone https://github.com/rumaiiis/attack-path-mapper.git
cd attack-path-mapper
pip install -e .
```

## Usage

### Generate synthetic test data

```bash
attack-path mock -o ./samples
```

### Build identity graph

```bash
attack-path map --input ./samples
```

Sample output:

```
Graph built: 24 nodes, 18 edges
High-value targets: 3

Node types:
  azure_role: 6
  group: 8
  user: 10

Edge types:
  AllowedToDelegate: 1
  AzureRoleAssignment: 8
  HasSPN: 3
  MemberOf: 16
```

### Analyze for attack paths

```bash
# Full analysis
attack-path analyze --input ./samples

# From specific compromised account to target
attack-path analyze --input ./samples --source jsmith --target "Domain Admins"
```

### Generate HTML report

```bash
attack-path report --input ./samples -o ./output
```

## Supported Data Sources

| Source | Format | Parser |
| --- | --- | --- |
| Active Directory users | JSON / CSV | `ad_parser.parse_ad_users()` |
| Active Directory groups | JSON / CSV | `ad_parser.parse_ad_groups()` |
| Active Directory computers | JSON / CSV | `ad_parser.parse_ad_computers()` |
| Azure/Entra role assignments | JSON | `azure_parser.parse_azure_roles()` |
| Azure app registrations | JSON | `azure_parser.parse_azure_apps()` |
| AWS IAM users and roles | JSON | `aws_parser.parse_aws_iam()` |

## Detection Patterns

| Pattern | MITRE | Severity | Description |
| --- | --- | --- | --- |
| Kerberoastable SPN | T1558.003 | Critical/High | User with SPN set, offline crackable |
| Unconstrained delegation | T1550.003 | Critical | TGT caching on delegation-enabled systems |
| Constrained delegation to DC | T1550.003 | High | Delegation to LDAP/CIFS on domain controllers |
| GenericAll on HVT | T1222.001 | Critical | Full control over high-value target |
| WriteDacl on HVT | T1222.001 | Critical | Can modify DACL on admin group |
| Nested group chain | T1069.002 | High | Transitive group membership to admin |
| Excessive admin members | T1078 | Medium | Too many accounts in admin groups |

## Limitations

1. **Static analysis only.** The tool analyzes exported data, not live environments. For real-time analysis, re-export and re-run.
2. **No session enumeration.** Unlike BloodHound, this tool does not perform live session collection from endpoints.
3. **ACL data requires specific export.** Standard AD exports may not include ACL information. Use PowerView or ADExplorer for detailed ACL exports.

## See Also

- [entra-posture-audit](https://github.com/rumaiiis/entra-posture-audit) -- Entra ID security audit with compliance mapping
- [cloud-audit-toolkit](https://github.com/rumaiiis/cloud-audit-toolkit) -- AWS IAM and infrastructure security audit
- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- Detection coverage mapping against ATT&CK

## Tech Stack

Python, zero external dependencies (stdlib only)

## Author

**Rumais PP** -- Cyber Threat Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
