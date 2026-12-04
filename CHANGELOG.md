# Changelog

## 0.3.0

- Add HTML report generation with risk distribution and path length charts
- Add ASCII path visualization for terminal output
- Support filtering analysis by source and target node

## 0.2.0

- Add Kerberoasting, unconstrained delegation, and constrained delegation analyzers
- Add dangerous ACL and nested group chain detection
- Support Azure/Entra role assignments and AWS IAM data parsing

## 0.1.0

- Initial release
- BFS shortest path and DFS all-paths discovery with depth limits
- Identity graph construction from AD user, group, and computer exports
- Risk scoring on edges (GenericAll, WriteDacl ranked higher than MemberOf)
- Built-in mock data generator for synthetic AD environments
