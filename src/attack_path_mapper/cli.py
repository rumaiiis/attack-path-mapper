"""Command-line interface for the attack path mapper."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from attack_path_mapper.analyzers.delegation import find_delegation_issues
from attack_path_mapper.analyzers.kerberoast import find_kerberoastable
from attack_path_mapper.analyzers.path_finder import find_paths_to_hvt, find_shortest_path
from attack_path_mapper.analyzers.priv_esc import find_priv_esc_patterns
from attack_path_mapper.compliance_mapper import map_findings_to_framework, print_compliance_report
from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.charts import ascii_path
from attack_path_mapper.mock_data import write_sample_data
from attack_path_mapper.models import Finding, Severity
from attack_path_mapper.parsers.ad_parser import build_ad_graph
from attack_path_mapper.parsers.aws_parser import parse_aws_iam
from attack_path_mapper.parsers.azure_parser import parse_azure_roles
from attack_path_mapper.reporter import generate_report
from attack_path_mapper.risk_scorer import (
    identify_chokepoints,
    print_risk_report,
    score_path,
)
from attack_path_mapper.whatif import (
    simulate_remove_edge_type,
    simulate_remove_node,
    generate_reduction_recommendations,
    format_recommendations,
)


def cmd_map(args: argparse.Namespace) -> None:
    """Build identity graph from input data."""
    input_dir = Path(args.input)
    if not input_dir.exists():
        print(f"Input directory not found: {input_dir}")
        sys.exit(1)

    graph = _build_graph_from_dir(input_dir, args.domain)
    stats = graph.stats()

    print(f"Graph built: {stats['total_nodes']} nodes, {stats['total_edges']} edges")
    print(f"High-value targets: {stats['high_value_targets']}")
    print("\nNode types:")
    for ntype, count in sorted(stats["node_types"].items()):
        print(f"  {ntype}: {count}")
    print("\nEdge types:")
    for etype, count in sorted(stats["edge_types"].items()):
        print(f"  {etype}: {count}")


def cmd_analyze(args: argparse.Namespace) -> None:
    """Analyze identity graph for attack paths and priv esc."""
    input_dir = Path(args.input)
    graph = _build_graph_from_dir(input_dir, args.domain)

    all_findings: list[Finding] = []
    all_findings.extend(find_priv_esc_patterns(graph))
    all_findings.extend(find_kerberoastable(graph))
    all_findings.extend(find_delegation_issues(graph))

    all_findings.sort(key=lambda f: list(Severity).index(f.severity))

    if args.target:
        target_id = _resolve_target(graph, args.target)
        if not target_id:
            print(f"Target not found: {args.target}")
            sys.exit(1)

    paths = []
    if args.source:
        source_id = _resolve_source(graph, args.source)
        if source_id:
            if args.target:
                target_id = _resolve_target(graph, args.target)
                if target_id:
                    path = find_shortest_path(graph, source_id, target_id)
                    if path:
                        paths.append(path)
            else:
                paths = find_paths_to_hvt(graph, source_id)

    sev_counts = {}
    for f in all_findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1

    print(f"\nAnalysis complete: {len(all_findings)} findings")
    for sev, count in sev_counts.items():
        print(f"  {sev}: {count}")

    if paths:
        print(f"\nAttack paths found: {len(paths)}")
        for i, p in enumerate(paths[:10], 1):
            node_names = []
            edge_labels = []
            for j, nid in enumerate(p.nodes):
                node = graph.get_node(nid)
                node_names.append(node.display_name if node else nid)
                if j < len(p.edges):
                    edge_labels.append(p.edges[j].edge_type.value)
            path_str = ascii_path(node_names, edge_labels)
            print(f"\n  [{i}] risk={p.risk_score}  {p.description}")
            print(f"      {path_str}")

    for f in all_findings:
        print(f"\n[{f.severity.value.upper()}] {f.title}")
        print(f"  {f.description}")
        if f.technique_id:
            print(f"  MITRE: {f.technique_id}")


def cmd_report(args: argparse.Namespace) -> None:
    """Generate HTML report."""
    input_dir = Path(args.input)
    graph = _build_graph_from_dir(input_dir, args.domain)

    findings: list[Finding] = []
    findings.extend(find_priv_esc_patterns(graph))
    findings.extend(find_kerberoastable(graph))
    findings.extend(find_delegation_issues(graph))

    paths = []
    for node in graph.get_all_nodes():
        node_paths = find_paths_to_hvt(graph, node.id)
        paths.extend(node_paths)

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    path = generate_report(graph, findings, paths, output_dir / "attack-path-report.html")
    print(f"Report generated: {path}")
    print(f"  {len(findings)} findings, {len(paths)} attack paths")


def cmd_whatif(args: argparse.Namespace) -> None:
    """Simulate impact of removing an edge type or node."""
    input_dir = Path(args.input)
    graph = _build_graph_from_dir(input_dir, args.domain)

    if args.remove_edge:
        try:
            edge_type = EdgeType(args.remove_edge)
        except ValueError:
            print(f"Unknown edge type: {args.remove_edge}")
            print(f"Valid types: {', '.join(e.value for e in EdgeType)}")
            sys.exit(1)
        result = simulate_remove_edge_type(graph, edge_type)
        print(f"\nWhat-if: Remove all {args.remove_edge} edges")
        print(f"  Paths before: {result.paths_before}")
        print(f"  Paths after:  {result.paths_after}")
        print(f"  Eliminated:   {result.paths_eliminated} ({result.reduction_pct}%)")

    elif args.remove_node:
        node_id = _resolve_target(graph, args.remove_node)
        if not node_id:
            print(f"Node not found: {args.remove_node}")
            sys.exit(1)
        result = simulate_remove_node(graph, node_id)
        print(f"\nWhat-if: Disable {args.remove_node}")
        print(f"  Paths before: {result.paths_before}")
        print(f"  Paths after:  {result.paths_after}")
        print(f"  Eliminated:   {result.paths_eliminated} ({result.reduction_pct}%)")

    else:
        print("Specify --remove-edge or --remove-node")
        sys.exit(1)


def cmd_recommend(args: argparse.Namespace) -> None:
    """Generate attack surface reduction recommendations."""
    input_dir = Path(args.input)
    graph = _build_graph_from_dir(input_dir, args.domain)

    recs = generate_reduction_recommendations(graph)
    print(format_recommendations(recs))


def cmd_mock(args: argparse.Namespace) -> None:
    """Generate synthetic sample data."""
    output_dir = Path(args.output)
    paths = write_sample_data(output_dir)
    print("Sample data generated:")
    for name, path in paths.items():
        print(f"  {name}: {path}")


def _build_graph_from_dir(input_dir: Path, domain: str = "corp.test") -> IdentityGraph:
    """Build identity graph from files in a directory."""
    graph = IdentityGraph()

    users_file = input_dir / "ad_users.json"
    groups_file = input_dir / "ad_groups.json"
    if users_file.exists() and groups_file.exists():
        ad_graph = build_ad_graph(users_file, groups_file, domain=domain)
        for node in ad_graph.get_all_nodes():
            graph.add_node(node)
        for edge in ad_graph.get_all_edges():
            graph.add_edge(edge)

    azure_file = input_dir / "azure_roles.json"
    if azure_file.exists():
        az_graph = parse_azure_roles(azure_file, tenant=domain)
        for node in az_graph.get_all_nodes():
            graph.add_node(node)
        for edge in az_graph.get_all_edges():
            graph.add_edge(edge)

    aws_file = input_dir / "aws_iam.json"
    if aws_file.exists():
        aws_graph = parse_aws_iam(aws_file)
        for node in aws_graph.get_all_nodes():
            graph.add_node(node)
        for edge in aws_graph.get_all_edges():
            graph.add_edge(edge)

    graph.mark_high_value_targets()
    return graph


def _resolve_target(graph: IdentityGraph, name: str) -> str | None:
    for node in graph.get_all_nodes():
        if node.name.lower() == name.lower() or node.id == name:
            return node.id
    return None


def _resolve_source(graph: IdentityGraph, name: str) -> str | None:
    return _resolve_target(graph, name)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="attack-path",
        description="Map attack paths through AD and cloud identity environments",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  # Generate synthetic sample data to try the tool
  attack-path mock -o ./sample-data

  # Build an identity graph from AD and cloud exports
  attack-path map -i ./sample-data --domain lab.corp.test

  # Analyze attack paths from a compromised user to Domain Admins
  attack-path analyze -i ./exports --source jsmith --target "Domain Admins"

  # Find all paths from a compromised account to high-value targets
  attack-path analyze -i ./exports --source svc_backup

  # Generate a full HTML report for stakeholders
  attack-path report -i ./exports --domain lab.corp.test -o ./reports

  # Map a hybrid environment with AD, Azure, and AWS data
  attack-path map -i ./hybrid-exports --domain lab.corp.test

  # Analyze with a custom domain name
  attack-path analyze -i ./exports --domain staging.corp.test -s admin_svc -t "Enterprise Admins"
""",
    )
    parser.add_argument("-o", "--output", default="./output", help="Output directory")

    subs = parser.add_subparsers(dest="command")

    map_p = subs.add_parser("map", help="Build identity graph from input data")
    map_p.add_argument("--input", "-i", required=True, help="Input directory with AD/Azure/AWS exports")
    map_p.add_argument("--domain", default="corp.test", help="Domain name (default: corp.test)")

    analyze_p = subs.add_parser("analyze", help="Analyze for attack paths and priv esc")
    analyze_p.add_argument("--input", "-i", required=True, help="Input directory")
    analyze_p.add_argument("--domain", default="corp.test", help="Domain name")
    analyze_p.add_argument("--source", "-s", help="Source node (compromised account)")
    analyze_p.add_argument("--target", "-t", help="Target node or group")

    report_p = subs.add_parser("report", help="Generate HTML attack path report")
    report_p.add_argument("--input", "-i", required=True, help="Input directory")
    report_p.add_argument("--domain", default="corp.test", help="Domain name")

    whatif_p = subs.add_parser("whatif", help="Simulate impact of removing edges or nodes")
    whatif_p.add_argument("--input", "-i", required=True, help="Input directory")
    whatif_p.add_argument("--domain", default="corp.test", help="Domain name")
    whatif_p.add_argument("--remove-edge", help="Edge type to simulate removing (e.g. GenericAll)")
    whatif_p.add_argument("--remove-node", help="Node name or ID to simulate disabling")

    recommend_p = subs.add_parser("recommend", help="Generate attack surface reduction recommendations")
    recommend_p.add_argument("--input", "-i", required=True, help="Input directory")
    recommend_p.add_argument("--domain", default="corp.test", help="Domain name")

    risk_p = subs.add_parser("risk-score", help="Score attack paths by risk")
    risk_p.add_argument("--input", "-i", required=True, help="Input directory")
    risk_p.add_argument("--domain", default="corp.test", help="Domain name")
    risk_p.add_argument("--source", "-s", help="Source node (compromised account)")

    compliance_p = subs.add_parser("compliance", help="Map findings to compliance frameworks")
    compliance_p.add_argument("--input", "-i", required=True, help="Input directory")
    compliance_p.add_argument("--domain", default="corp.test", help="Domain name")
    compliance_p.add_argument("--framework", "-f", choices=["nist", "cis"], default="nist",
                              help="Compliance framework (default: nist)")

    mock_p = subs.add_parser("mock", help="Generate synthetic sample data")

    args = parser.parse_args()

    commands = {
        "map": cmd_map,
        "analyze": cmd_analyze,
        "report": cmd_report,
        "whatif": cmd_whatif,
        "recommend": cmd_recommend,
        "risk-score": cmd_risk_score,
        "compliance": cmd_compliance,
        "mock": cmd_mock,
    }

    if args.command in commands:
        commands[args.command](args)
    else:
        parser.print_help()


def cmd_risk_score(args: argparse.Namespace) -> None:
    """Score attack paths by risk."""
    input_dir = Path(args.input)
    graph = _build_graph_from_dir(input_dir, args.domain)

    all_paths_raw = []
    if args.source:
        source_id = _resolve_source(graph, args.source)
        if source_id:
            paths = find_paths_to_hvt(graph, source_id)
            for p in paths:
                all_paths_raw.append(p)
    else:
        for node in graph.get_all_nodes():
            paths = find_paths_to_hvt(graph, node.id)
            all_paths_raw.extend(paths[:5])

    scores = []
    path_node_lists = []
    for p in all_paths_raw:
        edge_type_names = [e.edge_type.value for e in p.edges] if p.edges else []
        ps = score_path(graph, p.nodes, edge_type_names)
        scores.append(ps)
        path_node_lists.append(p.nodes)

    chokepoints = identify_chokepoints(graph, path_node_lists)
    print_risk_report(scores, chokepoints)


def cmd_compliance(args: argparse.Namespace) -> None:
    """Map findings to compliance frameworks."""
    input_dir = Path(args.input)
    graph = _build_graph_from_dir(input_dir, args.domain)

    findings: list[Finding] = []
    findings.extend(find_priv_esc_patterns(graph))
    findings.extend(find_kerberoastable(graph))
    findings.extend(find_delegation_issues(graph))

    report = map_findings_to_framework(findings, args.framework)
    print_compliance_report(report)


if __name__ == "__main__":
    main()
