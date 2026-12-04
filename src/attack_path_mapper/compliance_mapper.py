"""Compliance mapping -- maps attack path findings to security framework controls."""

from __future__ import annotations

from dataclasses import dataclass, field

from attack_path_mapper.models import Finding, Severity


@dataclass
class ComplianceControl:
    control_id: str
    framework: str
    title: str
    description: str
    status: str = "not_assessed"


@dataclass
class ComplianceMapping:
    finding_title: str
    finding_severity: str
    controls: list[ComplianceControl]
    gaps: list[str] = field(default_factory=list)


@dataclass
class ComplianceReport:
    framework: str
    total_controls: int
    controls_addressed: int
    controls_gaps: int
    gap_rate: float
    mappings: list[ComplianceMapping]
    priority_gaps: list[str]


NIST_CONTROLS = {
    "AC-2": ("Account Management", "Manage system accounts, group memberships, and privileges"),
    "AC-3": ("Access Enforcement", "Enforce approved authorizations for access to resources"),
    "AC-5": ("Separation of Duties", "Separate duties to prevent malicious activity"),
    "AC-6": ("Least Privilege", "Employ principle of least privilege"),
    "AC-17": ("Remote Access", "Establish usage restrictions for remote access"),
    "AU-2": ("Audit Events", "Identify events requiring auditing"),
    "IA-2": ("Identification and Authentication", "Uniquely identify and authenticate users"),
    "IA-5": ("Authenticator Management", "Manage system authenticator lifecycle"),
    "SC-7": ("Boundary Protection", "Monitor and control communications at boundaries"),
    "SI-4": ("System Monitoring", "Monitor the system to detect attacks and anomalies"),
}

CIS_CONTROLS = {
    "CIS-3": ("Data Protection", "Develop processes to protect data"),
    "CIS-4": ("Secure Configuration", "Establish secure configurations for assets"),
    "CIS-5": ("Account Management", "Use processes to assign and manage credentials"),
    "CIS-6": ("Access Control Management", "Use processes to create, assign, and revoke access"),
    "CIS-8": ("Audit Log Management", "Collect, alert, review, and retain audit logs"),
    "CIS-12": ("Network Infrastructure Management", "Establish and maintain network infrastructure"),
    "CIS-13": ("Network Monitoring and Defense", "Operate network monitoring and defense processes"),
    "CIS-14": ("Security Awareness Training", "Establish security awareness program"),
}

TECHNIQUE_TO_NIST = {
    "GenericAll": ["AC-3", "AC-6"],
    "WriteDacl": ["AC-3", "AC-6"],
    "WriteOwner": ["AC-3", "AC-6"],
    "GenericWrite": ["AC-3", "AC-6"],
    "ForceChangePassword": ["IA-5", "AC-6"],
    "AddMember": ["AC-2", "AC-5"],
    "AdminTo": ["AC-6", "AC-17"],
    "CanRDP": ["AC-17", "SC-7"],
    "AllowedToDelegate": ["AC-3", "IA-2"],
    "HasSPN": ["IA-5", "AC-6"],
    "ReadLAPSPassword": ["IA-5", "AC-3"],
    "Kerberoasting": ["IA-5", "SI-4"],
    "UnconstrainedDelegation": ["AC-3", "IA-2"],
}

TECHNIQUE_TO_CIS = {
    "GenericAll": ["CIS-6", "CIS-5"],
    "WriteDacl": ["CIS-6", "CIS-5"],
    "WriteOwner": ["CIS-6"],
    "ForceChangePassword": ["CIS-5"],
    "AddMember": ["CIS-5", "CIS-6"],
    "AdminTo": ["CIS-6", "CIS-4"],
    "CanRDP": ["CIS-12", "CIS-13"],
    "AllowedToDelegate": ["CIS-6"],
    "HasSPN": ["CIS-5"],
    "Kerberoasting": ["CIS-5", "CIS-8"],
}


def map_findings_to_framework(
    findings: list[Finding],
    framework: str = "nist",
) -> ComplianceReport:
    if framework == "nist":
        control_db = NIST_CONTROLS
        technique_map = TECHNIQUE_TO_NIST
    elif framework == "cis":
        control_db = CIS_CONTROLS
        technique_map = TECHNIQUE_TO_CIS
    else:
        control_db = NIST_CONTROLS
        technique_map = TECHNIQUE_TO_NIST

    addressed_controls: set[str] = set()
    mappings: list[ComplianceMapping] = []

    for finding in findings:
        related_controls = []
        technique_key = finding.technique_id or finding.title

        for key_part in [technique_key, finding.title]:
            if key_part in technique_map:
                for ctrl_id in technique_map[key_part]:
                    if ctrl_id in control_db:
                        title, desc = control_db[ctrl_id]
                        related_controls.append(ComplianceControl(
                            control_id=ctrl_id,
                            framework=framework.upper(),
                            title=title,
                            description=desc,
                            status="gap",
                        ))
                        addressed_controls.add(ctrl_id)

        gaps = []
        if finding.severity in (Severity.CRITICAL, Severity.HIGH):
            gaps.append(f"High-severity finding '{finding.title}' indicates control weakness")

        mappings.append(ComplianceMapping(
            finding_title=finding.title,
            finding_severity=finding.severity.value,
            controls=related_controls,
            gaps=gaps,
        ))

    all_controls = set(control_db.keys())
    gap_controls = all_controls - addressed_controls

    priority_gaps = []
    critical_findings = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    for f in critical_findings:
        technique_key = f.technique_id or f.title
        if technique_key in technique_map:
            for ctrl_id in technique_map[technique_key]:
                if ctrl_id in control_db:
                    title, _ = control_db[ctrl_id]
                    gap_text = f"{ctrl_id} ({title}) -- linked to {f.severity.value} finding: {f.title}"
                    if gap_text not in priority_gaps:
                        priority_gaps.append(gap_text)

    return ComplianceReport(
        framework=framework.upper(),
        total_controls=len(control_db),
        controls_addressed=len(addressed_controls),
        controls_gaps=len(gap_controls),
        gap_rate=len(gap_controls) / max(len(control_db), 1),
        mappings=mappings,
        priority_gaps=priority_gaps,
    )


def print_compliance_report(report: ComplianceReport) -> None:
    print("=" * 70)
    print(f"  COMPLIANCE MAPPING ({report.framework})")
    print("=" * 70)
    print(f"  Controls in scope: {report.total_controls}")
    print(f"  Controls addressed: {report.controls_addressed}")
    print(f"  Control gaps: {report.controls_gaps} ({report.gap_rate:.0%})")

    if report.priority_gaps:
        print(f"\n  Priority gaps (linked to high/critical findings):")
        for gap in report.priority_gaps:
            print(f"    [!] {gap}")

    if report.mappings:
        print(f"\n  Finding-to-control mappings:")
        for m in report.mappings:
            if m.controls:
                ctrl_ids = ", ".join(c.control_id for c in m.controls)
                print(f"    [{m.finding_severity.upper()}] {m.finding_title}")
                print(f"      Controls: {ctrl_ids}")

    print("=" * 70)
