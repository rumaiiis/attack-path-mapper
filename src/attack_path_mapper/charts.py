"""Inline SVG chart generators and ASCII visualization for attack path reports."""

from __future__ import annotations


def risk_distribution_svg(scores: list[int], width: int = 400) -> str:
    """Bar chart showing distribution of attack path risk scores."""
    if not scores:
        return ""

    buckets = {"Critical (80+)": 0, "High (60-79)": 0, "Medium (40-59)": 0, "Low (<40)": 0}
    bucket_colors = {"Critical (80+)": "#e74c3c", "High (60-79)": "#f1c40f", "Medium (40-59)": "#3498db", "Low (<40)": "#00ff88"}

    for s in scores:
        if s >= 80:
            buckets["Critical (80+)"] += 1
        elif s >= 60:
            buckets["High (60-79)"] += 1
        elif s >= 40:
            buckets["Medium (40-59)"] += 1
        else:
            buckets["Low (<40)"] += 1

    active = {k: v for k, v in buckets.items() if v > 0}
    if not active:
        return ""

    bar_h, gap = 28, 6
    label_w = 120
    chart_w = width - label_w - 50
    max_val = max(active.values()) or 1
    total_h = len(active) * (bar_h + gap) + gap + 22

    lines = [f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">']
    lines.append(f'<text x="{width // 2}" y="14" text-anchor="middle" font-family="sans-serif" font-size="12" fill="#8b949e">Risk Score Distribution</text>')

    y = 22
    for label, count in active.items():
        color = bucket_colors[label]
        bar_w = max(2, int((count / max_val) * chart_w))
        lines.append(f'<text x="{label_w - 6}" y="{y + bar_h // 2 + 4}" text-anchor="end" font-family="sans-serif" font-size="10" fill="#c8e6c9">{label}</text>')
        lines.append(f'<rect x="{label_w}" y="{y}" width="{bar_w}" height="{bar_h}" rx="3" fill="{color}" opacity="0.85"/>')
        lines.append(f'<text x="{label_w + bar_w + 6}" y="{y + bar_h // 2 + 4}" font-family="monospace" font-size="11" fill="{color}">{count}</text>')
        y += bar_h + gap

    lines.append("</svg>")
    return "\n".join(lines)


def path_length_histogram_svg(lengths: list[int], width: int = 350) -> str:
    """Histogram of attack path lengths (number of hops)."""
    if not lengths:
        return ""

    counts: dict[int, int] = {}
    for l in lengths:
        counts[l] = counts.get(l, 0) + 1

    max_len = max(counts.keys())
    min_len = min(counts.keys())
    max_count = max(counts.values())

    bar_w = min(40, max(20, (width - 60) // (max_len - min_len + 1)))
    chart_h = 100
    total_w = (max_len - min_len + 1) * (bar_w + 4) + 60
    total_h = chart_h + 50

    lines = [f'<svg width="{total_w}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">']
    lines.append(f'<text x="{total_w // 2}" y="14" text-anchor="middle" font-family="sans-serif" font-size="12" fill="#8b949e">Path Length Distribution</text>')

    x = 30
    for hop in range(min_len, max_len + 1):
        count = counts.get(hop, 0)
        bar_height = max(2, int((count / max_count) * chart_h)) if count else 0
        y = 24 + chart_h - bar_height
        lines.append(f'<rect x="{x}" y="{y}" width="{bar_w}" height="{bar_height}" rx="2" fill="#00ff88" opacity="0.8"/>')
        if count > 0:
            lines.append(f'<text x="{x + bar_w // 2}" y="{y - 4}" text-anchor="middle" font-family="monospace" font-size="10" fill="#00ff88">{count}</text>')
        lines.append(f'<text x="{x + bar_w // 2}" y="{24 + chart_h + 16}" text-anchor="middle" font-family="monospace" font-size="10" fill="#8b949e">{hop}</text>')
        x += bar_w + 4

    lines.append(f'<text x="{total_w // 2}" y="{total_h - 2}" text-anchor="middle" font-family="sans-serif" font-size="10" fill="#8b949e">hops</text>')
    lines.append("</svg>")
    return "\n".join(lines)


def ascii_path(node_names: list[str], edge_labels: list[str]) -> str:
    """Render an attack path as ASCII art for terminal output.

    Example:
        helpdesk_user --[MemberOf]--> IT_Support --[AdminTo]--> DC01
    """
    if not node_names:
        return ""

    parts = []
    for i, name in enumerate(node_names):
        parts.append(name)
        if i < len(edge_labels):
            parts.append(f" --[{edge_labels[i]}]--> ")

    return "".join(parts)
