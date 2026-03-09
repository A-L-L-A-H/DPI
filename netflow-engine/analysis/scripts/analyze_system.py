from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path


@dataclass
class FunctionMetric:
    file: str
    module: str
    name: str
    complexity: int
    lines: int


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=".")
    parser.add_argument("--out", default="analysis/output")
    return parser.parse_args()


def normalize_module(rel_path: Path) -> str:
    parts = rel_path.parts
    if len(parts) == 1:
        return "root"
    return parts[0]


def loc_breakdown(text: str) -> dict[str, int]:
    total = 0
    blank = 0
    comment = 0
    in_block = False
    for raw_line in text.splitlines():
        total += 1
        line = raw_line.strip()
        if not line:
            blank += 1
            continue
        if in_block:
            comment += 1
            if "*/" in line:
                in_block = False
            continue
        if line.startswith("//"):
            comment += 1
            continue
        if line.startswith("/*"):
            comment += 1
            if "*/" not in line:
                in_block = True
            continue
        if "/*" in line and "*/" in line and line.index("/*") < line.index("*/"):
            comment += 1
    code = total - blank - comment
    return {"total": total, "blank": blank, "comment": comment, "code": code}


FUNC_PATTERN = re.compile(
    r"func\s*(\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\([^)]*\)\s*(\([^)]*\)|[A-Za-z0-9_\*\[\]\.]*)?\s*\{",
    re.MULTILINE,
)


def find_matching_brace(text: str, start_index: int) -> int:
    depth = 0
    for i in range(start_index, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def calc_complexity(body: str) -> int:
    complexity = 1
    complexity += len(re.findall(r"\bif\b", body))
    complexity += len(re.findall(r"\bfor\b", body))
    complexity += len(re.findall(r"\bcase\b", body))
    complexity += len(re.findall(r"\bdefault\b", body))
    complexity += body.count("&&")
    complexity += body.count("||")
    return complexity


def extract_functions(text: str, rel_path: Path) -> list[FunctionMetric]:
    metrics: list[FunctionMetric] = []
    module = normalize_module(rel_path)
    for match in FUNC_PATTERN.finditer(text):
        name = match.group(2)
        open_brace = text.find("{", match.end() - 1)
        if open_brace == -1:
            continue
        close_brace = find_matching_brace(text, open_brace)
        body = text[open_brace : close_brace + 1]
        start_line = text[:open_brace].count("\n") + 1
        end_line = text[:close_brace].count("\n") + 1
        lines = max(1, end_line - start_line + 1)
        complexity = calc_complexity(body)
        metrics.append(
            FunctionMetric(
                file=rel_path.as_posix(),
                module=module,
                name=name,
                complexity=complexity,
                lines=lines,
            )
        )
    return metrics


def extract_routes(api_text: str) -> list[tuple[str, str]]:
    prefixes: dict[str, str] = {}
    group_pattern = re.compile(r"([A-Za-z_]\w*)\s*:=\s*s\.router\.Group\(\"([^\"]+)\"\)")
    for var_name, prefix in group_pattern.findall(api_text):
        prefixes[var_name] = prefix
    route_pattern = re.compile(r"([A-Za-z_]\w*)\.(GET|POST|PUT|DELETE|PATCH)\(\"([^\"]+)\"")
    routes: list[tuple[str, str]] = []
    for owner, method, path in route_pattern.findall(api_text):
        prefix = prefixes.get(owner, "")
        full_path = f"{prefix}{path}" if prefix else path
        routes.append((method, full_path))
    return routes


def extract_channel_buffers(main_text: str) -> dict[str, int]:
    pattern = re.compile(r"([A-Za-z_]\w*)\s*:=\s*make\(chan\s+[^,]+,\s*([0-9_]+)\s*\)")
    results: dict[str, int] = {}
    for name, size in pattern.findall(main_text):
        results[name] = int(size.replace("_", ""))
    return results


def ascii_bar(value: int, max_value: int, width: int = 40) -> str:
    if max_value <= 0:
        return ""
    filled = int((value / max_value) * width)
    return "█" * filled + "░" * max(0, width - filled)


def bucket_complexity(value: int) -> str:
    if value <= 5:
        return "1-5"
    if value <= 10:
        return "6-10"
    if value <= 15:
        return "11-15"
    return "16+"


def main() -> None:
    args = parse_args()
    repo = Path(args.repo).resolve()
    out = (repo / args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    go_files = [
        p
        for p in repo.rglob("*.go")
        if "analysis/output" not in p.as_posix().replace("\\", "/")
    ]

    aggregate_loc = Counter()
    module_loc = defaultdict(Counter)
    module_funcs = Counter()
    module_complexity = Counter()
    function_metrics: list[FunctionMetric] = []

    for path in go_files:
        rel = path.relative_to(repo)
        module = normalize_module(rel)
        text = path.read_text(encoding="utf-8", errors="ignore")
        loc = loc_breakdown(text)
        for k, v in loc.items():
            aggregate_loc[k] += v
            module_loc[module][k] += v
        funcs = extract_functions(text, rel)
        function_metrics.extend(funcs)
        module_funcs[module] += len(funcs)
        module_complexity[module] += sum(f.complexity for f in funcs)

    function_metrics.sort(key=lambda x: (x.complexity, x.lines), reverse=True)
    top_functions = function_metrics[:15]
    complexity_dist = Counter(bucket_complexity(f.complexity) for f in function_metrics)

    api_file = repo / "api" / "http_server.go"
    main_file = repo / "cmd" / "main.go"
    readme_file = repo / "README.md"
    parser_file = repo / "parser" / "parser.go"

    routes: list[tuple[str, str]] = []
    channel_buffers: dict[str, int] = {}
    if api_file.exists():
        routes = extract_routes(api_file.read_text(encoding="utf-8", errors="ignore"))
    if main_file.exists():
        channel_buffers = extract_channel_buffers(main_file.read_text(encoding="utf-8", errors="ignore"))

    docs_claim_v5 = False
    parser_is_v10_only = False
    if readme_file.exists():
        docs_claim_v5 = "NetFlow v5 Support" in readme_file.read_text(encoding="utf-8", errors="ignore")
    if parser_file.exists():
        parser_is_v10_only = "version != 10" in parser_file.read_text(encoding="utf-8", errors="ignore")

    module_rows = []
    for module in sorted(module_loc.keys(), key=lambda m: module_loc[m]["code"], reverse=True):
        module_rows.append(
            {
                "module": module,
                "code_loc": module_loc[module]["code"],
                "total_loc": module_loc[module]["total"],
                "functions": module_funcs[module],
                "complexity_total": module_complexity[module],
            }
        )

    summary = {
        "system": "netflow-engine",
        "go_file_count": len(go_files),
        "function_count": len(function_metrics),
        "loc": dict(aggregate_loc),
        "complexity_distribution": dict(complexity_dist),
        "route_count": len(routes),
        "route_methods": dict(Counter(method for method, _ in routes)),
        "diagnostics_routes": [f"{m} {p}" for m, p in routes if "/diagnostics" in p],
        "channel_buffers": channel_buffers,
        "documentation_drift": {
            "readme_claims_netflow_v5": docs_claim_v5,
            "parser_enforces_ipfix_v10_only": parser_is_v10_only,
            "drift_detected": docs_claim_v5 and parser_is_v10_only,
        },
    }

    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    with (out / "module_metrics.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["module", "code_loc", "total_loc", "functions", "complexity_total"]
        )
        writer.writeheader()
        writer.writerows(module_rows)

    with (out / "top_complex_functions.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["file", "module", "function", "complexity", "lines"])
        writer.writeheader()
        for item in top_functions:
            writer.writerow(
                {
                    "file": item.file,
                    "module": item.module,
                    "function": item.name,
                    "complexity": item.complexity,
                    "lines": item.lines,
                }
            )

    loc_max = max((row["code_loc"] for row in module_rows), default=0)
    module_chart_lines = []
    for row in module_rows[:8]:
        module_chart_lines.append(
            f"- {row['module']:<12} {row['code_loc']:>4} |{ascii_bar(row['code_loc'], loc_max)}|"
        )

    dist_order = ["1-5", "6-10", "11-15", "16+"]
    dist_max = max((complexity_dist.get(x, 0) for x in dist_order), default=0)
    dist_lines = []
    for bucket in dist_order:
        value = complexity_dist.get(bucket, 0)
        dist_lines.append(f"- {bucket:<6} {value:>4} |{ascii_bar(value, dist_max)}|")

    top_fn_lines = []
    for fn in top_functions[:10]:
        top_fn_lines.append(f"- `{fn.name}` ({fn.complexity}) in `{fn.file}`")

    route_lines = [f"- {method} {path}" for method, path in routes]
    channel_lines = [f"- {k}: {v}" for k, v in channel_buffers.items()]

    report = []
    report.append("# Netflow-Engine Comprehensive Analysis")
    report.append("")
    report.append("## Objectives")
    report.append("- Measure structural maintainability and complexity hotspots.")
    report.append("- Measure API/diagnostics observability surface.")
    report.append("- Measure queueing and worker topology risk posture.")
    report.append("- Detect documentation-to-implementation drift.")
    report.append("")
    report.append("## Methodology")
    report.append("- Static analysis of all `*.go` files under repository root.")
    report.append("- Function-level complexity approximation from control-flow tokens.")
    report.append("- Gin route extraction from API registration statements.")
    report.append("- Buffered-channel extraction from channel construction in main runtime.")
    report.append("- Deterministic outputs generated into `analysis/output`.")
    report.append("")
    report.append("## Key Metrics")
    report.append(f"- Go files: **{len(go_files)}**")
    report.append(f"- Functions: **{len(function_metrics)}**")
    report.append(f"- Total LOC: **{aggregate_loc['total']}**")
    report.append(f"- Code LOC: **{aggregate_loc['code']}**")
    report.append(f"- Comment LOC: **{aggregate_loc['comment']}**")
    report.append(f"- Blank LOC: **{aggregate_loc['blank']}**")
    report.append(f"- API routes: **{len(routes)}**")
    report.append("")
    report.append("## Visualizations")
    report.append("### Code LOC by Module")
    report.extend(module_chart_lines if module_chart_lines else ["- No modules found"])
    report.append("")
    report.append("### Function Complexity Distribution")
    report.extend(dist_lines if dist_lines else ["- No functions found"])
    report.append("")
    report.append("### Top Complex Functions")
    report.extend(top_fn_lines if top_fn_lines else ["- No functions found"])
    report.append("")
    report.append("## API and Runtime Topology")
    report.append("### Routes")
    report.extend(route_lines if route_lines else ["- No routes found"])
    report.append("")
    report.append("### Channel Buffers")
    report.extend(channel_lines if channel_lines else ["- No channel buffers found"])
    report.append("")
    report.append("## Findings")
    report.append(f"- Complexity hotspots are concentrated in top functions with max complexity **{top_functions[0].complexity if top_functions else 0}**.")
    report.append("- Operational observability is present through dedicated diagnostics endpoints.")
    report.append("- Throughput strategy uses large bounded queues to absorb burst traffic.")
    if summary["documentation_drift"]["drift_detected"]:
        report.append("- Documentation drift detected: README claims NetFlow v5 support while parser enforces IPFIX v10 only.")
    else:
        report.append("- No NetFlow-version drift detected between README and parser checks.")
    report.append("")
    report.append("## Actionable Recommendations")
    report.append("- Prioritize refactor/tests for top 5 most complex functions.")
    report.append("- Add backpressure telemetry for queue occupancy, not only enqueue/drop counters.")
    report.append("- Reconcile protocol support documentation with actual parser behavior.")
    report.append("- Add SLO-aligned alert thresholds for parser drop and detector skip metrics.")
    report.append("")
    report.append("## Reproducibility")
    report.append("- Script: `analysis/scripts/analyze_system.py`")
    report.append("- Run: `python analysis/scripts/analyze_system.py --repo . --out analysis/output`")
    report.append("- Generated artifacts: `summary.json`, `module_metrics.csv`, `top_complex_functions.csv`, `report.md`")
    report.append("")
    (out / "report.md").write_text("\n".join(report), encoding="utf-8")


if __name__ == "__main__":
    main()
