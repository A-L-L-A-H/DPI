# Netflow-Engine Analysis Methodology

## Scope
Analyze the `netflow-engine` codebase as a system artifact with static, reproducible measurements.

## Objectives
1. Quantify maintainability risk by module and function complexity.
2. Quantify operational observability readiness from exported diagnostics and API surface.
3. Quantify throughput-risk posture from queue sizing and worker topology.
4. Identify documentation-to-implementation drift that can affect operations.

## Key Metrics
- Structural metrics:
  - Go file count
  - Total LOC, code LOC, blank LOC, comment LOC
  - Function count
- Complexity metrics:
  - Approximate cyclomatic complexity per function
  - Top 15 most complex functions
  - Complexity distribution buckets (`1-5`, `6-10`, `11-15`, `16+`)
- Module concentration metrics:
  - LOC by top-level module directory
  - Function count by top-level module directory
  - Complexity by top-level module directory
- Interface exposure metrics:
  - HTTP route inventory by method
  - Distinct diagnostics endpoints
- Runtime topology metrics:
  - Queue capacities from channel definitions
  - Worker-pool strategy presence

## Analytical Methods
- Static parsing with reproducible script:
  - Python AST-lite regex scanning for Go functions and control-flow operators.
  - File-level LOC decomposition (code/comment/blank).
  - Directory-based module aggregation.
  - Gin route extraction from API server route registrations.
  - Channel buffer extraction from `make(chan ..., N)` patterns.
- Deterministic outputs:
  - JSON summary for machine consumption
  - CSV module and complexity tables
  - Markdown report with ASCII visualizations

## Reproducibility
- Script path: `analysis/scripts/analyze_system.py`
- Output directory: `analysis/output/`
- Execution:
  - `python analysis/scripts/analyze_system.py --repo . --out analysis/output`
- Version-control policy:
  - Commit script, methodology, and generated report together.
  - Re-run script on each meaningful architecture or API change.

## Validity Notes
- Complexity metric is a static approximation, not runtime path coverage.
- Route extraction only includes directly registered Gin routes in `api/http_server.go`.
- Results are point-in-time and must be regenerated after code changes.

## Automatic Format Detection Algorithm
1. Read the first 2 bytes of each UDP payload as a big-endian flow version discriminator.
2. Route payload to a version-specific parser:
   - `5` → NetFlow v5 fixed-record parser.
   - `9` → NetFlow v9 template/data flowset parser.
   - `10` → IPFIX parser.
3. If version is unknown, classify as unsupported and emit structured parser error logs.
4. For v5, validate header length and expected payload length (`count * 48`) before decoding records.
5. For v9, process template flowsets first and decode data flowsets dynamically from cached templates keyed by `sourceID + templateID`.
6. For v10 (IPFIX), process template sets and decode data sets from cached templates keyed by `observationDomainID + templateID`.
7. Emit parsing diagnostics counters per protocol version and error class to support operational monitoring.
