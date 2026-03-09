# Netflow-Engine Comprehensive Analysis

## Objectives
- Measure structural maintainability and complexity hotspots.
- Measure API/diagnostics observability surface.
- Measure queueing and worker topology risk posture.
- Detect documentation-to-implementation drift.

## Methodology
- Static analysis of all `*.go` files under repository root.
- Function-level complexity approximation from control-flow tokens.
- Gin route extraction from API registration statements.
- Buffered-channel extraction from channel construction in main runtime.
- Deterministic outputs generated into `analysis/output`.

## Key Metrics
- Go files: **19**
- Functions: **125**
- Total LOC: **2974**
- Code LOC: **2491**
- Comment LOC: **150**
- Blank LOC: **333**
- API routes: **16**

## Visualizations
### Code LOC by Module
- api           554 |████████████████████████████████████████|
- parser        432 |███████████████████████████████░░░░░░░░░|
- analyzer      386 |███████████████████████████░░░░░░░░░░░░░|
- detector      323 |███████████████████████░░░░░░░░░░░░░░░░░|
- mitigation    199 |██████████████░░░░░░░░░░░░░░░░░░░░░░░░░░|
- cmd           172 |████████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░|
- storage       130 |█████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░|
- collector     109 |███████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░|

### Function Complexity Distribution
- 1-5     101 |████████████████████████████████████████|
- 6-10     17 |██████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░|
- 11-15     4 |█░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░|
- 16+       3 |█░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░|

### Top Complex Functions
- `main` (39) in `cmd/main.go`
- `detect` (37) in `detector/attack_detection.go`
- `parseIPFIXDataSet` (37) in `parser/ipfix.go`
- `ParseIPFIX` (14) in `parser/ipfix.go`
- `listenLoop` (14) in `collector/udp_listener.go`
- `SendAttackAlert` (12) in `notification/telegram.go`
- `analyzeClient` (12) in `api/http_server.go`
- `ProcessFlow` (10) in `analyzer/stats.go`
- `parseIPFIXTemplateSet` (10) in `parser/ipfix.go`
- `processQueue` (9) in `storage/redis_store.go`

## API and Runtime Topology
### Routes
- GET /stats
- GET /stats/:ipsender
- GET /top
- GET /top/sources
- GET /top/destinations
- GET /top/ports
- GET /attacks
- GET /analyze/:ipclient
- GET /flows
- GET /diagnostics/ipfix
- GET /diagnostics/pipeline
- POST /block
- POST /mitigation/mikrotik
- GET /mitigation/script
- GET /mitigation/script/:ip
- GET /mitigation/script/batch

### Channel Buffers
- packetQueue: 100000
- flowQueue: 10000
- quit: 1

## Findings
- Complexity hotspots are concentrated in top functions with max complexity **39**.
- Operational observability is present through dedicated diagnostics endpoints.
- Throughput strategy uses large bounded queues to absorb burst traffic.
- Documentation drift detected: README claims NetFlow v5 support while parser enforces IPFIX v10 only.

## Actionable Recommendations
- Prioritize refactor/tests for top 5 most complex functions.
- Add backpressure telemetry for queue occupancy, not only enqueue/drop counters.
- Reconcile protocol support documentation with actual parser behavior.
- Add SLO-aligned alert thresholds for parser drop and detector skip metrics.

## Reproducibility
- Script: `analysis/scripts/analyze_system.py`
- Run: `python analysis/scripts/analyze_system.py --repo . --out analysis/output`
- Generated artifacts: `summary.json`, `module_metrics.csv`, `top_complex_functions.csv`, `report.md`
