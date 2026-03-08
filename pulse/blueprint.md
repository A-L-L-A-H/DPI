PROJECT NAME
NetFlow Engine

DESCRIPTION
A high-performance NetFlow collector and traffic analysis engine written in Go.
The system receives NetFlow packets from routers, parses flow records, aggregates traffic statistics, detects abnormal patterns (e.g., DDoS), and exposes metrics via REST API.

TARGET ENVIRONMENT
ISP network infrastructure.

SUPPORTED FLOW PROTOCOLS
NetFlow v5
NetFlow v9
Future: IPFIX

NETWORK INPUT
UDP NetFlow packets from routers.

Default port:
2055

Example exporters:
Cisco
Mikrotik
Juniper

---

CORE ARCHITECTURE

Data pipeline:

UDP Listener
↓
Packet Queue
↓
Parser Worker Pool
↓
Flow Queue
↓
Analyzer Worker Pool
↓
Detection Engine
↓
Mitigation + API

All components must be asynchronous and non-blocking.

---

DATA STRUCTURES

FlowRecord

type FlowRecord struct {
SrcIP      uint32
DstIP      uint32
SrcPort    uint16
DstPort    uint16
Protocol   uint8
Packets    uint32
Bytes      uint32
Timestamp  int64
}

TrafficStats

type TrafficStats struct {
SrcIP   uint32
PPS     uint64
BPS     uint64
Flows   uint64
}

AttackEvent

type AttackEvent struct {
IP        uint32
AttackType string
PPS        uint64
Timestamp  int64
}

---

QUEUE DESIGN

Use buffered channels.

packetQueue := make(chan []byte, 10000)
flowQueue := make(chan FlowRecord, 50000)

UDP collector pushes packets to packetQueue.

Parser workers read packetQueue and push parsed flows to flowQueue.

Analyzer workers consume flowQueue.

---

WORKER POOL DESIGN

Worker pools must scale based on CPU.

Example:

numWorkers := runtime.NumCPU()

Start parser workers:
for i := 0; i < numWorkers; i++ {
go parserWorker()
}

Start analyzer workers:
for i := 0; i < numWorkers; i++ {
go analyzerWorker()
}

---

UDP COLLECTOR

Responsibilities:

Listen on UDP port 2055
Receive packets from routers
Copy packet data
Push to packetQueue

Requirements:

High throughput
Minimal blocking
Large receive buffer

---

NETFLOW PARSER

Parser must detect protocol version.

Header:

version := binary.BigEndian.Uint16(packet[0:2])

If version == 5 → parse NetFlow v5
If version == 9 → parse NetFlow v9

NetFlow v5 record size:
48 bytes

Flow count field:
packet[2:4]

Loop through records and produce FlowRecord.

---

ANALYZER

Maintain in-memory traffic statistics.

Example structure:

map[uint32]*TrafficStats

Key:
source IP

Statistics updated per flow:

PPS += packets
BPS += bytes

Map must be protected using:

sync.RWMutex

Optional improvement:
use sharded maps to reduce lock contention.

---

DETECTION ENGINE

Runs periodically every second.

Example rule:

If PPS > threshold

Example threshold:

1,000,000 PPS

Then trigger attack event.

Example attack types:

UDP Flood
SYN Flood
DNS Amplification

Detected attacks stored in memory.

---

MITIGATION MODULE

Possible mitigation actions:

Firewall rule insertion
Router API call
BGP blackhole route

Example function:

func BlockIP(ip uint32)

This module is optional for initial version.

---

API SERVER

HTTP REST API.

Recommended framework:
Gin or Fiber.

Endpoints:

GET /stats
Return global statistics.

GET /top
Return top traffic sources.

GET /attacks
Return detected attack events.

POST /block
Manually block an IP.

Example JSON:

{
"ip": "1.2.3.4"
}

---

PROJECT DIRECTORY STRUCTURE

netflow-engine/
├ cmd/
│   main.go
│
├ collector/
│   udp_listener.go
│
├ parser/
│   parser.go
│   netflow_v5.go
│   netflow_v9.go
│
├ analyzer/
│   stats.go
│
├ detector/
│   attack_detection.go
│
├ mitigation/
│   block_engine.go
│
├ api/
│   http_server.go
│   routes.go
│
├ storage/
│   redis_store.go
│
└ internal/
worker_pool.go

---

PERFORMANCE TARGET

The system must support:

100k flows per second minimum
multi-core processing
non-blocking architecture

Memory usage must remain stable.

Avoid unnecessary allocations.

Prefer stack allocations where possible.

---

FUTURE EXTENSIONS

IPFIX parser
sFlow support
Grafana metrics exporter
Machine learning anomaly detection
BGP FlowSpec mitigation
Distributed collectors

END OF SPECIFICATION
