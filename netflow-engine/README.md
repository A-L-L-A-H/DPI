# NetFlow Engine

A high-performance NetFlow collector and traffic analysis engine written in Go.

## Features

- **NetFlow v5 Support**: Full parsing and analysis.
- **High Performance**: 
  - Non-blocking UDP collector with 10MB read buffer.
  - Buffered channels for packet and flow processing.
  - CPU-scaled worker pools for parsing and analysis.
- **Traffic Analysis**:
  - Real-time PPS (Packets Per Second) and BPS (Bytes Per Second) tracking.
  - Top talkers identification.
- **DDoS Detection**:
  - Periodic detection engine (1s interval).
  - Threshold-based attack detection (default > 1M PPS).
- **REST API**:
  - Exposes statistics and attack events via HTTP.
  - Supports IP blocking (stubbed).

## Usage

1. **Install Dependencies**:
   ```bash
   go mod tidy
   ```

2. **Run the Engine**:
   ```bash
   go run cmd/main.go
   ```

3. **API Endpoints**:
   - `GET /stats`: Global traffic statistics.
   - `GET /top?limit=10`: Top traffic sources.
   - `GET /attacks`: Detected attack events.
   - `POST /block`: Block an IP (JSON: `{"ip": "1.2.3.4"}`).

## Configuration

- **UDP Port**: 2055 (NetFlow)
- **API Port**: 8080 (HTTP)
- **Workers**: Automatically scales to `runtime.NumCPU()`.

## Project Structure

- `cmd/`: Application entry point.
- `collector/`: UDP listener.
- `parser/`: NetFlow packet parsing.
- `analyzer/`: Traffic aggregation.
- `detector/`: Attack detection logic.
- `mitigation/`: Mitigation actions.
- `api/`: REST API implementation.
- `internal/`: Shared utilities and types.
