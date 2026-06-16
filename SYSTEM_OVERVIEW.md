# Adaptive EDR — System Architecture & Component Documentation

This document provides a comprehensive overview of the **Adaptive EDR (Endpoint Detection and Response)** system built so far. The system is split into two primary layers: a **Windows-native Local Agent** and a **FastAPI + MySQL Cloud Brain**, connected via secure mutual TLS (mTLS) and a bidirectional real-time WebSocket channel.

---

## 1. System Architecture

```
                     ┌──────────────────────────────────────────────┐
                     │            WINDOWS ENDPOINT (AGENT)          │
                     │                                              │
  FileMonitor ──────▶│ ┌────────────────┐      ┌─────────────────┐   │
  (watchdog)         │ │                │      │                 │   │
                     │ │ AnomalyDetector│─────▶│    Enforcer     │   │
  ProcessMonitor ───▶│ │ (Threshold/TF) │      │ (Suspend/Kill)  │   │
  (psutil polling)   │ └────────────────┘      └─────────────────┘   │
                     │         │                        ▲            │
                     │         ▼                        │            │
                     │ ┌────────────────┐      ┌─────────────────┐   │
                     │ │ SQLite Buffer  │      │ CommandListener │   │
                     │ │ (Durability)   │      │   (WebSocket)   │   │
                     │ └────────────────┘      └─────────────────┘   │
                     └─────────┬────────────────────────▲────────────┘
                               │ POST /ingest (mTLS)    │
                               │                        │ WSS Connection
                               ▼                        │ (Bidirectional)
                     ┌──────────────────────────────────┴────────────┐
                     │                  CLOUD BRAIN                  │
                     │                                              │
                     │  ┌──────────────┐      ┌──────────────────┐  │
                     │  │  FastAPI Router     │    WSManager     │  │
                     │  │  (/ingest, etc.)    │  (Command Queue) │  │
                     │  └──────┬───────┘      └──────────────────┘  │
                     │         │                        ▲           │
                     │         ▼                        │           │
                     │  ┌──────────────┐                │           │
                     │  │DecisionEngine│────────────────┘           │
                     │  │    (Groq)    │                            │
                     │  └──────┬───────┘                            │
                     │         ▼                                    │
                     │  ┌──────────────┐                            │
                     │  │   MySQL DB   │                            │
                     │  └──────────────┘                            │
                     └──────────────────────────────────────────────┘
```

---

## 2. Local Agent (Windows Client)

The agent is located in `c:\Adaptive EDR\agent\`. It runs natively on the endpoint, gathering metrics, detecting local anomalies, buffering logs, and executing containment commands.

### Component Detail:
1. **Hardware Identity (`agent/config.py`)**:
   - Queries WMI classes (`Win32_Processor`, `Win32_BIOS`, `Win32_DiskDrive`) to collect physical CPU, BIOS, and Disk serial numbers.
   - Hashes these identifiers together via SHA-256 to create a persistent, IP-agnostic, and spoof-resistant `device_id`.
   - Manages configuration values through `config.json` (singleton pattern).
2. **Telemetry Monitors (`agent/monitor.py`)**:
   - **FileMonitor**: Utilizes the python `watchdog` library to intercept real-time file actions (`created`, `modified`, `deleted`, `moved`) on designated system directories (e.g. `C:\Users`).
   - **ProcessMonitor**: Utilizes `psutil` to regularly poll running processes, tracking process creations, termination, parent/child trees, command lines, CPU usage, and memory footprints.
3. **Anomaly Detector (`agent/anomaly.py`)**:
   - Standardizes telemetry logs into 10-dimensional numeric feature vectors.
   - Computes a dynamic statistical threshold based on a sliding window of historical telemetry scores ($\text{Mean} + 3 \times \text{StdDev}$).
   - Integrates a TensorFlow Autoencoder placeholder (`model.h5`) for structural reconstruction-error detection, with an automatic fallback to statistical heuristics if TensorFlow is not installed.
4. **Containment Enforcer (`agent/enforcer.py`)**:
   - Implements methods to isolate processes:
     - `sandbox_process(pid)`: Temporarily suspends execution using `psutil.Process(pid).suspend()`.
     - `eliminate_process(pid)`: Kills the target process using `psutil.Process(pid).kill()`.
   - Runs with administrative safety checks and comprehensive exception logging.
5. **Durable Sync Manager (`agent/sync.py`)**:
   - Prevents telemetry loss during network disruptions by writing all monitored events directly into a local SQLite buffer database (`edr_buffer.db`).
   - Runs a background thread that periodically fetches logs from the SQLite table and flushes them to the Cloud Brain using mTLS client certificates.
6. **Command Listener (`agent/command_listener.py`)**:
   - Connects to the Cloud Brain via secure WebSockets (`wss://<server_url>/ws/agent/<device_id>`).
   - Processes real-time actions (`kill`, `suspend`, `update_policy`, `ping`).
   - **Bidirectional Advantage**: Immediately transmits JSON acknowledgment (ACK) frames back to the cloud on the **same connection**, ensuring direct end-to-end auditability.

---

## 3. Cloud Brain (FastAPI Backend)

Located in `c:\Adaptive EDR\cloud\`. The backend handles ingestion, acts as the central command console, and utilizes AI to determine agent verdicts.

### Component Detail:
1. **API Gateway (`cloud/api.py` & `cloud/main.py`)**:
   - Serves the endpoint suite with rate-limiting, CORS, structural Pydantic validation, and custom exception handling.
   - Exposes `/api/v1/ingest` for incoming telemetry batches and `/ws/agent/{device_id}` for WebSocket connections.
2. **WebSocket Connection Manager (`cloud/ws_manager.py`)**:
   - Regulates live WebSocket connections.
   - Maintains dedicated outbound command queues (`asyncio.Queue`) for each online agent.
   - **Offline Buffering**: Buffers commands (up to 100 entries per agent using a bounded `deque`) if an agent disconnects, dumping them immediately upon agent reconnection.
   - Handles the incoming message loop to receive agent command execution acknowledgments.
3. **AI Decision Engine (`cloud/decision_engine.py`)**:
   - Analyzes incoming telemetry logs using the **Groq LLM API** (defaults to `llama-3.3-70b-versatile`).
   - Limits AI cost and latency by only escalating logs where the local agent flagged an anomaly score $\ge 0.40$.
   - Instructs the engine to return structured JSON verdicts matching the `VerdictItem` schema (`action`, `target_pid`, `reason`, `confidence`).
4. **Database & ORM (`cloud/models.py`, `cloud/database.py` & `cloud/schemas.py`)**:
   - Integrates with a MySQL backend using SQLAlchemy ORM (using thread-safe `QueuePool` connection management).
   - Maps operational tables:
     - `devices`: Tracks active EDR clients, versions, and last-seen timestamps.
     - `telemetry_logs`: Stores historical event telemetry and corresponding AI verdicts.
     - `security_policies`: Distributes runtime settings and watchpaths.
     - `enforcement_actions`: Logs issued containment actions.
     - `command_acks`: Records client results for containment actions.

---

## 4. Operational Data Flows

### A. Ingestion & AI Escalation Flow
1. **Local Monitors** detect a change ➔ event is stored in **SQLite**.
2. **Sync Manager** sends a POST batch of logs to `/api/v1/ingest` via mTLS.
3. **FastAPI** registers the device, saves logs, and checks the local agent's anomaly score.
4. If score exceeds `0.40`, logs are passed to the **Groq LLM**.
5. If the LLM returns a `terminate` verdict, a `kill` command is instantly pushed to the **WebSocket Manager**.
6. The WebSocket Manager places the command in the agent's queue.

### B. Real-time Command & ACK Flow
1. **WebSocket Manager** drains the queue and sends the command over the WebSocket to the Agent.
2. **Command Listener** receives the payload on the endpoint, validates the payload, and calls the **Enforcer**.
3. **Enforcer** suspends or kills the target PID and logs the action.
4. **Command Listener** writes the execution event to local sync and writes an ACK packet directly back over the WebSocket.
5. The **WebSocket Manager** receives the ACK and persists the result to `command_acks` in MySQL.

---

## 5. Security & Deployment

- **mTLS Network Security**: All connections require mutual SSL verification. The agent checks the Cloud CA (`ca.crt`) and the Cloud verifies the agent's certificate (`agent.crt`).
- **PowerShell Certificate Provisioning (`certs/generate_certs.ps1`)**:
  - Dynamically builds a local development Certificate Authority, server key/certificates, and agent key/certificates.
  - Parameterized to add host-only or bridged IP addresses to Subject Alternative Names (SANs) for remote VM testing.
  - **Git-OpenSSL Fallback**: Automatically detects and leverages `openssl.exe` bundled with Git for Windows if it is not installed on the system PATH.
- **Bash Certificate Provisioning (`certs/generate_certs.sh`)**:
  - Equivalent script for generating keys inside Linux VM/macOS environments where native command line openssl is available.
- **Docker Compose (`docker-compose.yml`)**:
  - Packages the Cloud Brain (`cloud/Dockerfile`) and a MySQL 8.3 server into a multi-container network.
  - **Port Routing**: Connects MySQL container internally on `3306` while exposing host port `3307` to avoid conflicts with native MySQL services on the host machine.
  - Controls lifecycle initialization (waits for MySQL health status before initializing the API).

---

## 6. Verification & Status

The deployment has been validated successfully:
1. **Container Up-Time**: Both containers (`edr_cloud` and `edr_mysql`) are active.
2. **Database Ingestion Integrity**: Health status returns `"database": true`.
3. **Groq Core Handshake**: API is ready to accept and analyze telemetry using Groq Llama 3.3.

