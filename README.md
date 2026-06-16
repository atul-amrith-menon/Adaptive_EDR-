# Adaptive EDR — Production-Grade Endpoint Detection & Response

A full-stack EDR platform consisting of:
- **Local Agent** (Python, Windows) — monitors endpoints, detects anomalies, enforces containment
- **Cloud Brain** (FastAPI + MySQL) — ingests telemetry, runs AI analysis, pushes commands

---

## Project Structure

```
Adaptive EDR/
├── agent/                  # Local Agent (runs on each monitored endpoint)
│   ├── main.py             # Orchestrator & entrypoint
│   ├── config.py           # Hardware device_id generation + config.json management
│   ├── monitor.py          # FileMonitor (watchdog) + ProcessMonitor (psutil)
│   ├── anomaly.py          # AnomalyDetector (dynamic threshold + TF placeholder)
│   ├── enforcer.py         # Enforcer (suspend / kill processes)
│   ├── sync.py             # SecureSyncManager (SQLite buffer + mTLS sync)
│   ├── command_listener.py # WebSocket command listener
│   └── requirements.txt
│
├── cloud/                  # Cloud Brain (FastAPI)
│   ├── main.py             # App entrypoint, middleware, lifespan
│   ├── api.py              # All route handlers
│   ├── models.py           # SQLAlchemy ORM (Device, TelemetryLog, SecurityPolicy, …)
│   ├── database.py         # Engine, session factory, FastAPI dependency
│   ├── schemas.py          # Pydantic v2 request/response models
│   ├── decision_engine.py  # OpenRouter LLM integration
│   ├── ws_manager.py       # WebSocket connection manager
│   ├── config.py           # pydantic-settings from .env
│   ├── Dockerfile
│   └── requirements.txt
│
├── certs/
│   └── generate_certs.ps1  # Self-signed mTLS certificate generator
│
└── docker-compose.yml      # MySQL + Cloud Brain
```

---

## Quick Start

### 1. Generate mTLS Certificates

```powershell
# Requires OpenSSL on PATH: winget install ShiningLight.OpenSSL
.\certs\generate_certs.ps1
```

### 2. Configure the Cloud Brain

```powershell
Copy-Item cloud\.env.example cloud\.env
# Edit cloud\.env — set MYSQL_PASSWORD and OPENROUTER_API_KEY
```

### 3. Start the Cloud Brain (Docker)

```powershell
docker-compose up -d
```

The Cloud Brain will be available at `https://localhost:8443`.

> **Development without Docker**  
> Install deps: `pip install -r cloud/requirements.txt`  
> Run: `uvicorn main:app --reload --port 8443` (from `cloud/` directory)

### 4. Install and Run the Agent

> ⚠️ **Must be run as Administrator**

```powershell
# Install dependencies
pip install -r agent\requirements.txt

# Run the agent (from agent/ directory)
python main.py --log-level INFO
```

On first run the agent will:
1. Query WMI for CPU / BIOS / Disk serials
2. Generate a permanent `device_id` and write `agent/config.json`
3. Start monitoring files and processes
4. Connect to the Cloud Brain WebSocket channel for commands

> 💡 **VirtualBox Testing**  
> If you are deploying the Cloud Brain on a VirtualBox VM and running the EDR Agent on the Host machine (or another VM), refer to the detailed [VIRTUALBOX_TESTING.md](file:///c:/Adaptive%20EDR/VIRTUALBOX_TESTING.md) guide for network, IP routing, and mTLS certificate SAN configuration steps.

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/ingest` | Receive telemetry batch from agents |
| `GET`  | `/api/v1/health` | Service health check |
| `GET`  | `/api/v1/devices` | List all registered devices |
| `GET`  | `/api/v1/devices/{device_id}` | Single device info |
| `GET`  | `/api/v1/devices/{device_id}/logs` | Paginated telemetry logs |
| `POST` | `/api/v1/policy` | Create or update a security policy |
| `GET`  | `/api/v1/policy/{device_id}` | Get policies for a device |
| `WS`   | `/ws/agent/{device_id}` | Bidirectional WebSocket channel for EDR Agent |
| `POST` | `/api/v1/commands/{device_id}` | Admin: push ad-hoc command to agent |
| `GET`  | `/api/v1/admin/agents` | List currently connected agents |

Full interactive docs (debug mode only): `https://localhost:8443/docs`

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        ENDPOINT                             │
│                                                             │
│  FileMonitor ─┐                                             │
│               ├──▶ Queue ──▶ AnomalyDetector ──▶ Enforcer  │
│  ProcMonitor ─┘              (score + threshold)            │
│                                          │                  │
│  CommandListener ◀── WS (Bidirectional) ─┤                  │
│  (kill/suspend/policy)                   │                  │
│                                          ▼                  │
│                              SecureSyncManager              │
│                              (SQLite buffer → mTLS POST)    │
└──────────────────────────────────┬──────────────────────────┘
                                   │  POST /ingest (mTLS)
                         ┌─────────▼──────────────────────┐
                         │        CLOUD BRAIN              │
                         │                                 │
                         │  FastAPI ──▶ DecisionEngine     │
                         │             (OpenRouter LLM)    │
                         │       │                         │
                         │       ▼                         │
                         │  MySQL DB ◀──▶ WSManager        │
                         │               (push commands)   │
                         └─────────────────────────────────┘
```

---

## Security Notes

- All agent ↔ cloud traffic is protected by **mutual TLS (mTLS)**.
- The cloud verifies the agent's client certificate; the agent verifies the server certificate.
- `device_id` is a SHA-256 hash of physical hardware serials — **cannot be spoofed by changing IPs or hostnames**.
- All telemetry is **durably buffered in SQLite** before any network operation — zero data loss during outages.
- The Enforcer requires **Administrator/root privileges** to suspend or kill processes.

---

## TensorFlow Anomaly Model (Optional)

The `AnomalyDetector` will automatically load a Keras autoencoder from `agent/model.h5` if present.  
To train one:

```python
# Train a simple autoencoder on normal telemetry data
import numpy as np, tensorflow as tf

X_normal = np.random.rand(10000, 10).astype("float32")  # Replace with real data

inp = tf.keras.Input(shape=(10,))
x = tf.keras.layers.Dense(16, activation="relu")(inp)
x = tf.keras.layers.Dense(8,  activation="relu")(x)
x = tf.keras.layers.Dense(16, activation="relu")(x)
out = tf.keras.layers.Dense(10)(x)

model = tf.keras.Model(inp, out)
model.compile(optimizer="adam", loss="mse")
model.fit(X_normal, X_normal, epochs=20, batch_size=256)
model.save("agent/model.h5")
```
