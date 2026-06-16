# Testing Adaptive EDR in a VirtualBox VM

This guide explains how to deploy the **Cloud Brain** inside a VirtualBox virtual machine (VM) and run the **Local Agent** on your host Windows machine (or another Windows VM) to test the complete mutual TLS (mTLS) EDR network loop.

---

## 1. Network Topology (Host-to-VM)

To allow the Agent on the Host to communicate with the Cloud Brain inside the VM, they must be on the same network subnet. Select one of the following two VirtualBox networking modes:

### Option A: Host-Only Adapter (Recommended for Isolated Testing)
This creates a private software network between your host machine and the VM. The VM will not have internet access (unless you add a second NAT adapter), but host-to-VM connection is fully stable.
1. Open VirtualBox, go to **File** ➔ **Tools** ➔ **Network Manager**.
2. Ensure a Host-Only Ethernet Adapter exists (e.g., `VirtualBox Host-Only Ethernet Adapter`, usually assigning IPs in the `192.168.56.x` range).
3. Select your VM, go to **Settings** ➔ **Network**.
4. Enable **Adapter 1** and set **Attached to** to **Host-Only Adapter**. Select your host-only adapter name.

### Option B: Bridged Adapter (Recommended if Internet Access is Needed)
The VM connects directly to your physical network router, behaving as if it were another physical machine on your home or office network.
1. Select your VM, go to **Settings** ➔ **Network**.
2. Enable **Adapter 1** and set **Attached to** to **Bridged Adapter**.
3. Select your active physical network interface (e.g., Wi-Fi or Ethernet card).

---

## 2. Retrieve VM IP Address

Start your VM (e.g., Ubuntu Linux VM or another Windows VM). 
Find the assigned IP address for the VM:

* **Linux Guest**: Run `ip addr show` or `ifconfig` in the VM terminal. Look for the adapter IP (e.g., `192.168.56.101` or `192.168.1.150`).
* **Windows Guest**: Open Command Prompt and run `ipconfig`.

*Write this IP down as `<VM_IP>`.*

---

## 3. Generate mTLS Certificates with SAN IP

Because the EDR agent validates the Cloud Brain's certificate, the certificate **must** list the VM's IP address as a **Subject Alternative Name (SAN)**. If the certificate only lists `localhost`/`127.0.0.1`, the agent will reject the connection with a `Certificate Verify Failed` / `Hostname Mismatch` error.

On your **host machine**, run the certificate generation script, passing the `<VM_IP>` as a parameter:

```powershell
# Run from the project root directory on Host:
.\certs\generate_certs.ps1 -ServerIPs "127.0.0.1", "<VM_IP>" -ServerDNSs "localhost"
```

*Example:*
```powershell
.\certs\generate_certs.ps1 -ServerIPs "127.0.0.1", "192.168.56.101" -ServerDNSs "localhost"
```

This updates the `server.crt` to support connections directed to `https://192.168.56.101:8443`.

---

## 4. Deploy Cloud Brain on the VM

### Transfer Certs & Code to the VM
1. Transfer the project directory (or at least `cloud/`, `certs/`, and `docker-compose.yml`) from host to the VM (using VirtualBox Shared Folders, SCP, or Git).
2. Ensure the generated certificates in `certs/` are copied over to the VM's `certs/` directory as well.

### Configure Environment variables
Inside the `cloud/` directory on the VM:
1. Create a `.env` file:
   ```bash
   cp .env.example .env
   ```
2. Open `.env` and set:
   * `MYSQL_PASSWORD=change_me_in_production` (or any secure password)
   * `GROQ_API_KEY=your_actual_api_key` (Required for LLM analysis)

### Start Cloud Service
From the root directory containing `docker-compose.yml` on the VM:
```bash
docker-compose up -d --build
```
Ensure containers are running:
```bash
docker-compose ps
```

---

## 5. Configure & Run EDR Agent on the Host

The agent runs natively on Windows to access real hardware serials and process controls.

### 1. Edit Config
On your Host, open `agent/config.json` (created automatically on first run, or you can create it). Update the `server_url` to point to your VM IP:

```json
{
  "server_url": "https://<VM_IP>:8443",
  "ca_cert": "../certs/ca.crt",
  "client_cert": "../certs/agent.crt",
  "client_key": "../certs/agent.key",
  "sync_interval_seconds": 30,
  "monitor_poll_interval_seconds": 5,
  "watch_paths": [
    "C:\\Users"
  ],
  "sqlite_db_path": "edr_buffer.db",
  "anomaly_model_path": "model.h5",
  "anomaly_window_size": 200,
  "log_level": "INFO"
}
```

*Note: Decreasing `sync_interval_seconds` to `30` is recommended during testing so that telemetry syncs to the Cloud Brain quickly.*

### 2. Run the Agent
Open PowerShell as **Administrator** on the host, navigate to the `agent/` directory, and start the agent:

```powershell
pip install -r requirements.txt
python main.py --log-level INFO
```

You should see:
1. WMI serial hashes generated.
2. Connection established to SQLite buffer.
3. WebSocket handshake success: `CommandListener: WebSocket connected.` to `wss://<VM_IP>:8443/ws/agent/...`

---

## 6. Verifying the EDR Loop

To verify telemetry ingestion and the real-time command loop:

1. **Verify Ingest**: Perform file writes in `C:\Users` (e.g. creating/modifying a text file). Watch the Agent log show events queued, and after 30 seconds (or your configured interval), see the batch ingestion call succeed.
2. **Verify Connected Agents list**: Check the connected agent on the cloud API:
   ```bash
   curl -k --cert certs/agent.crt --key certs/agent.key https://localhost:8443/api/v1/admin/agents
   ```
   *(Or on Host, query the VM IP)*
3. **Simulate a Threat & Enforce**:
   To test real-time process termination:
   * Start a sacrificial process on the Host (e.g. open Notepad). Find its PID in Task Manager or via PowerShell (`Get-Process notepad`).
   * Trigger an ad-hoc termination command from the Cloud Brain back to the host agent by making an API request on the Cloud VM (or via Host curl):
     ```bash
     curl -X POST -k \
       --cert certs/agent.crt \
       --key certs/agent.key \
       -H "Content-Type: application/json" \
       -d '{"action": "kill", "pid": <NOTEPAD_PID>, "reason": "Simulated malicious behavior"}' \
       https://localhost:8443/api/v1/commands/<DEVICE_ID>
     ```
   * **Result**: Notepad should immediately close on your Host machine! The Agent console will log the enforcement action, and send the Command ACK back to the Cloud Brain via the active WebSocket.
