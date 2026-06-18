import json
import ssl
import sys
import urllib.request

def call_api(endpoint: str, method: str = "GET", data: dict = None):
    url = f"https://localhost:8443/api/v1{endpoint}"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.load_verify_locations(r"c:\Adaptive EDR\certs\ca.crt")
    ctx.load_cert_chain(
        certfile=r"c:\Adaptive EDR\certs\agent.crt",
        keyfile=r"c:\Adaptive EDR\certs\agent.key"
    )
    
    payload = None
    if data:
        payload = json.dumps(data).encode("utf-8")
        
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"} if payload else {},
        method=method
    )
    
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return body
    except Exception as e:
        print(f"Error calling {url}: {e}")
        if hasattr(e, "read"):
            print("Response error details:", e.read().decode("utf-8"))
        return None

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python hitl_helper.py list")
        print("  python hitl_helper.py approve <item_id>")
        sys.exit(1)

    cmd = sys.argv[1].lower()
    if cmd == "list":
        res = call_api("/hitl/pending", "GET")
        if res:
            print(f"\n--- Pending HITL Items (Total: {res.get('total', 0)}) ---")
            for item in res.get("items", []):
                print(f"ID: {item['id']} | Device: {item['device_id'][:16]}... | PID: {item['target_pid']} | Action: {item['proposed_action']} | Conf: {item['confidence']} | Reason: {item['ai_reason']}")
        else:
            print("Failed to fetch pending items or queue is empty.")
    elif cmd == "approve":
        if len(sys.argv) < 3:
            print("Please specify item ID. Example: python hitl_helper.py approve 3")
            sys.exit(1)
        item_id = sys.argv[2]
        res = call_api(f"/hitl/{item_id}/approve", "POST", {"resolved_by": "operator"})
        print(f"Approval Response: {res}")
