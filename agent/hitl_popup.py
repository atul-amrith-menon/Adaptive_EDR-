import json
import ssl
import time
import tkinter as tk
import urllib.request
import threading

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
        with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return body
    except Exception as e:
        print(f"Error calling {url}: {e}")
        return None

class HITLPopupApp:
    def __init__(self):
        self.root = tk.Tk()
        self.root.withdraw() # Hide the empty root window
        self.processed_ids = set()
        self.running = True
        
        # Start background polling thread
        self.poll_thread = threading.Thread(target=self.poll_loop, daemon=True)
        self.poll_thread.start()
        
    def poll_loop(self):
        print("Starting HITL background popup listener on host...")
        while self.running:
            res = call_api("/hitl/pending", "GET")
            if res:
                items = res.get("items", [])
                for item in items:
                    item_id = item["id"]
                    if item_id not in self.processed_ids:
                        self.processed_ids.add(item_id)
                        # Schedule window creation on Tkinter main thread
                        self.root.after(0, self.show_popup, item)
            time.sleep(2)

    def show_popup(self, item):
        item_id = item["id"]
        pid = item["target_pid"]
        action = item["proposed_action"]
        conf = item["confidence"]
        reason = item["ai_reason"]
        device = item["device_id"]

        # Create custom top-level styled popup window
        win = tk.Toplevel(self.root)
        win.title("⚠️ EDR Threat Alert - Human in the Loop")
        win.geometry("520x350")
        win.configure(bg="#1e1e2e")
        win.resizable(False, False)
        win.attributes("-topmost", True) # Keep window on top

        # Modern monospaced console font styling
        title_font = ("Consolas", 13, "bold")
        header_font = ("Consolas", 10, "bold")
        body_font = ("Consolas", 10)

        # Title Header
        title_lbl = tk.Label(
            win, text="⚠️ AMBIGUOUS THREAT DETECTED (HITL QUEUE)", 
            fg="#f38ba8", bg="#1e1e2e", font=title_font, pady=12
        )
        title_lbl.pack()

        # Frame containing process details
        frame = tk.Frame(win, bg="#313244", bd=1, relief=tk.SOLID, padx=15, pady=15)
        frame.pack(fill=tk.BOTH, padx=20, pady=5)

        details = [
            ("Device ID  :", device[:16] + "..."),
            ("Action     :", action.upper()),
            ("Target PID :", str(pid)),
            ("Confidence :", f"{int(conf * 100)}%"),
            ("Reason     :", reason),
        ]

        for idx, (label, val) in enumerate(details):
            lbl_key = tk.Label(frame, text=label, fg="#a6adc8", bg="#313244", font=header_font, anchor="w")
            lbl_key.grid(row=idx, column=0, sticky="w", pady=2)
            lbl_val = tk.Label(frame, text=val, fg="#cdd6f4", bg="#313244", font=body_font, anchor="w", justify=tk.LEFT, wraplength=350)
            lbl_val.grid(row=idx, column=1, sticky="w", pady=2, padx=10)

        # Callbacks for operator decision
        def on_approve():
            print(f"Approving HITL Item {item_id}...")
            call_api(f"/hitl/{item_id}/approve", "POST", {"resolved_by": "host_operator"})
            win.destroy()

        def on_deny():
            print(f"Denying HITL Item {item_id}...")
            call_api(f"/hitl/{item_id}/deny", "POST", {"resolved_by": "host_operator"})
            win.destroy()

        # Frame for action buttons
        btn_frame = tk.Frame(win, bg="#1e1e2e")
        btn_frame.pack(pady=15)

        # Terminate Button (Red alert styling)
        approve_btn = tk.Button(
            btn_frame, text="TERMINATE PROCESS", fg="#1e1e2e", bg="#f38ba8", 
            font=header_font, width=20, height=2, command=on_approve, 
            activebackground="#eba0b0", relief=tk.FLAT, cursor="hand2"
        )
        approve_btn.pack(side=tk.LEFT, padx=10)

        # Deny/Ignore Button (Slate/Gray styling)
        deny_btn = tk.Button(
            btn_frame, text="ALLOW / MONITOR", fg="#1e1e2e", bg="#a6adc8", 
            font=header_font, width=20, height=2, command=on_deny, 
            activebackground="#bac2de", relief=tk.FLAT, cursor="hand2"
        )
        deny_btn.pack(side=tk.RIGHT, padx=10)

    def start(self):
        self.root.mainloop()

if __name__ == "__main__":
    app = HITLPopupApp()
    app.start()
