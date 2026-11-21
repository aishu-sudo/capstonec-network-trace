import sys
import socket
import subprocess
import re
import requests
from datetime import datetime

NETWORKTRACE_URL = "http://127.0.0.1:8010/source-trace"


def get_local_info():
    hostname = socket.gethostname()
    local_ip = socket.gethostbyname(hostname)
    return hostname, local_ip

def get_local_info():
    hostname = socket.gethostname()
    try:
        # Trick: open a UDP "connection" to a public IP (no packets actually sent)
        # to let the OS pick the real outbound-facing interface.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        # fallback to old method if something goes wrong
        local_ip = socket.gethostbyname(hostname)
    return hostname, local_ip

def run_traceroute(destination):
    result = subprocess.run(
        ["tracert", "-d", "-h", "15", "-w", "500", destination],
        capture_output=True, text=True, timeout=120
    )
    return result.stdout

def get_public_ip():
    try:
        resp = requests.get("https://api.ipify.org?format=json", timeout=5)
        return resp.json().get("ip")
    except Exception:
        return None


        
def parse_hops(tracert_output):
    hops = []
    for line in tracert_output.splitlines():
        match = re.match(r"\s*(\d+)\s+.*?(\d+\.\d+\.\d+\.\d+)", line)
        if match:
            hop_num = int(match.group(1))
            hop_ip = match.group(2)
            hops.append({"hop_number": hop_num, "hop_ip": hop_ip})
    return hops


def send_to_networktrace(hostname, local_ip, destination, hops, public_ip=None):
    payload = {
        "device_hostname": hostname,
        "device_ip": local_ip,
        "public_ip": public_ip,
        "destination": destination,
        "hops": hops,
        "ts": datetime.utcnow().isoformat(),
    }
    resp = requests.post(NETWORKTRACE_URL, json=payload, timeout=10)
    print(f"Sent {len(hops)} hops | {resp.status_code} | {resp.text}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python source_trace.py <destination_ip_or_domain>")
        sys.exit(1)

    destination = sys.argv[1]
    hostname, local_ip = get_local_info()
    public_ip = get_public_ip()
    print(f"Local device: {hostname} ({local_ip}) | Public IP: {public_ip}")

    print(f"Tracing route to {destination}...")
    output = run_traceroute(destination)
    hops = parse_hops(output)
    print(f"Found {len(hops)} hops")

    send_to_networktrace(hostname, local_ip, destination, hops, public_ip)