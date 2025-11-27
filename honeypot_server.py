import socket
import threading
import json
import time
import os
from datetime import datetime

# Ports to listen on (change if you want)
LISTEN_PORTS = [2222, 8080, 3307]

# Log file (JSON Lines format: one JSON object per line)
LOG_FILE = "honeypot_logs.jsonl"


def ensure_log_file():
    """Ensure log directory exists (here file is in current dir)."""
    dirname = os.path.dirname(LOG_FILE)
    if dirname and not os.path.exists(dirname):
        os.makedirs(dirname, exist_ok=True)


def log_event(event: dict):
    """Append a single event as JSON line."""
    ensure_log_file()
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")


def build_banner(port: int) -> bytes:
    """Return a fake banner/response for the given port."""
    if port == 2222:
        return b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"
    elif port == 8080:
        body = b"Hello from fake HTTP server\r\n"
        headers = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"Connection: close\r\n\r\n"
        )
        return headers + body
    elif port == 3307:
        return b"\x0aFakeMySQL5.7.29-log\x00"
    else:
        return b"OK\r\n"


def handle_client(conn: socket.socket, addr, port: int):
    """Handle a single connection and log it."""
    src_ip, src_port = addr[0], addr[1]
    print(f"[+] Connection from {src_ip}:{src_port} on port {port}")

    conn.settimeout(5.0)
    try:
        try:
            data = conn.recv(2048)
        except socket.timeout:
            data = b""

        payload_text = ""
        if data:
            try:
                payload_text = data.decode("utf-8", errors="replace")
            except Exception:
                payload_text = repr(data)

        event = {
            "timestamp_utc": datetime.utcnow().isoformat() + "Z",
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_port": port,
            "payload": payload_text,
        }

        log_event(event)

        banner = build_banner(port)
        try:
            conn.sendall(banner)
        except Exception:
            pass

    except Exception as e:
        print(f"[!] Error handling client {addr} on port {port}: {e}")
    finally:
        conn.close()


def start_listener(port: int):
    """Start listening on a single port."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        s.bind(("0.0.0.0", port))
    except OSError as e:
        print(f"[!] Could not bind to port {port}: {e}")
        return

    s.listen(10)
    print(f"[+] Honeypot listening on port {port}")

    while True:
        try:
            conn, addr = s.accept()
            t = threading.Thread(
                target=handle_client, args=(conn, addr, port), daemon=True
            )
            t.start()
        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"[!] Error accepting connection on port {port}: {e}")
            time.sleep(1)


def main():
    print("[*] Starting honeypot...")
    ensure_log_file()

    for port in LISTEN_PORTS:
        t = threading.Thread(target=start_listener, args=(port,), daemon=True)
        t.start()

    print("[*] Honeypot running on ports:", LISTEN_PORTS)
    print("[*] Log file:", os.path.abspath(LOG_FILE))
    print("[*] Press Ctrl+C to stop.")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Shutting down honeypot.")


if __name__ == "__main__":
    main()
