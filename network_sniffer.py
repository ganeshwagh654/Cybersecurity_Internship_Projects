from scapy.all import sniff, IP, TCP, UDP
import sqlite3
from datetime import datetime

# Database setup
db = sqlite3.connect("network_sniffer.db")
cur = db.cursor()

cur.execute("""
CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    protocol TEXT,
    length INTEGER
)
""")

cur.execute("""
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    src_ip TEXT,
    alert_type TEXT,
    details TEXT
)
""")
db.commit()

# Detection state
port_hits = {}        # {ip: set(ports)}
packet_counts = {}    # {ip: [count, first_seen_time]}

PORT_SCAN_LIMIT = 20      # unique ports within short time
FLOOD_LIMIT = 100         # packets within 5 sec

def log_alert(src, a_type, info):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[ALERT] {a_type} | Source: {src} | {info}")

    cur.execute(
        "INSERT INTO alerts (timestamp, src_ip, alert_type, details) VALUES (?, ?, ?, ?)",
        (ts, src, a_type, info)
    )
    db.commit()

def handle_packet(pkt):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    src, dst, proto, dport = None, None, "OTHER", None
    size = len(pkt)

    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst

        if TCP in pkt:
            proto, dport = "TCP", pkt[TCP].dport
        elif UDP in pkt:
            proto, dport = "UDP", pkt[UDP].dport
        else:
            proto = "IP"

        # Save to DB
        cur.execute(
            "INSERT INTO packets (timestamp, src_ip, dst_ip, protocol, length) VALUES (?, ?, ?, ?, ?)",
            (ts, src, dst, proto, size)
        )
        db.commit()

        # --- Port Scan Detection ---
        if dport:
            if src not in port_hits:
                port_hits[src] = set()
            port_hits[src].add(dport)

            if len(port_hits[src]) > PORT_SCAN_LIMIT:
                log_alert(src, "Port Scan", f"Contacted over {PORT_SCAN_LIMIT} ports")

        # --- Flood Detection ---
        now = datetime.now().timestamp()
        if src not in packet_counts:
            packet_counts[src] = [1, now]
        else:
            count, start = packet_counts[src]
            if now - start <= 5:
                packet_counts[src][0] += 1
                if packet_counts[src][0] > FLOOD_LIMIT:
                    log_alert(src, "Flood Attack", f"> {FLOOD_LIMIT} packets in 5s")
            else:
                packet_counts[src] = [1, now]

    # Console output
    print(f"[{ts}] {src} -> {dst} | {proto} | {size} bytes")

print("Sniffer running... Press Ctrl+C to stop.")
sniff(prn=handle_packet, store=False)
