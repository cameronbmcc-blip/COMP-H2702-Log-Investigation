from datetime import datetime
import ipaddress
import os

# --- VALIDATION HELPERS ---
def check_ip(ip_text):
    # IP CHECKER
    if not ip_text:
        return False
    try:
        ipaddress.ip_address(ip_text)
        return True
    except ValueError:
        return False

def check_timestamp(date_part, time_part):
    # TIMESTAMP CHECKER (YYYY-MM-DD HH:MM:SS)
    full_ts = f"{date_part} {time_part}"
    try:
        datetime.strptime(full_ts, "%Y-%m-%d %H:%M:%S")
        return True
    except ValueError:
        return False

def split_key_values(fields):
    # CONVERT ['key=value', ...] TOKENS INTO DICTIONARY
    data = {}
    for item in fields:
        if "=" not in item:
            raise ValueError(f"Missing '=' in field: {item}")
        key, val = item.split("=", 1)
        if key == "" or val == "":
            raise ValueError(f"Blank key or value in: {item}")
        data[key] = val
    return data

# --- WATCHLIST LOADER ---

def load_suspicious_ips(file_path):
    watchlist = set()
    if not os.path.exists(file_path):
        print(f"[ERROR] Watchlist file not found: {file_path}")
        return watchlist

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, start=1):
                clean_ip = line.strip()
                if not clean_ip or clean_ip.startswith("#"):
                    continue
                if check_ip(clean_ip):
                    watchlist.add(clean_ip)
                else:
                    print(f"[ERROR] Line {line_no} in watchlist is not a valid IP: {clean_ip}")
    except OSError as err:
        print(f"[ERROR] Failed reading watchlist file: {err}")

    return watchlist

# --- FIREWALL LOG PARSER ---

def load_firewall_logs(file_path):
    good_rows = []
    bad_rows = []
    allowed_actions = ["ALLOWED", "BLOCKED"]

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            for line_no, raw_line in enumerate(f, start=1):
                line = raw_line.strip()
                if not line:
                    continue

                parts = line.split()
                try:
                    # CHECK FIELD COUNT AND TIMESTAMP
                    if len(parts) != 8:
                        raise ValueError(f"Wrong number of fields (expected 8, got {len(parts)})")

                    date_str = parts[0]
                    time_str = parts[1]
                    action = parts[2]

                    if not check_timestamp(date_str, time_str):
                        raise ValueError(f"Bad timestamp: {date_str} {time_str}")

                    if action not in allowed_actions:
                        raise ValueError(f"Invalid firewall action: {action}")

                    # VERIFY KEY=VALUE
                    fields = split_key_values(parts[3:])
                    for req in ["src", "dst", "proto", "port", "bytes"]:
                        if req not in fields:
                            raise ValueError(f"Missing required field: {req}")

                    # VALIDATE IPs, PORT RANGE, BYTE COUNT
                    if not check_ip(fields["src"]) or not check_ip(fields["dst"]):
                        raise ValueError(f"Invalid IP address (src={fields['src']}, dst={fields['dst']})")

                    port_num = int(fields["port"])
                    byte_num = int(fields["bytes"])
                    if port_num < 0 or port_num > 65535 or byte_num < 0:
                        raise ValueError(f"Port or byte count out of range (port={port_num}, bytes={byte_num})")

                    # STORE GOOD DATA
                    good_rows.append({
                        "timestamp": f"{date_str} {time_str}",
                        "action": action,
                        "src": fields["src"],
                        "dst": fields["dst"],
                        "proto": fields["proto"].upper(),
                        "port": port_num,
                        "bytes": byte_num,
                    })

                except ValueError as reason:
                    # ISOLATE BAD DATA
                    bad_rows.append({
                        "line_number": line_no,
                        "reason": str(reason),
                        "raw": line,
                    })

    except FileNotFoundError:
        raise FileNotFoundError(f"Could not find firewall log: {file_path}")
    except OSError as err:
        raise RuntimeError(f"Error opening firewall log: {err}")

    return good_rows, bad_rows

# --- AUTH LOG PARSER ---

def load_auth_logs(file_path):
    good_rows = []
    bad_rows = []
    valid_events = ["LOGIN_SUCCESS", "LOGIN_FAILED", "ACCOUNT_LOCKED", "LOGOUT"]

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            for line_no, raw_line in enumerate(f, start=1):
                line = raw_line.strip()
                if not line:
                    continue

                parts = line.split()
                try:
                    # CHECK FIELD COUNT, TIMESTAMP, AND EVENT KEYWORD
                    if len(parts) != 7:
                        raise ValueError(f"Wrong number of fields (expected 7, got {len(parts)})")

                    date_str = parts[0]
                    time_str = parts[1]
                    event_type = parts[2]

                    if not check_timestamp(date_str, time_str):
                        raise ValueError(f"Bad timestamp: {date_str} {time_str}")

                    if event_type not in valid_events:
                        raise ValueError(f"Unknown auth event: {event_type}")

                    # EXTRACT KEY=VALUE FIELDS AND VALIDATE SOURCE IP
                    fields = split_key_values(parts[3:])
                    for req in ["user", "src", "host", "method"]:
                        if req not in fields:
                            raise ValueError(f"Missing required field: {req}")

                    if not check_ip(fields["src"]):
                        raise ValueError(f"Invalid source IP: {fields['src']}")

                    # STORE GOOD DATA
                    good_rows.append({
                        "timestamp": f"{date_str} {time_str}",
                        "event": event_type,
                        "user": fields["user"],
                        "src": fields["src"],
                        "host": fields["host"],
                        "method": fields["method"],
                    })

                except ValueError as reason:
                    # ISOLATE BAD DATA
                    bad_rows.append({
                        "line_number": line_no,
                        "reason": str(reason),
                        "raw": line,
                    })

    except FileNotFoundError:
        raise FileNotFoundError(f"Could not find authentication log: {file_path}")
    except OSError as err:
        raise RuntimeError(f"Error opening authentication log: {err}")

    return good_rows, bad_rows