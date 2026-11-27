# --- SORTING HELPER ---

def get_top_items(counts_dict, limit=10):
    sorted_list = sorted(counts_dict.items(), key=lambda item: item[1], reverse=True)
    return sorted_list[:limit]

# --- FIREWALL ANALYSIS ---

def analyse_firewall(fw_records, malformed_total):
    allowed = 0
    blocked = 0
    unique_ips = set()
    blocked_by_ip = {}
    port_hits = {}
    ports_probed_by_ip = {}

    # COUNT VALID EVENTS IN FIREWALL LOGS
    for row in fw_records:
        src_ip = row["src"]
        port = row["port"]
        action = row["action"]
        unique_ips.add(src_ip)
        port_hits[port] = port_hits.get(port, 0) + 1

        if action == "ALLOWED":
            allowed += 1
        elif action == "BLOCKED":
            blocked += 1
            blocked_by_ip[src_ip] = blocked_by_ip.get(src_ip, 0) + 1

            # IP PROBE COUNT 
            if src_ip not in ports_probed_by_ip:
                ports_probed_by_ip[src_ip] = set()
            ports_probed_by_ip[src_ip].add(port)

    # PORT SCANNING DETECTION  
    port_scanners = {}
    for ip, port_set in ports_probed_by_ip.items():
        if len(port_set) >= 5:
            port_scanners[ip] = sorted(list(port_set))

    # SUMMARY 
    return {
        "valid_events": len(fw_records),
        "malformed_events": malformed_total,
        "allowed_count": allowed,
        "blocked_count": blocked,
        "unique_source_ips": len(unique_ips),
        "top_blocked_ips": get_top_items(blocked_by_ip, 10),
        "top_targeted_ports": get_top_items(port_hits, 10),
        "blocked_counts_map": blocked_by_ip,
        "port_scanners": port_scanners,
    }

# --- AUTHENTICATION ANALYSIS ---

def analyse_auth(auth_records, malformed_total):
    success_count = 0
    failed_count = 0
    locked_count = 0
    logout_count = 0
    failed_by_ip = {}
    failed_by_user = {}
    locked_events = []
    pair_tracker = {}

    # COUNT VALID EVENTS IN AUTH LOGS
    for row in auth_records:
        ev = row["event"]
        src_ip = row["src"]
        username = row["user"]
        pair = (src_ip, username)

        if pair not in pair_tracker:
            pair_tracker[pair] = {"failed": 0, "success": 0, "locked": 0}

        if ev == "LOGIN_SUCCESS":
            success_count += 1
            pair_tracker[pair]["success"] += 1
        elif ev == "LOGIN_FAILED":
            failed_count += 1
            failed_by_ip[src_ip] = failed_by_ip.get(src_ip, 0) + 1
            failed_by_user[username] = failed_by_user.get(username, 0) + 1
            pair_tracker[pair]["failed"] += 1
        elif ev == "ACCOUNT_LOCKED":
            locked_count += 1
            locked_events.append(row)
            pair_tracker[pair]["locked"] += 1
        elif ev == "LOGOUT":
            logout_count += 1

    # POTENTIAL COMPROMISES
    suspected_compromises = []
    for (src_ip, username), stats in pair_tracker.items():
        if stats["failed"] >= 5 and stats["success"] > 0:
            suspected_compromises.append({
                "src": src_ip,
                "user": username,
                "failed_attempts": stats["failed"],
                "successful_logins": stats["success"],
            })

    # SUMMARY
    return {
        "valid_events": len(auth_records),
        "malformed_events": malformed_total,
        "login_success_count": success_count,
        "login_failed_count": failed_count,
        "account_locked_count": locked_count,
        "logout_count": logout_count,
        "top_failed_ips": get_top_items(failed_by_ip, 10),
        "top_targeted_users": get_top_items(failed_by_user, 10),
        "locked_events": locked_events,
        "failed_counts_map": failed_by_ip,
        "suspected_compromises": suspected_compromises,
    }

# --- RISK SCORING ---

def calculate_risk(fw_blocked, auth_failed, lock_count, in_watchlist, scanned_ports, compromised):
    score = 0
    evidence = []

    # POINTS FOR EACH INDICATOR
    if in_watchlist:
        score += 30
        evidence.append("Listed in suspicious_ips.txt watchlist")

    if compromised:
        score += 40
        evidence.append("Successful login observed after multiple failed attempts")

    if lock_count > 0:
        score += 25
        evidence.append(f"Triggered {lock_count} account lockout(s)")

    if auth_failed >= 10:
        score += 25
        evidence.append(f"High failed-login volume ({auth_failed} attempts)")
    elif auth_failed >= 3:
        score += 10
        evidence.append(f"Moderate failed-login volume ({auth_failed} attempts)")

    if scanned_ports >= 5:
        score += 25
        evidence.append(f"Port scan behavior ({scanned_ports} distinct blocked ports)")
    elif fw_blocked >= 10:
        score += 20
        evidence.append(f"Repeated firewall blocks ({fw_blocked} events)")
    elif fw_blocked > 0:
        score += 5
        evidence.append(f"Firewall blocks recorded ({fw_blocked} events)")

    # THREAT TIER ASSIGNMENT
    if score >= 70:
        tier = "CRITICAL"
    elif score >= 45:
        tier = "HIGH"
    elif score >= 20:
        tier = "MEDIUM"
    else:
        tier = "LOW"

    return tier, score, evidence

# --- CROSS-LOG CORRELATION ---

def correlate_threats(fw_summary, auth_summary, watchlist_ips):
    blocked_map = fw_summary["blocked_counts_map"]
    failed_map = auth_summary["failed_counts_map"]
    port_scanners = fw_summary["port_scanners"]

    # COUNT LOCKOUTS AND COMPROMISES PER IP
    locks_by_ip = {}
    for ev in auth_summary["locked_events"]:
        ip = ev["src"]
        locks_by_ip[ip] = locks_by_ip.get(ip, 0) + 1

    compromised_ips = set()
    for entry in auth_summary["suspected_compromises"]:
        compromised_ips.add(entry["src"])

    # COMBINE ALL SUSPECT IPs
    all_suspect_ips = (
        set(blocked_map.keys())
        | set(failed_map.keys())
        | set(locks_by_ip.keys())
        | watchlist_ips
    )

    # SCORE EACH SUSPECT IP
    findings = []
    for ip in all_suspect_ips:
        fw_blocks = blocked_map.get(ip, 0)
        auth_fails = failed_map.get(ip, 0)
        locks = locks_by_ip.get(ip, 0)
        on_watchlist = ip in watchlist_ips
        num_scanned_ports = len(port_scanners.get(ip, []))
        was_compromised = ip in compromised_ips

        tier, score, evidence = calculate_risk(
            fw_blocked=fw_blocks,
            auth_failed=auth_fails,
            lock_count=locks,
            in_watchlist=on_watchlist,
            scanned_ports=num_scanned_ports,
            compromised=was_compromised,
        )

        if score >= 20 or on_watchlist:
            findings.append({
                "ip": ip,
                "risk_tier": tier,
                "risk_score": score,
                "in_watchlist": on_watchlist,
                "fw_blocked_events": fw_blocks,
                "auth_failed_events": auth_fails,
                "account_locks": locks,
                "indicators": evidence,
            })

    # RANK HIGHEST RISK FIRST
    findings.sort(key=lambda item: (-item["risk_score"], item["ip"]))
    return findings