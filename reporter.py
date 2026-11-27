import csv
from datetime import datetime
import json
import os

# --- TERMINAL REPORT ---

def print_console_report(fw_summary, auth_summary, findings, fw_malformed, auth_malformed, mode="both"):
    line_bar = "=" * 72
    thin_bar = "-" * 72

    print(f"\n{line_bar}")
    print("COMP H2702 - SECURITY OPERATIONS CENTER (SOC) LOG INVESTIGATION REPORT")
    print(f"Scope: {mode.upper()} | Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(line_bar)

    # FIREWALL SUMMARY
    if mode in ("firewall", "both"):
        print("\n[FIREWALL LOG SUMMARY]")
        print(thin_bar)
        print(f"Valid Events Processed : {fw_summary['valid_events']}")
        print(f"Malformed Lines Skipped: {fw_summary['malformed_events']}")
        print(f"ALLOWED Connections    : {fw_summary['allowed_count']}")
        print(f"BLOCKED Connections    : {fw_summary['blocked_count']}")
        print(f"Unique Source IPs      : {fw_summary['unique_source_ips']}")

        print("\nTop Blocked Source IPs:")
        for ip, count in fw_summary["top_blocked_ips"][:5]:
            print(f"  - {ip:<16} : {count} blocked attempts")

        print("\nMost Frequently Targeted Destination Ports:")
        for port, count in fw_summary["top_targeted_ports"][:5]:
            print(f"  - Port {port:<11} : {count} events")

    # AUTHENTICATION SUMMARY
    if mode in ("auth", "both"):
        print("\n[AUTHENTICATION LOG SUMMARY]")
        print(thin_bar)
        print(f"Valid Events Processed : {auth_summary['valid_events']}")
        print(f"Malformed Lines Skipped: {auth_summary['malformed_events']}")
        print(f"LOGIN_SUCCESS          : {auth_summary['login_success_count']}")
        print(f"LOGIN_FAILED           : {auth_summary['login_failed_count']}")
        print(f"ACCOUNT_LOCKED         : {auth_summary['account_locked_count']}")
        print(f"LOGOUT                 : {auth_summary['logout_count']}")

        print("\nTop Failed-Login Source IPs:")
        for ip, count in auth_summary["top_failed_ips"][:5]:
            print(f"  - {ip:<16} : {count} failed logins")

        print("\nMost Targeted Usernames:")
        for user, count in auth_summary["top_targeted_users"][:5]:
            print(f"  - {user:<16} : {count} failed attempts")

    # RISK RANKING AND FINDINGS
    print("\n[PRIORITISED THREAT FINDINGS (RISK-RANKED)]")
    print(thin_bar)
    for item in findings:
        tag = " [WATCHLIST]" if item["in_watchlist"] else ""
        print(f"[{item['risk_tier']:<8}] {item['ip']:<15} (Score: {item['risk_score']:>3}){tag}")
        print(
            f"           FW Blocked: {item['fw_blocked_events']} | "
            f"Auth Failed: {item['auth_failed_events']} | "
            f"Locks: {item['account_locks']}"
        )
        print(f"           Evidence: {'; '.join(item['indicators'])}")

    # MALFORMED LINE AUDIT
    print("\n[PARSER ROBUSTNESS & MALFORMED LINE AUDIT]")
    print(thin_bar)
    if mode in ("firewall", "both"):
        print(f"Firewall Malformed Lines ({len(fw_malformed)}):")
        for err in fw_malformed:
            print(f"  - Line {err['line_number']}: {err['reason']} -> '{err['raw']}'")

    if mode in ("auth", "both"):
        print(f"\nAuthentication Malformed Lines ({len(auth_malformed)}):")
        for err in auth_malformed:
            print(f"  - Line {err['line_number']}: {err['reason']} -> '{err['raw']}'")
    print(f"{line_bar}\n")

# --- JSON EXPORT ---

def export_json_report(
    output_path, fw_summary, auth_summary, findings, fw_malformed, auth_malformed, mode="both"
):
    folder = os.path.dirname(output_path)
    if folder:
        os.makedirs(folder, exist_ok=True)

    full_report = {
        "metadata": {
            "generated_at": datetime.now().isoformat(),
            "analysis_mode": mode,
            "tool": "COMP H2702 SOC Log Investigation Tool",
        },
        "prioritised_threat_findings": findings,
        "malformed_records": {},
    }

    if mode in ("firewall", "both"):
        full_report["firewall_summary"] = {
            k: v for k, v in fw_summary.items() if k != "blocked_counts_map"
        }
        full_report["malformed_records"]["firewall"] = fw_malformed

    if mode in ("auth", "both"):
        full_report["authentication_summary"] = {
            k: v for k, v in auth_summary.items() if k != "failed_counts_map"
        }
        full_report["malformed_records"]["authentication"] = auth_malformed

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(full_report, f, indent=4)

# --- CSV EXPORT ---

def export_csv_findings(output_path, findings):
    folder = os.path.dirname(output_path)
    if folder:
        os.makedirs(folder, exist_ok=True)

    columns = [
        "ip",
        "risk_tier",
        "risk_score",
        "in_watchlist",
        "fw_blocked_events",
        "auth_failed_events",
        "account_locks",
        "indicators",
    ]

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        for item in findings:
            row = item.copy()
            row["indicators"] = " | ".join(item["indicators"])
            writer.writerow(row)