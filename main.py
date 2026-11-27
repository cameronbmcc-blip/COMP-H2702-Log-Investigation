import argparse
import os
import sys

from analyzer import analyse_auth, analyse_firewall, correlate_threats
from parser import load_auth_logs, load_firewall_logs, load_suspicious_ips
from reporter import export_csv_findings, export_json_report, print_console_report

# --- CLI AND MENU INPUT ---

def get_cli_args():
    parser = argparse.ArgumentParser(
        description="SOC Security Log Investigation Tool (Firewall & Authentication Correlation)"
    )
    parser.add_argument(
        "--mode",
        choices=["firewall", "auth", "both"],
        default=None,
        help="Run once in non-interactive mode: 'firewall', 'auth', or 'both'",
    )
    parser.add_argument(
        "--data-dir",
        default="data",
        help="Folder containing firewall.log, authentication.log, and suspicious_ips.txt",
    )
    parser.add_argument(
        "--output-dir",
        default="output",
        help="Folder where JSON and CSV reports will be saved",
    )
    return parser.parse_args()

def ask_analysis_mode():
    print("\n" + "=" * 54)
    print("SOC LOG INVESTIGATION MENU")
    print("=" * 54)
    print("  1. Firewall log only (firewall.log)")
    print("  2. Authentication log only (authentication.log)")
    print("  3. Both logs + cross-log correlation (default)")
    print("  4. Exit program")

    while True:
        choice = input("\nSelect an option [1-4] (press Enter for 3): ").strip().lower()
        if choice == "1":
            return "firewall"
        elif choice == "2":
            return "auth"
        elif choice in ("3", ""):
            return "both"
        elif choice in ("4", "q", "quit", "exit"):
            return None
        else:
            print("[INVALID] Please enter 1, 2, 3, or 4.")

# --- EMPTY PLACEHOLDERS ---

def empty_firewall_summary():
    # IF FIREWALL SKIPPED 
    return {
        "valid_events": 0,
        "malformed_events": 0,
        "allowed_count": 0,
        "blocked_count": 0,
        "unique_source_ips": 0,
        "top_blocked_ips": [],
        "top_targeted_ports": [],
        "blocked_counts_map": {},
        "port_scanners": {},
    }

def empty_auth_summary():
    # IF AUTH LOG SKIPPED 
    return {
        "valid_events": 0,
        "malformed_events": 0,
        "login_success_count": 0,
        "login_failed_count": 0,
        "account_locked_count": 0,
        "logout_count": 0,
        "top_failed_ips": [],
        "top_targeted_users": [],
        "locked_events": [],
        "failed_counts_map": {},
        "suspected_compromises": [],
    }

# --- INVESTIGATION WORKFLOW ---

def run_investigation(mode, data_dir, output_dir):
    # FILE PATHS
    fw_file = os.path.join(data_dir, "firewall.log")
    auth_file = os.path.join(data_dir, "authentication.log")
    watchlist_file = os.path.join(data_dir, "suspicious_ips.txt")

    fw_summary = empty_firewall_summary()
    auth_summary = empty_auth_summary()
    fw_malformed = []
    auth_malformed = []

    # LOAD WATCHLIST AND LOGS
    watchlist_ips = load_suspicious_ips(watchlist_file)

    if mode in ("firewall", "both"):
        fw_records, fw_malformed = load_firewall_logs(fw_file)
        fw_summary = analyse_firewall(fw_records, len(fw_malformed))

    if mode in ("auth", "both"):
        auth_records, auth_malformed = load_auth_logs(auth_file)
        auth_summary = analyse_auth(auth_records, len(auth_malformed))

    # SCORE THREATS 
    findings = correlate_threats(fw_summary, auth_summary, watchlist_ips)

    # REPORT GENERATION
    print_console_report(
        fw_summary=fw_summary,
        auth_summary=auth_summary,
        findings=findings,
        fw_malformed=fw_malformed,
        auth_malformed=auth_malformed,
        mode=mode,
    )

    json_path = os.path.join(output_dir, f"investigation_report_{mode}.json")
    csv_path = os.path.join(output_dir, f"prioritised_threats_{mode}.csv")

    export_json_report(
        output_path=json_path,
        fw_summary=fw_summary,
        auth_summary=auth_summary,
        findings=findings,
        fw_malformed=fw_malformed,
        auth_malformed=auth_malformed,
        mode=mode,
    )
    export_csv_findings(csv_path, findings)

    print(f"[INFO] Analysis mode: {mode.upper()}")
    print(f"[INFO] Structured JSON report saved to: {json_path}")
    print(f"[INFO] Prioritised CSV triage table saved to: {csv_path}")

# --- MENU START ---

def menu():
    args = get_cli_args()

    if args.mode:
        try:
            run_investigation(args.mode, args.data_dir, args.output_dir)
        except (FileNotFoundError, RuntimeError) as err:
            print(f"[FATAL] {err}", file=sys.stderr)
            sys.exit(1)
        return

    while True:
        selected_mode = ask_analysis_mode()
        if selected_mode is None:
            print("[INFO] Exiting SOC Log Investigation Tool. Goodbye!")
            break

        try:
            run_investigation(selected_mode, args.data_dir, args.output_dir)
        except (FileNotFoundError, RuntimeError) as err:
            print(f"[ERROR] {err}", file=sys.stderr)
            print("[INFO] Returning to menu...")

if __name__ == "__main__":
    menu()