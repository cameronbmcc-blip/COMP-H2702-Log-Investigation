# SOC Security Log Investigation Tool (COMP H2702)

A modular Python command-line Security Operations Center (SOC) log investigation tool built for `Scenario A: Security Log Investigation`

The tool parses the provided firewall logs (`firewall.log`) and authentication logs (`authentication.log`), from
`COMP_H2702_Project_Student_Dataset.zip`. It isolates malformed or corrupted lines without halting execution,   
correlates activity against a provided IP watchlist (`suspicious_ips.txt`), and outputs risk ranked triage reports to the terminal, JSON, and CSV. 

## Project Architecture & File Structure
                                                                                                              
The application is separated into four modules so parsing, analytics, reporting, and CLI and menu actions remain isolatedd and easy to maintain:

*VIEW IN RAW TO SEE FILE FORMATTING*

COMP_H2702_Log_Investigation/
|--data/
|   |-- firewall.log                         # Synthetic perimeter firewall events
|   |-- authentication.log                   # Synthetic login and account events
|   |-- suspicious_ips.txt                   # IP watchlist
|
|-- output/
|   |-- investigation_report_both.json       # Structured JSON investigation report for both logs
|   |-- prioritised_threats_both.csv         # Risk ranked CSV triage table for both logs
|   |-- investigation_report_firewall.json   # Structured JSON investigation report for firewall logs
|   |-- prioritised_threats_firewall.csv     # Risk ranked CSV triage table for firewall logs
|   |-- investigation_report_auth.json       # Structured JSON investigation report for auth logs
|   |-- prioritised_threats_auth.csv         # Risk ranked CSV triage table for auth logs
|
|-- parser.py                                # Data validation, malformed line isolation
|-- analyzer.py                              # Metrics correlation, risk scoring
|-- reporter.py                              # Report formatting, JSON and CSV export
|-- main.py                                  # CLI argument parsing and menu runner
|-- README.md                                # Project documentation


## Requirements & Dependencies
Python 3.8+ (tested on Python 3.13)

Standard Library Only: Uses argparse, csv, datetime, ipaddress, json, os, and sys. `No external third-party packages are required`.

## Setup & How to Run
Open a terminal (PowerShell, Command Prompt, or Bash) and navigate to the project root folder:

-cd COMP_H2702_Log_Investigation

`Verify your input files are located inside the data/ directory (firewall.log, authentication.log, and suspicious_ips.txt).`

### Option A: Interactive Menu Mode (Default)
Run main.py to launch the interactive menu loop:

-python main.py

Select an analysis scope when prompted:

1 — Analyse firewall.log only
2 — Analyse authentication.log only
3 — Analyse both logs + cross-log threat correlation (default when pressing Enter)
4 — Exit program

### Option B: Non-Interactive CLI Mode
Pass --mode to execute a single automated investigation pass:

python main.py --mode both
python main.py --mode firewall
python main.py --mode auth

## Generated Outputs
Reports are `automatically written to the output/ directory:`

investigation_report_<mode>.json: Full structured report containing metadata, summary statistics, prioritised threat findings, and an audit log of skipped malformed lines.

prioritised_threats_<mode>.csv: Flat, analyst-ready triage table ranked from highest to lowest risk score.
