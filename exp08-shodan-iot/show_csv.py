"""
Helper: display a CSV report as a readable table in the terminal.
Usage: python3 show_csv.py report_telnet.csv
"""
import csv
import sys


def show(path):
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    if not rows:
        print("Empty file.")
        return
    widths = [max(len(str(r[i])) if i < len(r) else 0 for r in rows)
              for i in range(len(rows[0]))]
    for r in rows:
        print(" | ".join(str(c).ljust(widths[i]) for i, c in enumerate(r)))


if __name__ == "__main__":
    show(sys.argv[1] if len(sys.argv) > 1 else "shodan_report.csv")
