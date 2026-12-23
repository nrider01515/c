#!/usr/bin/env bash
# Experiment 10 - Monitor a web server's TCP connections and response time
# during a Slowloris test. Logs a sample every few seconds to results.csv.
# Usage: ./monitor.sh [host] [port] [samples] [interval_seconds]
HOST="${1:-127.0.0.1}"
PORT="${2:-80}"
SAMPLES="${3:-30}"
INTERVAL="${4:-2}"
OUT="results.csv"

echo "Time,Established_Connections,HTTP_Status,Response_Time" > "$OUT"

for ((i = 0; i < SAMPLES; i++)); do
    ts=$(date +%H:%M:%S)
    est=$(ss -tn state established "( dport = :$PORT or sport = :$PORT )" 2>/dev/null | grep -c ":$PORT")
    read -r code rt < <(curl -s -o /dev/null -w "%{http_code} %{time_total}" \
                        --max-time 5 "http://$HOST:$PORT/" || echo "000 0")
    echo "$ts,$est,$code,$rt" | tee -a "$OUT"
    sleep "$INTERVAL"
done

echo "[+] Samples written to $OUT"
