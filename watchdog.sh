#!/bin/bash
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG=/tmp/network-guard.log

while true; do
  ip netns exec ns_gateway python3 "$DIR/detector.py" >> "$LOG" 2>&1
  rc=$?
  echo "[$(date +%H:%M:%S)] Detector exited (code $rc), restarting..." >> "$LOG"
  sleep 2
done
