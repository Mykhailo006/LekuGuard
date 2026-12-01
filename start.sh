#!/bin/bash

RED='\033[0;31m'
GREEN='\033[0;32m'
TEAL='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

log()  { echo -e "${TEAL}[*]${NC} $1"; }
ok()   { echo -e "${GREEN}[+]${NC} $1"; }
err()  { echo -e "${RED}[!]${NC} $1"; }
bold() { echo -e "${BOLD}$1${NC}"; }

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[ "$EUID" -eq 0 ] || { err "Run as root: sudo ./start.sh"; exit 1; }

clear
bold "================================================"
bold "   Network Guard — Starting all services..."
bold "================================================"
echo ""

log "Setting up network + detector..."
# install.sh сам поднимает namespaces, firewall и watchdog с детектором
if "$DIR/install.sh" > /tmp/install.log 2>&1; then
  ok "Network ready, detector running"
else
  err "install.sh failed. Check: cat /tmp/install.log"
  exit 1
fi
echo ""

log "Starting API..."
pkill -f api.py 2>/dev/null
sleep 0.5
setsid python3 "$DIR/api.py" > /tmp/api.log 2>&1 &
API_PID=$!
sleep 1
if kill -0 $API_PID 2>/dev/null; then
  ok "API running (PID: $API_PID)"
else
  err "API failed. Check: cat /tmp/api.log"
  exit 1
fi
echo ""

bold "================================================"
bold "   Everything is running"
bold "================================================"
echo ""
echo -e "  ${GREEN}v${NC} Network segmentation — active"
echo -e "  ${GREEN}v${NC} Zero Trust detector  — active"
echo -e "  ${GREEN}v${NC} API                  — http://localhost:5000"
echo ""
echo -e "  Logs: tail -f /tmp/network-guard.log"
echo -e "  Stop: sudo $DIR/stop.sh"
echo ""
bold "  Attack demo command:"
echo ""
echo -e "  ${TEAL}sudo ip netns exec ns_iot python3 $DIR/arp_attack.py${NC}"
echo ""
