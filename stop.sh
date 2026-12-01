#!/bin/bash
[ "$EUID" -eq 0 ] || { echo "[!] Run as root: sudo ./stop.sh"; exit 1; }

echo "[*] Stopping Network Guard..."

# 1. Сначала watchdog, иначе он перезапустит детектор
pkill -f "watchdog.sh" 2>/dev/null
pkill -f "api.py" 2>/dev/null
sleep 0.5

# 2. Убиваем всё, что живёт внутри namespace'ов (detector, sleep infinity)
for ns in ns_gateway ns_trusted ns_iot; do
  ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
done
pkill -f "detector.py" 2>/dev/null
sleep 1

# 3. Теперь можно удалять namespaces
for ns in ns_gateway ns_trusted ns_iot; do
  ip netns del "$ns" 2>/dev/null
done

rm -f /tmp/network-guard.pid /tmp/network-guard.log
echo "[+] Network Guard stopped."
