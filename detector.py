#!/usr/bin/env python3
from scapy.all import sniff, ARP, IP, UDP, get_if_hwaddr
import subprocess, datetime, sys

MULTICAST_PORTS = {5353: "mDNS", 1900: "SSDP"}
GATEWAY_IP = "10.0.2.1"
IFACE = "veth_gw_iot"

blocked_macs = set()   # MAC-адреса, которые мы заблокировали
seen = set()           # IP, которые уже видели (для QUARANTINE-лога)

def log(msg):
    t = datetime.datetime.now().strftime("%H:%M:%S")
    # Только print: start.sh/watchdog.sh редиректят вывод в LOG_FILE
    print(f"[{t}] {msg}", flush=True)

# MAC шлюза читаем один раз. Если не получилось — лучше упасть,
# чем работать с пустым MAC и забанить настоящий шлюз.
try:
    GW_MAC = get_if_hwaddr(IFACE).lower()
except Exception as e:
    log(f"FATAL: cannot read MAC of {IFACE}: {e}")
    sys.exit(1)

def block_mac(mac, reason):
    """Блокируем по MAC, т.к. при ARP-спуфинге IP подделан, а MAC — нет."""
    mac = mac.lower()
    if mac == GW_MAC:           # страховка: шлюз банить нельзя никогда
        return
    if mac in blocked_macs:
        return
    blocked_macs.add(mac)

    # После рестарта watchdog'а blocked_macs пустой, а правило уже может
    # лежать в iptables — не добавляем дубликат.
    check = subprocess.run([
        "ip", "netns", "exec", "ns_gateway",
        "iptables", "-C", "FORWARD",
        "-m", "mac", "--mac-source", mac, "-j", "DROP"
    ], capture_output=True)
    if check.returncode == 0:
        log(f"already blocked in iptables: {mac}")
        return

    result = subprocess.run([
        "ip", "netns", "exec", "ns_gateway",
        "iptables", "-I", "FORWARD",
        "-m", "mac", "--mac-source", mac,
        "-j", "DROP"
    ], capture_output=True, text=True)
    if result.returncode != 0:
        log(f"ERROR blocking {mac}: {result.stderr.strip()}")
    else:
        log(f"BLOCKED {mac} | {reason}")

def analyze(pkt):
    if pkt.haslayer(ARP):
        src_ip  = pkt[ARP].psrc
        src_mac = pkt[ARP].hwsrc.lower()
        op      = pkt[ARP].op  # 1 = who-has, 2 = is-at

        # Трафик от самого шлюза — пропускаем молча
        if src_mac == GW_MAC:
            return

        # Новое устройство — просто фиксируем, не блокируем
        if src_ip not in seen and src_mac not in blocked_macs:
            seen.add(src_ip)
            log(f"QUARANTINE: new device {src_ip} ({src_mac})")

        # Спуфинг шлюза: любой ARP (request или reply), где отправитель
        # называет себя GATEWAY_IP, но MAC не шлюзовский.
        if src_ip == GATEWAY_IP and src_mac != GW_MAC:
            if src_mac not in blocked_macs:
                log(f"ARP SPOOF (op={op}): {src_mac} claims to be gateway {GATEWAY_IP}")
                block_mac(src_mac, "ARP spoofing: fake gateway identity")

    if pkt.haslayer(IP):
        src_ip = pkt[IP].src
        if src_ip != GATEWAY_IP and src_ip not in seen:
            seen.add(src_ip)
            log(f"QUARANTINE: new device {src_ip}")

    if pkt.haslayer(UDP) and pkt.haslayer(IP):
        port = pkt[UDP].dport
        src_ip = pkt[IP].src
        if port in MULTICAST_PORTS and src_ip != GATEWAY_IP:
            log(f"{MULTICAST_PORTS[port]} from {src_ip} — device revealing itself")

log("Network Guard started — Zero Trust mode")
log(f"Monitoring: ARP + mDNS + SSDP on {IFACE} (gateway MAC {GW_MAC})")
log("-" * 50)

sniff(iface=IFACE, prn=analyze, store=False)
