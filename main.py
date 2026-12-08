import argparse
import json
import platform
import re
import subprocess
import time
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Tuple


MAC_REGEX = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def read_arp_table_linux() -> List[Tuple[str, str]]:
    entries: List[Tuple[str, str]] = []
    try:
        with open("/proc/net/arp", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    ip, mac = parts[0], parts[3].lower()
                    if mac != "00:00:00:00:00:00" and MAC_REGEX.fullmatch(mac):
                        entries.append((ip, mac))
        return entries
    except OSError:
        pass

    output = subprocess.run(["ip", "neigh"], capture_output=True, text=True, check=True).stdout
    for line in output.splitlines():
        ip_m = IP_REGEX.search(line)
        mac_m = MAC_REGEX.search(line)
        if ip_m and mac_m:
            entries.append((ip_m.group(0), mac_m.group(0).lower()))
    return entries


def read_arp_table_generic() -> List[Tuple[str, str]]:
    output = subprocess.run(["arp", "-a"], capture_output=True, text=True, check=True).stdout
    entries: List[Tuple[str, str]] = []
    for line in output.splitlines():
        ip_m = IP_REGEX.search(line)
        mac_m = MAC_REGEX.search(line)
        if ip_m and mac_m:
            entries.append((ip_m.group(0), mac_m.group(0).replace("-", ":").lower()))
    return entries


def get_arp_entries(demo: bool = False) -> List[Tuple[str, str]]:
    if demo:
        return [
            ("192.168.1.1", "aa:bb:cc:11:22:33"),
            ("192.168.1.10", "aa:bb:cc:44:55:66"),
            ("192.168.1.25", "aa:bb:cc:11:22:33"),  # Duplicate MAC (ARP Spoofing / MITM indicator)
            ("192.168.1.40", "de:ad:be:ef:00:01"),
        ]
    if platform.system() == "Linux":
        return read_arp_table_linux()
    return read_arp_table_generic()


def analyze_arp_entries(entries: List[Tuple[str, str]], baseline: Dict[str, str] = None) -> Dict:
    mac_to_ips = defaultdict(list)
    alerts = []

    for ip, mac in entries:
        if ip not in mac_to_ips[mac]:
            mac_to_ips[mac].append(ip)

        if baseline is not None:
            if ip in baseline and baseline[ip] != mac:
                alerts.append({
                    "type": "IP_MAC_CHANGED",
                    "severity": "HIGH",
                    "ip": ip,
                    "previous_mac": baseline[ip],
                    "current_mac": mac,
                    "message": f"IP {ip} changed MAC from {baseline[ip]} to {mac} (possible ARP spoofing).",
                })
            baseline[ip] = mac

    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            alerts.append({
                "type": "DUPLICATE_MAC",
                "severity": "HIGH",
                "mac": mac,
                "ips": ips,
                "message": f"MAC {mac} is mapped to multiple IPs {ips} (classic MITM / ARP poisoning indicator).",
            })

    return {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "total_entries": len(entries),
        "entries": [{"ip": ip, "mac": mac} for ip, mac in entries],
        "alerts": alerts,
    }


def print_report(report: Dict) -> None:
    print("=" * 64)
    print(f"ARP SPOOFING DETECTOR | {report['timestamp']}")
    print("=" * 64)
    print(f"ARP entries inspected: {report['total_entries']}")
    for item in report["entries"]:
        print(f"  - {item['ip']:<16} -> {item['mac']}")

    if report["alerts"]:
        print(f"\n[!] ALERT: {len(report['alerts'])} potential ARP spoofing indicator(s) detected:")
        for alert in report["alerts"]:
            print(f"  [{alert['severity']}] {alert['type']}: {alert['message']}")
    else:
        print("\n[OK] No ARP spoofing indicators detected.")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Defensive Blue Team tool to detect ARP Spoofing / MITM attacks on local networks."
    )
    parser.add_argument("--watch", type=int, default=0, help="Continuous monitoring interval in seconds (0 = single scan)")
    parser.add_argument("--json", dest="json_out", help="Export scan report to a JSON file")
    parser.add_argument("--demo", action="store_true", help="Run with simulated ARP table containing a MITM indicator")
    return parser.parse_args()


def main():
    args = parse_args()
    baseline: Dict[str, str] = {}

    if args.watch > 0:
        print(f"[*] Monitoring ARP table every {args.watch}s (Ctrl+C to stop)...")
        try:
            while True:
                entries = get_arp_entries(demo=args.demo)
                report = analyze_arp_entries(entries, baseline=baseline)
                print_report(report)
                if args.json_out:
                    with open(args.json_out, "w", encoding="utf-8") as f:
                        json.dump(report, f, indent=2)
                time.sleep(args.watch)
        except KeyboardInterrupt:
            print("\n[*] Monitoring stopped.")
    else:
        entries = get_arp_entries(demo=args.demo)
        report = analyze_arp_entries(entries, baseline=baseline)
        print_report(report)
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
            print(f"[+] JSON report saved to: {args.json_out}")


if __name__ == "__main__":
    main()
