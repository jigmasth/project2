#!/usr/bin/env python3

import socket
import ipaddress
import threading
import time
import argparse
import subprocess
import sys
import json
import os
from datetime import datetime
from typing import List, Dict
from dataclasses import dataclass, asdict

try:
    import scapy.all as scapy
    from scapy.layers.l2 import ARP, Ether
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[!] Install scapy: pip install scapy")

@dataclass
class Device:
    ip: str
    mac: str
    hostname: str
    vendor: str
    open_ports: List[int]
    os_guess: str

class NetworkScanner:
    def __init__(self, target_network: str, verbose: bool = False):
        self.target_network = target_network
        self.verbose = verbose
        self.devices = []
        
    def arp_scan(self) -> List[Device]:
        """ARP scan for device discovery"""
        if not SCAPY_AVAILABLE:
            print("[!] Scapy not available")
            return []
        
        print(f"[*] Scanning {self.target_network}")
        arp = ARP(pdst=str(self.target_network))
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp
        
        result = scapy.srp(packet, timeout=2, verbose=False)[0]
        
        devices = []
        for sent, received in result:
            device = Device(
                ip=received.psrc,
                mac=received.hwsrc,
                hostname=self._get_hostname(received.psrc),
                vendor=self._get_vendor(received.hwsrc),
                open_ports=[],
                os_guess="Unknown"
            )
            devices.append(device)
            print(f"[+] {device.ip} - {device.mac} - {device.vendor}")
        
        return devices
    
    def port_scan(self, ip: str, ports: List[int] = None) -> List[int]:
        """Scan common ports"""
        if ports is None:
            ports = [21, 22, 23, 80, 443, 445, 3389, 3306, 8080]
        
        open_ports = []
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                if sock.connect_ex((ip, port)) == 0:
                    open_ports.append(port)
                    print(f"  Port {port} open")
                sock.close()
            except:
                pass
        return open_ports
    
    def _get_hostname(self, ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return "Unknown"
    
    def _get_vendor(self, mac: str) -> str:
        vendors = {
            '00:14:22': 'Dell', '00:1A:A0': 'HP', 'B8:27:EB': 'Raspberry Pi',
            '00:50:56': 'VMware', '08:00:27': 'Oracle', '00:0C:29': 'VMware',
            'F0:18:98': 'TP-Link', 'C4:85:08': 'Netgear', '00:23:6D': 'Apple'
        }
        oui = mac[:8].upper()
        return vendors.get(oui, 'Unknown')
    
    def scan(self, port_scan: bool = True):
        """Main scan function"""
        print("="*50)
        print(f"Network Scanner - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Target: {self.target_network}")
        print("="*50)
        
        # Discover devices
        self.devices = self.arp_scan()
        
        # Port scan if requested
        if port_scan:
            print("\n[*] Scanning ports...")
            for device in self.devices:
                print(f"\nScanning {device.ip}:")
                device.open_ports = self.port_scan(device.ip)
        
        # Print report
        self.print_report()
    
    def print_report(self):
        """Print scan results"""
        print("\n" + "="*70)
        print("SCAN REPORT")
        print("="*70)
        print(f"{'IP':<18} {'MAC':<18} {'Hostname':<20} {'Open Ports'}")
        print("-"*70)
        
        for device in self.devices:
            ports = ', '.join(map(str, device.open_ports)) if device.open_ports else 'None'
            print(f"{device.ip:<18} {device.mac:<18} {device.hostname:<20} {ports}")
    
    def export_json(self, filename: str):
        """Export to JSON"""
        data = {
            'scan_time': datetime.now().isoformat(),
            'target': self.target_network,
            'devices': [asdict(d) for d in self.devices]
        }
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2)
        print(f"\n[*] Exported to {filename}")

def main():
    parser = argparse.ArgumentParser(description='Network Scanner Tool')
    parser.add_argument('network', help='CIDR network (e.g., 192.168.1.0/24)')
    parser.add_argument('-p', '--ports', action='store_true', help='Scan open ports')
    parser.add_argument('-o', '--output', help='Export to JSON file')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    
    args = parser.parse_args()
    
    # Validate network
    try:
        ipaddress.IPv4Network(args.network)
    except:
        print(f"[-] Invalid network: {args.network}")
        sys.exit(1)
    
    # Check root
    if os.geteuid() != 0:
        print("[!] Run with sudo for ARP scanning")
        sys.exit(1)
    
    # Run scan
    scanner = NetworkScanner(args.network, args.verbose)
    scanner.scan(port_scan=args.ports)
    
    if args.output:
        scanner.export_json(args.output)

if __name__ == "__main__":
    main()