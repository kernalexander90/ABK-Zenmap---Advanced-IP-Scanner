#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Teste verschiedene Intense Scan Optimierungen"""

import time
import nmap
import os

def test_nmap_config(name, args, target="192.168.0.1"):
    """Test eine spezifische Nmap-Konfiguration"""
    
    print(f"\n🔍 {name}")
    print(f"   Argumente: {args}")
    
    try:
        nmap_exe = "C:\\Program Files (x86)\\Nmap\\nmap.exe"
        if not os.path.exists(nmap_exe):
            nmap_exe = "nmap"
        
        nm = nmap.PortScanner(nmap_search_path=[nmap_exe])
        
        start_time = time.time()
        nm.scan(hosts=target, arguments=args)
        end_time = time.time()
        
        duration = end_time - start_time
        hosts_found = len(nm.all_hosts())
        ports_open = sum(len(nm[host]['tcp'].keys()) for host in nm.all_hosts() if 'tcp' in nm[host])
        
        print(f"   ⏱️  Zeit: {duration:.1f}s")
        print(f"   📊 Hosts: {hosts_found}, Ports: {ports_open}")
        
        if duration < 60:
            status = "✅ SUPER!"
        elif duration < 90:
            status = "✅ GUT"
        elif duration < 120:
            status = "⚠️  OK"
        else:
            status = "❌ ZU LANGSAM"
        
        print(f"   {status}")
        
        return duration
        
    except Exception as e:
        print(f"   ❌ Fehler: {e}")
        return None

print("=" * 60)
print("INTENSIVE SCAN OPTIMIERUNGEN")
print("=" * 60)

configs = [
    ("Aktuell", "-sT -p 1-5000 -sV --min-rate 150 --version-intensity 3 -T5"),
    ("Option 1: Schneller", "-sT -p 1-2000 -sV --min-rate 200 --version-intensity 2 -T5"),
    ("Option 2: Sehr schnell", "-sT -p 1-1500 -sV --min-rate 250 --version-intensity 2 -T5"),
    ("Option 3: Häufige Ports", "-sT -p 22,80,443,445,3389,8080,8443 -sV -T5"),
    ("Option 4: Erweitert", "-sT -p 1-3000 -sV --min-rate 200 --version-intensity 3 -T5"),
]

results = []
for name, args in configs:
    duration = test_nmap_config(name, args)
    results.append((name, duration))

print("\n" + "=" * 60)
print("VERGLEICH")
print("=" * 60)

for name, duration in results:
    if duration:
        print(f"{name:25} {duration:6.1f}s")
    else:
        print(f"{name:25} ERROR")

print("=" * 60)
