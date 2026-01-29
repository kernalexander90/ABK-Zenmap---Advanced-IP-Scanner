#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test Scan-Geschwindigkeit mit Zeitmessungen"""

import time
from scanner import NetworkScanner

def test_profile_speed(profile_name, target="192.168.0.1"):
    """Test eine einzelnes Profil und misst die Zeit"""
    
    print(f"\n🔍 Teste: {profile_name}")
    print(f"   Ziel: {target}")
    
    # Callbacks
    def on_status(msg):
        pass
    
    def on_result(results):
        pass
    
    def on_progress(value):
        pass
    
    # Scanner starten
    scanner = NetworkScanner(on_result, on_status, on_progress)
    
    start_time = time.time()
    scanner.run_scan(target, scan_type='nmap', profile=profile_name)
    
    # Warten bis Scan fertig
    import threading
    while scanner.is_scanning:
        time.sleep(0.5)
    
    end_time = time.time()
    duration = end_time - start_time
    
    # Ergebnisse
    print(f"   ⏱️  Zeit: {duration:.1f} Sekunden")
    print(f"   📊 Hosts: {len(scanner.last_results)}")
    if scanner.last_results:
        total_ports = sum(len(host.get('ports', [])) for host in scanner.last_results)
        print(f"   🔌 Ports: {total_ports} gesamt")
    
    return duration

print("=" * 60)
print("GESCHWINDIGKEITS-TEST")
print("=" * 60)

times = {}

# Test alle Profile
for profile in ['Ping Scan', 'Quick Scan', 'Intense Scan', 'Quick Scan Plus']:
    try:
        duration = test_profile_speed(profile)
        times[profile] = duration
    except Exception as e:
        print(f"   ❌ Fehler: {e}")
        times[profile] = None

# Zusammenfassung
print("\n" + "=" * 60)
print("ZUSAMMENFASSUNG")
print("=" * 60)

for profile, duration in times.items():
    if duration:
        status = "✅ OK" if duration < 120 else "⚠️  LANGSAM"
        print(f"{profile:20} {duration:6.1f}s  {status}")
    else:
        print(f"{profile:20} FEHLER")

print("=" * 60)
