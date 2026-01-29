import nmap
import threading
import os
import subprocess
import csv
import json
import xml.etree.ElementTree as ET
from datetime import datetime
import time

class NetworkScanner:
    def __init__(self, callback, status_callback, progress_callback=None):
        self.callback = callback
        self.status_callback = status_callback
        self.progress_callback = progress_callback
        self.last_results = []
        self.last_progress_update = 0  # Zeitstempel der letzten Aktualisierung
        self.is_scanning = False
        self.cancel_flag = False
        self.scan_thread = None

    def run_scan(self, ip_range, scan_type='nmap', profile='Quick Scan'):
        self.cancel_flag = False
        self.is_scanning = True
        self.scan_thread = threading.Thread(target=self._execute, args=(ip_range, scan_type, profile))
        self.scan_thread.daemon = True
        self.scan_thread.start()

    def cancel_scan(self):
        """Bricht den aktuellen Scan ab"""
        self.cancel_flag = True
        self.is_scanning = False
        self.status_callback("Scan abgebrochen vom Benutzer")
    
    def _update_progress(self, value):
        """Aktualisiert Progress nur alle 5 Sekunden"""
        current_time = time.time()
        # Nur aktualisieren wenn 5 Sekunden vergangen sind oder es ist das Ende (100%)
        if current_time - self.last_progress_update >= 5 or value == 100:
            if self.progress_callback:
                self.progress_callback(value)
            self.last_progress_update = current_time

    def _execute(self, ip_range, scan_type, profile='Quick Scan'):
        try:
            if self.cancel_flag:
                return
                
            if scan_type == 'zmap':
                results = self._zmap_scan(ip_range)
            else:
                results = self._nmap_scan(ip_range, profile)
            
            if not self.cancel_flag:
                self.last_results = results
                self.callback(results)
        except Exception as e:
            if not self.cancel_flag:
                self.status_callback(f"Scan-Fehler: {str(e)}")
        finally:
            self.is_scanning = False

    def _nmap_scan(self, ip_range, profile='Quick Scan'):
        nmap_exe = r"C:\Program Files (x86)\Nmap\nmap.exe"
        
        try:
            nm = nmap.PortScanner(nmap_search_path=[nmap_exe])
            
            # Map profiles to nmap arguments - vollständige Funktionalität wie Zenmap
            # -sn = Ping Scan (nur Host-Discovery, keine Admin-Rechte nötig)
            # -sT = TCP Connect Scan (funktioniert ohne Admin)
            # -sV = Service Version Detection
            # -sC = Script Scanning
            profile_args = {
                'Ping Scan': '-sn --min-rate 100 --max-retries 0',
                'Quick Scan': '-sT -p 1-1000 -sV --min-rate 100 --version-intensity 4 -T4',
                'Intense Scan': '-sT -p 1-2000 -sV --min-rate 200 --version-intensity 2 -T5',
                'Quick Scan Plus': '-sT -p 1-1000 -sV --min-rate 100 --version-intensity 4 -T4'
            }
            
            arguments = profile_args.get(profile, '-sn')
            
            print(f"Scanne: {ip_range} mit Profil: {profile}")
            print(f"Nmap Argumente: {arguments}")
            
            # Nmap ausführen mit XML output für bessere Daten
            self._update_progress(10)
            
            nm.scan(hosts=ip_range, arguments=arguments)
            
            # Fortschritt: 50%
            self._update_progress(50)
            
            results = []
            all_hosts = nm.all_hosts()
            total_hosts = len(all_hosts)
            
            if total_hosts == 0:
                self._update_progress(100)
                return results
            
            for idx, host in enumerate(all_hosts):
                # Fortschritt aktualisieren (50% - 95%)
                if total_hosts > 0:
                    progress = 50 + int((idx / total_hosts) * 45)
                    self._update_progress(progress)
                
                # Host-Status prüfen
                host_status = nm[host].state()
                if host_status != 'up':
                    continue
                    
                status_icon = "●"
                
                # Hostname abrufen
                hostname = nm[host].hostname()
                if not hostname:
                    hostname = "Unbekannt"
                
                ip = host
                
                # MAC und Vendor versuchen zu bekommen
                addresses = nm[host].get('addresses', {})
                mac = addresses.get('mac', 'N/A')
                
                vendor = "Unknown"
                if 'vendor' in nm[host]:
                    vendor_dict = nm[host]['vendor']
                    if mac in vendor_dict:
                        vendor = vendor_dict[mac]
                
                # Ports und Services sammeln
                ports_info = []
                if 'tcp' in nm[host]:
                    for port in nm[host]['tcp'].keys():
                        port_info = nm[host]['tcp'][port]
                        state = port_info.get('state', 'unknown')
                        name = port_info.get('name', 'unknown')
                        product = port_info.get('product', '')
                        version = port_info.get('version', '')
                        
                        service = name
                        if product:
                            service = f"{name} ({product} {version})".strip()
                        
                        ports_info.append({
                            'port': port,
                            'state': state,
                            'service': name,
                            'product': product,
                            'version': version,
                            'full_service': service
                        })
                
                host_data = {
                    'status': status_icon,
                    'hostname': hostname,
                    'ip': ip,
                    'vendor': vendor,
                    'mac': mac,
                    'ports': ports_info
                }
                
                results.append(host_data)
                print(f"  Gefunden: {ip} - {hostname} - {len(ports_info)} Ports offen")
            
            # Fortschritt: 100%
            self._update_progress(100)
            
            print(f"Scan abgeschlossen: {len(results)} Hosts gefunden")
            return results
            
        except Exception as e:
            print(f"NMap-Fehler: {str(e)}")
            raise Exception(f"NMap-Scan fehlgeschlagen: {str(e)}")

    def _zmap_scan(self, ip_range):
        # ZMap Scan - Versucht verschiedene Pfade
        possible_paths = [
            r"C:\Program Files\zmap\zmap.exe",
            r"C:\Program Files (x86)\zmap\zmap.exe",
            r"C:\tools\zmap\zmap.exe",
            "zmap"  # System PATH
        ]
        
        zmap_exe = None
        for path in possible_paths:
            if os.path.exists(path) or path == "zmap":
                zmap_exe = path
                break
        
        if not zmap_exe:
            raise Exception("ZMap nicht gefunden! Bitte installieren Sie ZMap oder verwenden Sie NMap.")
        
        results = []
        try:
            print(f"ZMap Pfad: {zmap_exe}")
            print(f"Scanne mit ZMap: {ip_range}")
            
            # ZMap Kommando für Port 80 (HTTP)
            cmd = [zmap_exe, "-p", "80", "-n", "1000000", ip_range]
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            
            # Timeout für den Scan
            try:
                stdout, stderr = process.communicate(timeout=120)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout, stderr = process.communicate()
            
            if stderr:
                print(f"ZMap stderr: {stderr}")
            
            # Parse ZMap output
            for line in stdout.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    try:
                        ip = line.split()[0] if line.split() else line
                        # Nur gültige IPs hinzufügen
                        if len(ip.split('.')) == 4:
                            results.append({
                                'status': '●',
                                'hostname': 'Unbekannt',
                                'ip': ip,
                                'vendor': 'Unknown',
                                'mac': 'N/A',
                                'ports': [{'port': 80, 'state': 'open', 'service': 'http', 'product': '', 'version': ''}]
                            })
                            print(f"  Gefunden: {ip}")
                    except:
                        pass
            
            print(f"ZMap Scan abgeschlossen: {len(results)} Hosts gefunden")
            return results
            
        except FileNotFoundError:
            raise Exception(f"ZMap nicht gefunden unter: {zmap_exe}")
        except Exception as e:
            raise Exception(f"ZMap Fehler: {str(e)}")

    def save_csv(self, filename):
        """Speichert die Scan-Ergebnisse als CSV"""
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['IP', 'Hostname', 'MAC Address', 'Manufacturer', 'Open Ports'])
            
            for host_data in self.last_results:
                if isinstance(host_data, dict):
                    ip = host_data['ip']
                    hostname = host_data['hostname']
                    mac = host_data['mac']
                    vendor = host_data['vendor']
                    ports = host_data.get('ports', [])
                    port_list = ', '.join([str(p['port']) for p in ports]) if ports else 'N/A'
                else:
                    ip = host_data[2]
                    hostname = host_data[1]
                    mac = host_data[4]
                    vendor = host_data[3]
                    port_list = 'N/A'
                
                writer.writerow([ip, hostname, mac, vendor, port_list])

    def save_json(self, filename):
        """Speichert die Scan-Ergebnisse als JSON"""
        data = {
            'scan_date': datetime.now().isoformat(),
            'total_hosts': len(self.last_results),
            'hosts': []
        }
        
        for host_data in self.last_results:
            if isinstance(host_data, dict):
                host_obj = {
                    'ip': host_data['ip'],
                    'hostname': host_data['hostname'],
                    'mac_address': host_data['mac'],
                    'manufacturer': host_data['vendor'],
                    'ports': [
                        {
                            'port': p['port'],
                            'state': p['state'],
                            'service': p['service'],
                            'product': p.get('product', ''),
                            'version': p.get('version', '')
                        } for p in host_data.get('ports', [])
                    ]
                }
            else:
                host_obj = {
                    'ip': host_data[2],
                    'hostname': host_data[1],
                    'mac_address': host_data[4],
                    'manufacturer': host_data[3],
                    'ports': []
                }
            data['hosts'].append(host_obj)
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    def save_xml(self, filename):
        """Speichert die Scan-Ergebnisse als XML"""
        root = ET.Element('scan_results')
        root.set('date', datetime.now().isoformat())
        root.set('total_hosts', str(len(self.last_results)))
        
        for host_data in self.last_results:
            host = ET.SubElement(root, 'host')
            
            if isinstance(host_data, dict):
                ET.SubElement(host, 'ip').text = host_data['ip']
                ET.SubElement(host, 'hostname').text = host_data['hostname']
                ET.SubElement(host, 'mac_address').text = host_data['mac']
                ET.SubElement(host, 'manufacturer').text = host_data['vendor']
                
                if host_data.get('ports'):
                    ports_elem = ET.SubElement(host, 'ports')
                    for port_info in host_data['ports']:
                        port_elem = ET.SubElement(ports_elem, 'port')
                        ET.SubElement(port_elem, 'number').text = str(port_info['port'])
                        ET.SubElement(port_elem, 'state').text = port_info['state']
                        ET.SubElement(port_elem, 'service').text = port_info['service']
                        ET.SubElement(port_elem, 'product').text = port_info.get('product', '')
                        ET.SubElement(port_elem, 'version').text = port_info.get('version', '')
            else:
                ET.SubElement(host, 'ip').text = host_data[2]
                ET.SubElement(host, 'hostname').text = host_data[1]
                ET.SubElement(host, 'mac_address').text = host_data[4]
                ET.SubElement(host, 'manufacturer').text = host_data[3]
        
        tree = ET.ElementTree(root)
        ET.indent(tree, space='  ')
        tree.write(filename, encoding='utf-8', xml_declaration=True)