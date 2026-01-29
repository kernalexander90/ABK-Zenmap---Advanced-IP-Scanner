import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext
import threading
import os
from scanner import NetworkScanner

class AdvancedIPScannerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("ABK Zenmap - Advanced IP Scanner")
        self.root.geometry("1000x700")
        
        self.scanner = None
        self.is_scanning = False
        
        # Menu Bar
        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)
        
        # Scan Menu
        scan_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="Scan", menu=scan_menu)
        scan_menu.add_command(label="New Scan", command=self.clear_results)
        scan_menu.add_command(label="Save Scan", command=self.export_results)
        scan_menu.add_separator()
        scan_menu.add_command(label="Quit", command=self.root.quit)
        
        # Tools Menu
        tools_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="Tools", menu=tools_menu)
        
        # Profile Menu
        profile_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="Profile", menu=profile_menu)
        
        # Help Menu
        help_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="Help", menu=help_menu)
        help_menu.add_command(label="About")
        
        # Toolbar Frame
        toolbar = tk.Frame(self.root, relief=tk.RAISED, bd=2, bg="#e8e8e8")
        toolbar.pack(side=tk.TOP, fill=tk.X)
        
        # Toolbar Buttons
        btn_new = tk.Button(toolbar, text="⊕\nNew Scan", relief=tk.FLAT, bg="#e8e8e8", 
                           padx=10, pady=5, command=self.clear_results)
        btn_new.pack(side=tk.LEFT, padx=2)
        
        btn_save = tk.Button(toolbar, text="💾\nSave Scan", relief=tk.FLAT, bg="#e8e8e8",
                            padx=10, pady=5, command=self.export_results)
        btn_save.pack(side=tk.LEFT, padx=2)
        
        btn_help = tk.Button(toolbar, text="❓\nHelp", relief=tk.FLAT, bg="#e8e8e8",
                            padx=10, pady=5)
        btn_help.pack(side=tk.LEFT, padx=2)
        
        # Target and Scan Frame
        target_frame = tk.Frame(self.root, bg="white", relief=tk.GROOVE, bd=2)
        target_frame.pack(side=tk.TOP, fill=tk.X, padx=5, pady=5)
        
        # Target
        target_inner = tk.Frame(target_frame, bg="white")
        target_inner.pack(fill=tk.X, padx=5, pady=5)
        
        tk.Label(target_inner, text="Target:", bg="white", font=("Arial", 9)).pack(side=tk.LEFT, padx=5)
        self.target_entry = tk.Entry(target_inner, font=("Arial", 10), width=50)
        self.target_entry.insert(0, "192.168.0.1-254")
        self.target_entry.pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        self.target_entry.bind("<KeyRelease>", lambda e: self.update_command_display())
        
        # Profile
        tk.Label(target_inner, text="Profile:", bg="white", font=("Arial", 9)).pack(side=tk.LEFT, padx=5)
        self.profile_combo = ttk.Combobox(target_inner, values=[
            "Ping Scan", "Quick Scan", "Intense Scan", "Quick Scan Plus"
        ], state="readonly", width=20)
        self.profile_combo.current(0)
        self.profile_combo.pack(side=tk.LEFT, padx=5)
        self.profile_combo.bind("<<ComboboxSelected>>", lambda e: self.update_command_display())
        
        # Scan Button
        self.scan_btn = tk.Button(target_inner, text="Scan", bg="#5d9cec", fg="white",
                                  font=("Arial", 10, "bold"), padx=30, pady=5,
                                  command=self.start_scan)
        self.scan_btn.pack(side=tk.LEFT, padx=10)
        
        # Cancel Button (versteckt, bis Scan läuft)
        self.cancel_btn = tk.Button(target_inner, text="Cancel", bg="#f44336", fg="white",
                                    font=("Arial", 10, "bold"), padx=30, pady=5,
                                    command=self.cancel_scan)
        self.cancel_btn.pack(side=tk.LEFT, padx=10)
        self.cancel_btn.pack_forget()  # Verstecken beim Start
        
        # Command Line
        cmd_frame = tk.Frame(target_frame, bg="white")
        cmd_frame.pack(fill=tk.X, padx=5, pady=(0, 5))
        
        tk.Label(cmd_frame, text="Command:", bg="white", font=("Arial", 9)).pack(side=tk.LEFT, padx=5)
        self.cmd_display = tk.Entry(cmd_frame, font=("Courier", 9), bg="#f5f5f5", 
                                    relief=tk.SUNKEN, bd=1, state="readonly")
        self.cmd_display.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        self.update_command_display()
        
        # Main Content - Paned Window
        paned = tk.PanedWindow(self.root, orient=tk.HORIZONTAL, sashwidth=5)
        paned.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Left Panel - Host List
        left_frame = tk.Frame(paned, width=200)
        paned.add(left_frame)
        
        tk.Label(left_frame, text="Hosts", font=("Arial", 10, "bold"), 
                bg="#e8e8e8", relief=tk.RAISED).pack(fill=tk.X)
        
        # Host Listbox
        host_scroll = tk.Scrollbar(left_frame)
        host_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.host_listbox = tk.Listbox(left_frame, font=("Courier", 9),
                                       yscrollcommand=host_scroll.set)
        self.host_listbox.pack(fill=tk.BOTH, expand=True)
        host_scroll.config(command=self.host_listbox.yview)
        self.host_listbox.bind('<<ListboxSelect>>', self.on_host_select)
        
        # Right Panel - Notebook with Tabs
        right_frame = tk.Frame(paned)
        paned.add(right_frame)
        
        # Notebook (Tabs)
        self.notebook = ttk.Notebook(right_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        
        # Tab 1: Nmap Output
        output_frame = tk.Frame(self.notebook)
        self.notebook.add(output_frame, text="Nmap Output")
        
        self.output_text = scrolledtext.ScrolledText(output_frame, font=("Courier", 9),
                                                     wrap=tk.WORD, bg="white")
        self.output_text.pack(fill=tk.BOTH, expand=True)
        
        # Tab 2: Ports / Hosts
        ports_frame = tk.Frame(self.notebook)
        self.notebook.add(ports_frame, text="Ports / Hosts")
        
        # Ports Table
        ports_scroll_y = ttk.Scrollbar(ports_frame, orient=tk.VERTICAL)
        ports_scroll_y.pack(side=tk.RIGHT, fill=tk.Y)
        ports_scroll_x = ttk.Scrollbar(ports_frame, orient=tk.HORIZONTAL)
        ports_scroll_x.pack(side=tk.BOTTOM, fill=tk.X)
        
        self.ports_tree = ttk.Treeview(ports_frame, 
                                       columns=("Port", "Protocol", "State", "Service", "Version"),
                                       show="headings",
                                       yscrollcommand=ports_scroll_y.set,
                                       xscrollcommand=ports_scroll_x.set)
        
        for col in ("Port", "Protocol", "State", "Service", "Version"):
            self.ports_tree.heading(col, text=col)
            self.ports_tree.column(col, width=100)
        
        self.ports_tree.pack(fill=tk.BOTH, expand=True)
        ports_scroll_y.config(command=self.ports_tree.yview)
        ports_scroll_x.config(command=self.ports_tree.xview)
        
        # Tab 3: Host Details
        details_frame = tk.Frame(self.notebook)
        self.notebook.add(details_frame, text="Host Details")
        
        self.details_text = scrolledtext.ScrolledText(details_frame, font=("Courier", 9),
                                                      wrap=tk.WORD, bg="white")
        self.details_text.pack(fill=tk.BOTH, expand=True)
        
        # Progress Bar Frame (unten, über Status-Bar)
        progress_frame = tk.Frame(self.root, bg="#e8e8e8", relief=tk.SUNKEN, bd=1)
        progress_frame.pack(side=tk.BOTTOM, fill=tk.X)
        
        progress_inner = tk.Frame(progress_frame, bg="#e8e8e8")
        progress_inner.pack(fill=tk.X, padx=5, pady=3)
        
        tk.Label(progress_inner, text="Fortschritt:", bg="#e8e8e8", font=("Arial", 8)).pack(side=tk.LEFT, padx=5)
        self.progress = ttk.Progressbar(progress_inner, mode='determinate', maximum=100, length=300)
        self.progress.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        
        self.progress_label = tk.Label(progress_inner, text="0%", bg="#e8e8e8", font=("Arial", 8), width=4)
        self.progress_label.pack(side=tk.LEFT, padx=5)
        
        # Status Bar
        self.status_bar = tk.Label(self.root, text="Ready to scan", relief=tk.SUNKEN,
                                  anchor=tk.W, font=("Arial", 9), bg="#e8e8e8")
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # Store results
        self.scan_results = []
        
    
    def start_scan(self):
        """Löscht alle Ergebnisse für einen neuen Scan"""
        self.host_listbox.delete(0, tk.END)
        self.output_text.delete(1.0, tk.END)
        self.details_text.delete(1.0, tk.END)
        for item in self.ports_tree.get_children():
            self.ports_tree.delete(item)
        self.scan_results = []
        self.status_bar.config(text="Ready for new scan")
    
    def on_host_select(self, event):
        """Zeigt Details wenn ein Host ausgewählt wird"""
        selection = self.host_listbox.curselection()
        if not selection or not self.scan_results:
            return
        
        idx = selection[0]
        if idx < len(self.scan_results):
            host_data = self.scan_results[idx]
            
            # Kompatibilität mit alten und neuen Datenformaten
            if isinstance(host_data, dict):
                ip = host_data['ip']
                hostname = host_data['hostname']
                mac = host_data['mac']
                vendor = host_data['vendor']
                ports = host_data.get('ports', [])
            else:
                # Altes Format (Liste)
                ip = host_data[2]
                hostname = host_data[1]
                mac = host_data[4]
                vendor = host_data[3]
                ports = []
            
            # Host Details anzeigen
            self.details_text.delete(1.0, tk.END)
            self.details_text.insert(tk.END, f"Host Details\n")
            self.details_text.insert(tk.END, "=" * 50 + "\n\n")
            self.details_text.insert(tk.END, f"IP Address: {ip}\n")
            self.details_text.insert(tk.END, f"Hostname: {hostname}\n")
            self.details_text.insert(tk.END, f"MAC Address: {mac}\n")
            self.details_text.insert(tk.END, f"Manufacturer: {vendor}\n")
            
            # Ports anzeigen
            if ports:
                self.details_text.insert(tk.END, f"\nOpen Ports ({len(ports)}):\n")
                self.details_text.insert(tk.END, "-" * 50 + "\n")
                for port_info in ports:
                    if isinstance(port_info, dict):
                        port = port_info['port']
                        state = port_info['state']
                        service = port_info['service']
                        product = port_info.get('product', '')
                        version = port_info.get('version', '')
                        
                        self.details_text.insert(tk.END, f"  Port {port}/{state}\n")
                        self.details_text.insert(tk.END, f"    Service: {service}\n")
                        if product:
                            self.details_text.insert(tk.END, f"    Product: {product}\n")
                        if version:
                            self.details_text.insert(tk.END, f"    Version: {version}\n")
                        self.details_text.insert(tk.END, "\n")
    
    def update_command_display(self):
        """Aktualisiert die Command-Zeile"""
        target = self.target_entry.get()
        profile = self.profile_combo.get()
        
        # Nur NMap wird unterstützt
        profile_args = {
            'Ping Scan': '-sn',
            'Quick Scan': '-sT -p 1-1000 -sV',
            'Intense Scan': '-sT -p- -sV -sC',
            'Quick Scan Plus': '-sT -p 1-1000 -sV'
        }
        args = profile_args.get(profile, '-sn')
        cmd = f"nmap {args} {target}"
        
        self.cmd_display.config(state="normal")
        self.cmd_display.delete(0, tk.END)
        self.cmd_display.insert(0, cmd)
        self.cmd_display.config(state="readonly")
    
    def clear_results(self):
        """Löscht alle Ergebnisse für einen neuen Scan"""
        self.host_listbox.delete(0, tk.END)
        self.output_text.delete(1.0, tk.END)
        self.details_text.delete(1.0, tk.END)
        for item in self.ports_tree.get_children():
            self.ports_tree.delete(item)
        self.scan_results = []
        self.status_bar.config(text="Ready for new scan")
    
    def on_host_select(self, event):
        """Zeigt Details wenn ein Host ausgewählt wird"""
        selection = self.host_listbox.curselection()
        if not selection or not self.scan_results:
            return
        
        idx = selection[0]
        if idx < len(self.scan_results):
            host_data = self.scan_results[idx]
            
            # Kompatibilität mit alten und neuen Datenformaten
            if isinstance(host_data, dict):
                ip = host_data['ip']
                hostname = host_data['hostname']
                mac = host_data['mac']
                vendor = host_data['vendor']
                ports = host_data.get('ports', [])
            else:
                # Altes Format (Liste)
                ip = host_data[2]
                hostname = host_data[1]
                mac = host_data[4]
                vendor = host_data[3]
                ports = []
            
            # Host Details anzeigen
            self.details_text.delete(1.0, tk.END)
            self.details_text.insert(tk.END, f"Host Details\n")
            self.details_text.insert(tk.END, "=" * 50 + "\n\n")
            self.details_text.insert(tk.END, f"IP Address: {ip}\n")
            self.details_text.insert(tk.END, f"Hostname: {hostname}\n")
            self.details_text.insert(tk.END, f"MAC Address: {mac}\n")
            self.details_text.insert(tk.END, f"Manufacturer: {vendor}\n")
            
            # Ports anzeigen
            if ports:
                self.details_text.insert(tk.END, f"\nOpen Ports ({len(ports)}):\n")
                self.details_text.insert(tk.END, "-" * 50 + "\n")
                for port_info in ports:
                    if isinstance(port_info, dict):
                        port = port_info['port']
                        state = port_info['state']
                        service = port_info['service']
                        product = port_info.get('product', '')
                        version = port_info.get('version', '')
                        
                        self.details_text.insert(tk.END, f"  Port {port}/{state}\n")
                        self.details_text.insert(tk.END, f"    Service: {service}\n")
                        if product:
                            self.details_text.insert(tk.END, f"    Product: {product}\n")
                        if version:
                            self.details_text.insert(tk.END, f"    Version: {version}\n")
                        self.details_text.insert(tk.END, "\n")
    
    def start_scan(self):
        if self.is_scanning:
            messagebox.showwarning("Warning", "Scan already in progress!")
            return
        
        # Clear previous results
        self.clear_results()
        
        ip_range = self.target_entry.get().strip()
        if not ip_range:
            messagebox.showerror("Error", "Please enter a target IP range!")
            return
        
        self.is_scanning = True
        self.scan_btn.pack_forget()  # Scan-Button verstecken
        self.cancel_btn.pack(side=tk.LEFT, padx=10)  # Cancel-Button anzeigen
        self.progress.config(value=0)  # Progress-Bar zurücksetzen
        self.progress_label.config(text="0%")
        self.status_bar.config(text=f"Scanning {ip_range}...")
        
        scan_type = 'nmap'  # Nur NMap wird verwendet
        profile = self.profile_combo.get()
        
        # Output Info
        self.output_text.insert(tk.END, f"Starting {scan_type.upper()} scan...\n")
        self.output_text.insert(tk.END, f"Target: {ip_range}\n")
        self.output_text.insert(tk.END, f"Profile: {profile}\n")
        self.output_text.insert(tk.END, f"Command: {self.cmd_display.get()}\n")
        self.output_text.insert(tk.END, "-" * 60 + "\n\n")
        
        # Create scanner and start scan
        self.scanner = NetworkScanner(self.update_ui, self.update_status, self.update_progress)
        self.scanner.run_scan(ip_range, scan_type, profile)
    
    def cancel_scan(self):
        """Bricht den aktuellen Scan ab"""
        if self.scanner and self.is_scanning:
            self.scanner.cancel_scan()
            self.is_scanning = False
            self.cancel_btn.pack_forget()  # Cancel-Button verstecken
            self.scan_btn.pack(side=tk.LEFT, padx=10)  # Scan-Button wieder anzeigen
            self.progress.config(value=0)
            self.progress_label.config(text="0%")
    
    def update_progress(self, value):
        """Update progress bar (called from background thread)"""
        self.root.after(0, self._update_progress_safe, value)
    
    def _update_progress_safe(self, value):
        """Thread-safe progress update"""
        self.progress.config(value=value)
        self.progress_label.config(text=f"{value}%")
        self.root.update_idletasks()
    
    def update_ui(self, results):
        """Update UI with scan results (called from background thread)"""
        self.root.after(0, self._update_ui_safe, results)
    
    def _update_ui_safe(self, results):
        """Thread-safe UI update"""
        self.scan_results = results
        
        # Update host list and output
        for host_data in results:
            # Kompatibilität mit alten und neuen Datenformaten
            if isinstance(host_data, dict):
                ip = host_data['ip']
                hostname = host_data['hostname']
                mac = host_data['mac']
                vendor = host_data['vendor']
                ports = host_data.get('ports', [])
            else:
                # Altes Format (Liste)
                ip = host_data[2]
                hostname = host_data[1]
                vendor = host_data[3]
                mac = host_data[4]
                ports = []
            
            # Host in Listbox hinzufügen
            display = f"🟢 {ip}" if hostname == "Unbekannt" else f"🟢 {hostname} ({ip})"
            self.host_listbox.insert(tk.END, display)
            
            # Update output
            self.output_text.insert(tk.END, f"Host: {ip}\n")
            self.output_text.insert(tk.END, f"  Status: UP\n")
            self.output_text.insert(tk.END, f"  Hostname: {hostname}\n")
            self.output_text.insert(tk.END, f"  MAC: {mac}\n")
            self.output_text.insert(tk.END, f"  Vendor: {vendor}\n")
            
            # Ports hinzufügen
            if ports:
                self.output_text.insert(tk.END, f"  Offene Ports:\n")
                for port_info in ports:
                    if isinstance(port_info, dict):
                        port = port_info['port']
                        state = port_info['state']
                        service = port_info['full_service']
                        self.output_text.insert(tk.END, f"    {port}/{port_info.get('state', 'unknown')}: {service}\n")
                        
                        # In Ports-Baum einfügen
                        self.ports_tree.insert('', tk.END, values=(
                            port,
                            'tcp',
                            state,
                            port_info.get('service', 'unknown'),
                            port_info.get('version', '')
                        ))
            
            self.output_text.insert(tk.END, "\n")
        
        self.is_scanning = False
        self.cancel_btn.pack_forget()  # Cancel-Button verstecken
        self.scan_btn.pack(side=tk.LEFT, padx=10)  # Scan-Button wieder anzeigen
        self.status_bar.config(text=f"Scan complete - {len(results)} hosts found")
        
        self.output_text.insert(tk.END, "\n" + "=" * 60 + "\n")
        self.output_text.insert(tk.END, f"Scan completed: {len(results)} host(s) up\n")
    
    def update_status(self, message):
        """Update status bar (called from background thread)"""
        self.root.after(0, self._update_status_safe, message)
    
    def _update_status_safe(self, message):
        """Thread-safe status update"""
        self.status_bar.config(text=message)
        self.output_text.insert(tk.END, f"ERROR: {message}\n")
        self.is_scanning = False
        self.cancel_btn.pack_forget()  # Cancel-Button verstecken
        self.scan_btn.pack(side=tk.LEFT, padx=10)  # Scan-Button wieder anzeigen
    
    def export_results(self):
        if not self.scanner or not self.scanner.last_results:
            messagebox.showwarning("Warnung", "Keine Scan-Ergebnisse vorhanden!\nBitte führen Sie zuerst einen Scan durch.")
            return
        
        # Export Dialog
        export_window = tk.Toplevel(self.root)
        export_window.title("Export Scan-Ergebnisse")
        export_window.geometry("350x180")
        export_window.resizable(False, False)
        
        # Center the window
        export_window.transient(self.root)
        export_window.grab_set()
        
        main_frame = tk.Frame(export_window, padx=20, pady=20)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Format Selection
        tk.Label(main_frame, text="Export-Format:", font=("Arial", 10, "bold")).pack(anchor=tk.W, pady=(0, 5))
        
        format_var = tk.StringVar(value="CSV")
        formats = [("CSV", "CSV"), ("JSON", "JSON"), ("XML", "XML")]
        
        for text, value in formats:
            tk.Radiobutton(main_frame, text=text, variable=format_var, value=value).pack(anchor=tk.W)
        
        # Buttons
        button_frame = tk.Frame(main_frame)
        button_frame.pack(side=tk.BOTTOM, fill=tk.X, pady=(20, 0))
        
        def save_file():
            format_type = format_var.get()
            
            # Datei-Dialog zum Speicherort wählen
            file_types = []
            default_ext = ""
            
            if format_type == "CSV":
                file_types = [("CSV Dateien", "*.csv"), ("Alle Dateien", "*.*")]
                default_ext = ".csv"
            elif format_type == "JSON":
                file_types = [("JSON Dateien", "*.json"), ("Alle Dateien", "*.*")]
                default_ext = ".json"
            elif format_type == "XML":
                file_types = [("XML Dateien", "*.xml"), ("Alle Dateien", "*.*")]
                default_ext = ".xml"
            
            # Öffne Datei-Dialog
            filepath = filedialog.asksaveasfilename(
                parent=export_window,
                title="Speicherort wählen",
                defaultextension=default_ext,
                filetypes=file_types,
                initialfile=f"scan_results{default_ext}"
            )
            
            if not filepath:  # User hat abgebrochen
                return
            
            try:
                if format_type == "CSV":
                    self.scanner.save_csv(filepath)
                elif format_type == "JSON":
                    self.scanner.save_json(filepath)
                elif format_type == "XML":
                    self.scanner.save_xml(filepath)
                
                # Zeige Speicherort an
                messagebox.showinfo("Erfolg", f"Datei erfolgreich gespeichert:\n\n{filepath}")
                self.status_bar.config(text=f"✓ Gespeichert: {os.path.basename(filepath)}")
                export_window.destroy()
                
            except Exception as e:
                messagebox.showerror("Fehler", f"Export fehlgeschlagen:\n{str(e)}")
        
        tk.Button(button_frame, text="Speichern", command=save_file, bg="#4CAF50", fg="white", padx=20).pack(side=tk.LEFT, padx=5)
        tk.Button(button_frame, text="Abbrechen", command=export_window.destroy, padx=20).pack(side=tk.LEFT)

if __name__ == "__main__":
    root = tk.Tk()
    app = AdvancedIPScannerGUI(root)
    root.mainloop()
