import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from tkinter.scrolledtext import ScrolledText
from datetime import datetime
import socket
import subprocess
import threading
import os
import csv
import re
import ctypes
import sys
import struct
import ipaddress

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

class NetSentinel:
    def __init__(self, root):
        self.root = root
        self.root.title("NetSentinel - Network Security Monitor")
        self.root.geometry("1200x800")
        self.root.minsize(1000, 700)
        
        # Modern color scheme
        self.bg_color = "#f5f7fa"
        self.card_color = "#ffffff"
        self.primary_color = "#4361ee"
        self.secondary_color = "#3a0ca3"
        self.accent_color = "#f72585"
        self.text_color = "#2b2d42"
        self.success_color = "#4cc9f0"
        self.warning_color = "#f8961e"
        self.danger_color = "#ef233c"
        
        # Configure styles
        self.style = ttk.Style()
        self.style.theme_use('vista')
        self.configure_styles()
        
        # Initialize data structures
        self.devices = []
        self.packet_log = []
        self.blocked_ips = set()
        self.capture_active = False
        self.sniffer_socket = None
        self.packet_counter = 0
        self.packet_data = {}
        
        # Setup main UI
        self.setup_main_ui()
        
        # Check admin privileges
        if not is_admin():
            self.status_text.config(text="Restart as Administrator", foreground=self.danger_color)
            messagebox.showwarning("Privileges Required", 
                                 "NetSentinel requires administrator privileges to function properly.\n"
                                 "Please restart the application as Administrator.")

    def configure_styles(self):
        """Configure modern styles for the application"""
        self.style.configure('TFrame', background=self.bg_color)
        self.style.configure('TLabel', background=self.bg_color, foreground=self.text_color, 
                            font=('Segoe UI', 10, 'bold'))
        self.style.configure('Title.TLabel', font=('Segoe UI', 18, 'bold'), 
                           foreground=self.primary_color)
        self.style.configure('TButton', font=('Segoe UI', 9, 'bold'), 
                           padding=6, relief='flat')
        self.style.map('TButton',
                      foreground=[('active', 'white'), ('disabled', '#adb5bd')],
                      background=[('active', self.secondary_color), 
                                ('disabled', '#e9ecef')])
        self.style.configure('TNotebook', background=self.bg_color, borderwidth=0)
        self.style.configure('TNotebook.Tab', background="#e9ecef", 
                           foreground=self.text_color, padding=[10, 5], 
                           font=('Segoe UI', 10, 'bold'))
        
        # Treeview styles with black headings
        self.style.configure('Treeview', background=self.card_color, 
                           foreground=self.text_color, fieldbackground=self.card_color,
                           rowheight=25, font=('Segoe UI', 9))
        self.style.configure('Treeview.Heading', background=self.primary_color, 
                           foreground='black',  # Changed from white to black
                           font=('Segoe UI', 10, 'bold'))

    def setup_main_ui(self):
        """Setup the main application UI"""
        self.main_container = ttk.Frame(self.root, style='TFrame')
        self.main_container.pack(fill=tk.BOTH, expand=True)
        
        self.create_header()
        self.create_main_content()
        self.create_status_bar()

    def create_header(self):
        """Create application header"""
        header_frame = ttk.Frame(self.main_container, style='TFrame')
        header_frame.pack(fill=tk.X, padx=20, pady=(20, 10))
        
        logo_frame = ttk.Frame(header_frame, style='TFrame')
        logo_frame.pack(side=tk.LEFT)
        
        logo_label = ttk.Label(logo_frame, text="🛡️", font=('Segoe UI', 24))
        logo_label.pack(side=tk.LEFT, padx=(0, 10))
        
        title_frame = ttk.Frame(logo_frame, style='TFrame')
        title_frame.pack(side=tk.LEFT)
        
        ttk.Label(title_frame, text="NETSENTINEL", style='Title.TLabel').pack(anchor=tk.W)
        ttk.Label(title_frame, text="Network Security Monitor", style='TLabel').pack(anchor=tk.W)
        
        time_frame = ttk.Frame(header_frame, style='TFrame')
        time_frame.pack(side=tk.RIGHT)
        
        self.time_label = ttk.Label(time_frame, text="", font=('Segoe UI', 10, 'bold'), 
                                  foreground=self.primary_color)
        self.time_label.pack()
        self.update_time()

    def create_main_content(self):
        """Create main content area"""
        self.notebook = ttk.Notebook(self.main_container, style='TNotebook')
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 20))
        
        self.create_packet_monitor_tab()
        self.create_firewall_tab()
        self.create_device_scanner_tab()

    def create_packet_monitor_tab(self):
        """Create packet monitor tab"""
        packet_frame = ttk.Frame(self.notebook, style='TFrame')
        self.notebook.add(packet_frame, text="Packet Monitor")
        
        # Controls frame
        controls_frame = ttk.Frame(packet_frame, style='TFrame')
        controls_frame.pack(fill=tk.X, padx=10, pady=10)
        
        self.start_button = ttk.Button(controls_frame, text="Start Capture", 
                                     command=self.start_packet_capture)
        self.start_button.pack(side=tk.LEFT, padx=5)
        
        self.stop_button = ttk.Button(controls_frame, text="Stop Capture", 
                                    command=self.stop_packet_capture, state=tk.DISABLED)
        self.stop_button.pack(side=tk.LEFT, padx=5)
        
        ttk.Button(controls_frame, text="Clear", command=self.clear_packet_log).pack(side=tk.LEFT, padx=5)
        ttk.Button(controls_frame, text="Export CSV", command=self.export_packet_log).pack(side=tk.LEFT, padx=5)
        
        self.block_ip_button = ttk.Button(controls_frame, text="Block IP", 
                                        command=self.block_selected_ip, state=tk.DISABLED)
        self.block_ip_button.pack(side=tk.LEFT, padx=5)
        
        # Filter frame
        filter_frame = ttk.Frame(packet_frame, style='TFrame')
        filter_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Label(filter_frame, text="IP Filter:").pack(side=tk.LEFT, padx=5)
        self.ip_filter_var = tk.StringVar()
        ttk.Entry(filter_frame, textvariable=self.ip_filter_var, width=20).pack(side=tk.LEFT, padx=5)
        
        ttk.Label(filter_frame, text="Protocol:").pack(side=tk.LEFT, padx=5)
        self.protocol_var = tk.StringVar(value="All")
        protocol_combo = ttk.Combobox(filter_frame, textvariable=self.protocol_var, 
                                    values=["All", "TCP", "UDP", "ICMP"], state="readonly")
        protocol_combo.pack(side=tk.LEFT, padx=5)
        
        # Packet log display
        log_frame = ttk.Frame(packet_frame, style='TFrame')
        log_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        columns = ("No", "timestamp", "source", "destination", "protocol", "length", "info")
        self.packet_tree = ttk.Treeview(log_frame, columns=columns, show="headings", height=15)
        
        # Configure columns
        self.packet_tree.heading("No", text="No")
        self.packet_tree.heading("timestamp", text="Timestamp")
        self.packet_tree.heading("source", text="Source IP")
        self.packet_tree.heading("destination", text="Destination IP")
        self.packet_tree.heading("protocol", text="Protocol")
        self.packet_tree.heading("length", text="Length")
        self.packet_tree.heading("info", text="Info")
        
        self.packet_tree.column("No", width=50, anchor=tk.CENTER)
        self.packet_tree.column("timestamp", width=150, anchor=tk.W)
        self.packet_tree.column("source", width=150, anchor=tk.W)
        self.packet_tree.column("destination", width=150, anchor=tk.W)
        self.packet_tree.column("protocol", width=80, anchor=tk.CENTER)
        self.packet_tree.column("length", width=80, anchor=tk.CENTER)
        self.packet_tree.column("info", width=250, anchor=tk.W)
        
        scrollbar = ttk.Scrollbar(log_frame, orient=tk.VERTICAL, command=self.packet_tree.yview)
        self.packet_tree.configure(yscroll=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.packet_tree.pack(fill=tk.BOTH, expand=True)
        
        # Packet details
        details_frame = ttk.Frame(packet_frame, style='TFrame')
        details_frame.pack(fill=tk.BOTH, padx=10, pady=5)
        
        ttk.Label(details_frame, text="Packet Details:", font=('Segoe UI', 10, 'bold')).pack(anchor=tk.W)
        
        self.packet_details = ScrolledText(details_frame, width=80, height=8, wrap=tk.WORD,
                                         font=('Consolas', 9))
        self.packet_details.pack(fill=tk.BOTH, expand=True)
        
        self.packet_tree.bind("<<TreeviewSelect>>", self.on_packet_select)

    def create_firewall_tab(self):
        """Create firewall control tab"""
        firewall_frame = ttk.Frame(self.notebook, style='TFrame')
        self.notebook.add(firewall_frame, text="Firewall")
        
        # Controls frame
        controls_frame = ttk.Frame(firewall_frame, style='TFrame')
        controls_frame.pack(fill=tk.X, padx=10, pady=10)
        
        ttk.Button(controls_frame, text="Unblock IP", command=self.unblock_selected_ip).pack(side=tk.LEFT, padx=5)
        ttk.Button(controls_frame, text="Clear All", command=self.clear_all_blocks).pack(side=tk.LEFT, padx=5)
        ttk.Button(controls_frame, text="Export CSV", command=self.export_blocked_ips).pack(side=tk.LEFT, padx=5)
        
        # Blocked IPs display
        blocked_frame = ttk.Frame(firewall_frame, style='TFrame')
        blocked_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        columns = ("ip", "dns", "timestamp", "protocol", "reason")
        self.firewall_tree = ttk.Treeview(blocked_frame, columns=columns, show="headings", height=15)
        
        # Configure columns with black text in headings
        for col in columns:
            self.firewall_tree.heading(col, text=col.capitalize())
            self.firewall_tree.column(col, width=120, anchor=tk.W)
        
        self.firewall_tree.column("ip", width=150)
        self.firewall_tree.column("dns", width=200)
        self.firewall_tree.column("reason", width=250)
        
        scrollbar = ttk.Scrollbar(blocked_frame, orient=tk.VERTICAL, command=self.firewall_tree.yview)
        self.firewall_tree.configure(yscroll=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.firewall_tree.pack(fill=tk.BOTH, expand=True)
        
        self.firewall_tree.bind("<<TreeviewSelect>>", self.on_blocked_ip_select)

    def create_device_scanner_tab(self):
        """Create device scanner tab"""
        device_frame = ttk.Frame(self.notebook, style='TFrame')
        self.notebook.add(device_frame, text="Device Scanner")
        
        # Controls frame
        controls_frame = ttk.Frame(device_frame, style='TFrame')
        controls_frame.pack(fill=tk.X, padx=10, pady=10)
        
        ttk.Button(controls_frame, text="Scan Network", command=self.scan_network).pack(side=tk.LEFT, padx=5)
        ttk.Button(controls_frame, text="Export CSV", command=self.export_devices).pack(side=tk.LEFT, padx=5)
        ttk.Button(controls_frame, text="Refresh", command=self.refresh_devices).pack(side=tk.LEFT, padx=5)
        
        # Devices display
        devices_frame = ttk.Frame(device_frame, style='TFrame')
        devices_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        columns = ("ip", "mac", "hostname", "status")
        self.device_tree = ttk.Treeview(devices_frame, columns=columns, show="headings", height=15)
        
        for col in columns:
            self.device_tree.heading(col, text=col.capitalize())
            self.device_tree.column(col, width=120, anchor=tk.W)
        
        self.device_tree.column("ip", width=150)
        self.device_tree.column("mac", width=180)
        self.device_tree.column("hostname", width=200)
        
        scrollbar = ttk.Scrollbar(devices_frame, orient=tk.VERTICAL, command=self.device_tree.yview)
        self.device_tree.configure(yscroll=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.device_tree.pack(fill=tk.BOTH, expand=True)

    def create_status_bar(self):
        """Create status bar"""
        self.status_bar = ttk.Frame(self.main_container, style='TFrame')
        self.status_bar.pack(fill=tk.X, padx=20, pady=(0, 20))
        
        ttk.Label(self.status_bar, text="Status:", font=('Segoe UI', 9, 'bold')).pack(side=tk.LEFT, padx=5)
        self.status_text = ttk.Label(self.status_bar, text="Ready", font=('Segoe UI', 9, 'bold'), 
                                   foreground=self.success_color)
        self.status_text.pack(side=tk.LEFT, padx=5)
        
        ttk.Label(self.status_bar, text="NetSentinel v1.0.0", font=('Segoe UI', 9)).pack(side=tk.RIGHT, padx=5)

    def init_socket(self):
        """Initialize socket for packet capture"""
        try:
            if not is_admin():
                self.status_text.config(text="Restart as Administrator", foreground=self.danger_color)
                return False
            
            # Create raw socket for Windows
            self.sniffer_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            
            # Bind to the local IP address
            hostname = socket.gethostname()
            local_ip = socket.gethostbyname(hostname)
            self.sniffer_socket.bind((local_ip, 0))
            
            # Include IP headers
            self.sniffer_socket.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            
            # Enable promiscuous mode on Windows
            self.sniffer_socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            
            self.status_text.config(text="Socket initialized", foreground=self.success_color)
            return True
            
        except Exception as e:
            self.status_text.config(text=f"Socket error: {str(e)}", foreground=self.danger_color)
            messagebox.showerror("Socket Error", f"Failed to initialize packet capture: {str(e)}")
            return False

    def start_packet_capture(self):
        """Start packet capture"""
        if not is_admin():
            self.status_text.config(text="Restart as Administrator", foreground=self.danger_color)
            messagebox.showwarning("Privileges Required", 
                                 "Packet capture requires administrator privileges.")
            return
        
        if not self.sniffer_socket and not self.init_socket():
            return
        
        self.capture_active = True
        self.start_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        self.block_ip_button.config(state=tk.NORMAL)
        self.status_text.config(text="Packet capture started", foreground=self.success_color)
        
        # Clear existing packets
        self.packet_tree.delete(*self.packet_tree.get_children())
        self.packet_data = {}
        self.packet_counter = 0
        
        # Start capture thread
        capture_thread = threading.Thread(target=self.capture_packets, daemon=True)
        capture_thread.start()

    def capture_packets(self):
        """Capture network packets"""
        while self.capture_active and self.sniffer_socket:
            try:
                # Receive packet (buffer size 65565 is typical for IP packets)
                packet = self.sniffer_socket.recvfrom(65565)
                raw_packet = packet[0]
                
                # Process packet in the main thread
                self.root.after(0, self.process_packet, raw_packet)
                
            except Exception as e:
                if self.capture_active:  # Only show error if we're still supposed to be sniffing
                    self.root.after(0, self.status_text.config, 
                                  {"text": f"Capture error: {str(e)}", "foreground": self.danger_color})
                    break

    def process_packet(self, packet):
        """Process and display a captured packet"""
        try:
            # Parse IP header (first 20 bytes)
            ip_header = packet[:20]
            iph = struct.unpack('!BBHHHBBH4s4s', ip_header)
            
            version_ihl = iph[0]
            version = version_ihl >> 4
            ihl = version_ihl & 0xF
            iph_length = ihl * 4
            
            ttl = iph[5]
            protocol = iph[6]
            src_addr = iph[8]
            dest_addr = iph[9]
            
            # Get source and destination IPs
            source_ip = socket.inet_ntoa(src_addr)
            dest_ip = socket.inet_ntoa(dest_addr)
            
            # Check IP filter
            ip_filter = self.ip_filter_var.get().strip()
            if ip_filter:
                try:
                    if not (ipaddress.ip_address(source_ip) in ipaddress.ip_network(ip_filter, strict=False) or \
                       ipaddress.ip_address(dest_ip) in ipaddress.ip_network(ip_filter, strict=False)):
                        return
                except ValueError:
                    pass  # Invalid filter - ignore
            
            # Protocol name
            protocol_map = {1: "ICMP", 6: "TCP", 17: "UDP"}
            protocol_name = protocol_map.get(protocol, str(protocol))
            
            # Check protocol filter
            protocol_filter = self.protocol_var.get()
            if protocol_filter != "All" and protocol_name != protocol_filter:
                return
            
            # Get transport layer info
            transport_info = ""
            transport_offset = iph_length
            
            if protocol == 6:  # TCP
                tcp_header = packet[transport_offset:transport_offset+20]
                tcph = struct.unpack('!HHLLBBHHH', tcp_header)
                src_port = tcph[0]
                dest_port = tcph[1]
                transport_info = f"TCP {src_port} → {dest_port}"
            elif protocol == 17:  # UDP
                udp_header = packet[transport_offset:transport_offset+8]
                udph = struct.unpack('!HHHH', udp_header)
                src_port = udph[0]
                dest_port = udph[1]
                transport_info = f"UDP {src_port} → {dest_port}"
            elif protocol == 1:  # ICMP
                transport_info = "ICMP"
            
            # Packet info
            packet_length = len(packet)
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            # Get DNS info if available
            dns_info = ""
            if protocol == 17 and 'dest_port' in locals() and dest_port == 53:  # DNS query
                try:
                    dns_data = packet[transport_offset+8:]
                    dns_info = self.extract_dns_query(dns_data)
                except:
                    pass
            
            # Add to packet list
            self.packet_counter += 1
            packet_data = (
                self.packet_counter,
                timestamp,
                source_ip,
                dest_ip,
                protocol_name,
                f"{packet_length} B",
                transport_info
            )
            
            # Store packet data and add to UI
            item_id = self.packet_tree.insert("", tk.END, values=packet_data)
            self.packet_data[item_id] = packet
            
            # Auto-scroll to new packet
            self.packet_tree.see(item_id)
            self.status_text.config(text=f"Capturing... {self.packet_counter} packets", foreground=self.success_color)
            
        except Exception as e:
            print(f"Error processing packet: {e}")

    def extract_dns_query(self, data):
        """Extract DNS query from packet"""
        try:
            query = data[12:]
            parts = []
            pos = 0
            length = query[pos]
            
            while length != 0:
                pos += 1
                parts.append(query[pos:pos+length].decode('ascii', errors='ignore'))
                pos += length
                length = query[pos]
            
            return ".".join(parts)
        except:
            return ""

    def on_packet_select(self, event):
        """Handle packet selection"""
        selected = self.packet_tree.focus()
        if selected:
            self.block_ip_button.config(state=tk.NORMAL)
            self.show_packet_details(selected)
        else:
            self.block_ip_button.config(state=tk.DISABLED)

    def show_packet_details(self, item_id):
        """Show details for the selected packet"""
        packet = self.packet_data.get(item_id)
        if not packet:
            return
            
        self.packet_details.delete(1.0, tk.END)
        
        try:
            # Parse IP header
            ip_header = packet[:20]
            iph = struct.unpack('!BBHHHBBH4s4s', ip_header)
            
            version_ihl = iph[0]
            version = version_ihl >> 4
            ihl = version_ihl & 0xF
            iph_length = ihl * 4
            ttl = iph[5]
            protocol = iph[6]
            src_ip = socket.inet_ntoa(iph[8])
            dest_ip = socket.inet_ntoa(iph[9])
            
            # Build details string
            details = f"=== IP HEADER ===\n"
            details += f"Version:        IPv{version}\n"
            details += f"Header Length:  {iph_length} bytes\n"
            details += f"TTL:            {ttl}\n"
            details += f"Protocol:       {protocol} ({self.get_protocol_name(protocol)})\n"
            details += f"Source IP:      {src_ip}\n"
            details += f"Destination IP: {dest_ip}\n\n"
            
            # Transport layer details
            if protocol == 6:  # TCP
                tcp_header = packet[iph_length:iph_length+20]
                tcph = struct.unpack('!HHLLBBHHH', tcp_header)
                
                details += "=== TCP HEADER ===\n"
                details += f"Source Port:      {tcph[0]}\n"
                details += f"Destination Port: {tcph[1]}\n"
                details += f"Sequence Number:  {tcph[2]}\n"
                details += f"Ack Number:       {tcph[3]}\n"
                details += f"Data Offset:      {tcph[4] >> 4} words\n"
                details += f"Flags:            {tcph[5] & 0x3F}\n"
                
            elif protocol == 17:  # UDP
                udp_header = packet[iph_length:iph_length+8]
                udph = struct.unpack('!HHHH', udp_header)
                
                details += "=== UDP HEADER ===\n"
                details += f"Source Port:      {udph[0]}\n"
                details += f"Destination Port: {udph[1]}\n"
                details += f"Length:           {udph[2]}\n"
                details += f"Checksum:         {udph[3]}\n"
            
            details += f"\n=== PACKET SUMMARY ===\n"
            details += f"Total Length:    {len(packet)} bytes\n"
            details += f"IP Header Size:  {iph_length} bytes\n"
            details += f"Data Payload:    {len(packet) - iph_length} bytes\n"
            
            self.packet_details.insert(tk.END, details)
            
        except Exception as e:
            self.packet_details.insert(tk.END, f"Error displaying packet details: {str(e)}")

    def get_protocol_name(self, protocol_num):
        """Get protocol name from number"""
        protocols = {
            1: "ICMP",
            6: "TCP",
            17: "UDP"
        }
        return protocols.get(protocol_num, str(protocol_num))

    def stop_packet_capture(self):
        """Stop packet capture"""
        self.capture_active = False
        self.start_button.config(state=tk.NORMAL)
        self.stop_button.config(state=tk.DISABLED)
        self.status_text.config(text="Packet capture stopped", foreground=self.success_color)
        
        # Close socket
        if self.sniffer_socket:
            try:
                self.sniffer_socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                self.sniffer_socket.close()
                self.sniffer_socket = None
            except:
                pass

    def clear_packet_log(self):
        """Clear the packet log"""
        self.packet_tree.delete(*self.packet_tree.get_children())
        self.packet_details.delete(1.0, tk.END)
        self.packet_data = {}
        self.packet_counter = 0
        self.status_text.config(text="Packet log cleared", foreground=self.success_color)

    def export_packet_log(self):
        """Export packet log to CSV file"""
        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv"), ("All Files", "*.*")],
            title="Save Packet Log As"
        )
        
        if file_path:
            try:
                with open(file_path, 'w', newline='', encoding='utf-8') as f:
                    writer = csv.writer(f)
                    writer.writerow(["No", "Timestamp", "Source IP", "Destination IP", "Protocol", "Length", "Info"])
                    
                    for child in self.packet_tree.get_children():
                        writer.writerow(self.packet_tree.item(child, 'values'))
                
                self.status_text.config(text=f"Packet log exported to {file_path}", foreground=self.success_color)
            except Exception as e:
                messagebox.showerror("Export Error", f"Failed to export packet log: {str(e)}")
                self.status_text.config(text="Export failed", foreground=self.danger_color)


    def block_selected_ip(self):
        """Block the selected IP address"""
        if not is_admin():
            self.status_text.config(text="Restart as Administrator", foreground=self.danger_color)
            messagebox.showwarning("Privileges Required", 
                                 "Blocking IPs requires administrator privileges.")
            return
            
        selected = self.packet_tree.focus()
        if not selected:
            messagebox.showwarning("No Selection", "Please select a packet to block its IP")
            return
            
        packet_data = self.packet_tree.item(selected, 'values')
        ip_to_block = packet_data[2]  # Source IP
        
        if ip_to_block in self.blocked_ips:
            messagebox.showinfo("Already Blocked", f"IP {ip_to_block} is already blocked")
            return
            
        reason = tk.simpledialog.askstring("Block Reason", 
                                          f"Enter reason for blocking {ip_to_block}:",
                                          parent=self.root)
        if reason is None:
            return
            
        try:
            # Block IP using Windows firewall
            rule_name = f"NetSentinel_Block_{ip_to_block}"
            command = f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={ip_to_block}'
            subprocess.run(command, shell=True, check=True)
            
            self.blocked_ips.add(ip_to_block)
            
            self.firewall_tree.insert("", tk.END, values=(
                ip_to_block,
                "",  # DNS (not available here)
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                packet_data[4],  # Protocol
                reason
            ))
            
            self.status_text.config(text=f"Blocked IP: {ip_to_block}", foreground=self.success_color)
            messagebox.showinfo("Blocked", f"IP {ip_to_block} has been blocked")
            
        except Exception as e:
            messagebox.showerror("Block Error", f"Failed to block IP: {str(e)}")
            self.status_text.config(text="Block failed", foreground=self.danger_color)

    def unblock_selected_ip(self):
        """Unblock the selected IP address"""
        if not is_admin():
            self.status_text.config(text="Restart as Administrator", foreground=self.danger_color)
            messagebox.showwarning("Privileges Required", 
                                 "Unblocking IPs requires administrator privileges.")
            return
            
        selected = self.firewall_tree.focus()
        if not selected:
            messagebox.showwarning("No Selection", "Please select an IP to unblock")
            return
            
        ip_data = self.firewall_tree.item(selected, 'values')
        ip_to_unblock = ip_data[0]
        
        try:
            # Remove firewall rule
            rule_name = f"NetSentinel_Block_{ip_to_unblock}"
            command = f'netsh advfirewall firewall delete rule name="{rule_name}"'
            subprocess.run(command, shell=True, check=True)
            
            if ip_to_unblock in self.blocked_ips:
                self.blocked_ips.remove(ip_to_unblock)
            
            self.firewall_tree.delete(selected)
            
            self.status_text.config(text=f"Unblocked IP: {ip_to_unblock}", foreground=self.success_color)
            messagebox.showinfo("Unblocked", f"IP {ip_to_unblock} has been unblocked")
            
        except Exception as e:
            messagebox.showerror("Unblock Error", f"Failed to unblock IP: {str(e)}")
            self.status_text.config(text="Unblock failed", foreground=self.danger_color)

    def on_blocked_ip_select(self, event):
        """Handle selection of blocked IP"""
        selected = self.firewall_tree.focus()
        if selected:
            ip_data = self.firewall_tree.item(selected, 'values')
            details = f"IP Address: {ip_data[0]}\n"
            details += f"DNS: {ip_data[1]}\n"
            details += f"Blocked At: {ip_data[2]}\n"
            details += f"Protocol: {ip_data[3]}\n"
            details += f"Reason: {ip_data[4]}\n\n"
            details += "Status: Currently blocked in firewall"
            
            self.packet_details.delete(1.0, tk.END)
            self.packet_details.insert(tk.END, details)

    def export_blocked_ips(self):
        """Export blocked IPs to CSV file"""
        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv"), ("All Files", "*.*")],
            title="Save Blocked IPs As"
        )
        
        if file_path:
            try:
                with open(file_path, 'w', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(["IP Address", "DNS", "Blocked At", "Protocol", "Reason"])
                    
                    for child in self.firewall_tree.get_children():
                        writer.writerow(self.firewall_tree.item(child, 'values'))
                
                self.status_text.config(text=f"Blocked IPs exported to {file_path}", foreground=self.success_color)
            except Exception as e:
                messagebox.showerror("Export Error", f"Failed to export blocked IPs: {str(e)}")
                self.status_text.config(text="Export failed", foreground=self.danger_color)

    def clear_all_blocks(self):
        """Clear all blocked IPs"""
        if not is_admin():
            self.status_text.config(text="Restart as Administrator", foreground=self.danger_color)
            messagebox.showwarning("Privileges Required", 
                                 "Unblocking IPs requires administrator privileges.")
            return
            
        if not messagebox.askyesno("Confirm", "Are you sure you want to unblock all IPs?"):
            return
            
        try:
            # Remove all our firewall rules
            for ip in list(self.blocked_ips):
                rule_name = f"NetSentinel_Block_{ip}"
                command = f'netsh advfirewall firewall delete rule name="{rule_name}"'
                subprocess.run(command, shell=True, check=True)
            
            self.blocked_ips.clear()
            self.firewall_tree.delete(*self.firewall_tree.get_children())
            
            self.status_text.config(text="All IPs unblocked", foreground=self.success_color)
            messagebox.showinfo("Cleared", "All blocked IPs have been unblocked")
            
        except Exception as e:
            messagebox.showerror("Clear Error", f"Failed to clear blocks: {str(e)}")
            self.status_text.config(text="Clear failed", foreground=self.danger_color)

    def scan_network(self):
        """Scan the local network for devices"""
        self.status_text.config(text="Scanning network...", foreground=self.warning_color)
        
        # Clear existing devices
        self.device_tree.delete(*self.device_tree.get_children())
        
        # Get local IP range
        try:
            hostname = socket.gethostname()
            local_ip = socket.gethostbyname(hostname)
            ip_parts = local_ip.split('.')
            base_ip = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}."
            
            # Add the router/gateway (usually .1 or .254)
            router_ips = [f"{base_ip}1", f"{base_ip}254"]
            
            # Scan in a separate thread
            scan_thread = threading.Thread(target=self.perform_scan, args=(base_ip, router_ips), daemon=True)
            scan_thread.start()
            
        except Exception as e:
            messagebox.showerror("Scan Error", f"Failed to start scan: {str(e)}")
            self.status_text.config(text="Scan failed", foreground=self.danger_color)

    def perform_scan(self, base_ip, router_ips):
        """Perform the actual network scan"""
        try:
            # First scan the router IPs
            for ip in router_ips:
                self.scan_device(ip, is_router=True)
            
            # Then scan the rest of the network
            for i in range(1, 255):
                ip = f"{base_ip}{i}"
                if ip not in router_ips:  # Skip router IPs we already scanned
                    self.scan_device(ip)
            
            self.root.after(0, self.status_text.config, 
                        {"text": "Network scan completed", "foreground": self.success_color})
            
        except Exception as e:
            self.root.after(0, messagebox.showerror, "Scan Error", f"Scan failed: {str(e)}")
            self.root.after(0, self.status_text.config, 
                        {"text": "Scan failed", "foreground": self.danger_color})

    def scan_device(self, ip, is_router=False):
        """Scan a single device and add to the treeview"""
        try:
            # Skip our own IP
            if ip == socket.gethostbyname(socket.gethostname()):
                return
            
            # Use ping to check if host is up
            response = os.system(f"ping -n 1 -w 100 {ip} > nul")
            
            if response == 0:
                # Host is up - get MAC address
                mac = "00:00:00:00:00:00"
                try:
                    arp_output = subprocess.check_output(f"arp -a {ip}", shell=True).decode('utf-8', errors='ignore')
                    mac_match = re.search(r"([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})", arp_output)
                    if mac_match:
                        mac = mac_match.group(0)
                except:
                    pass
                
                # Get hostname if possible
                hostname = f"Host-{ip.split('.')[-1]}"
                if is_router:
                    hostname = "Router/Gateway"
                else:
                    try:
                        hostname = socket.gethostbyaddr(ip)[0]
                    except:
                        pass
                
                # Add to treeview
                self.root.after(0, self.add_device_to_tree, ip, mac, hostname, is_router)
                
        except Exception as e:
            print(f"Error scanning {ip}: {e}")

    def add_device_to_tree(self, ip, mac, hostname, is_router):
        """Add a device to the treeview"""
        status = "Online"
        if is_router:
            status = "Router"
        
        self.device_tree.insert("", tk.END, values=(
            ip,
            mac,
            hostname,
            status
        ))

    def refresh_devices(self):
        """Refresh the device list"""
        self.device_tree.delete(*self.device_tree.get_children())
        self.status_text.config(text="Device list refreshed", foreground=self.success_color)

    def export_devices(self):
        """Export devices to CSV file"""
        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv"), ("All Files", "*.*")],
            title="Save Devices As"
        )
        
        if file_path:
            try:
                with open(file_path, 'w', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(["IP Address", "MAC Address", "Hostname", "Status"])
                    
                    for child in self.device_tree.get_children():
                        writer.writerow(self.device_tree.item(child, 'values'))
                
                self.status_text.config(text=f"Devices exported to {file_path}", foreground=self.success_color)
            except Exception as e:
                messagebox.showerror("Export Error", f"Failed to export devices: {str(e)}")
                self.status_text.config(text="Export failed", foreground=self.danger_color)

    def update_time(self):
        """Update the time display"""
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.time_label.config(text=current_time)
        self.root.after(1000, self.update_time)

    def cleanup(self):
        """Clean up resources when closing the application"""
        # Stop packet capture if running
        if hasattr(self, 'capture_active') and self.capture_active:
            self.stop_packet_capture()
        
        # Unblock all IPs
        if hasattr(self, 'blocked_ips') and self.blocked_ips:
            self.clear_all_blocks()
        
        # Close socket
        if hasattr(self, 'sniffer_socket') and self.sniffer_socket:
            try:
                self.sniffer_socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                self.sniffer_socket.close()
            except:
                pass

if __name__ == "__main__":
    try:
        if not is_admin():
            # Re-run with admin rights
            ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, " ".join(sys.argv), None, 1)
            sys.exit()
        
        root = tk.Tk()
        app = NetSentinel(root)
        
        # Ensure cleanup when window is closed
        root.protocol("WM_DELETE_WINDOW", lambda: [app.cleanup(), root.destroy()])
        
        # Center the window
        root.update_idletasks()
        width = root.winfo_width()
        height = root.winfo_height()
        x = (root.winfo_screenwidth() // 2) - (width // 2)
        y = (root.winfo_screenheight() // 2) - (height // 2)
        root.geometry(f'1200x800+{x}+{y}')
        
        root.mainloop()
    except Exception as e:
        print(f"Failed to start application: {str(e)}")
        input("Press Enter to exit...")