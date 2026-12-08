import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import socket
import struct
import threading
import ipaddress
from datetime import datetime

class WirePython:
    def __init__(self, root):
        self.root = root
        self.root.title("WirePython - Network Packet Sniffer")
        self.root.geometry("1400x900")
        self.root.configure(bg='#f8f9fa')  # Light background
        
        # Sniffer control variables
        self.sniffing = False
        self.socket = None
        self.sniffer_thread = None
        self.packet_data = {}
        
        # Configure modern light theme styles
        self.configure_styles()
        
        # Create UI
        self.create_widgets()
        
    def configure_styles(self):
        style = ttk.Style()
        style.theme_use('clam')
        
        # Modern light color palette
        self.primary_color = '#0366d6'      # GitHub blue
        self.secondary_color = '#6f42c1'    # Purple accent
        self.accent_color = '#d73a49'       # GitHub red
        self.warning_color = '#f66a0a'      # Orange
        self.success_color = '#28a745'      # Green
        self.bg_color = '#f8f9fa'          # Light background
        self.card_bg = '#ffffff'           # White card background
        self.border_color = '#e1e4e8'       # Light border
        self.text_color = '#24292e'        # Dark text
        self.muted_text = '#586069'        # Muted text
        self.hover_bg = '#f1f8ff'          # Light blue hover
        
        # General styling with light theme
        style.configure('.', background=self.bg_color, foreground=self.text_color)
        style.configure('TFrame', background=self.bg_color)
        style.configure('TLabel', background=self.bg_color, foreground=self.text_color, 
                       font=('Segoe UI', 10))
        
        # Enhanced LabelFrame with modern card-like appearance
        style.configure('TLabelFrame', 
                       background=self.card_bg,
                       foreground=self.primary_color,
                       bordercolor=self.border_color,
                       lightcolor=self.card_bg,
                       darkcolor=self.card_bg,
                       relief='solid',
                       borderwidth=1,
                       font=('Segoe UI', 11, 'bold'))
        style.configure('TLabelframe.Label', 
                       background=self.card_bg, 
                       foreground=self.primary_color,
                       font=('Segoe UI', 11, 'bold'))
        
        # Enhanced buttons with modern styling
        style.configure('TButton', 
                       background=self.primary_color,
                       foreground='white',
                       bordercolor=self.primary_color,
                       lightcolor=self.primary_color,
                       darkcolor=self.primary_color,
                       font=('Segoe UI', 10, 'bold'),
                       padding=(12, 8),
                       relief='flat')
        style.map('TButton', 
                 background=[('active', '#0256cc'), ('disabled', '#d1d5da')],
                 foreground=[('disabled', '#959da5')])
        
        # Special themed buttons
        style.configure('Start.TButton', 
                       background=self.success_color,
                       foreground='white',
                       font=('Segoe UI', 10, 'bold'))
        style.map('Start.TButton', 
                 background=[('active', '#22863a')])
        
        style.configure('Stop.TButton', 
                       background=self.accent_color,
                       foreground='white',
                       font=('Segoe UI', 10, 'bold'))
        style.map('Stop.TButton', 
                 background=[('active', '#cb2431')])
        
        style.configure('Clear.TButton', 
                       background=self.warning_color,
                       foreground='white',
                       font=('Segoe UI', 10, 'bold'))
        style.map('Clear.TButton', 
                 background=[('active', '#e36209')])
        
        # Enhanced Combobox
        style.configure('TCombobox', 
                       fieldbackground=self.card_bg,
                       background=self.card_bg,
                       foreground=self.text_color,
                       selectbackground=self.hover_bg,
                       selectforeground=self.text_color,
                       bordercolor=self.border_color,
                       lightcolor=self.card_bg,
                       darkcolor=self.card_bg,
                       arrowcolor=self.text_color,
                       font=('Segoe UI', 9))
        
        # Enhanced Entry
        style.configure('TEntry', 
                       fieldbackground=self.card_bg,
                       foreground=self.text_color,
                       bordercolor=self.border_color,
                       lightcolor=self.card_bg,
                       darkcolor=self.card_bg,
                       insertcolor=self.text_color,
                       font=('Segoe UI', 9))
        
        # Enhanced Treeview with alternating row colors
        style.configure('Treeview', 
                       background=self.card_bg,
                       foreground=self.text_color,
                       fieldbackground=self.card_bg,
                       rowheight=28,
                       font=('Segoe UI', 9),
                       bordercolor=self.border_color,
                       lightcolor=self.card_bg,
                       darkcolor=self.card_bg)
        style.configure('Treeview.Heading', 
                       background=self.primary_color,
                       foreground='white',
                       font=('Segoe UI', 10, 'bold'),
                       relief='flat')
        style.map('Treeview', 
                 background=[('selected', self.hover_bg)],
                 foreground=[('selected', self.text_color)])
        
        # Enhanced Scrollbars
        style.configure('Vertical.TScrollbar', 
                       background=self.card_bg,
                       troughcolor=self.bg_color,
                       bordercolor=self.border_color,
                       arrowcolor=self.text_color,
                       darkcolor=self.card_bg,
                       lightcolor=self.card_bg)
        style.configure('Horizontal.TScrollbar', 
                       background=self.card_bg,
                       troughcolor=self.bg_color,
                       bordercolor=self.border_color,
                       arrowcolor=self.text_color,
                       darkcolor=self.card_bg,
                       lightcolor=self.card_bg)
        
        # Enhanced Notebook
        style.configure('TNotebook', 
                       background=self.card_bg,
                       bordercolor=self.border_color,
                       lightcolor=self.card_bg,
                       darkcolor=self.card_bg)
        style.configure('TNotebook.Tab', 
                       background=self.bg_color,
                       foreground=self.text_color,
                       padding=(12, 8),
                       font=('Segoe UI', 10))
        style.map('TNotebook.Tab', 
                 background=[('selected', self.card_bg), ('active', self.hover_bg)],
                 foreground=[('selected', self.primary_color)])
    
    def create_widgets(self):
        # Configure root grid weights for responsiveness
        self.root.grid_rowconfigure(1, weight=1)
        self.root.grid_columnconfigure(0, weight=1)
        
        # Enhanced Header with gradient-like effect
        header_frame = ttk.Frame(self.root, padding=(15, 10, 15, 10))
        header_frame.grid(row=0, column=0, sticky="ew")
        
        # Create a custom header background
        header_canvas = tk.Canvas(header_frame, height=70, bg=self.card_bg, highlightthickness=1, 
                                highlightbackground=self.border_color)
        header_canvas.pack(fill=tk.X)
        
        # Add title with modern styling
        title_label = tk.Label(header_canvas, text="🔍 WirePython", 
                              font=('Segoe UI', 15, 'bold'), 
                              fg=self.primary_color, bg=self.card_bg)
        title_label.place(x=20, y=12)
        
        subtitle_label = tk.Label(header_canvas, text="Advanced Network Packet Analyzer", 
                                font=('Segoe UI', 11), 
                                fg=self.muted_text, bg=self.card_bg)
        subtitle_label.place(x=20, y=42)
        
        # Status indicator
        self.status_indicator = tk.Canvas(header_canvas, width=12, height=12, 
                                        bg=self.card_bg, highlightthickness=0)
        self.status_indicator.place(x=350, y=25)
        self.status_indicator.create_oval(2, 2, 10, 10, fill=self.success_color, outline="")
        
        # Main container with enhanced styling and proper grid configuration
        main_frame = ttk.Frame(self.root, padding="15")
        main_frame.grid(row=1, column=0, sticky="nsew")
        main_frame.grid_rowconfigure(1, weight=1)
        main_frame.grid_columnconfigure(0, weight=1)
        
        # Enhanced Control panel
        control_frame = ttk.LabelFrame(main_frame, text="🎛️ Capture Controls", padding="15")
        control_frame.grid(row=0, column=0, sticky="ew", pady=(0, 15))
        control_frame.grid_columnconfigure(0, weight=1)
        
        # Create a grid layout for better organization
        control_grid = ttk.Frame(control_frame)
        control_grid.grid(row=0, column=0, sticky="ew")
        control_grid.grid_columnconfigure(1, weight=1)
        control_grid.grid_columnconfigure(3, weight=1)
        
        # Row 1: Interface and Protocol
        ttk.Label(control_grid, text="🌐 Interface:", 
                 font=('Segoe UI', 10, 'bold')).grid(row=0, column=0, sticky="w", padx=(0, 10), pady=5)
        self.interface_var = tk.StringVar()
        self.interface_combo = ttk.Combobox(control_grid, textvariable=self.interface_var, width=20)
        self.interface_combo.grid(row=0, column=1, padx=(0, 20), pady=5, sticky="ew")
        self.interface_combo['values'] = self.get_available_interfaces()
        if self.interface_combo['values']:
            self.interface_combo.current(0)
        
        ttk.Label(control_grid, text="📡 Protocol:", 
                 font=('Segoe UI', 10, 'bold')).grid(row=0, column=2, sticky="w", padx=(0, 10), pady=5)
        self.protocol_var = tk.StringVar(value="All")
        protocol_combo = ttk.Combobox(control_grid, textvariable=self.protocol_var, 
                                    state="readonly", width=15)
        protocol_combo.grid(row=0, column=3, padx=(0, 20), pady=5, sticky="ew")
        protocol_combo['values'] = ("All", "TCP", "UDP", "ICMP")
        
        # Row 2: IP Filter and Controls
        ttk.Label(control_grid, text="🔍 IP Filter:", 
                 font=('Segoe UI', 10, 'bold')).grid(row=1, column=0, sticky="w", padx=(0, 10), pady=5)
        self.ip_filter_var = tk.StringVar()
        ttk.Entry(control_grid, textvariable=self.ip_filter_var, width=20).grid(row=1, column=1, padx=(0, 20), pady=5, sticky="ew")
        
        # Control buttons with enhanced styling
        button_frame = ttk.Frame(control_grid)
        button_frame.grid(row=1, column=2, columnspan=2, sticky="ew", padx=(0, 0), pady=5)
        
        self.start_button = ttk.Button(button_frame, text="▶️ START CAPTURE", 
                                     command=self.start_sniffing, style='Start.TButton')
        self.start_button.pack(side=tk.LEFT, padx=(0, 10))
        
        self.stop_button = ttk.Button(button_frame, text="⏹️ STOP CAPTURE", 
                                    command=self.stop_sniffing, style='Stop.TButton', state=tk.DISABLED)
        self.stop_button.pack(side=tk.LEFT, padx=(0, 10))
        
        self.clear_button = ttk.Button(button_frame, text="🗑️ CLEAR", 
                                     command=self.clear_output, style='Clear.TButton')
        self.clear_button.pack(side=tk.LEFT)
        
        # Enhanced Packet display area with proper grid configuration
        display_frame = ttk.Frame(main_frame)
        display_frame.grid(row=1, column=0, sticky="nsew")
        display_frame.grid_rowconfigure(0, weight=1)
        display_frame.grid_columnconfigure(0, weight=2)  # Packet list gets more space
        display_frame.grid_columnconfigure(1, weight=1)  # Details panel
        
        # Enhanced Packet list
        packet_list_frame = ttk.LabelFrame(display_frame, text="📊 Packet List", padding="10")
        packet_list_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        packet_list_frame.grid_rowconfigure(0, weight=1)
        packet_list_frame.grid_columnconfigure(0, weight=1)
        
        self.packet_tree = ttk.Treeview(packet_list_frame, 
                                      columns=("No", "Time", "Source", "Destination", "Protocol", "Length", "Info"), 
                                      show="headings")
        
        # Configure columns with enhanced styling
        columns = {
            "No": {"width": 60, "anchor": tk.CENTER, "text": "📋 No"},
            "Time": {"width": 120, "anchor": tk.W, "text": "⏰ Time"},
            "Source": {"width": 150, "anchor": tk.W, "text": "📤 Source"},
            "Destination": {"width": 150, "anchor": tk.W, "text": "📥 Destination"},
            "Protocol": {"width": 90, "anchor": tk.CENTER, "text": "🔧 Protocol"},
            "Length": {"width": 80, "anchor": tk.CENTER, "text": "📏 Length"},
            "Info": {"width": 250, "anchor": tk.W, "text": "ℹ️ Info"}
        }
        
        for col, settings in columns.items():
            self.packet_tree.heading(col, text=settings["text"], anchor=settings["anchor"])
            self.packet_tree.column(col, width=settings["width"], minwidth=50, anchor=settings["anchor"])
        
        # Add enhanced scrollbars
        y_scroll = ttk.Scrollbar(packet_list_frame, orient=tk.VERTICAL, command=self.packet_tree.yview)
        self.packet_tree.configure(yscroll=y_scroll.set)
        x_scroll = ttk.Scrollbar(packet_list_frame, orient=tk.HORIZONTAL, command=self.packet_tree.xview)
        self.packet_tree.configure(xscroll=x_scroll.set)
        
        # Grid layout with proper weights
        self.packet_tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        
        # Enhanced Packet details
        details_frame = ttk.LabelFrame(display_frame, text="🔍 Packet Analysis", padding="10")
        details_frame.grid(row=0, column=1, sticky="nsew")
        details_frame.grid_rowconfigure(0, weight=1)
        details_frame.grid_columnconfigure(0, weight=1)
        
        # Create enhanced notebook for different detail views
        self.details_notebook = ttk.Notebook(details_frame)
        self.details_notebook.grid(row=0, column=0, sticky="nsew")
        
        # Enhanced Hex dump tab
        hex_tab = ttk.Frame(self.details_notebook)
        self.details_notebook.add(hex_tab, text="🔢 Hex View")
        hex_tab.grid_rowconfigure(0, weight=1)
        hex_tab.grid_columnconfigure(0, weight=1)
        
        self.hex_text = scrolledtext.ScrolledText(
            hex_tab, 
            wrap=tk.WORD, 
            bg=self.card_bg,
            fg=self.text_color,
            insertbackground=self.primary_color,
            selectbackground=self.hover_bg,
            selectforeground=self.text_color,
            font=('Consolas', 10),
            borderwidth=1,
            relief='solid',
            highlightthickness=0
        )
        self.hex_text.grid(row=0, column=0, sticky="nsew")
        
        # Enhanced Parsed view tab
        parsed_tab = ttk.Frame(self.details_notebook)
        self.details_notebook.add(parsed_tab, text="📋 Parsed View")
        parsed_tab.grid_rowconfigure(0, weight=1)
        parsed_tab.grid_columnconfigure(0, weight=1)
        
        self.parsed_text = scrolledtext.ScrolledText(
            parsed_tab, 
            wrap=tk.WORD, 
            bg=self.card_bg,
            fg=self.text_color,
            insertbackground=self.primary_color,
            selectbackground=self.hover_bg,
            selectforeground=self.text_color,
            font=('Segoe UI', 10),
            borderwidth=1,
            relief='solid',
            highlightthickness=0
        )
        self.parsed_text.grid(row=0, column=0, sticky="nsew")
        
        # Bind treeview selection
        self.packet_tree.bind("<<TreeviewSelect>>", self.show_packet_details)
        
        # Enhanced Status bar
        status_frame = ttk.Frame(self.root)
        status_frame.grid(row=2, column=0, sticky="ew")
        
        status_canvas = tk.Canvas(status_frame, height=35, bg=self.card_bg, highlightthickness=1,
                                highlightbackground=self.border_color)
        status_canvas.pack(fill=tk.X)
        
        self.status_var = tk.StringVar(value="🟢 Ready - Waiting for capture to start")
        self.status_label = tk.Label(status_canvas, textvariable=self.status_var, 
                                   bg=self.card_bg, fg=self.text_color,
                                   font=('Segoe UI', 9, 'bold'), anchor=tk.W)
        self.status_label.place(x=15, y=10)
        
        # Packet counter
        self.packet_counter = 0
    
    def get_available_interfaces(self):
        """Get available network interfaces"""
        try:
            hostname = socket.gethostname()
            ip_address = socket.gethostbyname(hostname)
            return [f"{ip_address} (default)"]
        except:
            return ["Default Interface"]
    
    def start_sniffing(self):
        if self.sniffing:
            return
            
        try:
            # Create raw socket
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            
            # Bind to the selected interface
            self.socket.bind((self.get_interface_ip(), 0))
            
            # Include IP headers
            self.socket.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            
            # Enable promiscuous mode
            self.socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            
            self.sniffing = True
            self.sniffer_thread = threading.Thread(target=self.sniff_packets, daemon=True)
            self.sniffer_thread.start()
            
            # Update UI with enhanced styling
            self.start_button.config(state=tk.DISABLED)
            self.stop_button.config(state=tk.NORMAL)
            self.status_var.set("🔴 LIVE - Capturing network packets...")
            self.status_indicator.delete("all")
            self.status_indicator.create_oval(2, 2, 10, 10, fill=self.accent_color, outline="")
            
        except Exception as e:
            messagebox.showerror("❌ Error", f"Failed to start capture:\n{str(e)}")
            if self.socket:
                self.socket.close()
                self.socket = None

    def get_interface_ip(self):
        """Get IP address of the selected interface"""
        try:
            interface = self.interface_var.get().split()[0]
            if interface == "Default":
                return "0.0.0.0"
            return interface
        except:
            return "0.0.0.0"
    
    def stop_sniffing(self):
        """Stop packet sniffing"""
        if not self.sniffing:
            return
            
        self.sniffing = False
        
        # Disable promiscuous mode
        if self.socket:
            try:
                self.socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except:
                pass
            self.socket.close()
            self.socket = None
        
        # Update UI with enhanced styling
        self.start_button.config(state=tk.NORMAL)
        self.stop_button.config(state=tk.DISABLED)
        self.status_var.set(f"⏹️ STOPPED - Capture complete. {self.packet_counter} packets analyzed")
        self.status_indicator.delete("all")
        self.status_indicator.create_oval(2, 2, 10, 10, fill=self.warning_color, outline="")
    
    def sniff_packets(self):
        """Main packet sniffing loop"""
        while self.sniffing:
            try:
                # Receive packet
                packet = self.socket.recvfrom(65535)[0]
                
                # Process packet in the main thread
                self.root.after(0, self.process_packet, packet)
                
            except Exception as e:
                if self.sniffing:  # Only show error if we're still supposed to be sniffing
                    self.root.after(0, lambda: messagebox.showerror("❌ Error", f"Error receiving packet:\n{str(e)}"))
                    self.root.after(0, self.stop_sniffing)
    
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
            src_ip = socket.inet_ntoa(iph[8])
            dest_ip = socket.inet_ntoa(iph[9])
            
            # Check IP filter
            ip_filter = self.ip_filter_var.get().strip()
            if ip_filter:
                try:
                    if not (ipaddress.ip_address(src_ip) in ipaddress.ip_network(ip_filter, strict=False) or 
                       ipaddress.ip_address(dest_ip) in ipaddress.ip_network(ip_filter, strict=False)):
                        return
                except ValueError:
                    pass  # Invalid filter - ignore
            
            # Protocol name with enhanced styling
            protocol_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
            protocol_name = protocol_map.get(protocol, "Other")
            
            # Check protocol filter
            protocol_filter = self.protocol_var.get()
            if protocol_filter != "All" and protocol_name != protocol_filter:
                return
            
            # Get transport layer protocol
            transport_protocol = None
            transport_offset = iph_length
            
            if protocol == 6:  # TCP
                tcp_header = packet[transport_offset:transport_offset+20]
                tcph = struct.unpack('!HHLLBBHHH', tcp_header)
                src_port = tcph[0]
                dest_port = tcph[1]
                transport_protocol = f"TCP {src_port} → {dest_port}"
            elif protocol == 17:  # UDP
                udp_header = packet[transport_offset:transport_offset+8]
                udph = struct.unpack('!HHHH', udp_header)
                src_port = udph[0]
                dest_port = udph[1]
                transport_protocol = f"UDP {src_port} → {dest_port}"
            elif protocol == 1:  # ICMP
                transport_protocol = "ICMP"
            else:
                transport_protocol = f"Protocol {protocol}"
            
            # Packet info
            packet_length = len(packet)
            timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            
            # Add to packet list with enhanced formatting
            self.packet_counter += 1
            item_id = self.packet_tree.insert("", tk.END, values=(
                self.packet_counter,
                timestamp,
                src_ip,
                dest_ip,
                protocol_name,
                f"{packet_length} B",
                transport_protocol
            ))
            
            # Store packet data in dictionary using item_id as key
            self.packet_data[item_id] = packet
            
            # Auto-scroll to new packet
            self.packet_tree.see(item_id)
            self.status_var.set(f"🔴 LIVE - Capturing... {self.packet_counter} packets analyzed")
            
        except Exception as e:
            print(f"Error processing packet: {e}")
    
    def show_packet_details(self, event):
        """Show details of the selected packet"""
        selected_item = self.packet_tree.selection()
        if not selected_item:
            return
            
        item_id = selected_item[0]
        packet = self.packet_data.get(item_id)
        if not packet:
            return
            
        self.hex_text.delete(1.0, tk.END)
        self.parsed_text.delete(1.0, tk.END)
        
        try:
            # Enhanced Hex dump
            self.hex_text.insert(tk.END, self.hex_dump(packet))
            
            # Enhanced Parsed view
            self.parsed_text.insert(tk.END, self.get_parsed_packet_details(packet))
            
        except Exception as e:
            self.parsed_text.insert(tk.END, f"\n❌ Error displaying packet details: {str(e)}")
    
    def get_parsed_packet_details(self, packet):
        """Generate formatted packet details for parsed view with enhanced styling"""
        details = []
        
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
        
        # Enhanced IP Header details with modern styling
        details.append("┌──────────────────────────────┐")
        details.append("│            🌐 IP HEADER                 │")
        details.append("├──────────────────────────────┤")
        details.append(f"│ Version:        IPv{version}                 │")
        details.append(f"│ Header Length:  {iph_length} bytes              │")
        details.append(f"│ TTL:            {ttl}                    │")
        details.append(f"│ Protocol:       {protocol} ({self.protocol_num_to_name(protocol)})          │")
        details.append(f"│ Source IP:      {src_ip:<15} │")
        details.append(f"│ Destination IP: {dest_ip:<15} │")
        details.append("└──────────────────────────────┘\n")
        
        # Enhanced Transport layer details
        if protocol == 6:  # TCP
            tcp_header = packet[iph_length:iph_length+20]
            tcph = struct.unpack('!HHLLBBHHH', tcp_header)
            
            details.append("┌──────────────────────────────┐")
            details.append("│            🔧 TCP HEADER                │")
            details.append("├──────────────────────────────┤")
            details.append(f"│ Source Port:      {tcph[0]:<15} │")
            details.append(f"│ Destination Port: {tcph[1]:<15} │")
            details.append(f"│ Sequence Number:  {tcph[2]:<15} │")
            details.append(f"│ Ack Number:       {tcph[3]:<15} │")
            details.append(f"│ Data Offset:      {tcph[4] >> 4} words          │")
            details.append(f"│ Flags:            {tcph[5] & 0x3F:<15} │")
            details.append("└──────────────────────────────┘")
            
        elif protocol == 17:
                        # UDP Header details
            udp_header = packet[iph_length:iph_length+8]
            udph = struct.unpack('!HHHH', udp_header)
            
            details.append("┌──────────────────────────────┐")
            details.append("│            📡 UDP HEADER                │")
            details.append("├──────────────────────────────┤")
            details.append(f"│ Source Port:      {udph[0]:<15} │")
            details.append(f"│ Destination Port: {udph[1]:<15} │")
            details.append(f"│ Length:           {udph[2]:<15} │")
            details.append(f"│ Checksum:         {udph[3]:<15} │")
            details.append("└──────────────────────────────┘")
        
        elif protocol == 1:  # ICMP
            details.append("┌──────────────────────────────┐")
            details.append("│            🔔 ICMP HEADER               │")
            details.append("├──────────────────────────────┤")
            details.append("│ Type:             ICMP Packet       │")
            details.append("│ Protocol:         Internet Control  │")
            details.append("│ Message Protocol: Control Protocol  │")
            details.append("└──────────────────────────────┘")
        
        # Add packet summary
        details.append(f"\n📊 PACKET SUMMARY")
        details.append(f"├─ Total Length:    {len(packet)} bytes")
        details.append(f"├─ IP Header Size:  {iph_length} bytes")
        details.append(f"├─ Protocol Type:   {self.protocol_num_to_name(protocol)}")
        details.append(f"└─ Data Payload:    {len(packet) - iph_length} bytes")
        
        return "\n".join(details)
    
    def protocol_num_to_name(self, protocol_num):
        """Convert protocol number to name"""
        protocol_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
        return protocol_map.get(protocol_num, f"Unknown ({protocol_num})")
    
    def hex_dump(self, data):
        """Create an enhanced hex dump of the data"""
        hex_dump = []
        hex_dump.append("🔢 HEX DUMP - Raw Packet Data\n")
        hex_dump.append("     Offset  00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F  ASCII")
        hex_dump.append("     ══════  ═══════════════════════════════════════════════  ════════════════")
        
        for i in range(0, len(data), 16):
            chunk = data[i:i+16]
            hex_str = ' '.join(f"{b:02X}" for b in chunk)
            # Pad hex string to maintain alignment
            hex_str = hex_str.ljust(47)
            ascii_str = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in chunk)
            hex_dump.append(f"     {i:04X}:  {hex_str}  {ascii_str}")
            
        hex_dump.append(f"\n📊 Total Bytes: {len(data)}")
        return '\n'.join(hex_dump)
    
    def clear_output(self):
        """Clear captured packets with enhanced confirmation"""
        if self.packet_counter > 0:
            result = messagebox.askyesno("🗑️ Clear Packets", 
                                       f"Are you sure you want to clear all {self.packet_counter} captured packets?")
            if not result:
                return
        
        self.packet_tree.delete(*self.packet_tree.get_children())
        self.hex_text.delete(1.0, tk.END)
        self.parsed_text.delete(1.0, tk.END)
        self.packet_counter = 0
        self.packet_data.clear()
        self.status_var.set("🟢 Ready - All packets cleared")
        self.status_indicator.delete("all")
        self.status_indicator.create_oval(2, 2, 10, 10, fill=self.success_color, outline="")
        
        # Add placeholder text to detail views
        self.hex_text.insert(tk.END, "🔢 HEX VIEW\n\nSelect a packet from the list above to view its hexadecimal representation.")
        self.parsed_text.insert(tk.END, "📋 PARSED VIEW \n\nSelect a packet from the list above to view its detailed analysis.")
    
    def on_closing(self):
        """Handle window closing with enhanced confirmation"""
        if self.sniffing:
            result = messagebox.askyesno("⚠️ Confirm Exit", 
                                       "Packet capture is currently active. Stop capture and exit?")
            if not result:
                return
        
        self.stop_sniffing()
        self.root.destroy()

if __name__ == "__main__":
    root = tk.Tk()
    app = WirePython(root)
    root.protocol("WM_DELETE_WINDOW", app.on_closing)
    
    # Set window icon and additional properties
    try:
        root.iconbitmap(default="")  # You can add an icon file path here
    except:
        pass
    
    # Set minimum window size
    root.minsize(1200, 750)
    
    # Center the window on screen
    root.update_idletasks()
    width = root.winfo_width()
    height = root.winfo_height()
    x = (root.winfo_screenwidth() // 2) - (width // 2)
    y = (root.winfo_screenheight() // 2) - (height // 2)
    root.geometry(f'{width}x{height}+{x}+{y}')
    
    # Add initial placeholder text
    app.hex_text.insert(tk.END, "🔢 HEX VIEW\n\nSelect a packet from the list above to view its hexadecimal representation.")
    app.parsed_text.insert(tk.END, "📋 PARSED VIEW\n\nSelect a packet from the list above to view its detailed analysis.")
    
    root.mainloop()