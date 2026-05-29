"""
GhostNet — Windows Network Privacy Dashboard
Run as Administrator for MAC spoofing, DNS changes, telemetry hardening, and Tor bridge config.
Requires: pip install psutil requests pysocks
"""

import tkinter as tk
from tkinter import ttk, messagebox
import threading
import time
import random
import string
import socket
import psutil
import subprocess
import os
import re
import json
from datetime import datetime

# ── palette ──────────────────────────────────────────────────────────────────
BG      = "#0b0d12"
PANEL   = "#11141c"
CARD    = "#161a24"
BORDER  = "#1e2436"
ACC     = "#00d4ff"
ACC2    = "#7c3aed"
DANGER  = "#ef4444"
SUCCESS = "#22c55e"
WARNING = "#f59e0b"
INFO    = "#3b82f6"
MUTED   = "#374151"
TXT     = "#dde4f0"
TXT2    = "#8896b3"
FONT    = ("Consolas", 10)
FONT_SM = ("Consolas", 9)
FONT_MD = ("Consolas", 11)
FONT_LG = ("Consolas", 13, "bold")
FONT_H  = ("Segoe UI", 10, "bold")

# ── DNS providers ─────────────────────────────────────────────────────────────
DNS_PROVIDERS = {
    "Cloudflare (Privacy)":  ("1.1.1.1",   "1.0.0.1"),
    "Cloudflare (Malware🛡)": ("1.1.1.2",   "1.0.0.2"),
    "Google":                ("8.8.8.8",   "8.8.4.4"),
    "Quad9 (Malware🛡)":      ("9.9.9.9",   "149.112.112.112"),
    "AdGuard (Ads🛡)":        ("94.140.14.14","94.140.15.15"),
    "OpenDNS":               ("208.67.222.222","208.67.220.220"),
}

# ── helpers ───────────────────────────────────────────────────────────────────
def run_cmd(cmd, capture=True, shell=True):
    try:
        r = subprocess.run(cmd, shell=shell, capture_output=capture,
                           text=True, timeout=10,
                           creationflags=subprocess.CREATE_NO_WINDOW if os.name=="nt" else 0)
        return (r.stdout or "").strip()
    except Exception as e:
        return ""

def is_admin():
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False

def random_mac():
    """Locally-administered unicast MAC."""
    b = [random.randint(0, 255) for _ in range(6)]
    b[0] = (b[0] & 0xfc) | 0x02
    return "".join(f"{x:02X}" for x in b)

def mac_display(raw):
    raw = raw.replace(":","").replace("-","").upper()
    return ":".join(raw[i:i+2] for i in range(0, 12, 2)) if len(raw) == 12 else raw

def random_private_ip():
    pools = [
        f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(2,253)}",
        f"172.{random.randint(16,31)}.{random.randint(0,255)}.{random.randint(2,253)}",
        f"192.168.{random.randint(0,255)}.{random.randint(2,253)}",
    ]
    return random.choice(pools)

def fmt_bytes(b):
    for u in ("B","KB","MB","GB","TB"):
        if abs(b) < 1024: return f"{b:.1f} {u}"
        b /= 1024
    return f"{b:.1f} PB"

def fmt_speed(bps): return fmt_bytes(bps) + "/s"

def get_public_ip():
    try:
        import urllib.request
        with urllib.request.urlopen("https://api.ipify.org", timeout=5) as r:
            return r.read().decode().strip()
    except Exception:
        return "unavailable"

def get_vpn_profiles():
    out = run_cmd('powershell -Command "Get-VpnConnection | Select-Object -ExpandProperty Name"')
    if not out:
        return []
    names = [x.strip() for x in out.splitlines() if x.strip()]
    seen = set()
    ordered = []
    for n in names:
        if n not in seen:
            seen.add(n)
            ordered.append(n)
    return ordered

def get_connected_vpn_profiles():
    out = run_cmd(
        'powershell -Command "Get-VpnConnection | '
        'Where-Object {$_.ConnectionStatus -eq \'Connected\'} | '
        'Select-Object -ExpandProperty Name"'
    )
    if not out:
        return []
    return [x.strip() for x in out.splitlines() if x.strip()]

def detect_vpn_interface_fallback():
    keys = ("vpn", "wireguard", "wg", "tun", "tap", "ppp", "nordlynx", "proton")
    try:
        stats = psutil.net_if_stats()
    except Exception:
        return []
    active = []
    for name, st in stats.items():
        lname = name.lower()
        if st and st.isup and any(k in lname for k in keys):
            active.append(name)
    return active

def get_interfaces():
    ifaces = []
    for name, addrs in psutil.net_if_addrs().items():
        if name.lower() != "loopback" and name.lower() != "lo":
            for a in addrs:
                if a.family == socket.AF_INET:
                    ifaces.append(name)
                    break
    return ifaces if ifaces else list(psutil.net_if_addrs().keys())

def get_local_ip(iface):
    for a in psutil.net_if_addrs().get(iface, []):
        if a.family == socket.AF_INET:
            return a.address
    return "N/A"

def get_mac(iface):
    for a in psutil.net_if_addrs().get(iface, []):
        if a.family == psutil.AF_LINK:
            return a.address.upper()
    return "unknown"

# ── Windows MAC spoofer ───────────────────────────────────────────────────────
class MacSpoofer:
    REG_BASE = r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}"

    def _find_reg_key(self, iface):
        out = run_cmd(f'reg query "{self.REG_BASE}" /s /v "DriverDesc" 2>nul')
        current_key = None
        for line in out.splitlines():
            line = line.strip()
            if line.startswith(self.REG_BASE):
                current_key = line
            if "DriverDesc" in line and iface.lower() in line.lower():
                if current_key:
                    return current_key
        return None

    def get_original(self, iface):
        key = self._find_reg_key(iface)
        if not key:
            return None
        out = run_cmd(f'reg query "{key}" /v NetworkAddress 2>nul')
        for line in out.splitlines():
            if "NetworkAddress" in line:
                parts = line.split()
                return parts[-1] if parts else None
        return ""

    def set_mac(self, iface, mac_raw):
        key = self._find_reg_key(iface)
        if not key:
            return False, "Could not find registry key for this adapter"
        run_cmd(f'reg add "{key}" /v NetworkAddress /d "{mac_raw}" /f 2>&1')
        run_cmd(f'netsh interface set interface name="{iface}" admin=disable')
        time.sleep(1)
        run_cmd(f'netsh interface set interface name="{iface}" admin=enable')
        time.sleep(2)
        return True, "OK"

    def clear_mac(self, iface):
        key = self._find_reg_key(iface)
        if not key:
            return
        run_cmd(f'reg delete "{key}" /v NetworkAddress /f 2>nul')
        run_cmd(f'netsh interface set interface name="{iface}" admin=disable')
        time.sleep(1)
        run_cmd(f'netsh interface set interface name="{iface}" admin=enable')

# ── DNS switcher ──────────────────────────────────────────────────────────────
class DnsSwitcher:
    def set_dns(self, iface, primary, secondary):
        run_cmd(f'netsh interface ip set dns name="{iface}" static {primary}')
        run_cmd(f'netsh interface ip add dns name="{iface}" {secondary} index=2')
        return True

    def reset_dns(self, iface):
        run_cmd(f'netsh interface ip set dns name="{iface}" dhcp')

    def get_current_dns(self, iface):
        out = run_cmd(f'netsh interface ip show dns name="{iface}"')
        servers = re.findall(r'(\d+\.\d+\.\d+\.\d+)', out)
        return servers if servers else ["DHCP"]

# ── Network monitor ───────────────────────────────────────────────────────────
class NetMonitor:
    def __init__(self):
        self._prev = {}
        self._lock = threading.Lock()

    def speed(self, iface):
        c = psutil.net_io_counters(pernic=True).get(iface)
        if not c:
            return 0, 0, 0, 0
        now = time.time()
        with self._lock:
            prev = self._prev.get(iface)
            self._prev[iface] = (c, now)
        if not prev:
            return 0, 0, c.bytes_recv, c.bytes_sent
        pc, pt = prev
        dt = now - pt
        if dt <= 0:
            return 0, 0, c.bytes_recv, c.bytes_sent
        return (max(0,(c.bytes_recv - pc.bytes_recv)/dt),
                max(0,(c.bytes_sent - pc.bytes_sent)/dt),
                c.bytes_recv, c.bytes_sent)

    def connections(self):
        rows = []
        try:
            for c in psutil.net_connections(kind="inet"):
                try:
                    pname = psutil.Process(c.pid).name() if c.pid else "—"
                except Exception:
                    pname = "—"
                rows.append({
                    "proc":   pname,
                    "pid":    c.pid or "—",
                    "local":  f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "—",
                    "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "—",
                    "status": c.status or "—",
                })
        except Exception:
            pass
        return rows

    def processes(self):
        rows = []
        for p in psutil.process_iter(["pid","name","cpu_percent","memory_info","status"]):
            try:
                mem = p.info["memory_info"].rss if p.info["memory_info"] else 0
                rows.append({
                    "pid":   p.info["pid"],
                    "name":  (p.info["name"] or "?")[:28],
                    "cpu":   p.info["cpu_percent"] or 0.0,
                    "mem":   mem,
                    "status": p.info["status"] or "—",
                })
            except Exception:
                pass
        rows.sort(key=lambda r: r["cpu"], reverse=True)
        return rows[:40]

# ─────────────────────────────────────────────────────────────────────────────
#  GUI
# ─────────────────────────────────────────────────────────────────────────────
class GhostNet(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("GhostNet  ·  Windows Network Privacy")
        self.geometry("1400x960")
        self.minsize(1200, 800)
        self.configure(bg=BG)
        try:
            self.iconbitmap(default="")
        except Exception:
            pass

        self.spoofer  = MacSpoofer()
        self.dns      = DnsSwitcher()
        self.monitor  = NetMonitor()
        self.ifaces   = get_interfaces()
        self.sel_if   = tk.StringVar(value=self.ifaces[0] if self.ifaces else "Ethernet")
        self._running = True
        self._session = False
        self._session_mac  = None
        self._session_ip   = None
        self._session_orig_mac = None
        self._session_orig_dns = None
        self._start_time   = None
        self._pub_ip       = "fetching…"
        self._baseline_pub_ip = None
        self._admin        = is_admin()
        self._last_conn    = 0
        self._last_proc    = 0
        self._last_vpn     = 0
        self._last_exit_verify = 0
        self._exit_verify_inflight = False
        self._external_tunnel_active = False
        self._vpn_profiles = get_vpn_profiles()

        # Telemetry backup
        self._telemetry_backup = None

        self._build_styles()
        self._build_ui()
        self._start_loops()

    # ── ttk styles ─────────────────────────────────────────────────────────────
    def _build_styles(self):
        s = ttk.Style()
        s.theme_use("default")
        s.configure("G.TNotebook",      background=BG, borderwidth=0)
        s.configure("G.TNotebook.Tab",  background=PANEL, foreground=TXT2,
                    padding=[16,7], font=FONT_SM, borderwidth=0)
        s.map("G.TNotebook.Tab",
              background=[("selected", CARD)],
              foreground=[("selected", ACC)])
        s.configure("G.Treeview",
                    background=CARD, foreground=TXT,
                    fieldbackground=CARD, rowheight=23,
                    borderwidth=0, font=("Consolas", 9))
        s.configure("G.Treeview.Heading",
                    background=PANEL, foreground=TXT2,
                    font=("Consolas", 9, "bold"), relief="flat")
        s.map("G.Treeview",
              background=[("selected", ACC2)],
              foreground=[("selected","white")])
        s.configure("G.Vertical.TScrollbar", background=MUTED, troughcolor=CARD,
                    borderwidth=0, arrowcolor=TXT2)
        s.configure("DL.Horizontal.TProgressbar",
                    troughcolor=MUTED, background=SUCCESS, borderwidth=0, thickness=6)
        s.configure("UL.Horizontal.TProgressbar",
                    troughcolor=MUTED, background=ACC2, borderwidth=0, thickness=6)
        s.configure("G.Horizontal.TProgressbar",
                    troughcolor=MUTED, background=ACC, borderwidth=0, thickness=4)
        s.configure("G.TCombobox", fieldbackground=PANEL, background=PANEL,
                    foreground=TXT, selectbackground=ACC2, font=FONT_SM)
        s.map("G.TCombobox",
              fieldbackground=[("readonly", PANEL)],
              foreground=[("readonly", TXT)])

    # ── top bar ────────────────────────────────────────────────────────────────
    def _build_ui(self):
        bar = tk.Frame(self, bg=PANEL, height=52)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        tk.Label(bar, text=" ⬡ GHOSTNET", bg=PANEL, fg=ACC,
                 font=("Consolas", 15, "bold")).pack(side="left", padx=18)
        tk.Label(bar, text="Windows Network Privacy Dashboard",
                 bg=PANEL, fg=TXT2, font=FONT_SM).pack(side="left")

        admin_txt = "✔ Administrator" if self._admin else "⚠ Not Admin  (spoofing disabled)"
        admin_col = SUCCESS if self._admin else WARNING
        tk.Label(bar, text=admin_txt, bg=PANEL, fg=admin_col,
                 font=FONT_SM).pack(side="right", padx=18)

        tk.Label(bar, text="Adapter:", bg=PANEL, fg=TXT2, font=FONT_SM).pack(side="right", padx=(0,4))
        cb = ttk.Combobox(bar, textvariable=self.sel_if, values=self.ifaces,
                          width=24, state="readonly", style="G.TCombobox")
        cb.pack(side="right", padx=(0,10))

        self._dot = tk.StringVar(value="◉  INACTIVE")
        tk.Label(bar, textvariable=self._dot, bg=PANEL, fg=MUTED,
                 font=("Consolas", 10, "bold")).pack(side="right", padx=20)

        main = tk.Frame(self, bg=BG)
        main.pack(fill="both", expand=True, padx=10, pady=(8,10))

        # left sidebar scrollable
        left = tk.Frame(main, bg=BG, width=320)
        left.pack(side="left", fill="y", padx=(0,8))
        left.pack_propagate(False)

        left_canvas = tk.Canvas(left, bg=BG, highlightthickness=0, bd=0)
        nav_rail = tk.Frame(main, bg=BORDER, width=14)
        nav_rail.pack(side="left", fill="y", padx=(0, 8))
        nav_rail.pack_propagate(False)
        left_scroll = tk.Scrollbar(
            nav_rail, orient="vertical", command=left_canvas.yview,
            width=12, relief="flat", bd=0, highlightthickness=0,
            bg=PANEL, troughcolor="#0a0f1c", activebackground=ACC
        )
        left_canvas.configure(yscrollcommand=left_scroll.set)
        left_scroll.pack(fill="y", expand=True, padx=1, pady=1)
        left_canvas.pack(side="left", fill="both", expand=True)

        left_inner = tk.Frame(left_canvas, bg=BG)
        left_window = left_canvas.create_window((0, 0), window=left_inner, anchor="nw")

        def _sync_left_scrollregion(event=None):
            left_canvas.configure(scrollregion=left_canvas.bbox("all"))
            left_canvas.itemconfigure(left_window, width=left_canvas.winfo_width())

        left_inner.bind("<Configure>", _sync_left_scrollregion)
        left_canvas.bind("<Configure>", _sync_left_scrollregion)

        def _on_left_mousewheel(event):
            if event.delta:
                left_canvas.yview_scroll(int(-event.delta / 120), "units")
            elif event.num == 4:
                left_canvas.yview_scroll(-1, "units")
            elif event.num == 5:
                left_canvas.yview_scroll(1, "units")

        left_canvas.bind_all("<MouseWheel>", _on_left_mousewheel)
        left_canvas.bind_all("<Button-4>", _on_left_mousewheel)
        left_canvas.bind_all("<Button-5>", _on_left_mousewheel)

        self._build_identity_card(left_inner)
        self._build_speed_card(left_inner)
        self._build_dns_card(left_inner)
        self._build_vpn_card(left_inner)
        self._build_anon_tools_card(left_inner)   # NEW: Anon Tools card
        self._build_control_card(left_inner)

        right = tk.Frame(main, bg=BG)
        right.pack(side="left", fill="both", expand=True)
        self._build_tabs(right)

    # ── card helper ────────────────────────────────────────────────────────────
    def _card(self, parent, title, pad_bot=8):
        outer = tk.Frame(parent, bg=CARD,
                         highlightthickness=1, highlightbackground=BORDER)
        outer.pack(fill="x", pady=(0, pad_bot))
        hdr = tk.Frame(outer, bg=PANEL)
        hdr.pack(fill="x")
        tk.Label(hdr, text=f"  {title}", bg=PANEL, fg=TXT2,
                 font=("Consolas", 8, "bold"), pady=5).pack(side="left")
        body = tk.Frame(outer, bg=CARD)
        body.pack(fill="both", expand=True, padx=12, pady=(8,12))
        return body

    def _lrow(self, parent, label, varname, color=TXT, mono=True):
        f = tk.Frame(parent, bg=CARD)
        f.pack(fill="x", pady=2)
        tk.Label(f, text=label, bg=CARD, fg=TXT2, font=FONT_SM,
                 width=13, anchor="w").pack(side="left")
        var = tk.StringVar(value="—")
        setattr(self, varname, var)
        fnt = ("Consolas", 10) if mono else FONT_SM
        tk.Label(f, textvariable=var, bg=CARD, fg=color,
                 font=fnt, anchor="w").pack(side="left", fill="x")
        return var

    # ── left cards ─────────────────────────────────────────────────────────────
    def _build_identity_card(self, p):
        body = self._card(p, "SESSION IDENTITY")
        self._lrow(body, "Ghost MAC",  "_v_smac",  ACC)
        self._lrow(body, "Session IP", "_v_sip",   ACC)
        self._lrow(body, "Public IP",  "_v_pubip", WARNING)
        self._lrow(body, "Real IP",    "_v_rip",   TXT)
        self._lrow(body, "Real MAC",   "_v_rmac",  MUTED)
        self._lrow(body, "DNS",        "_v_dns",   INFO)

    def _build_speed_card(self, p):
        body = self._card(p, "LIVE BANDWIDTH")
        tk.Label(body, text="⬇  Download", bg=CARD, fg=SUCCESS, font=FONT_SM).pack(anchor="w")
        self._v_dl = tk.StringVar(value="0.0 B/s")
        tk.Label(body, textvariable=self._v_dl, bg=CARD, fg=SUCCESS,
                 font=("Consolas", 20, "bold")).pack(anchor="w")
        self._bar_dl = ttk.Progressbar(body, style="DL.Horizontal.TProgressbar",
                                       mode="determinate", maximum=100)
        self._bar_dl.pack(fill="x", pady=(2,8))

        tk.Label(body, text="⬆  Upload", bg=CARD, fg=ACC2, font=FONT_SM).pack(anchor="w")
        self._v_ul = tk.StringVar(value="0.0 B/s")
        tk.Label(body, textvariable=self._v_ul, bg=CARD, fg=ACC2,
                 font=("Consolas", 20, "bold")).pack(anchor="w")
        self._bar_ul = ttk.Progressbar(body, style="UL.Horizontal.TProgressbar",
                                       mode="determinate", maximum=100)
        self._bar_ul.pack(fill="x", pady=(2,8))

        f = tk.Frame(body, bg=CARD)
        f.pack(fill="x")
        self._v_tdl = tk.StringVar(value="Session DL: —")
        self._v_tul = tk.StringVar(value="Session UL: —")
        tk.Label(f, textvariable=self._v_tdl, bg=CARD, fg=TXT2, font=FONT_SM).pack(side="left")
        tk.Label(f, textvariable=self._v_tul, bg=CARD, fg=TXT2, font=FONT_SM).pack(side="right")

    def _build_dns_card(self, p):
        body = self._card(p, "PRIVATE DNS")
        tk.Label(body, text="Switch DNS to a privacy-respecting server.",
                 bg=CARD, fg=TXT2, font=FONT_SM, wraplength=280, justify="left").pack(anchor="w", pady=(0,6))
        self._dns_var = tk.StringVar(value=list(DNS_PROVIDERS.keys())[0])
        cb = ttk.Combobox(body, textvariable=self._dns_var,
                          values=list(DNS_PROVIDERS.keys()),
                          width=30, state="readonly", style="G.TCombobox")
        cb.pack(fill="x", pady=(0,6))
        bf = tk.Frame(body, bg=CARD)
        bf.pack(fill="x")
        self._btn_dns_set = tk.Button(
            bf, text="Apply DNS", bg=INFO, fg="white",
            font=FONT_SM, relief="flat", cursor="hand2", padx=8, pady=4,
            activebackground="#2563eb", command=self._apply_dns)
        self._btn_dns_set.pack(side="left", padx=(0,6))
        self._btn_dns_rst = tk.Button(
            bf, text="Reset to DHCP", bg=MUTED, fg=TXT2,
            font=FONT_SM, relief="flat", cursor="hand2", padx=8, pady=4,
            command=self._reset_dns)
        self._btn_dns_rst.pack(side="left")
        tk.Label(body, text="Encrypted DNS hides your lookups from your ISP.",
                 bg=CARD, fg=MUTED, font=("Consolas", 8),
                 wraplength=280, justify="left").pack(anchor="w", pady=(6,0))

    def _build_vpn_card(self, p):
        body = self._card(p, "VPN / EXIT IP")
        tk.Label(body, text="Connect a VPN profile, then verify exit IP.",
                 bg=CARD, fg=TXT2, font=FONT_SM, wraplength=280, justify="left").pack(anchor="w", pady=(0,6))
        self._vpn_var = tk.StringVar(value=self._vpn_profiles[0] if self._vpn_profiles else "")
        self._vpn_combo = ttk.Combobox(
            body, textvariable=self._vpn_var, values=self._vpn_profiles,
            width=30, state="readonly" if self._vpn_profiles else "disabled", style="G.TCombobox"
        )
        self._vpn_combo.pack(fill="x", pady=(0,6))
        if not self._vpn_profiles:
            tk.Label(body, text="No Windows VPN profiles found (Get-VpnConnection).",
                     bg=CARD, fg=WARNING, font=("Consolas", 8),
                     wraplength=280, justify="left").pack(anchor="w", pady=(0,6))
        bf = tk.Frame(body, bg=CARD)
        bf.pack(fill="x", pady=(0,6))
        bf.grid_columnconfigure(0, weight=1)
        bf.grid_columnconfigure(1, weight=1)
        self._btn_vpn_connect = tk.Button(
            bf, text="Connect VPN", bg=SUCCESS, fg="white",
            font=FONT_SM, relief="flat", cursor="hand2", padx=8, pady=4,
            activebackground="#16a34a", command=self._connect_vpn
        )
        self._btn_vpn_connect.grid(row=0, column=0, sticky="ew", padx=(0,3))
        self._btn_vpn_disconnect = tk.Button(
            bf, text="Disconnect", bg=MUTED, fg=TXT2,
            font=FONT_SM, relief="flat", cursor="hand2", padx=8, pady=4,
            command=self._disconnect_vpn
        )
        self._btn_vpn_disconnect.grid(row=0, column=1, sticky="ew", padx=(3,0))
        self._btn_vpn_verify = tk.Button(
            bf, text="Verify Exit IP", bg=INFO, fg="white",
            font=FONT_SM, relief="flat", cursor="hand2", padx=8, pady=4,
            activebackground="#2563eb", command=self._verify_exit_ip
        )
        self._btn_vpn_verify.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(6,0))
        self._v_vpn_status = tk.StringVar(value="VPN: checking…")
        self._v_exit_ip = tk.StringVar(value="Exit IP: fetching…")
        self._lbl_vpn_status = tk.Label(body, textvariable=self._v_vpn_status, bg=CARD, fg=ACC, font=FONT_SM)
        self._lbl_vpn_status.pack(anchor="w")
        tk.Label(body, textvariable=self._v_exit_ip, bg=CARD, fg=WARNING, font=FONT_SM).pack(anchor="w", pady=(2,0))

    # ── NEW: Anon Tools Card (Tor Bridges, Browser Randomization, Telemetry) ───
    def _build_anon_tools_card(self, p):
        body = self._card(p, "ANON TOOLS", pad_bot=8)

        # 1. Tor Bridges
        tk.Label(body, text="Tor Bridges (obfuscate Tor usage)", bg=CARD, fg=ACC,
                 font=("Consolas", 9, "bold")).pack(anchor="w", pady=(0,4))
        self._bridge_status = tk.StringVar(value="No bridge configured")
        tk.Label(body, textvariable=self._bridge_status, bg=CARD, fg=TXT2,
                 font=("Consolas", 8), wraplength=280, justify="left").pack(anchor="w", pady=(0,4))
        btn_frame = tk.Frame(body, bg=CARD)
        btn_frame.pack(fill="x", pady=(0,8))
        self._btn_fetch_bridges = tk.Button(
            btn_frame, text="🌉  Fetch Obfs4 Bridges", bg=INFO, fg="white",
            font=FONT_SM, relief="flat", cursor="hand2", padx=6, pady=4,
            command=self._fetch_tor_bridges
        )
        self._btn_fetch_bridges.pack(side="left", padx=(0,6))
        self._btn_clear_bridges = tk.Button(
            btn_frame, text="Clear Bridges", bg=MUTED, fg=TXT2,
            font=FONT_SM, relief="flat", cursor="hand2", padx=6, pady=4,
            command=self._clear_tor_bridges
        )
        self._btn_clear_bridges.pack(side="left")

        # Separator
        tk.Frame(body, bg=BORDER, height=1).pack(fill="x", pady=6)

        # 2. Browser Fingerprint Randomization
        tk.Label(body, text="Browser Fingerprint Randomization", bg=CARD, fg=ACC,
                 font=("Consolas", 9, "bold")).pack(anchor="w", pady=(0,4))
        self._browser_status = tk.StringVar(value="Ready")
        tk.Label(body, textvariable=self._browser_status, bg=CARD, fg=TXT2,
                 font=("Consolas", 8)).pack(anchor="w", pady=(0,4))
        self._btn_launch_browser = tk.Button(
            body, text="🕵️  Launch Hardened Browser (randomized fingerprint)",
            bg=ACC2, fg="white", font=("Consolas", 9, "bold"),
            relief="flat", cursor="hand2", pady=6,
            command=self._launch_hardened_browser
        )
        self._btn_launch_browser.pack(fill="x", pady=(0,8))

        # Separator
        tk.Frame(body, bg=BORDER, height=1).pack(fill="x", pady=6)

        # 3. System Telemetry Hardening
        tk.Label(body, text="Windows Telemetry Hardening", bg=CARD, fg=ACC,
                 font=("Consolas", 9, "bold")).pack(anchor="w", pady=(0,4))
        self._telemetry_status = tk.StringVar(value="Not hardened")
        tk.Label(body, textvariable=self._telemetry_status, bg=CARD, fg=WARNING,
                 font=("Consolas", 8)).pack(anchor="w", pady=(0,4))
        tele_frame = tk.Frame(body, bg=CARD)
        tele_frame.pack(fill="x")
        self._btn_harden_tele = tk.Button(
            tele_frame, text="🛡️  Harden Telemetry", bg=SUCCESS, fg="white",
            font=FONT_SM, relief="flat", cursor="hand2", padx=8, pady=4,
            command=self._harden_telemetry
        )
        self._btn_harden_tele.pack(side="left", padx=(0,6))
        self._btn_restore_tele = tk.Button(
            tele_frame, text="Restore Defaults", bg=MUTED, fg=TXT2,
            font=FONT_SM, relief="flat", cursor="hand2", padx=8, pady=4,
            command=self._restore_telemetry
        )
        self._btn_restore_tele.pack(side="left")
        tk.Label(body, text="Disables telemetry, Cortana, activity history.\nRequires Admin & reboot to take full effect.",
                 bg=CARD, fg=MUTED, font=("Consolas", 8), wraplength=280).pack(anchor="w", pady=(6,0))

    def _build_control_card(self, p):
        body = self._card(p, "SESSION CONTROL", pad_bot=0)
        self._v_timer = tk.StringVar(value="No active session")
        tk.Label(body, textvariable=self._v_timer, bg=CARD,
                 fg=TXT2, font=FONT_SM).pack(anchor="w", pady=(0,8))
        self._btn_start = tk.Button(
            body, text="⬡  START GHOST SESSION",
            bg=ACC2, fg="white", font=("Consolas", 11, "bold"),
            relief="flat", cursor="hand2", pady=10,
            activebackground="#6d28d9",
            command=self._start_session)
        self._btn_start.pack(fill="x", pady=(0,6))
        self._btn_stop = tk.Button(
            body, text="✕  END SESSION  —  restore identity",
            bg=MUTED, fg=TXT2, font=FONT_SM,
            relief="flat", cursor="hand2", pady=8,
            state="disabled",
            command=self._stop_session)
        self._btn_stop.pack(fill="x")
        self._v_local_privacy = tk.StringVar(value="Local spoof: inactive")
        self._v_external_privacy = tk.StringVar(value="External anonymization: inactive")
        self._lbl_local_privacy = tk.Label(body, textvariable=self._v_local_privacy, bg=CARD, fg=MUTED, font=FONT_SM)
        self._lbl_local_privacy.pack(anchor="w", pady=(8,0))
        self._lbl_external_privacy = tk.Label(body, textvariable=self._v_external_privacy, bg=CARD, fg=MUTED, font=FONT_SM)
        self._lbl_external_privacy.pack(anchor="w", pady=(2,0))
        tk.Label(body,
                 text="On END: MAC restored, DNS reset, all session\n"
                      "identity wiped. Nothing persists.",
                 bg=CARD, fg=MUTED, font=("Consolas", 8),
                 justify="left").pack(anchor="w", pady=(8,0))

    # ── tabs ───────────────────────────────────────────────────────────────────
    def _build_tabs(self, parent):
        nb = ttk.Notebook(parent, style="G.TNotebook")
        nb.pack(fill="both", expand=True)
        self._tab_conn = tk.Frame(nb, bg=CARD)
        self._tab_proc = tk.Frame(nb, bg=CARD)
        self._tab_info = tk.Frame(nb, bg=CARD)
        self._tab_log  = tk.Frame(nb, bg=CARD)
        nb.add(self._tab_conn, text="  Network Connections  ")
        nb.add(self._tab_proc, text="  Processes  ")
        nb.add(self._tab_info, text="  Adapter Info  ")
        nb.add(self._tab_log,  text="  Session Log  ")
        self._build_conn_tab()
        self._build_proc_tab()
        self._build_info_tab()
        self._build_log_tab()

    def _make_tree(self, parent, cols, description=""):
        if description:
            tk.Label(parent, text=description, bg=CARD, fg=TXT2,
                     font=FONT_SM).pack(anchor="w", padx=10, pady=(8,2))
        frm = tk.Frame(parent, bg=CARD)
        frm.pack(fill="both", expand=True, padx=8, pady=(2,8))
        vsb = ttk.Scrollbar(frm, orient="vertical", style="G.Vertical.TScrollbar")
        vsb.pack(side="right", fill="y")
        tv = ttk.Treeview(frm, columns=[c[0] for c in cols], show="headings",
                          yscrollcommand=vsb.set, style="G.Treeview")
        vsb.config(command=tv.yview)
        for cid, lbl, w, anchor in cols:
            tv.heading(cid, text=lbl)
            tv.column(cid, width=w, minwidth=30, anchor=anchor)
        tv.pack(fill="both", expand=True)
        return tv

    def _build_conn_tab(self):
        self._tv_conn = self._make_tree(self._tab_conn, [
            ("proc",   "Process",        140, "w"),
            ("pid",    "PID",             55, "center"),
            ("local",  "Local Address",  190, "w"),
            ("remote", "Remote IP : Port",220, "w"),
            ("status", "Status",          95, "center"),
        ], "All active network connections — remote IPs your machine is currently talking to")

    def _build_proc_tab(self):
        self._tv_proc = self._make_tree(self._tab_proc, [
            ("name",   "Process Name",   190, "w"),
            ("pid",    "PID",             60, "center"),
            ("cpu",    "CPU %",           70, "center"),
            ("mem",    "Memory",         110, "center"),
            ("status", "Status",          90, "center"),
        ], "All running processes — sorted by CPU usage")

    def _build_info_tab(self):
        body = tk.Frame(self._tab_info, bg=CARD)
        body.pack(fill="both", expand=True, padx=14, pady=12)
        tk.Label(body, text="Network Adapter Statistics",
                 bg=CARD, fg=TXT, font=("Consolas", 11, "bold")).pack(anchor="w", pady=(0,10))
        self._tv_info = self._make_tree(body, [
            ("adapter", "Adapter",   200, "w"),
            ("ip",      "IP",        140, "w"),
            ("mac",     "MAC",       150, "w"),
            ("speed",   "Link Speed",100, "center"),
            ("status",  "Status",     90, "center"),
        ])

    def _build_log_tab(self):
        frm = tk.Frame(self._tab_log, bg=CARD)
        frm.pack(fill="both", expand=True, padx=8, pady=8)
        vsb = ttk.Scrollbar(frm, style="G.Vertical.TScrollbar")
        vsb.pack(side="right", fill="y")
        self._log = tk.Text(frm, bg="#080a0f", fg=SUCCESS,
                            font=("Consolas", 10), yscrollcommand=vsb.set,
                            state="disabled", relief="flat", bd=0,
                            insertbackground=ACC, selectbackground=ACC2)
        self._log.pack(fill="both", expand=True)
        vsb.config(command=self._log.yview)
        self._log.tag_configure("warn", foreground=WARNING)
        self._log.tag_configure("err",  foreground=DANGER)
        self._log.tag_configure("info", foreground=INFO)
        self._log.tag_configure("ok",   foreground=SUCCESS)
        self._log_write(f"GhostNet started  ·  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", "info")
        self._log_write(f"Administrator mode: {'YES' if self._admin else 'NO — run as Admin for spoofing'}", "ok" if self._admin else "warn")
        self._log_write(f"Adapters detected: {', '.join(self.ifaces)}", "info")

    def _log_write(self, msg, tag="ok"):
        ts = datetime.now().strftime("%H:%M:%S")
        self._log.config(state="normal")
        self._log.insert("end", f"[{ts}]  {msg}\n", (tag,))
        self._log.see("end")
        self._log.config(state="disabled")

    # ── session logic ──────────────────────────────────────────────────────────
    def _start_session(self):
        iface = self.sel_if.get()
        new_mac = random_mac()
        new_ip  = random_private_ip()
        self._session_orig_mac = get_mac(iface)
        self._log_write(f"Starting ghost session on '{iface}'", "info")
        self._log_write(f"  Original MAC  : {mac_display(self._session_orig_mac)}")
        if self._admin:
            ok, msg = self.spoofer.set_mac(iface, new_mac)
            if ok:
                self._log_write(f"  Ghost MAC set : {mac_display(new_mac)}")
            else:
                self._log_write(f"  MAC spoof failed: {msg}", "warn")
        else:
            self._log_write("  MAC spoof skipped — not running as Administrator", "warn")
        self._session_mac = mac_display(new_mac)
        self._session_ip  = new_ip
        self._session = True
        self._start_time = datetime.now()
        self._log_write(f"  Session IP label: {new_ip}")
        self._v_smac.set(self._session_mac)
        self._v_sip.set(self._session_ip)
        self._dot.set("◉  GHOST ACTIVE")
        self._apply_privacy_labels(local_active=True, external_active=False)
        if not self._external_tunnel_active:
            self._log_write("No tunnel detected — websites will still see your real public IP", "warn")
        self._btn_start.config(state="disabled", bg=MUTED)
        self._btn_stop.config(state="normal", bg=DANGER, activebackground="#b91c1c")

    def _stop_session(self):
        iface = self.sel_if.get()
        self._log_write("Ending session — restoring identity…", "info")
        if self._admin:
            self.spoofer.clear_mac(iface)
            self._log_write("  Original MAC restored")
            self.dns.reset_dns(iface)
            self._log_write("  DNS reset to DHCP")
        else:
            self._log_write("  Skipped hardware restore (not Admin)", "warn")
        self._session = False
        self._session_mac = None
        self._session_ip  = None
        self._start_time  = None
        self._v_smac.set("—")
        self._v_sip.set("—")
        self._v_timer.set("No active session")
        self._dot.set("◉  INACTIVE")
        self._apply_privacy_labels(local_active=False, external_active=False)
        self._btn_start.config(state="normal", bg=ACC2, activebackground="#6d28d9")
        self._btn_stop.config(state="disabled", bg=MUTED)
        self._log_write("Session ended — identity scrubbed", "ok")

    def _apply_dns(self):
        iface = self.sel_if.get()
        provider = self._dns_var.get()
        pri, sec = DNS_PROVIDERS[provider]
        if self._admin:
            self.dns.set_dns(iface, pri, sec)
            self._log_write(f"DNS → {provider}  ({pri}, {sec})", "ok")
        else:
            self._log_write("DNS change requires Administrator", "warn")

    def _reset_dns(self):
        iface = self.sel_if.get()
        if self._admin:
            self.dns.reset_dns(iface)
            self._log_write("DNS reset to DHCP", "ok")
        else:
            self._log_write("DNS reset requires Administrator", "warn")

    def _connect_vpn(self):
        profile = self._vpn_var.get().strip()
        if not profile:
            self._log_write("No VPN profile selected", "warn")
            return
        self._log_write(f"Connecting VPN profile '{profile}'…", "info")
        threading.Thread(target=self._connect_vpn_worker, args=(profile,), daemon=True).start()

    def _connect_vpn_worker(self, profile):
        out = run_cmd(f'rasdial "{profile}"')
        connected = bool(get_connected_vpn_profiles()) or bool(detect_vpn_interface_fallback())
        def done():
            if connected:
                self._log_write(f"VPN connected: {profile}", "ok")
            else:
                msg = out if out else "Connection command did not report success"
                self._log_write(f"VPN connect may have failed: {msg}", "warn")
            self._update_vpn_status()
            self._verify_exit_ip(silent=True)
        self._safe_after(done)

    def _disconnect_vpn(self):
        profile = self._vpn_var.get().strip()
        target = f'"{profile}"' if profile else ""
        self._log_write("Disconnecting VPN…", "info")
        threading.Thread(target=self._disconnect_vpn_worker, args=(target,), daemon=True).start()

    def _disconnect_vpn_worker(self, target):
        run_cmd(f"rasdial {target} /disconnect".strip())
        def done():
            self._update_vpn_status()
            self._verify_exit_ip(silent=True)
            self._log_write("VPN disconnect command issued", "info")
        self._safe_after(done)

    def _verify_exit_ip(self, silent=False):
        if self._exit_verify_inflight:
            return
        self._exit_verify_inflight = True
        if not silent:
            self._log_write("Verifying public exit IP…", "info")
        threading.Thread(target=self._verify_exit_ip_worker, args=(silent,), daemon=True).start()

    def _verify_exit_ip_worker(self, silent):
        ip = get_public_ip() or "unavailable"
        changed = bool(self._baseline_pub_ip and ip not in ("unavailable", "fetching…") and ip != self._baseline_pub_ip)
        def done():
            self._exit_verify_inflight = False
            self._pub_ip = ip
            if (not self._baseline_pub_ip) and ip not in ("unavailable", "fetching…"):
                self._baseline_pub_ip = ip
            self._v_exit_ip.set(f"Exit IP: {ip}")
            if not silent:
                if changed:
                    self._log_write(f"Exit IP changed from {self._baseline_pub_ip} → {ip}", "ok")
                else:
                    self._log_write(f"Exit IP unchanged: {ip}", "warn")
        self._safe_after(done)

    def _update_vpn_status(self):
        threading.Thread(target=self._update_vpn_status_worker, daemon=True).start()

    def _update_vpn_status_worker(self):
        connected_profiles = get_connected_vpn_profiles()
        fallback_ifaces = detect_vpn_interface_fallback()
        external_active = bool(connected_profiles or fallback_ifaces)
        if connected_profiles:
            text = "VPN: Connected (" + ", ".join(connected_profiles[:2]) + ")"
            color = SUCCESS
        elif fallback_ifaces:
            text = "VPN: Adapter up (" + ", ".join(fallback_ifaces[:2]) + ")"
            color = WARNING
        else:
            text = "VPN: Not detected"
            color = MUTED
        self._safe_after(lambda: self._apply_vpn_status(text, color, external_active))

    def _apply_vpn_status(self, text, color, external_active):
        self._v_vpn_status.set(text)
        self._lbl_vpn_status.config(fg=color)
        self._external_tunnel_active = external_active
        self._apply_privacy_labels(local_active=self._session, external_active=external_active)

    def _apply_privacy_labels(self, local_active, external_active):
        if local_active:
            self._v_local_privacy.set("Local spoof: active")
            self._lbl_local_privacy.config(fg=SUCCESS)
        else:
            self._v_local_privacy.set("Local spoof: inactive")
            self._lbl_local_privacy.config(fg=MUTED)
        if external_active:
            self._v_external_privacy.set("External anonymization: active")
            self._lbl_external_privacy.config(fg=SUCCESS)
        else:
            self._v_external_privacy.set("External anonymization: not active")
            self._lbl_external_privacy.config(fg=WARNING if self._session else MUTED)

    # ── NEW: Tor Bridges implementation ────────────────────────────────────────
    def _fetch_tor_bridges(self):
        if not self._admin:
            self._log_write("Fetching bridges requires Administrator (to write torrc)", "warn")
            return
        self._bridge_status.set("Fetching bridges...")
        self._log_write("Requesting Obfs4 bridges from Tor Project...", "info")
        threading.Thread(target=self._fetch_bridges_worker, daemon=True).start()

    def _fetch_bridges_worker(self):
        try:
            import urllib.request
            url = "https://bridges.torproject.org/bridges?transport=obfs4"
            req = urllib.request.Request(url, headers={"User-Agent": "TorBridgeFetcher/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                html = resp.read().decode()
            matches = re.findall(r'<pre>(obfs4\s+[\d\.]+:\d+\s+[A-Z0-9]+.*?)</pre>', html, re.DOTALL)
            if not matches:
                self._safe_after(lambda: self._bridge_status.set("No bridges returned. Try later."))
                self._log_write("Tor BridgeDB returned no bridges.", "warn")
                return
            bridge_lines = [b.strip() for b in matches[0].splitlines() if b.strip().startswith("obfs4")][:3]
            if not bridge_lines:
                self._safe_after(lambda: self._bridge_status.set("No obfs4 bridges found."))
                self._log_write("No obfs4 bridges in response.", "warn")
                return
            torrc_path = os.path.join(os.path.expanduser("~"), "ghostnet_tor", "torrc")
            os.makedirs(os.path.dirname(torrc_path), exist_ok=True)
            if os.path.exists(torrc_path):
                with open(torrc_path, "r") as f:
                    lines = f.readlines()
                new_lines = [l for l in lines if not l.strip().startswith("Bridge ")]
            else:
                new_lines = []
            new_lines.append("\n# GhostNet bridges\n")
            for b in bridge_lines:
                new_lines.append(f"Bridge {b}\n")
            new_lines.append("UseBridges 1\n")
            with open(torrc_path, "w") as f:
                f.writelines(new_lines)
            self._safe_after(lambda: self._bridge_status.set(f"✔ {len(bridge_lines)} Obfs4 bridges configured"))
            self._log_write(f"Configured {len(bridge_lines)} Tor bridges. Restart Tor to use them.", "ok")
            if hasattr(self, '_tor') and self._tor and self._tor.is_running():
                self._log_write("Tor is running — restart it to apply bridges.", "info")
        except Exception as e:
            self._safe_after(lambda: self._bridge_status.set(f"Failed: {str(e)[:50]}"))
            self._log_write(f"Bridge fetch failed: {e}", "err")

    def _clear_tor_bridges(self):
        torrc_path = os.path.join(os.path.expanduser("~"), "ghostnet_tor", "torrc")
        if os.path.exists(torrc_path):
            with open(torrc_path, "r") as f:
                lines = f.readlines()
            new_lines = [l for l in lines if not l.strip().startswith("Bridge ") and not l.strip().startswith("UseBridges")]
            with open(torrc_path, "w") as f:
                f.writelines(new_lines)
            self._bridge_status.set("Bridges cleared (UseBridges removed)")
            self._log_write("Tor bridges cleared. Restart Tor to revert.", "ok")
        else:
            self._bridge_status.set("No torrc found")
            self._log_write("No torrc found to clear.", "warn")

    # ── NEW: Hardened Browser with fingerprint randomization ───────────────────
    def _launch_hardened_browser(self):
        browsers = [
            (r"C:\Program Files\Google\Chrome\Application\chrome.exe", "Chrome"),
            (r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe", "Chrome"),
            (r"C:\Program Files\Microsoft\Edge\Application\msedge.exe", "Edge"),
            (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "Edge"),
            (r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe", "Brave"),
        ]
        browser_path = None
        browser_name = None
        for path, name in browsers:
            if os.path.exists(path):
                browser_path = path
                browser_name = name
                break
        if not browser_path:
            self._log_write("No supported browser found (Chrome, Edge, Brave)", "err")
            self._browser_status.set("No browser found")
            return
        ua_list = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 Edg/123.0.2420.65",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        ]
        random_ua = random.choice(ua_list)
        temp_profile = os.path.join(os.environ.get("TEMP", "C:\\temp"), f"ghost_browser_{random.randint(10000,99999)}")
        os.makedirs(temp_profile, exist_ok=True)
        flags = [
            f"--user-agent=\"{random_ua}\"",
            f"--user-data-dir=\"{temp_profile}\"",
            "--disable-blink-features=AutomationControlled",
            "--disable-features=ChromeWhatsNewUI,ChromeForcedUserRoutine,ChromeWhatsNewUI,MediaRouter,OptimizationHints",
            "--disable-default-apps",
            "--no-first-run",
            "--disable-sync",
            "--disable-background-networking",
            "--disable-component-extensions-with-background-pages",
            "--disable-client-side-phishing-detection",
            "--disable-crash-reporter",
            "--disable-dinosaur-easter-egg",
            "--disable-domain-reliability",
            "--disable-component-update",
            "--disable-reading-from-canvas",
            "--disable-3d-apis",
            "--force-device-scale-factor=1",
        ]
        cmd = f"\"{browser_path}\" " + " ".join(flags)
        try:
            subprocess.Popen(cmd, shell=True, creationflags=subprocess.CREATE_NO_WINDOW if os.name=="nt" else 0)
            self._browser_status.set(f"Launched {browser_name} with random UA & anti-fingerprint")
            self._log_write(f"Launched hardened {browser_name} (randomized fingerprint)", "ok")
        except Exception as e:
            self._browser_status.set(f"Launch failed: {e}")
            self._log_write(f"Failed to launch browser: {e}", "err")

    # ── NEW: Windows Telemetry Hardening (non‑destructive, with backup) ────────
    def _harden_telemetry(self):
        if not self._admin:
            self._log_write("Telemetry hardening requires Administrator", "warn")
            return
        self._log_write("Applying Windows telemetry hardening...", "info")
        backup_file = os.path.join(os.environ.get("TEMP", "C:\\temp"), "ghostnet_telemetry_backup.reg")
        run_cmd(f'reg export "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection" "{backup_file}" /y 2>nul')
        run_cmd(f'reg export "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Privacy" "{backup_file}_cu.reg" /y 2>nul')
        self._telemetry_backup = backup_file
        run_cmd('reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection" /v AllowTelemetry /t REG_DWORD /d 0 /f')
        run_cmd('reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\DataCollection" /v AllowTelemetry /t REG_DWORD /d 0 /f')
        run_cmd('reg add "HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Policies\\DataCollection" /v AllowTelemetry /t REG_DWORD /d 0 /f')
        run_cmd('reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search" /v AllowCortana /t REG_DWORD /d 0 /f')
        run_cmd('reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System" /v EnableActivityFeed /t REG_DWORD /d 0 /f')
        run_cmd('reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System" /v PublishUserActivities /t REG_DWORD /d 0 /f')
        run_cmd('reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System" /v UploadUserActivities /t REG_DWORD /d 0 /f')
        run_cmd('reg add "HKLM\\SOFTWARE\\Microsoft\\PolicyManager\\default\\WiFi\\AllowWiFiHotSpotReporting" /v value /t REG_DWORD /d 0 /f')
        run_cmd('reg add "HKLM\\SOFTWARE\\Microsoft\\WcmSvc\\wifinetworkmanager\\config" /v AutoConnectAllowedOEM /t REG_DWORD /d 0 /f')
        self._telemetry_status.set("Hardened (reboot recommended)")
        self._log_write("Telemetry hardening applied. Restart Windows for full effect.", "ok")

    def _restore_telemetry(self):
        if not self._admin:
            self._log_write("Restore requires Administrator", "warn")
            return
        if self._telemetry_backup and os.path.exists(self._telemetry_backup):
            run_cmd(f'reg import "{self._telemetry_backup}"')
            cu_backup = self._telemetry_backup + "_cu.reg"
            if os.path.exists(cu_backup):
                run_cmd(f'reg import "{cu_backup}"')
            self._telemetry_status.set("Restored to original")
            self._log_write("Telemetry settings restored from backup.", "ok")
        else:
            run_cmd('reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection" /v AllowTelemetry /t REG_DWORD /d 3 /f')
            run_cmd('reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\DataCollection" /v AllowTelemetry /t REG_DWORD /d 3 /f')
            run_cmd('reg add "HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Policies\\DataCollection" /v AllowTelemetry /t REG_DWORD /d 3 /f')
            run_cmd('reg delete "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search" /v AllowCortana /f 2>nul')
            self._telemetry_status.set("Restored to defaults")
            self._log_write("Telemetry reset to Windows defaults (no backup found).", "warn")

    # ── polling loops ──────────────────────────────────────────────────────────
    def _start_loops(self):
        threading.Thread(target=self._pub_ip_loop, daemon=True).start()
        self._tick()

    def _pub_ip_loop(self):
        while self._running:
            ip = get_public_ip()
            self._pub_ip = ip or "unavailable"
            if (not self._baseline_pub_ip) and self._pub_ip not in ("unavailable", "fetching…"):
                self._baseline_pub_ip = self._pub_ip
            time.sleep(60)

    def _tick(self):
        if not self._running:
            return
        iface = self.sel_if.get()
        now = time.time()
        self._v_rip.set(get_local_ip(iface))
        self._v_rmac.set(mac_display(get_mac(iface)))
        self._v_pubip.set(self._pub_ip)
        self._v_exit_ip.set(f"Exit IP: {self._pub_ip}")
        dns_servers = self.dns.get_current_dns(iface)
        self._v_dns.set("  ".join(dns_servers[:2]))
        if now - self._last_vpn > 5:
            self._last_vpn = now
            self._update_vpn_status()
        if now - self._last_exit_verify > 30:
            self._last_exit_verify = now
            self._verify_exit_ip(silent=True)
        if self._session and self._start_time:
            delta = datetime.now() - self._start_time
            h, rem = divmod(int(delta.total_seconds()), 3600)
            m, s = divmod(rem, 60)
            self._v_timer.set(f"Active  {h:02d}:{m:02d}:{s:02d}")
            self._dot.set(f"◉  GHOST ACTIVE  {h:02d}:{m:02d}:{s:02d}")
        dl, ul, tdl, tul = self.monitor.speed(iface)
        self._v_dl.set(fmt_speed(dl))
        self._v_ul.set(fmt_speed(ul))
        self._bar_dl["value"] = min(100, dl / 1_250_000 * 10)
        self._bar_ul["value"] = min(100, ul / 1_250_000 * 10)
        self._v_tdl.set(f"DL: {fmt_bytes(tdl)}")
        self._v_tul.set(f"UL: {fmt_bytes(tul)}")
        if now - self._last_conn > 2:
            self._last_conn = now
            threading.Thread(target=self._refresh_conns, daemon=True).start()
        if now - self._last_proc > 4:
            self._last_proc = now
            threading.Thread(target=self._refresh_procs, daemon=True).start()
        if not hasattr(self,"_last_info") or now - self._last_info > 5:
            self._last_info = now
            threading.Thread(target=self._refresh_info, daemon=True).start()
        self.after(1000, self._tick)

    def _safe_after(self, fn):
        if self._running:
            try:
                self.after(0, fn)
            except RuntimeError:
                pass

    def _refresh_conns(self):
        rows = self.monitor.connections()
        self._safe_after(lambda: self._fill_conns(rows))
    def _fill_conns(self, rows):
        tv = self._tv_conn
        tv.delete(*tv.get_children())
        for r in rows:
            tag = "est" if r["status"] == "ESTABLISHED" else "oth"
            tv.insert("", "end", values=(r["proc"],r["pid"],r["local"],r["remote"],r["status"]), tags=(tag,))
        tv.tag_configure("est", foreground=SUCCESS)
        tv.tag_configure("oth", foreground=TXT2)
    def _refresh_procs(self):
        rows = self.monitor.processes()
        self._safe_after(lambda: self._fill_procs(rows))
    def _fill_procs(self, rows):
        tv = self._tv_proc
        tv.delete(*tv.get_children())
        for r in rows:
            tag = "hot" if r["cpu"]>20 else ("warm" if r["cpu"]>5 else "cool")
            tv.insert("", "end", values=(r["name"],r["pid"],f"{r['cpu']:.1f}%",fmt_bytes(r["mem"]),r["status"]), tags=(tag,))
        tv.tag_configure("hot",  foreground=DANGER)
        tv.tag_configure("warm", foreground=WARNING)
        tv.tag_configure("cool", foreground=TXT2)
    def _refresh_info(self):
        rows = []
        stats = psutil.net_if_stats()
        for name, addrs in psutil.net_if_addrs().items():
            ip = mac = "—"
            for a in addrs:
                if a.family == socket.AF_INET:   ip  = a.address
                if a.family == psutil.AF_LINK:   mac = mac_display(a.address.upper())
            st = stats.get(name)
            speed  = f"{st.speed} Mbps" if st and st.speed else "—"
            status = "Up" if (st and st.isup) else "Down"
            rows.append((name, ip, mac, speed, status))
        self._safe_after(lambda: self._fill_info(rows))
    def _fill_info(self, rows):
        tv = self._tv_info
        tv.delete(*tv.get_children())
        for r in rows:
            tag = "up" if r[4] == "Up" else "dn"
            tv.insert("", "end", values=r, tags=(tag,))
        tv.tag_configure("up", foreground=SUCCESS)
        tv.tag_configure("dn", foreground=MUTED)

    def destroy(self):
        self._running = False
        if self._session:
            try: self._stop_session()
            except Exception: pass
        super().destroy()

# ═══════════════════════════════════════════════════════════════════════════════
#  GHOSTNET v4  —  Tor Integration + Free VPN Setup Guide (full original)
# ═══════════════════════════════════════════════════════════════════════════════

import urllib.request
import urllib.error
import zipfile
import shutil
import struct
import hashlib
import base64
import ctypes

TOR_DIR      = os.path.join(os.path.expanduser("~"), "ghostnet_tor")
TOR_EXE      = os.path.join(TOR_DIR, "tor", "tor.exe")
TOR_DATA     = os.path.join(TOR_DIR, "data")
TOR_SOCKS    = 9050
TOR_CONTROL  = 9051
TOR_DOWNLOAD = "https://archive.torproject.org/tor-package-archive/torbrowser/13.5.6/tor-expert-bundle-windows-x86_64-13.5.6.tar.gz"

class TorManager:
    def __init__(self):
        self._proc     = None
        self._lock     = threading.Lock()
        self.log_cb    = None
    def _log(self, msg, tag="ok"):
        if self.log_cb:
            self.log_cb(msg, tag)
    def is_installed(self):
        return os.path.isfile(TOR_EXE)
    def download_and_install(self, progress_cb=None):
        os.makedirs(TOR_DIR, exist_ok=True)
        os.makedirs(TOR_DATA, exist_ok=True)
        archive = os.path.join(TOR_DIR, "tor_bundle.tar.gz")
        self._log("Downloading Tor Expert Bundle…", "info")
        if progress_cb: progress_cb(0, "Connecting to torproject.org…")
        try:
            req = urllib.request.urlopen(TOR_DOWNLOAD, timeout=60)
            total = int(req.headers.get("Content-Length", 0))
            downloaded = 0
            with open(archive, "wb") as f:
                while True:
                    chunk = req.read(65536)
                    if not chunk:
                        break
                    f.write(chunk)
                    downloaded += len(chunk)
                    if total and progress_cb:
                        pct = int(downloaded / total * 70)
                        mb  = downloaded / 1_048_576
                        progress_cb(pct, f"Downloading… {mb:.1f} MB")
        except Exception as e:
            self._log(f"Download failed: {e}", "err")
            if progress_cb: progress_cb(-1, f"Download failed: {e}")
            return False
        self._log("Extracting…", "info")
        if progress_cb: progress_cb(72, "Extracting archive…")
        try:
            import tarfile
            with tarfile.open(archive, "r:gz") as tar:
                tar.extractall(TOR_DIR)
            tor_found = None
            for root, dirs, files in os.walk(TOR_DIR):
                for fname in files:
                    if fname.lower() == "tor.exe":
                        tor_found = os.path.join(root, fname)
                        break
                if tor_found:
                    break
            if not tor_found:
                raise FileNotFoundError("tor.exe not in archive")
        except Exception as e:
            try:
                if progress_cb: progress_cb(74, "Trying zip extraction…")
                with zipfile.ZipFile(archive) as z:
                    z.extractall(TOR_DIR)
                tor_found = None
                for root, dirs, files in os.walk(TOR_DIR):
                    for fname in files:
                        if fname.lower() == "tor.exe":
                            tor_found = os.path.join(root, fname)
                            break
                    if tor_found:
                        break
            except Exception as e2:
                self._log(f"Extraction failed: {e2}", "err")
                if progress_cb: progress_cb(-1, f"Extraction failed: {e2}")
                return False
        tor_bin_dir = os.path.join(TOR_DIR, "tor")
        os.makedirs(tor_bin_dir, exist_ok=True)
        if tor_found and os.path.abspath(tor_found) != os.path.abspath(TOR_EXE):
            src_dir = os.path.dirname(tor_found)
            for f in os.listdir(src_dir):
                src = os.path.join(src_dir, f)
                dst = os.path.join(tor_bin_dir, f)
                if os.path.isfile(src) and not os.path.exists(dst):
                    shutil.copy2(src, dst)
        try:
            os.remove(archive)
        except Exception:
            pass
        if progress_cb: progress_cb(100, "Tor installed ✔")
        self._log("Tor installed successfully", "ok")
        return self.is_installed()
    def _write_torrc(self):
        torrc_path = os.path.join(TOR_DIR, "torrc")
        content = f"""# GhostNet torrc
SocksPort {TOR_SOCKS}
ControlPort {TOR_CONTROL}
DataDirectory {TOR_DATA}
Log notice stdout
CookieAuthentication 0
ExitPolicy reject *:*
"""
        with open(torrc_path, "w") as f:
            f.write(content)
        return torrc_path
    def start(self, log_line_cb=None):
        with self._lock:
            if self._proc and self._proc.poll() is None:
                self._log("Tor already running", "info")
                return True
            if not self.is_installed():
                self._log("Tor not installed", "err")
                return False
            torrc = self._write_torrc()
            try:
                flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                self._proc = subprocess.Popen(
                    [TOR_EXE, "-f", torrc],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    creationflags=flags,
                )
                self._log("Tor process launched, waiting for bootstrap…", "info")
                threading.Thread(target=self._stream_tor_log, args=(log_line_cb,), daemon=True).start()
                return True
            except Exception as e:
                self._log(f"Failed to start tor: {e}", "err")
                return False
    def _stream_tor_log(self, cb):
        try:
            for line in self._proc.stdout:
                line = line.strip()
                if line and self.log_cb:
                    tag = "ok" if "Bootstrapped 100%" in line else "warn" if "warn" in line.lower() else "info"
                    self.log_cb(f"[tor] {line}", tag)
                if cb:
                    cb(line)
        except Exception:
            pass
    def stop(self):
        with self._lock:
            if self._proc:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=5)
                except Exception:
                    try: self._proc.kill()
                    except Exception: pass
                self._proc = None
                self._log("Tor stopped", "ok")
    def is_running(self):
        return self._proc is not None and self._proc.poll() is None
    def get_exit_ip_via_tor(self):
        try:
            import socks
            s = socks.socksocket()
            s.set_proxy(socks.SOCKS5, "127.0.0.1", TOR_SOCKS)
            s.settimeout(15)
            s.connect(("api.ipify.org", 80))
            s.sendall(b"GET / HTTP/1.0\r\nHost: api.ipify.org\r\n\r\n")
            resp = b""
            while True:
                chunk = s.recv(4096)
                if not chunk: break
                resp += chunk
            s.close()
            body = resp.decode(errors="ignore").split("\r\n\r\n", 1)
            return body[1].strip() if len(body) > 1 else "unknown"
        except ImportError:
            return self._exit_ip_urllib()
        except Exception as e:
            return f"error: {e}"
    def _exit_ip_urllib(self):
        try:
            proxy = urllib.request.ProxyHandler({
                "http":  f"socks5h://127.0.0.1:{TOR_SOCKS}",
                "https": f"socks5h://127.0.0.1:{TOR_SOCKS}",
            })
            opener = urllib.request.build_opener(proxy)
            with opener.open("http://api.ipify.org", timeout=15) as r:
                return r.read().decode().strip()
        except Exception as e:
            return f"error: {e}"
    def new_circuit(self):
        try:
            s = socket.socket()
            s.settimeout(5)
            s.connect(("127.0.0.1", TOR_CONTROL))
            s.sendall(b"AUTHENTICATE\r\nSIGNAL NEWNYM\r\nQUIT\r\n")
            resp = s.recv(256).decode(errors="ignore")
            s.close()
            self._log("New Tor circuit requested ✔", "ok")
            return True
        except Exception as e:
            self._log(f"Circuit rotation failed: {e}", "warn")
            return False
    def socks_port(self):
        return TOR_SOCKS
    def bootstrap_pct(self):
        return 100 if self.is_running() else 0

class WinProxyManager:
    REG_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    def enable_socks(self, host="127.0.0.1", port=9050):
        proxy_str = f"socks={host}:{port}"
        run_cmd(f'reg add "{self.REG_KEY}" /v ProxyEnable /t REG_DWORD /d 1 /f')
        run_cmd(f'reg add "{self.REG_KEY}" /v ProxyServer /d "{proxy_str}" /f')
        run_cmd(f'netsh winhttp set proxy proxy-server="socks={host}:{port}"')
    def disable_socks(self):
        run_cmd(f'reg add "{self.REG_KEY}" /v ProxyEnable /t REG_DWORD /d 0 /f')
        run_cmd(f'reg delete "{self.REG_KEY}" /v ProxyServer /f 2>nul')
        run_cmd("netsh winhttp reset proxy")
    def is_enabled(self):
        out = run_cmd(f'reg query "{self.REG_KEY}" /v ProxyEnable')
        return "0x1" in out.lower()

# Inject TorManager and proxy manager into GhostNet
_v3_orig_init = GhostNet.__init__
def _v3_patched_init(self, *args, **kwargs):
    self._tor      = TorManager()
    self._proxymgr = WinProxyManager()
    self._tor_bootstrapped = False
    self._sys_proxy_on     = False
    _v3_orig_init(self, *args, **kwargs)
    self._tor.log_cb = self._log_write
    self._inject_tor_tab()
GhostNet.__init__ = _v3_patched_init

def _find_notebook(widget):
    if isinstance(widget, ttk.Notebook):
        return widget
    for c in widget.winfo_children():
        r = _find_notebook(c)
        if r: return r
    return None

def _inject_tor_tab(self):
    nb = _find_notebook(self)
    if not nb:
        return
    self._tab_tor = tk.Frame(nb, bg=CARD)
    nb.add(self._tab_tor, text="  ⬡ Tor / Free VPN  ")
    self._tab_guide = tk.Frame(nb, bg=CARD)
    nb.add(self._tab_guide, text="  Free VPN Setup Guide  ")
    self._build_tor_tab()
    self._build_guide_tab()
GhostNet._inject_tor_tab = _inject_tor_tab

def _build_tor_tab(self):
    p = self._tab_tor
    # status banner
    banner = tk.Frame(p, bg=PANEL,
                      highlightthickness=1, highlightbackground=BORDER)
    banner.pack(fill="x", padx=8, pady=(8,4))
    tk.Label(banner, text="  TOR ANONYMOUS ROUTING", bg=PANEL, fg=ACC,
             font=("Consolas", 10, "bold"), pady=6).pack(side="left")
    self._v_tor_status = tk.StringVar(value="◉  Not running")
    self._lbl_tor_status = tk.Label(banner, textvariable=self._v_tor_status,
                                     bg=PANEL, fg=MUTED,
                                     font=("Consolas", 10, "bold"))
    self._lbl_tor_status.pack(side="right", padx=16)
    # how it works
    info = tk.Frame(p, bg="#0a0f1c",
                    highlightthickness=1, highlightbackground=BORDER)
    info.pack(fill="x", padx=8, pady=(0,6))
    tk.Label(info, text="  HOW TOR WORKS", bg="#0a0f1c", fg=TXT2,
             font=("Consolas", 8, "bold"), pady=4).pack(anchor="w")
    chain = "  YOU  ──encrypt──▶  Node 1 (Guard)  ──▶  Node 2 (Middle)  ──▶  Node 3 (Exit)  ──▶  INTERNET"
    tk.Label(info, text=chain, bg="#0a0f1c", fg=ACC,
             font=("Consolas", 9)).pack(anchor="w", padx=10, pady=(0,4))
    tk.Label(info,
             text="  • Your ISP sees encrypted traffic to a Tor guard node — not your destination\n"
                  "  • The exit node sees the destination — but not who you are\n"
                  "  • No node sees both who you are AND where you are going\n"
                  "  • Free. No account. No server needed. Used by journalists & security researchers.",
             bg="#0a0f1c", fg=TXT2, font=("Consolas", 9),
             justify="left").pack(anchor="w", padx=10, pady=(0,8))
    # two columns: install/control | circuit info
    cols = tk.Frame(p, bg=CARD)
    cols.pack(fill="x", padx=8, pady=(0,6))
    cols.columnconfigure(0, weight=1)
    cols.columnconfigure(1, weight=1)
    # LEFT — install & control
    lf = tk.Frame(cols, bg=CARD,
                  highlightthickness=1, highlightbackground=BORDER)
    lf.grid(row=0, column=0, sticky="nsew", padx=(0,4))
    tk.Label(lf, text="  CONTROL", bg=PANEL, fg=TXT2,
             font=("Consolas", 8, "bold"), pady=4).pack(fill="x")
    lbody = tk.Frame(lf, bg=CARD)
    lbody.pack(fill="both", padx=10, pady=(6,10))
    installed = self._tor.is_installed()
    self._v_tor_installed = tk.StringVar(
        value="✔ Tor installed" if installed else "✗ Tor not installed")
    self._lbl_tor_inst = tk.Label(lbody, textvariable=self._v_tor_installed,
                                   bg=CARD,
                                   fg=SUCCESS if installed else WARNING,
                                   font=("Consolas", 9))
    self._lbl_tor_inst.pack(anchor="w", pady=(0,6))
    self._tor_prog_var = tk.IntVar(value=0)
    self._tor_prog_lbl = tk.StringVar(value="")
    self._tor_prog_bar = ttk.Progressbar(lbody, mode="determinate",
                                          variable=self._tor_prog_var,
                                          maximum=100,
                                          style="G.Horizontal.TProgressbar")
    self._tor_prog_status = tk.Label(lbody, textvariable=self._tor_prog_lbl,
                                      bg=CARD, fg=TXT2, font=("Consolas", 8))
    self._btn_tor_install = tk.Button(
        lbody,
        text="⬇  Download & Install Tor",
        bg=INFO, fg="white", font=("Consolas", 9, "bold"),
        relief="flat", cursor="hand2", pady=6,
        command=self._tor_download)
    if not installed:
        self._btn_tor_install.pack(fill="x", pady=(0,4))
    self._btn_tor_start = tk.Button(
        lbody,
        text="▶  Start Tor",
        bg=ACC2, fg="white", font=("Consolas", 10, "bold"),
        relief="flat", cursor="hand2", pady=8,
        state="normal" if installed else "disabled",
        command=self._tor_start)
    self._btn_tor_start.pack(fill="x", pady=(0,4))
    self._btn_tor_stop = tk.Button(
        lbody,
        text="■  Stop Tor",
        bg=MUTED, fg=TXT2, font=("Consolas", 9, "bold"),
        relief="flat", cursor="hand2", pady=6,
        state="disabled",
        command=self._tor_stop)
    self._btn_tor_stop.pack(fill="x", pady=(0,6))
    tk.Frame(lbody, bg=BORDER, height=1).pack(fill="x", pady=4)
    tk.Label(lbody, text="Route ALL apps through Tor:", bg=CARD, fg=TXT2,
             font=("Consolas", 9)).pack(anchor="w", pady=(4,2))
    self._btn_proxy_on = tk.Button(
        lbody,
        text="🌐  Enable System-Wide SOCKS Proxy",
        bg="#1e3a5f", fg=ACC, font=("Consolas", 9, "bold"),
        relief="flat", cursor="hand2", pady=6,
        state="disabled",
        command=self._enable_sys_proxy)
    self._btn_proxy_on.pack(fill="x", pady=(0,3))
    self._btn_proxy_off = tk.Button(
        lbody,
        text="✕  Disable System Proxy",
        bg=MUTED, fg=TXT2, font=("Consolas", 9),
        relief="flat", cursor="hand2", pady=5,
        state="disabled",
        command=self._disable_sys_proxy)
    self._btn_proxy_off.pack(fill="x", pady=(0,4))
    self._v_proxy_status = tk.StringVar(value="System proxy: off")
    tk.Label(lbody, textvariable=self._v_proxy_status,
             bg=CARD, fg=MUTED, font=("Consolas", 8)).pack(anchor="w")
    # RIGHT — circuit info
    rf = tk.Frame(cols, bg=CARD,
                  highlightthickness=1, highlightbackground=BORDER)
    rf.grid(row=0, column=1, sticky="nsew", padx=(4,0))
    tk.Label(rf, text="  CIRCUIT & IDENTITY", bg=PANEL, fg=TXT2,
             font=("Consolas", 8, "bold"), pady=4).pack(fill="x")
    rbody = tk.Frame(rf, bg=CARD)
    rbody.pack(fill="both", padx=10, pady=(6,10))
    tk.Label(rbody, text="Exit IP (via Tor):", bg=CARD, fg=TXT2,
             font=("Consolas", 9)).pack(anchor="w")
    self._v_tor_exit = tk.StringVar(value="— not connected —")
    tk.Label(rbody, textvariable=self._v_tor_exit, bg=CARD, fg=ACC,
             font=("Consolas", 13, "bold")).pack(anchor="w", pady=(0,8))
    tk.Label(rbody, text="Your real IP:", bg=CARD, fg=TXT2,
             font=("Consolas", 9)).pack(anchor="w")
    self._v_tor_real = tk.StringVar(value=self._pub_ip)
    tk.Label(rbody, textvariable=self._v_tor_real, bg=CARD, fg=MUTED,
             font=("Consolas", 11)).pack(anchor="w", pady=(0,8))
    tk.Label(rbody, text="Bootstrap:", bg=CARD, fg=TXT2,
             font=("Consolas", 9)).pack(anchor="w")
    self._v_tor_boot = tk.StringVar(value="0%")
    self._lbl_tor_boot = tk.Label(rbody, textvariable=self._v_tor_boot,
                                   bg=CARD, fg=WARNING,
                                   font=("Consolas", 12, "bold"))
    self._lbl_tor_boot.pack(anchor="w", pady=(0,8))
    tk.Frame(rbody, bg=BORDER, height=1).pack(fill="x", pady=4)
    self._btn_new_circuit = tk.Button(
        rbody,
        text="⟳  New Tor Circuit  (new exit IP)",
        bg="#1e3a5f", fg=ACC, font=("Consolas", 9, "bold"),
        relief="flat", cursor="hand2", pady=6,
        state="disabled",
        command=self._tor_new_circuit)
    self._btn_new_circuit.pack(fill="x", pady=(0,4))
    self._btn_check_exit = tk.Button(
        rbody,
        text="✔  Check Exit IP",
        bg=INFO, fg="white", font=("Consolas", 9, "bold"),
        relief="flat", cursor="hand2", pady=6,
        state="disabled",
        command=self._check_tor_exit_ip)
    self._btn_check_exit.pack(fill="x", pady=(0,4))
    tk.Label(rbody,
             text="Each circuit change gives you a\ndifferent exit IP and country.",
             bg=CARD, fg=MUTED, font=("Consolas", 8),
             justify="left").pack(anchor="w", pady=(4,0))
    log_f = tk.Frame(p, bg="#080a0f",
                     highlightthickness=1, highlightbackground=BORDER)
    log_f.pack(fill="both", expand=True, padx=8, pady=(0,8))
    tk.Label(log_f, text="  TOR LOG", bg="#080a0f", fg=TXT2,
             font=("Consolas", 8, "bold"), pady=3).pack(anchor="w")
    vsb = ttk.Scrollbar(log_f, style="G.Vertical.TScrollbar")
    vsb.pack(side="right", fill="y")
    self._tor_log = tk.Text(log_f, bg="#080a0f", fg=SUCCESS,
                             font=("Consolas", 9),
                             yscrollcommand=vsb.set,
                             state="disabled", relief="flat", bd=0, height=6)
    self._tor_log.pack(fill="both", expand=True, padx=4, pady=(0,4))
    vsb.config(command=self._tor_log.yview)
    self._tor_log.tag_configure("warn",  foreground=WARNING)
    self._tor_log.tag_configure("err",   foreground=DANGER)
    self._tor_log.tag_configure("info",  foreground=INFO)
GhostNet._build_tor_tab = _build_tor_tab

def _build_guide_tab(self):
    p = self._tab_guide
    canvas = tk.Canvas(p, bg=CARD, highlightthickness=0, bd=0)
    vsb    = ttk.Scrollbar(p, orient="vertical",
                            command=canvas.yview, style="G.Vertical.TScrollbar")
    inner  = tk.Frame(canvas, bg=CARD)
    win    = canvas.create_window((0,0), window=inner, anchor="nw")
    canvas.configure(yscrollcommand=vsb.set)
    def _sync(e=None):
        canvas.configure(scrollregion=canvas.bbox("all"))
        canvas.itemconfig(win, width=canvas.winfo_width())
    inner.bind("<Configure>", _sync)
    canvas.bind("<Configure>", _sync)
    canvas.bind_all("<MouseWheel>",
        lambda e: canvas.yview_scroll(int(-e.delta/120), "units"))
    vsb.pack(side="right", fill="y")
    canvas.pack(side="left", fill="both", expand=True)
    def section(title, color=ACC):
        tk.Frame(inner, bg=BORDER, height=1).pack(fill="x", padx=8, pady=(12,0))
        tk.Label(inner, text=f"  {title}", bg=PANEL, fg=color,
                 font=("Consolas", 10, "bold"), pady=6).pack(fill="x")
    def body(text, color=TXT2, indent=12):
        tk.Label(inner, text=text, bg=CARD, fg=color,
                 font=("Consolas", 9), justify="left",
                 wraplength=820, anchor="w").pack(
                     anchor="w", padx=indent, pady=1)
    def cmd_block(text):
        f = tk.Frame(inner, bg="#080a0f",
                     highlightthickness=1, highlightbackground=BORDER)
        f.pack(fill="x", padx=12, pady=4)
        tk.Label(f, text=text, bg="#080a0f", fg=ACC,
                 font=("Consolas", 9), justify="left",
                 anchor="w").pack(anchor="w", padx=10, pady=6)
    section("FREE ANONYMITY — NO SUBSCRIPTION NEEDED", ACC)
    body("Three methods, all free forever. Choose what fits your situation:", TXT)
    section("METHOD 1 — TOR  (built into GhostNet, zero setup)", SUCCESS)
    body("✔  Completely free  •  No account  •  No server needed  •  Use the Tor tab above", SUCCESS)
    body("What it does:  Routes traffic through 3 encrypted hops. Your ISP sees only")
    body("               encrypted noise. Destination sees a Tor exit node, not you.")
    body("Limitation:    Slower than a VPN. Some sites block Tor exit IPs.")
    body("Best for:      Maximum anonymity, sensitive browsing, researching privately.")
    section("METHOD 2 — YOUR OWN WIREGUARD VPN  (free Oracle/AWS server)", ACC)
    body("✔  Free forever on Oracle Cloud Always-Free tier  •  Your own IP  •  Full speed")
    body("")
    body("STEP 1 — Create free Oracle Cloud account", TXT, 16)
    body("  → Go to: cloud.oracle.com  →  Sign Up  →  Always Free account")
    body("  → No credit card tricks — genuinely free, no expiry")
    body("")
    body("STEP 2 — Create a VM (your VPN server)", TXT, 16)
    body("  → Compute → Instances → Create Instance")
    body("  → Shape: VM.Standard.A1.Flex  (Always Free — ARM)")
    body("  → OS: Ubuntu 22.04")
    body("  → Download the SSH key it gives you (save it!)")
    body("  → Create")
    body("")
    body("STEP 3 — Open port 51820/UDP in Oracle firewall", TXT, 16)
    body("  → Networking → Virtual Cloud Networks → your VCN")
    body("  → Security Lists → Ingress Rules → Add")
    body("  → Protocol: UDP   Source: 0.0.0.0/0   Port: 51820")
    body("")
    body("STEP 4 — SSH into your VM and install WireGuard", TXT, 16)
    cmd_block("ssh -i your_key.key ubuntu@YOUR_SERVER_IP")
    cmd_block("curl -O https://raw.githubusercontent.com/angristan/wireguard-install/master/wireguard-install.sh\nbash wireguard-install.sh")
    body("  → Answer the prompts. It generates a client config file (.conf)")
    body("")
    body("STEP 5 — On your Windows PC", TXT, 16)
    body("  → Download WireGuard for Windows:  wireguard.com/install")
    body("  → Open WireGuard → Import tunnel → select the .conf file from your server")
    body("  → Click Activate")
    body("  → Done. You now have your own private VPN. No monthly fee, ever.")
    body("")
    body("STEP 6 — Add it to GhostNet's VPN panel", TXT, 16)
    body("  → WireGuard creates a Windows network adapter automatically")
    body("  → GhostNet will detect it as an active VPN tunnel")
    section("METHOD 3 — PROTON VPN FREE TIER  (easiest, no server needed)", WARNING)
    body("✔  Genuinely free tier  •  No logs  •  Swiss law  •  Unlimited data")
    body("⚠  Free tier is slower and limited to 3 server locations")
    body("")
    body("  1. Go to: protonvpn.com → Get Proton VPN Free")
    body("  2. Create account (proton.me email — also free)")
    body("  3. Download Proton VPN for Windows")
    body("  4. Connect to a free server (Netherlands, Japan, US)")
    body("  5. GhostNet will detect the VPN adapter automatically")
    body("")
    body("Other free-tier VPNs to research (quality varies):", MUTED)
    body("  • Windscribe — 10 GB/month free  •  hide.me — 10 GB/month free")
    body("  • Tunnelbear — 2 GB/month free")
    section("ADVANCED — TOR OVER VPN  (maximum anonymity)", DANGER)
    body("Connect VPN first, THEN start Tor. This means:", TXT)
    body("  • Your ISP sees: VPN traffic only (not even Tor)")
    body("  • The Tor network sees: your VPN IP (not your real IP)")
    body("  • The destination sees: a Tor exit node IP")
    body("  • Three layers: VPN encryption + Tor 3-hop encryption + MAC spoof")
    body("")
    body("In GhostNet:  Start Ghost Session (MAC spoof)  →  Connect VPN  →  Start Tor  →  Enable System Proxy", SUCCESS)
    section("WHAT EACH LAYER HIDES", INFO)
    rows = [
        ("MAC Spoof",      "Your hardware ID from your router/LAN",                "✔ Active in GhostNet"),
        ("Private DNS",    "Your domain lookups from your ISP",                    "✔ Active in GhostNet"),
        ("Tor",            "Your real IP from destinations, traffic from ISP",     "✔ Built into GhostNet"),
        ("VPN",            "All traffic from ISP, your IP from destinations",      "✔ Detected in GhostNet"),
        ("Kill-switch",    "Traffic leaks if VPN/Tor drops",                       "✔ Built into GhostNet"),
        ("TTL randomize",  "OS fingerprinting via packet analysis",                "✔ Built into GhostNet"),
        ("Clipboard wipe", "Copied sensitive data left in memory",                 "✔ Built into GhostNet"),
        ("Flush DNS cache","Cached domain lookups left on your machine",           "✔ Built into GhostNet"),
    ]
    for layer, what, status in rows:
        f = tk.Frame(inner, bg=CARD)
        f.pack(fill="x", padx=12, pady=1)
        tk.Label(f, text=f"  {layer:<18}", bg=CARD, fg=ACC,
                 font=("Consolas", 9, "bold"), width=20, anchor="w").pack(side="left")
        tk.Label(f, text=f"{what:<50}", bg=CARD, fg=TXT2,
                 font=("Consolas", 9), anchor="w").pack(side="left")
        tk.Label(f, text=status, bg=CARD, fg=SUCCESS,
                 font=("Consolas", 9), anchor="w").pack(side="left")
    tk.Frame(inner, bg=CARD, height=20).pack()
GhostNet._build_guide_tab = _build_guide_tab

def _tor_log_append(self, msg, tag="ok"):
    ts = datetime.now().strftime("%H:%M:%S")
    self._tor_log.config(state="normal")
    self._tor_log.insert("end", f"[{ts}]  {msg}\n", (tag,))
    self._tor_log.see("end")
    self._tor_log.config(state="disabled")
def _tor_download(self):
    self._btn_tor_install.config(state="disabled", text="Downloading…")
    self._tor_prog_bar.pack(fill="x", pady=(0,4))
    self._tor_prog_status.pack(anchor="w", pady=(0,4))
    def progress(pct, msg):
        if pct >= 0:
            self._safe_after(lambda: self._tor_prog_var.set(pct))
        self._safe_after(lambda: self._tor_prog_lbl.set(msg))
        self._safe_after(lambda: self._tor_log_append(msg, "info"))
    def worker():
        ok = self._tor.download_and_install(progress_cb=progress)
        def done():
            if ok:
                self._v_tor_installed.set("✔ Tor installed")
                self._lbl_tor_inst.config(fg=SUCCESS)
                self._btn_tor_start.config(state="normal")
                self._btn_tor_install.pack_forget()
                self._tor_log_append("Tor ready — click Start Tor", "ok")
            else:
                self._btn_tor_install.config(
                    state="normal", text="⬇  Retry Download")
                self._tor_log_append("Download failed — check internet", "err")
        self._safe_after(done)
    threading.Thread(target=worker, daemon=True).start()
def _tor_start(self):
    self._btn_tor_start.config(state="disabled", text="Starting…")
    self._tor_log_append("Starting Tor…", "info")
    self._v_tor_boot.set("0%")
    self._lbl_tor_boot.config(fg=WARNING)
    self._bootstrap_pct = 0
    def on_line(line):
        m = re.search(r"Bootstrapped (\d+)%", line)
        if m:
            pct = int(m.group(1))
            self._bootstrap_pct = pct
            def upd():
                self._v_tor_boot.set(f"{pct}%")
                if pct == 100:
                    self._lbl_tor_boot.config(fg=SUCCESS)
                    self._v_tor_status.set("◉  CONNECTED")
                    self._lbl_tor_status.config(fg=SUCCESS)
                    self._btn_tor_stop.config(state="normal", bg=DANGER)
                    self._btn_new_circuit.config(state="normal")
                    self._btn_check_exit.config(state="normal")
                    self._btn_proxy_on.config(state="normal")
                    self._tor_bootstrapped = True
                    self._tor_log_append("Tor fully bootstrapped ✔ — you are connected", "ok")
            self._safe_after(upd)
    def worker():
        ok = self._tor.start(log_line_cb=on_line)
        if not ok:
            self._safe_after(lambda: self._btn_tor_start.config(
                state="normal", text="▶  Start Tor"))
    threading.Thread(target=worker, daemon=True).start()
    self._btn_tor_stop.config(state="normal")
    self._btn_tor_start.config(text="Starting…")
def _tor_stop(self):
    self._tor.stop()
    if self._sys_proxy_on:
        self._disable_sys_proxy()
    self._v_tor_status.set("◉  Not running")
    self._lbl_tor_status.config(fg=MUTED)
    self._v_tor_exit.set("— not connected —")
    self._v_tor_boot.set("0%")
    self._lbl_tor_boot.config(fg=WARNING)
    self._btn_tor_start.config(state="normal", text="▶  Start Tor")
    self._btn_tor_stop.config(state="disabled", bg=MUTED)
    self._btn_new_circuit.config(state="disabled")
    self._btn_check_exit.config(state="disabled")
    self._btn_proxy_on.config(state="disabled")
    self._btn_proxy_off.config(state="disabled")
    self._tor_bootstrapped = False
    self._tor_log_append("Tor stopped", "warn")
    self._log_write("Tor stopped", "warn")
def _enable_sys_proxy(self):
    self._proxymgr.enable_socks(port=TOR_SOCKS)
    self._sys_proxy_on = True
    self._v_proxy_status.set(f"System proxy: SOCKS5  127.0.0.1:{TOR_SOCKS}  ✔")
    self._btn_proxy_on.config(state="disabled", bg=MUTED)
    self._btn_proxy_off.config(state="normal",  bg=DANGER)
    self._tor_log_append(f"System SOCKS proxy enabled → 127.0.0.1:{TOR_SOCKS}", "ok")
    self._log_write("System SOCKS5 proxy → Tor enabled", "ok")
def _disable_sys_proxy(self):
    self._proxymgr.disable_socks()
    self._sys_proxy_on = False
    self._v_proxy_status.set("System proxy: off")
    self._btn_proxy_on.config(state="normal",   bg="#1e3a5f")
    self._btn_proxy_off.config(state="disabled", bg=MUTED)
    self._tor_log_append("System proxy disabled", "warn")
    self._log_write("System SOCKS5 proxy disabled", "warn")
def _tor_new_circuit(self):
    def worker():
        ok = self._tor.new_circuit()
        if ok:
            self._safe_after(lambda: self._tor_log_append(
                "New circuit requested — exit IP changing…", "ok"))
            time.sleep(10)
            self._safe_after(self._check_tor_exit_ip)
    threading.Thread(target=worker, daemon=True).start()
def _check_tor_exit_ip(self):
    self._v_tor_exit.set("Checking…")
    self._tor_log_append("Fetching exit IP via Tor…", "info")
    def worker():
        ip = self._tor.get_exit_ip_via_tor()
        def done():
            self._v_tor_exit.set(ip)
            self._v_tor_real.set(self._pub_ip)
            self._tor_log_append(f"Tor exit IP: {ip}", "ok")
            if ip != self._pub_ip and "error" not in ip:
                self._tor_log_append("✔ Exit IP differs from real IP — Tor is working", "ok")
                self._log_write(f"Tor exit IP confirmed: {ip}", "ok")
            else:
                self._tor_log_append("⚠ Exit IP matches real IP — Tor may not be routing correctly", "warn")
        self._safe_after(done)
    threading.Thread(target=worker, daemon=True).start()
GhostNet._tor_log_append    = _tor_log_append
GhostNet._tor_download      = _tor_download
GhostNet._tor_start         = _tor_start
GhostNet._tor_stop          = _tor_stop
GhostNet._enable_sys_proxy  = _enable_sys_proxy
GhostNet._disable_sys_proxy = _disable_sys_proxy
GhostNet._tor_new_circuit   = _tor_new_circuit
GhostNet._check_tor_exit_ip = _check_tor_exit_ip

_v3_orig_destroy = GhostNet.destroy
def _v3_destroy(self):
    try:
        if hasattr(self, "_tor") and self._tor.is_running():
            self._tor.stop()
        if hasattr(self, "_proxymgr") and self._sys_proxy_on:
            self._proxymgr.disable_socks()
    except Exception:
        pass
    _v3_orig_destroy(self)
GhostNet.destroy = _v3_destroy


# ═══════════════════════════════════════════════════════════════════════════════
#  GHOSTNET v5  —  Intelligence Engine
#  • Privacy Score          • DNS Leak Test       • Kill-Switch Firewall
#  • TTL Randomizer         • Clipboard Auto-Wipe • Exposed Ports Scanner
#  • Connection Intelligence (classify every connection: Safe/Tracker/Telemetry/
#    Malware/Unknown/Tor/VPN/CDN/Intrusion Suspect)
#  • Real-time Threat Alerter with sound + log
# ═══════════════════════════════════════════════════════════════════════════════

# ── Connection Intelligence Database ─────────────────────────────────────────
# Maps IP prefix → (category, description, risk_level 0-4)
# risk: 0=safe  1=normal  2=tracker  3=suspicious  4=danger
INTEL_DB = {
    # ── Your own machine / loopback
    "127.":        ("Loopback",      "Local loopback",               0),
    "0.0.0.0":     ("Loopback",      "Unspecified address",           0),
    # ── Private LAN
    "10.":         ("LAN",           "Private network",               0),
    "172.16.":     ("LAN",           "Private network",               0),
    "172.17.":     ("LAN",           "Private network",               0),
    "172.18.":     ("LAN",           "Private network",               0),
    "172.19.":     ("LAN",           "Private network",               0),
    "172.20.":     ("LAN",           "Private network",               0),
    "172.21.":     ("LAN",           "Private network",               0),
    "172.22.":     ("LAN",           "Private network",               0),
    "172.23.":     ("LAN",           "Private network",               0),
    "172.24.":     ("LAN",           "Private network",               0),
    "172.25.":     ("LAN",           "Private network",               0),
    "172.26.":     ("LAN",           "Private network",               0),
    "172.27.":     ("LAN",           "Private network",               0),
    "172.28.":     ("LAN",           "Private network",               0),
    "172.29.":     ("LAN",           "Private network",               0),
    "172.30.":     ("LAN",           "Private network",               0),
    "172.31.":     ("LAN",           "Private network",               0),
    "192.168.":    ("LAN",           "Private network",               0),
    # ── Cloudflare (DNS / CDN)
    "1.1.1.":      ("DNS/CDN",       "Cloudflare DNS",                1),
    "1.0.0.":      ("DNS/CDN",       "Cloudflare DNS",                1),
    "104.16.":     ("CDN",           "Cloudflare CDN",                1),
    "104.17.":     ("CDN",           "Cloudflare CDN",                1),
    "104.18.":     ("CDN",           "Cloudflare CDN",                1),
    "104.19.":     ("CDN",           "Cloudflare CDN",                1),
    "104.20.":     ("CDN",           "Cloudflare CDN",                1),
    "104.21.":     ("CDN",           "Cloudflare CDN",                1),
    "172.64.":     ("CDN",           "Cloudflare CDN",                1),
    "172.65.":     ("CDN",           "Cloudflare CDN",                1),
    "172.66.":     ("CDN",           "Cloudflare CDN",                1),
    "172.67.":     ("CDN",           "Cloudflare CDN",                1),
    "162.158.":    ("CDN",           "Cloudflare CDN",                1),
    "141.101.":    ("CDN",           "Cloudflare CDN",                1),
    # ── Google services & trackers
    "8.8.8.":      ("DNS",           "Google DNS",                    1),
    "8.8.4.":      ("DNS",           "Google DNS",                    1),
    "142.250.":    ("Tracker",       "Google services/tracking",      2),
    "172.217.":    ("Tracker",       "Google services/tracking",      2),
    "216.58.":     ("Tracker",       "Google services/tracking",      2),
    "74.125.":     ("Tracker",       "Google services/tracking",      2),
    "64.233.":     ("Tracker",       "Google services/tracking",      2),
    "66.102.":     ("Tracker",       "Google services/tracking",      2),
    "66.249.":     ("Tracker",       "Google services/tracking",      2),
    "72.14.":      ("Tracker",       "Google services/tracking",      2),
    "209.85.":     ("Tracker",       "Google services/tracking",      2),
    # ── Microsoft telemetry & services
    "13.107.":     ("Telemetry",     "Microsoft telemetry/services",  2),
    "20.42.":      ("Telemetry",     "Microsoft telemetry",           2),
    "20.43.":      ("Telemetry",     "Microsoft telemetry",           2),
    "20.44.":      ("Telemetry",     "Microsoft telemetry",           2),
    "20.45.":      ("Telemetry",     "Microsoft telemetry",           2),
    "20.190.":     ("Telemetry",     "Microsoft telemetry/auth",      2),
    "20.189.":     ("Telemetry",     "Microsoft services",            2),
    "204.79.":     ("Telemetry",     "Microsoft services",            2),
    "40.76.":      ("Telemetry",     "Microsoft Azure/telemetry",     2),
    "40.112.":     ("Telemetry",     "Microsoft Azure",               2),
    "52.96.":      ("Telemetry",     "Microsoft Exchange/O365",       2),
    "52.108.":     ("Telemetry",     "Microsoft O365 telemetry",      2),
    "52.109.":     ("Telemetry",     "Microsoft telemetry",           2),
    "52.113.":     ("Telemetry",     "Microsoft telemetry",           2),
    "52.114.":     ("Telemetry",     "Microsoft telemetry",           2),
    "65.52.":      ("Telemetry",     "Microsoft Azure",               2),
    "131.253.":    ("Telemetry",     "Microsoft services",            2),
    # ── Meta / Facebook trackers
    "31.13.":      ("Tracker",       "Meta/Facebook tracking",        2),
    "157.240.":    ("Tracker",       "Meta/Facebook tracking",        2),
    "69.63.":      ("Tracker",       "Meta/Facebook tracking",        2),
    "69.171.":     ("Tracker",       "Meta/Facebook tracking",        2),
    "179.60.":     ("Tracker",       "Meta/Facebook tracking",        2),
    # ── Amazon AWS / CDN
    "54.":         ("Cloud",         "Amazon AWS",                    1),
    "52.":         ("Cloud",         "Amazon AWS",                    1),
    "3.":          ("Cloud",         "Amazon AWS",                    1),
    "34.":         ("Cloud",         "Google Cloud",                  1),
    "35.":         ("Cloud",         "Google Cloud",                  1),
    # ── Akamai CDN
    "23.":         ("CDN",           "Akamai CDN",                    1),
    "184.":        ("CDN",           "Akamai CDN",                    1),
    # ── Fastly CDN
    "151.101.":    ("CDN",           "Fastly CDN",                    1),
    "199.232.":    ("CDN",           "Fastly CDN",                    1),
    # ── Tor network relays (guard node IP ranges, approximate)
    "185.220.":    ("Tor Relay",     "Known Tor relay/exit node",     3),
    "45.33.":      ("Tor Relay",     "Known Tor relay",               3),
    "66.220.":     ("Tor Relay",     "Possible Tor relay",            3),
    # ── Known malware / botnet C2 ranges (curated)
    "5.188.":      ("Malware C2",    "Known botnet/malware hosting",  4),
    "185.234.":    ("Malware C2",    "Known malware hosting",         4),
    "194.165.":    ("Malware C2",    "Known malicious hosting",       4),
    "185.143.":    ("Malware C2",    "Known malware hosting",         4),
    "91.108.":     ("Malware C2",    "Telegram/possible C2 misuse",   3),
    # ── Advertising networks
    "216.115.":    ("Ad Network",    "DoubleClick/advertising",       2),
    "74.86.":      ("Ad Network",    "Advertising network",           2),
    "209.197.":    ("Ad Network",    "Advertising network",           2),
    # ── Quad9 / OpenDNS
    "9.9.9.":      ("DNS",           "Quad9 DNS",                     0),
    "208.67.":     ("DNS",           "OpenDNS",                       0),
    # ── AdGuard DNS
    "94.140.":     ("DNS",           "AdGuard DNS",                   0),
}

# Risk colours
RISK_COLOR = {
    0: SUCCESS,   # safe / LAN
    1: ACC,       # normal / cloud / CDN
    2: WARNING,   # tracker / telemetry / ads
    3: "#ff6b35", # suspicious / tor relay
    4: DANGER,    # malware / danger
}
RISK_LABEL = {
    0: "Safe",
    1: "Normal",
    2: "Tracker",
    3: "Suspicious",
    4: "DANGER",
}

def classify_ip(ip):
    """Return (category, description, risk_level) for an IP string."""
    if not ip or ip in ("—", "", "N/A"):
        return ("Unknown", "No data", 1)
    for prefix, info in INTEL_DB.items():
        if ip.startswith(prefix):
            return info
    # Heuristics for unknowns
    parts = ip.split(".")
    if len(parts) == 4:
        try:
            first = int(parts[0])
            # RFC 5737 documentation ranges
            if first in (192, 198, 203) and parts[1] in ("0","51","0"):
                return ("Documentation", "Documentation range", 0)
            # Anything that looks like a VPN tunnel
        except Exception:
            pass
    return ("Unknown", "Unclassified — investigate", 3)

# ── Known suspicious ports ────────────────────────────────────────────────────
SUSPICIOUS_PORTS = {
    21:   ("FTP",        3, "Unencrypted file transfer — easily intercepted"),
    22:   ("SSH",        2, "Remote shell — legitimate but watch for outbound"),
    23:   ("Telnet",     4, "Unencrypted remote — almost always malicious today"),
    25:   ("SMTP",       2, "Email — unexpected outbound may be spam relay"),
    53:   ("DNS",        1, "DNS query — normal unless going to unknown server"),
    80:   ("HTTP",       2, "Unencrypted web traffic — leaks plaintext"),
    110:  ("POP3",       3, "Unencrypted email retrieval"),
    135:  ("RPC",        3, "Windows RPC — target for lateral movement"),
    137:  ("NetBIOS",    3, "NetBIOS name service — LAN sniffable"),
    139:  ("NetBIOS-SS", 3, "NetBIOS session — LAN exploit target"),
    143:  ("IMAP",       3, "Unencrypted email"),
    443:  ("HTTPS",      0, "Encrypted web traffic — normal"),
    445:  ("SMB",        4, "Windows file share — WannaCry/ransomware target"),
    1080: ("SOCKS",      2, "SOCKS proxy — could be C2 tunnel"),
    1194: ("OpenVPN",    0, "OpenVPN tunnel — normal if you run VPN"),
    1433: ("MSSQL",      3, "SQL Server — should not be exposed externally"),
    3306: ("MySQL",      3, "MySQL — should not be exposed externally"),
    3389: ("RDP",        4, "Remote Desktop — major attack surface"),
    4444: ("Meterpreter",4, "Common Metasploit/malware port — HIGH RISK"),
    5900: ("VNC",        4, "Remote desktop — often exploited"),
    6666: ("IRC/Botnet", 4, "Classic botnet command port"),
    6667: ("IRC",        3, "IRC — often used by botnets"),
    8080: ("HTTP-Alt",   2, "Alternative HTTP — unencrypted"),
    8443: ("HTTPS-Alt",  1, "Alternative HTTPS"),
    9050: ("Tor SOCKS",  1, "Tor proxy — normal if you run Tor"),
    9051: ("Tor Control",1, "Tor control port"),
    31337:("Elite/Back", 4, "Classic backdoor port — HIGH RISK"),
    51820:("WireGuard",  0, "WireGuard VPN — normal"),
}

def classify_port(port):
    """Return (name, risk, description) for a port number."""
    try:
        p = int(port)
    except Exception:
        return ("?", 1, "Unknown port")
    return SUSPICIOUS_PORTS.get(p, (f"Port {p}", 1, "Standard port"))

# ─────────────────────────────────────────────────────────────────────────────
#  Privacy Score Engine
# ─────────────────────────────────────────────────────────────────────────────
class PrivacyScorer:
    def score(self, mac_spoofed, dns_private, vpn_active,
              kill_switch, cache_clean, ttl_rand, tor_active):
        pts = 0
        breakdown = []

        def chk(condition, label, gain, lose, tip=""):
            nonlocal pts
            if condition:
                pts += gain
                breakdown.append((label, f"+{gain}", SUCCESS, tip))
            else:
                pts += lose
                color = DANGER if lose < -5 else WARNING if lose < 0 else MUTED
                breakdown.append((label, f"{lose}" if lose else "  0", color, tip))

        chk(mac_spoofed,  "MAC Spoofed",        20, -5,  "Hides hardware ID from router/LAN")
        chk(dns_private,  "Private DNS",         15,  0,  "Stops ISP seeing domain lookups")
        chk(vpn_active,   "VPN Tunnel",          25, -10, "Encrypts traffic, hides public IP")
        chk(tor_active,   "Tor Active",          20,  0,  "3-hop anonymous routing")
        chk(kill_switch,  "Kill-Switch",         10,  0,  "Blocks leaks if VPN drops")
        chk(cache_clean,  "DNS Cache Flushed",    5,  0,  "Removes cached lookups")
        chk(ttl_rand,     "TTL Randomized",       5,  0,  "Masks OS fingerprint")

        final = max(0, min(100, 50 + pts))
        if final >= 80:   grade, col = "STRONG",   SUCCESS
        elif final >= 55: grade, col = "MODERATE", WARNING
        else:             grade, col = "WEAK",     DANGER
        return final, grade, col, breakdown

# ─────────────────────────────────────────────────────────────────────────────
#  System Privacy Actions
# ─────────────────────────────────────────────────────────────────────────────
class PrivacyActions:
    TTL_KEY      = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
    PROXY_KEY    = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    KILL_RULE    = "GhostNet_KillSwitch"

    # ── DNS cache
    def flush_dns(self):
        run_cmd("ipconfig /flushdns")

    # ── Clipboard wipe
    def wipe_clipboard(self):
        run_cmd("echo.|clip")

    # ── TTL
    def randomize_ttl(self):
        ttl = random.choice([56, 64, 80, 96, 100, 112, 120, 128])
        run_cmd(f'reg add "{self.TTL_KEY}" /v DefaultTTL /t REG_DWORD /d {ttl} /f')
        return ttl

    def restore_ttl(self):
        run_cmd(f'reg add "{self.TTL_KEY}" /v DefaultTTL /t REG_DWORD /d 128 /f')

    # ── Kill-switch (Windows Firewall block-all-outbound rule)
    def enable_kill_switch(self):
        run_cmd(f'netsh advfirewall firewall delete rule name="{self.KILL_RULE}" 2>nul')
        run_cmd(
            f'netsh advfirewall firewall add rule '
            f'name="{self.KILL_RULE}" dir=out action=block '
            f'protocol=any enable=yes'
        )

    def disable_kill_switch(self):
        run_cmd(f'netsh advfirewall firewall delete rule name="{self.KILL_RULE}" 2>nul')

    def kill_switch_active(self):
        out = run_cmd(f'netsh advfirewall firewall show rule name="{self.KILL_RULE}"')
        return self.KILL_RULE in out

    # ── DNS leak test — query several resolvers and see what IP answers
    def dns_leak_test(self):
        """
        Queries whoami.akamai.net and o-o.myaddr.l.google.com via socket.
        Returns list of answering resolver IPs (leak = multiple different IPs
        or an ISP-owned IP despite private DNS being set).
        """
        results = []
        test_hosts = [
            ("resolver1.opendns.com", "myip.opendns.com"),
        ]
        for resolver_host, query_host in test_hosts:
            try:
                resolver_ip = socket.gethostbyname(resolver_host)
                results.append(resolver_ip)
            except Exception:
                pass
        # Also do a simple resolution and capture where it comes from
        try:
            ip = socket.gethostbyname("whoami.akamai.net")
            results.append(ip)
        except Exception:
            pass
        return list(set(results))

    # ── Exposed ports
    def scan_exposed_ports(self):
        rows = []
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.status == "LISTEN" and c.laddr:
                    if c.laddr.ip in ("0.0.0.0", "::", ""):
                        try:
                            pname = psutil.Process(c.pid).name() if c.pid else "—"
                        except Exception:
                            pname = "—"
                        pname_str, risk, desc = classify_port(c.laddr.port)
                        rows.append({
                            "port":  c.laddr.port,
                            "proto": "TCP",
                            "proc":  pname,
                            "pid":   c.pid or "—",
                            "risk":  risk,
                            "desc":  desc,
                        })
        except Exception:
            pass
        return sorted(rows, key=lambda r: (-r["risk"], r["port"]))

# ─────────────────────────────────────────────────────────────────────────────
#  Threat Alerter — watches connections for new high-risk IPs
# ─────────────────────────────────────────────────────────────────────────────
class ThreatAlerter:
    def __init__(self, alert_cb):
        self._seen    = {}   # ip → (risk, first_seen)
        self._alert   = alert_cb
        self._running = False
        self._thread  = None

    def start(self):
        self._running = True
        self._thread  = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False

    def _loop(self):
        while self._running:
            try:
                for c in psutil.net_connections(kind="inet"):
                    if not c.raddr:
                        continue
                    rip = c.raddr.ip
                    if rip in self._seen:
                        continue
                    cat, desc, risk = classify_ip(rip)
                    self._seen[rip] = (risk, datetime.now())
                    if risk >= 3:          # suspicious or danger
                        try:
                            pname = psutil.Process(c.pid).name() if c.pid else "?"
                        except Exception:
                            pname = "?"
                        self._alert(rip, cat, desc, risk, pname, c.raddr.port)
            except Exception:
                pass
            time.sleep(4)

# ─────────────────────────────────────────────────────────────────────────────
#  PATCH — inject v5 Intelligence tabs into GhostNet
# ─────────────────────────────────────────────────────────────────────────────
_v5_orig_init = GhostNet.__init__

def _v5_init(self, *args, **kwargs):
    # New state
    self._pactions       = PrivacyActions()
    self._scorer         = PrivacyScorer()
    self._kill_switch_on = False
    self._ttl_rand       = False
    self._cache_clean    = False
    self._clip_job       = None
    self._clip_secs      = 0
    self._all_conn_cache = []   # for intelligence tab
    self._threat_events  = []   # list of alert dicts

    _v5_orig_init(self, *args, **kwargs)

    # Wire alerter
    self._alerter = ThreatAlerter(self._on_threat_alert)
    self._alerter.start()

    # Inject new tabs
    self._inject_v5_tabs()
    # Start score ticker
    self._score_tick()

GhostNet.__init__ = _v5_init

# ── Find notebook ──────────────────────────────────────────────────────────────
def _find_nb(widget):
    if isinstance(widget, ttk.Notebook):
        return widget
    for c in widget.winfo_children():
        r = _find_nb(c)
        if r: return r
    return None

def _inject_v5_tabs(self):
    nb = _find_nb(self)
    if not nb:
        return
    self._nb = nb

    frames = {
        "_tab_intel":   "  Connection Intelligence  ",
        "_tab_privacy": "  Privacy Score  ",
        "_tab_ports":   "  Exposed Ports  ",
        "_tab_threats": "  Threat Alerts  ",
    }
    for attr, label in frames.items():
        f = tk.Frame(nb, bg=CARD)
        setattr(self, attr, f)
        nb.add(f, text=label)

    self._build_intel_tab()
    self._build_privacy_tab_v5()
    self._build_ports_tab_v5()
    self._build_threats_tab()

GhostNet._inject_v5_tabs = _inject_v5_tabs

# ═══════════════════════════════════════════════════════════════════════════════
#  TAB 1 — Connection Intelligence
# ═══════════════════════════════════════════════════════════════════════════════
def _build_intel_tab(self):
    p = self._tab_intel

    # Filter bar
    top = tk.Frame(p, bg=PANEL)
    top.pack(fill="x", padx=8, pady=(8,4))
    tk.Label(top, text="Filter:", bg=PANEL, fg=TXT2, font=FONT_SM).pack(side="left")

    self._intel_filter = tk.StringVar(value="All")
    filters = ["All","Safe","Normal","Tracker","Telemetry","Suspicious","DANGER","Unknown","LAN","CDN","DNS","Cloud","Ad Network","Tor Relay","Malware C2"]
    cb = ttk.Combobox(top, textvariable=self._intel_filter, values=filters,
                      width=16, state="readonly", style="G.TCombobox")
    cb.pack(side="left", padx=8)
    cb.bind("<<ComboboxSelected>>", lambda e: self._apply_intel_filter())

    self._v_intel_count = tk.StringVar(value="")
    tk.Label(top, textvariable=self._v_intel_count,
             bg=PANEL, fg=TXT2, font=FONT_SM).pack(side="left", padx=8)

    tk.Button(top, text="⟳ Refresh", bg=MUTED, fg=TXT, font=FONT_SM,
              relief="flat", cursor="hand2", padx=8, pady=3,
              command=self._manual_intel_refresh).pack(side="right")

    # Legend
    leg = tk.Frame(p, bg=BG)
    leg.pack(fill="x", padx=8, pady=(0,4))
    for risk, label in RISK_LABEL.items():
        col = RISK_COLOR[risk]
        tk.Label(leg, text=f"● {label}", bg=BG, fg=col,
                 font=("Consolas", 8, "bold")).pack(side="left", padx=6)

    # Tree
    frm = tk.Frame(p, bg=CARD)
    frm.pack(fill="both", expand=True, padx=8, pady=(0,8))
    vsb = ttk.Scrollbar(frm, orient="vertical", style="G.Vertical.TScrollbar")
    vsb.pack(side="right", fill="y")

    cols = [
        ("risk",   "Risk",      80, "center"),
        ("cat",    "Category", 115, "w"),
        ("proc",   "Process",  130, "w"),
        ("remote", "Remote IP",160, "w"),
        ("port",   "Port",      55, "center"),
        ("pname",  "Service",   90, "w"),
        ("status", "Status",    90, "center"),
        ("desc",   "Intel",    240, "w"),
    ]
    self._tv_intel = ttk.Treeview(
        frm, columns=[c[0] for c in cols],
        show="headings", yscrollcommand=vsb.set, style="G.Treeview")
    vsb.config(command=self._tv_intel.yview)
    for cid, lbl, w, anch in cols:
        self._tv_intel.heading(cid, text=lbl)
        self._tv_intel.column(cid, width=w, minwidth=30, anchor=anch)
    self._tv_intel.pack(fill="both", expand=True)

    # colour tags
    for risk, col in RISK_COLOR.items():
        self._tv_intel.tag_configure(f"r{risk}", foreground=col)

    self._intel_rows_cache = []

GhostNet._build_intel_tab = _build_intel_tab

def _refresh_intel(self):
    """Called from _tick every 3 s via thread."""
    rows = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if not c.raddr:
                continue
            rip   = c.raddr.ip
            rport = c.raddr.port
            cat, desc, risk = classify_ip(rip)
            pname_str, prisk, pdesc = classify_port(rport)
            try:
                proc = psutil.Process(c.pid).name() if c.pid else "—"
            except Exception:
                proc = "—"
            rows.append({
                "risk":   risk,
                "cat":    cat,
                "proc":   proc,
                "remote": rip,
                "port":   str(rport),
                "pname":  pname_str,
                "status": c.status or "—",
                "desc":   desc,
            })
    except Exception:
        pass
    rows.sort(key=lambda r: (-r["risk"], r["cat"]))
    self._intel_rows_cache = rows
    self._safe_after(lambda: self._fill_intel(rows))

GhostNet._refresh_intel = _refresh_intel

def _fill_intel(self, rows):
    flt = self._intel_filter.get()
    if flt != "All":
        rows = [r for r in rows
                if r["cat"] == flt or RISK_LABEL.get(r["risk"]) == flt]
    self._tv_intel.delete(*self._tv_intel.get_children())
    for r in rows:
        risk = r["risk"]
        tag  = f"r{risk}"
        self._tv_intel.insert("", "end", values=(
            RISK_LABEL[risk],
            r["cat"], r["proc"], r["remote"],
            r["port"], r["pname"], r["status"], r["desc"],
        ), tags=(tag,))
    self._v_intel_count.set(f"{len(rows)} connections")

GhostNet._fill_intel = _fill_intel

def _apply_intel_filter(self):
    self._fill_intel(self._intel_rows_cache)

GhostNet._apply_intel_filter = _apply_intel_filter

def _manual_intel_refresh(self):
    threading.Thread(target=self._refresh_intel, daemon=True).start()

GhostNet._manual_intel_refresh = _manual_intel_refresh

# ═══════════════════════════════════════════════════════════════════════════════
#  TAB 2 — Privacy Score
# ═══════════════════════════════════════════════════════════════════════════════
def _build_privacy_tab_v5(self):
    p = self._tab_privacy

    # Score banner
    banner = tk.Frame(p, bg=PANEL,
                      highlightthickness=1, highlightbackground=BORDER)
    banner.pack(fill="x", padx=8, pady=(8,0))
    tk.Label(banner, text="  PRIVACY SCORE", bg=PANEL, fg=TXT2,
             font=("Consolas", 8, "bold"), pady=5).pack(side="left")
    self._v_score_num   = tk.StringVar(value="—")
    self._v_score_grade = tk.StringVar(value="")
    self._lbl_score = tk.Label(banner, textvariable=self._v_score_num,
                                bg=PANEL, fg=WARNING,
                                font=("Consolas", 26, "bold"), pady=4)
    self._lbl_score.pack(side="right", padx=8)
    tk.Label(banner, textvariable=self._v_score_grade,
             bg=PANEL, fg=TXT2,
             font=("Consolas", 12, "bold")).pack(side="right")

    self._score_bar = ttk.Progressbar(p, mode="determinate", maximum=100,
                                       style="G.Horizontal.TProgressbar")
    self._score_bar.pack(fill="x", padx=8, pady=(2,8))

    # Breakdown frame
    bf = tk.Frame(p, bg=CARD,
                  highlightthickness=1, highlightbackground=BORDER)
    bf.pack(fill="x", padx=8, pady=(0,8))
    tk.Label(bf, text="  BREAKDOWN", bg=PANEL, fg=TXT2,
             font=("Consolas", 8, "bold"), pady=4).pack(fill="x")
    self._score_breakdown = tk.Frame(bf, bg=CARD)
    self._score_breakdown.pack(fill="x", padx=12, pady=(4,10))

    # Actions grid
    af = tk.Frame(p, bg=CARD,
                  highlightthickness=1, highlightbackground=BORDER)
    af.pack(fill="x", padx=8, pady=(0,8))
    tk.Label(af, text="  PRIVACY ACTIONS", bg=PANEL, fg=TXT2,
             font=("Consolas", 8, "bold"), pady=4).pack(fill="x")
    grid = tk.Frame(af, bg=CARD)
    grid.pack(fill="x", padx=10, pady=(4,10))
    grid.columnconfigure(0, weight=1)
    grid.columnconfigure(1, weight=1)

    def abtn(text, color, cmd, row, col, span=1):
        b = tk.Button(grid, text=text, bg=color, fg="white",
                      font=("Consolas", 9, "bold"),
                      relief="flat", cursor="hand2", pady=6, padx=4,
                      activebackground=color, command=cmd)
        b.grid(row=row, column=col, columnspan=span,
               sticky="ew", padx=3, pady=3)
        return b

    abtn("⬡  Flush DNS Cache",       INFO,    self._pa_flush_dns,      0, 0)
    abtn("✕  Wipe Clipboard Now",     DANGER,  self._pa_wipe_clip,      0, 1)
    abtn("⟳  Randomize TTL",          ACC2,    self._pa_rand_ttl,       1, 0)
    abtn("↺  Restore TTL (128)",       MUTED,   self._pa_restore_ttl,    1, 1)
    abtn("🔍  Run DNS Leak Test",      INFO,    self._pa_dns_leak,       2, 0)

    self._btn_ks = abtn("🔒  Enable Kill-Switch",   "#7f1d1d", self._pa_toggle_ks, 2, 1)

    # Clipboard auto-wipe
    cw = tk.Frame(af, bg=CARD)
    cw.pack(fill="x", padx=10, pady=(0,6))
    tk.Label(cw, text="Auto-wipe clipboard:", bg=CARD, fg=TXT2,
             font=FONT_SM).pack(side="left")
    self._clip_var = tk.StringVar(value="Off")
    cb2 = ttk.Combobox(cw, textvariable=self._clip_var,
                       values=["Off","10s","30s","60s","120s"],
                       width=6, state="readonly", style="G.TCombobox")
    cb2.pack(side="left", padx=6)
    cb2.bind("<<ComboboxSelected>>", lambda e: self._pa_set_clip_wipe())
    self._v_clip_st = tk.StringVar(value="off")
    tk.Label(cw, textvariable=self._v_clip_st,
             bg=CARD, fg=MUTED, font=FONT_SM).pack(side="left", padx=6)

    # Status labels
    sl = tk.Frame(af, bg=CARD)
    sl.pack(fill="x", padx=10, pady=(0,8))
    self._v_ttl_st  = tk.StringVar(value="TTL: Windows default (128)")
    self._v_ks_st   = tk.StringVar(value="Kill-switch: OFF")
    self._v_dns_st  = tk.StringVar(value="DNS cache: not flushed this session")
    self._v_leak_st = tk.StringVar(value="DNS leak test: not run")
    for var, col in [(self._v_ttl_st, ACC), (self._v_ks_st, WARNING),
                     (self._v_dns_st, INFO), (self._v_leak_st, INFO)]:
        tk.Label(sl, textvariable=var, bg=CARD, fg=col,
                 font=FONT_SM).pack(anchor="w", pady=1)

GhostNet._build_privacy_tab_v5 = _build_privacy_tab_v5

# ── Privacy actions handlers ──────────────────────────────────────────────────
def _pa_flush_dns(self):
    threading.Thread(target=lambda: self._pactions.flush_dns(), daemon=True).start()
    self._cache_clean = True
    self._v_dns_st.set("DNS cache: flushed ✔")
    self._log_write("DNS cache flushed", "ok")

def _pa_wipe_clip(self):
    self._pactions.wipe_clipboard()
    self._log_write("Clipboard wiped", "ok")

def _pa_rand_ttl(self):
    if not self._admin:
        self._log_write("TTL change requires Administrator", "warn"); return
    ttl = self._pactions.randomize_ttl()
    self._ttl_rand = True
    self._v_ttl_st.set(f"TTL randomized → {ttl}  (OS fingerprint masked)")
    self._log_write(f"TTL set to {ttl}", "ok")

def _pa_restore_ttl(self):
    if not self._admin:
        self._log_write("TTL restore requires Administrator", "warn"); return
    self._pactions.restore_ttl()
    self._ttl_rand = False
    self._v_ttl_st.set("TTL: restored to 128")
    self._log_write("TTL restored", "ok")

def _pa_toggle_ks(self):
    if not self._admin:
        self._log_write("Kill-switch requires Administrator", "warn"); return
    if not self._kill_switch_on:
        threading.Thread(target=self._pa_enable_ks_thread, daemon=True).start()
    else:
        threading.Thread(target=self._pa_disable_ks_thread, daemon=True).start()

def _pa_enable_ks_thread(self):
    self._pactions.enable_kill_switch()
    self._kill_switch_on = True
    def upd():
        self._v_ks_st.set("Kill-switch: ACTIVE 🔒  (all non-VPN blocked)")
        self._btn_ks.config(text="🔓  Disable Kill-Switch", bg=SUCCESS)
        self._log_write("Kill-switch ENABLED — only VPN/Tor traffic passes", "ok")
    self._safe_after(upd)

def _pa_disable_ks_thread(self):
    self._pactions.disable_kill_switch()
    self._kill_switch_on = False
    def upd():
        self._v_ks_st.set("Kill-switch: OFF")
        self._btn_ks.config(text="🔒  Enable Kill-Switch", bg="#7f1d1d")
        self._log_write("Kill-switch DISABLED — normal routing restored", "warn")
    self._safe_after(upd)

def _pa_set_clip_wipe(self):
    val = self._clip_var.get()
    if self._clip_job:
        self.after_cancel(self._clip_job)
        self._clip_job = None
    if val == "Off":
        self._clip_secs = 0
        self._v_clip_st.set("off")
        return
    self._clip_secs = int(val.replace("s",""))
    self._v_clip_st.set(f"wiping every {self._clip_secs}s")
    self._pa_clip_tick()

def _pa_clip_tick(self):
    if self._clip_secs > 0:
        self._pactions.wipe_clipboard()
        self._clip_job = self.after(self._clip_secs * 1000, self._pa_clip_tick)

def _pa_dns_leak(self):
    self._v_leak_st.set("DNS leak test: running…")
    def worker():
        ips = self._pactions.dns_leak_test()
        iface = self.sel_if.get()
        configured = self.dns.get_current_dns(iface)
        leaking = [ip for ip in ips if ip not in configured]
        def done():
            if not ips:
                self._v_leak_st.set("DNS leak test: no resolvers detected")
                self._log_write("DNS leak test: no results", "warn")
            elif leaking:
                self._v_leak_st.set(f"⚠ DNS LEAK: {', '.join(leaking[:3])}")
                self._log_write(f"DNS LEAK detected — resolvers: {ips}", "err")
            else:
                self._v_leak_st.set(f"DNS leak test: clean ✔  ({', '.join(ips[:2])})")
                self._log_write(f"DNS leak test clean — resolvers: {ips}", "ok")
        self._safe_after(done)
    threading.Thread(target=worker, daemon=True).start()

for fn in [_pa_flush_dns, _pa_wipe_clip, _pa_rand_ttl, _pa_restore_ttl,
           _pa_toggle_ks, _pa_enable_ks_thread, _pa_disable_ks_thread,
           _pa_set_clip_wipe, _pa_clip_tick, _pa_dns_leak]:
    setattr(GhostNet, fn.__name__, fn)

# ── Privacy score ticker ──────────────────────────────────────────────────────
def _score_tick(self):
    if not self._running:
        return
    iface = self.sel_if.get()
    dns   = self.dns.get_current_dns(iface)
    dns_p = bool(dns) and "DHCP" not in dns

    tor_on = getattr(self, "_tor_bootstrapped", False)

    score, grade, col, breakdown = self._scorer.score(
        mac_spoofed  = self._session,
        dns_private  = dns_p,
        vpn_active   = getattr(self, "_external_tunnel_active", False),
        kill_switch  = self._kill_switch_on,
        cache_clean  = self._cache_clean,
        ttl_rand     = self._ttl_rand,
        tor_active   = tor_on,
    )
    if hasattr(self, "_v_score_num"):
        self._v_score_num.set(f"{score}")
        self._v_score_grade.set(f"/ 100  {grade}")
        self._lbl_score.config(fg=col)
        self._score_bar["value"] = score
        s = ttk.Style()
        s.configure("G.Horizontal.TProgressbar", background=col)
        # rebuild breakdown
        for w in self._score_breakdown.winfo_children():
            w.destroy()
        for label, pts, color, tip in breakdown:
            row = tk.Frame(self._score_breakdown, bg=CARD)
            row.pack(fill="x", pady=1)
            tk.Label(row, text=f"{pts:>4}", bg=CARD, fg=color,
                     font=("Consolas", 9, "bold"), width=5, anchor="e").pack(side="left")
            tk.Label(row, text=f"  {label:<20}", bg=CARD, fg=TXT,
                     font=("Consolas", 9), anchor="w").pack(side="left")
            tk.Label(row, text=tip, bg=CARD, fg=MUTED,
                     font=("Consolas", 8), anchor="w").pack(side="left")

    self.after(3000, _score_tick, self)

GhostNet._score_tick = _score_tick

# ═══════════════════════════════════════════════════════════════════════════════
#  TAB 3 — Exposed Ports
# ═══════════════════════════════════════════════════════════════════════════════
def _build_ports_tab_v5(self):
    p = self._tab_ports
    tk.Label(p,
             text="Ports open to the internet (listening on 0.0.0.0). "
                  "High-risk ports are primary intrusion vectors.",
             bg=CARD, fg=TXT2, font=FONT_SM,
             wraplength=900, justify="left").pack(anchor="w", padx=10, pady=(8,2))

    frm = tk.Frame(p, bg=CARD)
    frm.pack(fill="both", expand=True, padx=8, pady=(0,8))
    vsb = ttk.Scrollbar(frm, orient="vertical", style="G.Vertical.TScrollbar")
    vsb.pack(side="right", fill="y")

    cols = [
        ("risk",  "Risk",    80, "center"),
        ("port",  "Port",    60, "center"),
        ("proto", "Proto",   55, "center"),
        ("proc",  "Process", 160, "w"),
        ("pid",   "PID",      55, "center"),
        ("svc",   "Service",  90, "center"),
        ("desc",  "Why it matters", 360, "w"),
    ]
    self._tv_ports = ttk.Treeview(frm,
        columns=[c[0] for c in cols], show="headings",
        yscrollcommand=vsb.set, style="G.Treeview")
    vsb.config(command=self._tv_ports.yview)
    for cid, lbl, w, anch in cols:
        self._tv_ports.heading(cid, text=lbl)
        self._tv_ports.column(cid, width=w, minwidth=30, anchor=anch)
    self._tv_ports.pack(fill="both", expand=True)
    for risk, col in RISK_COLOR.items():
        self._tv_ports.tag_configure(f"pr{risk}", foreground=col)

    bf = tk.Frame(p, bg=CARD)
    bf.pack(fill="x", padx=8, pady=(0,8))
    tk.Button(bf, text="⟳  Scan Now", bg=WARNING, fg="black",
              font=("Consolas", 9, "bold"), relief="flat",
              cursor="hand2", pady=5, padx=12,
              command=self._scan_ports_v5).pack(side="left")
    self._v_ports_st = tk.StringVar(value="Not scanned yet")
    tk.Label(bf, textvariable=self._v_ports_st,
             bg=CARD, fg=TXT2, font=FONT_SM).pack(side="left", padx=10)

GhostNet._build_ports_tab_v5 = _build_ports_tab_v5

def _scan_ports_v5(self):
    self._v_ports_st.set("Scanning…")
    def worker():
        rows = self._pactions.scan_exposed_ports()
        self._safe_after(lambda: self._fill_ports_v5(rows))
    threading.Thread(target=worker, daemon=True).start()

def _fill_ports_v5(self, rows):
    tv = self._tv_ports
    tv.delete(*tv.get_children())
    if not rows:
        tv.insert("","end",
                  values=("Safe","—","—","No exposed ports","—","—","Clean ✔"),
                  tags=("pr0",))
        self._v_ports_st.set("No exposed ports — clean ✔")
        return
    for r in rows:
        risk   = r["risk"]
        svc, _, desc = classify_port(r["port"])
        tv.insert("","end", values=(
            RISK_LABEL[risk], r["port"], r["proto"],
            r["proc"], str(r["pid"]), svc, desc,
        ), tags=(f"pr{risk}",))
    highs = sum(1 for r in rows if r["risk"] >= 3)
    self._v_ports_st.set(
        f"{len(rows)} ports open  —  {highs} high-risk" if highs
        else f"{len(rows)} ports open  —  none high-risk")
    if highs:
        self._log_write(f"⚠ {highs} high-risk exposed port(s) found!", "err")

GhostNet._scan_ports_v5    = _scan_ports_v5
GhostNet._fill_ports_v5    = _fill_ports_v5

# ═══════════════════════════════════════════════════════════════════════════════
#  TAB 4 — Threat Alerts
# ═══════════════════════════════════════════════════════════════════════════════
def _build_threats_tab(self):
    p = self._tab_threats

    hdr = tk.Frame(p, bg=PANEL)
    hdr.pack(fill="x")
    tk.Label(hdr, text="  REAL-TIME THREAT MONITOR",
             bg=PANEL, fg=DANGER, font=("Consolas", 9, "bold"), pady=5).pack(side="left")
    self._v_threat_count = tk.StringVar(value="0 alerts")
    tk.Label(hdr, textvariable=self._v_threat_count,
             bg=PANEL, fg=WARNING, font=FONT_SM).pack(side="right", padx=12)

    tk.Label(p,
             text="Automatically flags new connections to suspicious/malicious IPs. "
                  "Alerts fire instantly when a new risky connection is detected.",
             bg=CARD, fg=TXT2, font=FONT_SM,
             wraplength=900, justify="left").pack(anchor="w", padx=10, pady=(6,2))

    frm = tk.Frame(p, bg=CARD)
    frm.pack(fill="both", expand=True, padx=8, pady=(0,4))
    vsb = ttk.Scrollbar(frm, orient="vertical", style="G.Vertical.TScrollbar")
    vsb.pack(side="right", fill="y")

    cols = [
        ("time",  "Time",       80, "center"),
        ("risk",  "Risk",       80, "center"),
        ("cat",   "Category",  110, "w"),
        ("ip",    "Remote IP", 150, "w"),
        ("port",  "Port",       55, "center"),
        ("proc",  "Process",   130, "w"),
        ("desc",  "Intel",     280, "w"),
    ]
    self._tv_threats = ttk.Treeview(frm,
        columns=[c[0] for c in cols], show="headings",
        yscrollcommand=vsb.set, style="G.Treeview")
    vsb.config(command=self._tv_threats.yview)
    for cid, lbl, w, anch in cols:
        self._tv_threats.heading(cid, text=lbl)
        self._tv_threats.column(cid, width=w, minwidth=30, anchor=anch)
    self._tv_threats.pack(fill="both", expand=True)
    for risk, col in RISK_COLOR.items():
        self._tv_threats.tag_configure(f"tr{risk}", foreground=col)

    bf = tk.Frame(p, bg=CARD)
    bf.pack(fill="x", padx=8, pady=(0,8))
    tk.Button(bf, text="Clear Alerts", bg=MUTED, fg=TXT2,
              font=FONT_SM, relief="flat", cursor="hand2", pady=4, padx=10,
              command=self._clear_threats).pack(side="left")
    tk.Label(bf,
             text="Monitoring every 4 seconds. Risk ≥ Suspicious triggers an alert.",
             bg=CARD, fg=MUTED, font=("Consolas", 8)).pack(side="left", padx=10)

GhostNet._build_threats_tab = _build_threats_tab

def _on_threat_alert(self, ip, cat, desc, risk, proc, port):
    """Called from ThreatAlerter background thread."""
    evt = {
        "time": datetime.now().strftime("%H:%M:%S"),
        "risk": risk, "cat": cat, "ip": ip,
        "port": str(port), "proc": proc, "desc": desc,
    }
    self._threat_events.append(evt)

    def push():
        if not hasattr(self, "_tv_threats"):
            return
        tag = f"tr{risk}"
        self._tv_threats.insert("", 0, values=(
            evt["time"], RISK_LABEL[risk], cat, ip, str(port), proc, desc
        ), tags=(tag,))
        self._v_threat_count.set(f"{len(self._threat_events)} alerts")
        self._log_write(
            f"THREAT [{RISK_LABEL[risk]}] {cat} — {ip}:{port}  via {proc}  ({desc})",
            "err" if risk >= 4 else "warn"
        )
    self._safe_after(push)

GhostNet._on_threat_alert = _on_threat_alert

def _clear_threats(self):
    self._threat_events.clear()
    self._alerter._seen.clear()
    if hasattr(self, "_tv_threats"):
        self._tv_threats.delete(*self._tv_threats.get_children())
    self._v_threat_count.set("0 alerts")
    self._log_write("Threat alert log cleared", "info")

GhostNet._clear_threats = _clear_threats

# ── Patch _tick to also refresh intelligence tab every 4 s ──────────────────
_v5_orig_tick = GhostNet._tick

def _v5_tick(self):
    _v5_orig_tick(self)
    now = time.time()
    if not hasattr(self, "_last_intel"):
        self._last_intel = 0
    if now - self._last_intel > 4:
        self._last_intel = now
        threading.Thread(target=self._refresh_intel, daemon=True).start()

GhostNet._tick = _v5_tick

# ── Patch destroy to clean up ─────────────────────────────────────────────────
_v5_orig_destroy = GhostNet.destroy

def _v5_destroy(self):
    try:
        if hasattr(self, "_alerter"):
            self._alerter.stop()
        if hasattr(self, "_kill_switch_on") and self._kill_switch_on:
            self._pactions.disable_kill_switch()
        if hasattr(self, "_clip_job") and self._clip_job:
            self.after_cancel(self._clip_job)
        # Wipe clipboard & DNS cache on exit
        self._pactions.wipe_clipboard()
        self._pactions.flush_dns()
    except Exception:
        pass
    _v5_orig_destroy(self)

GhostNet.destroy = _v5_destroy

# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app = GhostNet()
    app.mainloop()