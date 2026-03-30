import os
import sys
import subprocess
import socket
import stat
import pwd
import grp
import re
import hashlib
import json
import datetime
import platform
import glob
import struct
import time
import ipaddress
from pathlib import Path
from collections import defaultdict

R  = "\033[91m"
Y  = "\033[93m"
G  = "\033[92m"
C  = "\033[96m"
B  = "\033[94m"
M  = "\033[95m"
W  = "\033[97m"
DIM = "\033[2m"
BOLD = "\033[1m"
UL  = "\033[4m"
RST = "\033[0m"
BG_RED   = "\033[41m"
BG_YEL   = "\033[43m"
BG_GRN   = "\033[42m"
BG_BLU   = "\033[44m"
BG_MAG   = "\033[45m"

FINDINGS = []
REPORT_LINES = []

def rprint(line):
    REPORT_LINES.append(re.sub(r'\033\[[0-9;]*m', '', line))

def banner():
    os.system("clear")
    art = f"""
{R}  ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗     {RST}
{R}  ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║     {RST}
{Y}  ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║     {RST}
{Y}  ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║     {RST}
{G}  ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗ {RST}
{G}  ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝ {RST}
{DIM}{W}           Linux Security & Threat Analysis Engine v2.0{RST}
{DIM}           ──────────────────────────────────────────────{RST}
"""
    print(art)
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    host = platform.node()
    user = os.getenv("USER", "unknown")
    kern = platform.release()
    print(f"  {DIM}Host:{RST} {C}{host}{RST}   {DIM}Kernel:{RST} {C}{kern}{RST}   {DIM}User:{RST} {C}{user}{RST}   {DIM}Time:{RST} {C}{now}{RST}\n")
    rprint(f"SENTINEL Security Report — {now}")
    rprint(f"Host: {host} | Kernel: {kern} | User: {user}")
    rprint("=" * 70)

def section(title, icon="◈"):
    line = f"\n{BG_BLU}{BOLD}  {icon}  {title.upper()}  {RST}"
    print(line)
    print(f"  {DIM}{'─' * 60}{RST}")
    rprint(f"\n[{title.upper()}]")

def finding(level, category, detail, fix=None, auto_fix_cmd=None):
    symbols = {"CRITICAL": f"{BG_RED}{BOLD} ✖ CRITICAL {RST}", "HIGH": f"{R}{BOLD}[✖ HIGH]{RST}", "MEDIUM": f"{Y}{BOLD}[⚠ MEDIUM]{RST}", "LOW": f"{C}[ℹ LOW]{RST}", "INFO": f"{G}[✔ OK]{RST}"}
    sym = symbols.get(level, f"[{level}]")
    print(f"    {sym} {W}{category}{RST}: {detail}")
    rprint(f"  [{level}] {category}: {detail}")
    if fix:
        print(f"       {DIM}↳ Suggested fix: {Y}{fix}{RST}")
        rprint(f"    Fix: {fix}")
    if level not in ("INFO",):
        FINDINGS.append({"level": level, "category": category, "detail": detail, "fix": fix, "auto_fix_cmd": auto_fix_cmd})

def run_cmd(cmd, timeout=10, shell=False):
    try:
        if shell:
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        else:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.stderr.strip()
    except Exception:
        return "", ""

def spinner_task(label, func):
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    result = []
    import threading

    def run():
        result.append(func())

    t = threading.Thread(target=run)
    t.start()
    i = 0
    while t.is_alive():
        print(f"\r    {C}{frames[i % len(frames)]}{RST} {label}...", end="", flush=True)
        time.sleep(0.08)
        i += 1
    t.join()
    print(f"\r    {G}✔{RST} {label}{' ' * 20}")
    return result[0] if result else None

def check_root():
    if os.geteuid() != 0:
        print(f"\n  {Y}⚠  Not running as root — some checks will be limited.{RST}")
        print(f"  {DIM}Run with: sudo python3 sentinel.py{RST}\n")
        time.sleep(1)

def scan_rootkit_signatures():
    section("Rootkit & Malware Detection", "☠")

    known_rootkit_files = [
        "/usr/bin/biff", "/usr/bin/slocate", "/sbin/xc",
        "/usr/lib/libsh.so", "/usr/bin/wpte", "/usr/sbin/atd2",
        "/dev/.udev", "/dev/shm/.x", "/tmp/.ice-unix/.X",
        "/lib/libproc.so.2.0.6", "/usr/lib/libns2.so.2",
        "/usr/lib/libns5.so.2", "/usr/lib/libpikapp.a",
        "/.bash_history_r", "/.profile_r",
        "/etc/cron.d/.tmp", "/etc/.ld.so.preload.bak",
        "/usr/include/file.h.bak", "/lib/.so",
        "/usr/bin/sshd2", "/usr/sbin/in.telnetd2",
        "/dev/ttyoa", "/dev/ttyop", "/dev/ttyof",
        "/dev/hda06", "/dev/hdx1", "/dev/ida/.inet",
        "/usr/sbin/in.pop3d", "/dev/.ttyio",
    ]

    suspicious_dirs = [
        "/dev/shm", "/dev/.udev/db", "/tmp/.ICE-unix",
        "/var/tmp/.iceauth", "/var/tmp/.udevd",
    ]

    found_any = False
    for f in known_rootkit_files:
        if os.path.exists(f):
            finding("CRITICAL", "Rootkit File", f"Known rootkit artifact found: {f}", fix=f"Investigate and remove: rm -f {f}")
            found_any = True

    for d in suspicious_dirs:
        if os.path.exists(d):
            try:
                entries = os.listdir(d)
                hidden = [e for e in entries if e.startswith(".")]
                if hidden:
                    for h in hidden:
                        fp = os.path.join(d, h)
                        finding("HIGH", "Hidden File in Suspicious Dir", f"{fp}", fix=f"Inspect: ls -la {d}")
                        found_any = True
            except PermissionError:
                pass

    out, _ = run_cmd(["cat", "/etc/ld.so.preload"])
    if out.strip():
        finding("CRITICAL", "LD_PRELOAD Hijack", f"/etc/ld.so.preload is non-empty: {out[:120]}", fix="Inspect /etc/ld.so.preload — rootkits inject libraries here")
        found_any = True
    else:
        finding("INFO", "LD_PRELOAD", "/etc/ld.so.preload is clean")

    preload_env = os.getenv("LD_PRELOAD", "")
    if preload_env:
        finding("HIGH", "LD_PRELOAD Env Var", f"LD_PRELOAD set in environment: {preload_env}", fix="Unset LD_PRELOAD and investigate")
        found_any = True

    out, _ = run_cmd("lsmod 2>/dev/null | awk '{print $1}' | tail -n +2", shell=True)
    suspicious_mods = ["knark", "adore", "rkit", "rial", "heroin", "synapsys", "override", "icmpd", "xsf", "suckitd"]
    for mod in suspicious_mods:
        if mod in out.lower():
            finding("CRITICAL", "Suspicious Kernel Module", f"Module '{mod}' loaded — known rootkit", fix=f"rmmod {mod} and investigate")
            found_any = True

    if not found_any:
        finding("INFO", "Rootkit Files", "No known rootkit artifacts found on filesystem")

    out, _ = run_cmd(["find", "/tmp", "/var/tmp", "/dev/shm", "-maxdepth", "3", "-type", "f", "-executable"], timeout=15)
    if out:
        for line in out.splitlines()[:15]:
            finding("HIGH", "Executable in Temp Dir", f"Executable file: {line}", fix=f"Inspect and remove: file {line} && rm -i {line}")
    else:
        finding("INFO", "Temp Executables", "No executables found in /tmp, /var/tmp, /dev/shm")

    out, _ = run_cmd("ps aux --no-header 2>/dev/null", shell=True)
    proc_pids = set()
    if out:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) > 1:
                proc_pids.add(parts[1])

    try:
        pid_dirs = set(os.listdir("/proc"))
        numeric_pids = {p for p in pid_dirs if p.isdigit()}
        ghost_pids = numeric_pids - proc_pids
        real_ghosts = []
        for pid in ghost_pids:
            exe_path = f"/proc/{pid}/exe"
            try:
                if os.path.exists(exe_path):
                    real_ghosts.append(pid)
            except Exception:
                pass
        if real_ghosts:
            for gp in real_ghosts[:5]:
                finding("HIGH", "Hidden Process", f"PID {gp} visible in /proc but hidden from ps — possible rootkit", fix="Check with: ls -la /proc/{pid}/exe")
        else:
            finding("INFO", "Process Hiding", "No hidden processes detected between /proc and ps")
    except Exception:
        pass

def scan_open_ports():
    section("Open Ports & Network Services", "⬡")

    dangerous_ports = {
        21: ("FTP", "HIGH", "FTP sends credentials in plaintext"),
        22: ("SSH", "LOW", "SSH open — verify configuration"),
        23: ("Telnet", "CRITICAL", "Telnet is unencrypted — disable immediately"),
        25: ("SMTP", "MEDIUM", "SMTP relay may allow spam"),
        53: ("DNS", "MEDIUM", "DNS server exposed — verify if intentional"),
        69: ("TFTP", "HIGH", "TFTP has no authentication"),
        79: ("Finger", "HIGH", "Finger daemon leaks user info"),
        80: ("HTTP", "LOW", "HTTP server running"),
        110: ("POP3", "MEDIUM", "POP3 sends mail in plaintext"),
        111: ("RPC portmapper", "HIGH", "RPC portmapper enables remote exploitation"),
        135: ("MS-RPC", "HIGH", "Microsoft RPC endpoint"),
        139: ("NetBIOS", "HIGH", "NetBIOS exposes SMB shares"),
        143: ("IMAP", "MEDIUM", "IMAP without TLS is insecure"),
        161: ("SNMP", "HIGH", "SNMP can leak system info and accept commands"),
        389: ("LDAP", "MEDIUM", "LDAP without TLS exposes directory data"),
        443: ("HTTPS", "INFO", "HTTPS server running"),
        445: ("SMB", "HIGH", "SMB (Samba) can be exploited (EternalBlue)"),
        512: ("rexec", "CRITICAL", "rexec allows remote code execution with no encryption"),
        513: ("rlogin", "CRITICAL", "rlogin is insecure — disable immediately"),
        514: ("rsh/syslog", "CRITICAL", "rsh allows passwordless remote shell"),
        873: ("rsync", "HIGH", "rsync daemon may allow unauthorized file access"),
        1433: ("MSSQL", "HIGH", "MS SQL Server exposed"),
        1521: ("Oracle DB", "HIGH", "Oracle database exposed"),
        2049: ("NFS", "HIGH", "NFS can expose filesystem to network"),
        2375: ("Docker API (unauth)", "CRITICAL", "Docker API without TLS = full root access"),
        2376: ("Docker API TLS", "MEDIUM", "Docker TLS API exposed"),
        3306: ("MySQL/MariaDB", "HIGH", "Database port exposed to network"),
        3389: ("RDP", "HIGH", "Remote Desktop exposed — brute-force target"),
        4444: ("Metasploit default", "CRITICAL", "Metasploit default listener port — likely compromise"),
        5432: ("PostgreSQL", "HIGH", "Database port exposed"),
        5900: ("VNC", "HIGH", "VNC can be brute-forced"),
        6000: ("X11", "CRITICAL", "X11 exposed — allows display capture and input injection"),
        6379: ("Redis (unauth)", "CRITICAL", "Redis with no auth = full data access + RCE"),
        8080: ("HTTP Alt", "LOW", "Alternative HTTP port"),
        8443: ("HTTPS Alt", "LOW", "Alternative HTTPS port"),
        9200: ("Elasticsearch", "CRITICAL", "Elasticsearch has no auth by default"),
        27017: ("MongoDB", "CRITICAL", "MongoDB has no auth by default"),
    }

    out, _ = run_cmd("ss -tlnup 2>/dev/null", shell=True)
    if not out:
        out, _ = run_cmd("netstat -tlnup 2>/dev/null", shell=True)

    open_ports = {}
    for line in out.splitlines():
        parts = line.split()
        for part in parts:
            m = re.search(r':(\d{2,5})$', part)
            if m:
                port = int(m.group(1))
                if 1 <= port <= 65535:
                    addr_match = re.match(r'(.+):\d+$', part)
                    addr = addr_match.group(1) if addr_match else "?"
                    if port not in open_ports:
                        open_ports[port] = addr

    for port, addr in sorted(open_ports.items()):
        if port in dangerous_ports:
            name, level, reason = dangerous_ports[port]
            if addr in ("0.0.0.0", "*", "::"):
                extra = f" [EXPOSED ON ALL INTERFACES]"
                if level == "LOW":
                    level = "MEDIUM"
                elif level == "MEDIUM":
                    level = "HIGH"
            else:
                extra = f" [bound to {addr}]"
            finding(level, f"Port {port} ({name})", f"{reason}{extra}", fix=f"Review: ss -tlnup | grep :{port}")
        else:
            if addr in ("0.0.0.0", "*", "::"):
                finding("MEDIUM", f"Port {port} (Unknown)", f"Unknown service on all interfaces — verify", fix=f"Identify: lsof -i :{port}")
            else:
                finding("INFO", f"Port {port}", f"Bound to {addr}")

    if not open_ports:
        finding("INFO", "Open Ports", "No listening TCP ports found (or insufficient permissions)")

    out, _ = run_cmd("ss -tnp state established 2>/dev/null", shell=True)
    suspicious_conns = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4:
            remote = parts[4] if len(parts) > 4 else parts[3]
            m = re.search(r'(.+):(\d+)$', remote)
            if m:
                rhost, rport = m.group(1), int(m.group(2))
                try:
                    ip = ipaddress.ip_address(rhost.strip("[]"))
                    if not ip.is_private and not ip.is_loopback:
                        proc_info = ""
                        for p in parts:
                            if "users:" in p:
                                proc_info = p
                        suspicious_conns.append((rhost, rport, proc_info))
                except Exception:
                    pass

    if suspicious_conns:
        for rhost, rport, proc in suspicious_conns[:10]:
            finding("MEDIUM", "Active External Connection", f"{rhost}:{rport} {proc}", fix="Verify this connection is expected")
    else:
        finding("INFO", "External Connections", "No unexpected external connections detected")

def scan_ssh_config():
    section("SSH Configuration Audit", "⚿")

    ssh_config = "/etc/ssh/sshd_config"
    if not os.path.exists(ssh_config):
        finding("INFO", "SSH", "sshd_config not found — SSH server may not be installed")
        return

    with open(ssh_config, "r", errors="ignore") as f:
        content = f.read()

    lines = {}
    for line in content.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            parts = stripped.split(None, 1)
            if len(parts) == 2:
                lines[parts[0].lower()] = parts[1]

    checks = [
        ("permitrootlogin", ["yes", "without-password", "prohibit-password"], "CRITICAL", "Root SSH login is allowed", "Set PermitRootLogin no in /etc/ssh/sshd_config", "sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl restart sshd"),
        ("passwordauthentication", ["yes"], "HIGH", "SSH password authentication enabled (brute-force risk)", "Set PasswordAuthentication no — use SSH keys only", None),
        ("permitemptypasswords", ["yes"], "CRITICAL", "SSH allows empty passwords", "Set PermitEmptyPasswords no", "sed -i 's/^PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config"),
        ("x11forwarding", ["yes"], "MEDIUM", "X11 forwarding enabled (display interception risk)", "Set X11Forwarding no unless needed", None),
        ("usedns", ["yes"], "LOW", "SSH DNS lookups enabled (slowdown + DNS spoofing)", "Set UseDNS no", None),
        ("protocol", ["1"], "CRITICAL", "SSH Protocol 1 enabled — cryptographically broken", "Remove Protocol line or set Protocol 2", None),
        ("challengeresponseauthentication", ["yes"], "MEDIUM", "Challenge-response auth enabled", "Disable unless using 2FA", None),
        ("ignorerhosts", ["no"], "HIGH", "SSH does NOT ignore .rhosts files", "Set IgnoreRhosts yes", None),
        ("hostbasedauthentication", ["yes"], "HIGH", "Host-based auth enabled (bypasses password)", "Set HostbasedAuthentication no", None),
        ("permituserenvironment", ["yes"], "MEDIUM", "Users can set env vars via SSH", "Set PermitUserEnvironment no", None),
    ]

    for key, bad_vals, level, msg, fix, auto in checks:
        val = lines.get(key, None)
        if val and val.lower() in bad_vals:
            finding(level, f"SSH: {key}", msg, fix=fix, auto_fix_cmd=auto)
        elif val is None:
            defaults_bad = {"permitrootlogin": True, "passwordauthentication": True}
            if key in defaults_bad:
                finding("MEDIUM", f"SSH: {key}", f"{key} not explicitly set — default may be insecure", fix=f"Explicitly set in {ssh_config}")
        else:
            finding("INFO", f"SSH: {key}", f"Value: {val}")

    port = lines.get("port", "22")
    if port == "22":
        finding("LOW", "SSH Port", "Using default port 22 — common scan/brute-force target", fix="Consider changing to non-standard port (obscurity only, not security)")
    else:
        finding("INFO", "SSH Port", f"Non-default port: {port}")

    max_auth = lines.get("maxauthtries", "6")
    try:
        if int(max_auth) > 4:
            finding("MEDIUM", "SSH MaxAuthTries", f"MaxAuthTries={max_auth} — allows too many brute-force attempts", fix="Set MaxAuthTries 3")
        else:
            finding("INFO", "SSH MaxAuthTries", f"Value: {max_auth}")
    except Exception:
        pass

    allowed_users = lines.get("allowusers", None)
    if not allowed_users:
        finding("LOW", "SSH AllowUsers", "No AllowUsers restriction — any valid user can try SSH", fix="Add AllowUsers <username> to sshd_config")
    else:
        finding("INFO", "SSH AllowUsers", f"Restricted to: {allowed_users}")

    out, _ = run_cmd("journalctl -u ssh --since '24 hours ago' --no-pager -q 2>/dev/null | grep -i 'failed password\\|invalid user' | tail -30", shell=True)
    if not out:
        out, _ = run_cmd("grep -i 'failed password\\|invalid user' /var/log/auth.log 2>/dev/null | tail -30", shell=True)

    if out:
        ips = re.findall(r'from (\d+\.\d+\.\d+\.\d+)', out)
        ip_counts = defaultdict(int)
        for ip in ips:
            ip_counts[ip] += 1
        attackers = [(c, ip) for ip, c in ip_counts.items() if c >= 5]
        attackers.sort(reverse=True)
        if attackers:
            finding("HIGH", "SSH Brute Force", f"Active brute-force attack detected: {len(attackers)} IPs", fix="Install fail2ban: apt install fail2ban")
            for count, ip in attackers[:5]:
                finding("HIGH", "SSH Attacker IP", f"{ip} — {count} failed attempts in 24h", fix=f"Block: ufw deny from {ip}")
        else:
            finding("LOW", "SSH Auth Failures", f"Some failed logins in last 24h — not alarming volume")
    else:
        finding("INFO", "SSH Brute Force", "No brute-force patterns in auth logs")

def scan_processes():
    section("Suspicious Processes & System Activity", "⚙")

    crypto_patterns = ["xmrig", "minerd", "cpuminer", "cgminer", "bfgminer", "ethminer", "claymore", "phoenixminer", "nanominer", "t-rex", "nbminer", "gminer", "lolminer", "teamredminer"]
    c2_patterns = ["ncat ", "nc -", "netcat", "socat", "msfconsole", "meterpreter", "empire", "cobalt", "beacon", "sliver", "havoc"]
    suspicious_names = ["kthreadd2", "kworker2", "syslogd2", "update-notifier2", "cron2", "atd2", "dbus-launch2"]

    out, _ = run_cmd("ps aux --no-header 2>/dev/null", shell=True)
    if not out:
        out, _ = run_cmd("ps -ef 2>/dev/null", shell=True)

    procs = out.splitlines()
    found_crypto = False
    found_c2 = False

    cpu_hogs = []
    for line in procs:
        parts = line.split()
        if len(parts) < 11:
            continue
        try:
            cpu = float(parts[2])
            if cpu > 50:
                cpu_hogs.append((cpu, parts[1], " ".join(parts[10:])))
        except Exception:
            pass

        cmd_full = " ".join(parts[10:]).lower()
        pid = parts[1] if len(parts) > 1 else "?"

        for pat in crypto_patterns:
            if pat in cmd_full:
                finding("CRITICAL", "Cryptominer Detected", f"PID {pid}: {cmd_full[:80]}", fix=f"kill -9 {pid} and investigate how it was planted")
                found_crypto = True

        for pat in c2_patterns:
            if pat in cmd_full:
                finding("CRITICAL", "C2/Backdoor Tool", f"PID {pid}: {cmd_full[:80]}", fix=f"kill -9 {pid} and full forensic investigation recommended")
                found_c2 = True

        for name in suspicious_names:
            if name in cmd_full:
                finding("HIGH", "Suspicious Process Name", f"PID {pid}: looks like rootkit process disguise: {cmd_full[:80]}", fix="Investigate")

    if not found_crypto:
        finding("INFO", "Cryptominers", "No known cryptominer processes detected")
    if not found_c2:
        finding("INFO", "C2 Tools", "No known C2/backdoor tool processes detected")

    if cpu_hogs:
        for cpu, pid, cmd in sorted(cpu_hogs, reverse=True)[:5]:
            finding("MEDIUM", "High CPU Process", f"PID {pid} using {cpu}% CPU: {cmd[:60]}", fix="Investigate if expected")

    out, _ = run_cmd("ps aux --no-header --sort=-%mem 2>/dev/null | head -5", shell=True)
    finding("INFO", "Top Memory Processes", out.replace("\n", " | ")[:200] if out else "N/A")

    deleted_running = []
    try:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            exe = f"/proc/{pid}/exe"
            try:
                target = os.readlink(exe)
                if "(deleted)" in target:
                    deleted_running.append((pid, target))
            except Exception:
                pass
    except Exception:
        pass

    if deleted_running:
        for pid, exe in deleted_running[:5]:
            finding("HIGH", "Running Deleted Binary", f"PID {pid} runs from deleted file: {exe}", fix="Malware often deletes itself after launch. Inspect and kill.")
    else:
        finding("INFO", "Deleted Binaries", "No processes running from deleted executables")

    out, _ = run_cmd("loginctl list-sessions --no-legend 2>/dev/null", shell=True)
    if out:
        sessions = [l for l in out.splitlines() if l.strip()]
        if len(sessions) > 3:
            finding("MEDIUM", "Multiple Sessions", f"{len(sessions)} active login sessions — verify all are legitimate")
        else:
            finding("INFO", "Login Sessions", f"{len(sessions)} active session(s)")

def scan_users_and_privileges():
    section("Users, Passwords & Privilege Escalation", "👤")

    uid_zero_users = []
    no_password_users = []
    users_with_shell = []
    system_users_with_shell = []

    try:
        for entry in pwd.getpwall():
            if entry.pw_uid == 0 and entry.pw_name != "root":
                uid_zero_users.append(entry.pw_name)
            if entry.pw_shell not in ("/bin/false", "/usr/sbin/nologin", "/sbin/nologin", "/bin/sync"):
                if entry.pw_uid >= 1000:
                    users_with_shell.append(entry.pw_name)
                elif entry.pw_uid > 0:
                    system_users_with_shell.append(entry.pw_name)
    except Exception:
        pass

    if uid_zero_users:
        for u in uid_zero_users:
            finding("CRITICAL", "Shadow Root User", f"User '{u}' has UID 0 (root equivalent)!", fix=f"Investigate: usermod -u <new_uid> {u} or userdel {u}")
    else:
        finding("INFO", "UID 0 Users", "Only root has UID 0")

    if system_users_with_shell:
        for u in system_users_with_shell[:5]:
            finding("MEDIUM", "System User With Shell", f"System user '{u}' has a login shell — may be exploitable", fix=f"usermod -s /usr/sbin/nologin {u}")
    else:
        finding("INFO", "System User Shells", "System users properly have nologin/false shells")

    shadow_file = "/etc/shadow"
    if os.path.exists(shadow_file) and os.geteuid() == 0:
        with open(shadow_file, "r", errors="ignore") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 2:
                    username, pw_hash = parts[0], parts[1]
                    if pw_hash in ("", "!!", " "):
                        no_password_users.append(username)
                    if pw_hash not in ("*", "!", "!!", "x", " ", "") and not pw_hash.startswith("$"):
                        finding("CRITICAL", "Plaintext/Weak Password Hash", f"User '{username}' may have insecure password storage", fix="Force password reset: passwd -e {username}")

    if no_password_users:
        for u in no_password_users:
            if u not in ("root",):
                finding("HIGH", "No Password Set", f"User '{u}' has no password — can log in without one", fix=f"Set password: passwd {u} or lock: usermod -L {u}")
    else:
        finding("INFO", "Empty Passwords", "No accounts with empty passwords found")

    out, _ = run_cmd("cat /etc/sudoers 2>/dev/null", shell=True)
    sudoers_d, _ = run_cmd("cat /etc/sudoers.d/* 2>/dev/null", shell=True)
    combined = out + "\n" + sudoers_d

    if "NOPASSWD" in combined:
        nopasswd_lines = [l.strip() for l in combined.splitlines() if "NOPASSWD" in l and not l.strip().startswith("#")]
        for l in nopasswd_lines:
            finding("HIGH", "NOPASSWD Sudo", f"Passwordless sudo: {l}", fix="Remove NOPASSWD from sudoers unless required")
    else:
        finding("INFO", "Sudo NOPASSWD", "No passwordless sudo entries found")

    if "ALL=(ALL:ALL) ALL" in combined or "ALL=(ALL) ALL" in combined:
        unrestricted = [l.strip() for l in combined.splitlines() if re.search(r'ALL=\(ALL', l) and not l.strip().startswith("#")]
        for l in unrestricted[:3]:
            finding("MEDIUM", "Unrestricted Sudo", f"Full sudo access: {l}", fix="Restrict sudo to specific commands if possible")

    out, _ = run_cmd("last -n 20 2>/dev/null", shell=True)
    if out:
        lines_with_pts = [l for l in out.splitlines() if "pts/" in l or "tty" in l]
        for l in lines_with_pts[:5]:
            rprint(f"  Login history: {l}")

    out, _ = run_cmd("lastb -n 10 2>/dev/null", shell=True)
    if out and "No bad logins" not in out:
        bad_count = len([l for l in out.splitlines() if l.strip() and "btmp" not in l])
        if bad_count > 5:
            finding("MEDIUM", "Failed Login History", f"{bad_count} failed logins recorded in /var/log/btmp")

def scan_suid_sgid():
    section("SUID / SGID & World-Writable Files", "⚑")

    dangerous_suid = {
        "nmap": "CRITICAL", "vim": "HIGH", "nano": "HIGH", "python": "CRITICAL",
        "python3": "CRITICAL", "perl": "CRITICAL", "ruby": "CRITICAL", "bash": "CRITICAL",
        "sh": "CRITICAL", "zsh": "CRITICAL", "find": "HIGH", "awk": "HIGH",
        "sed": "HIGH", "less": "MEDIUM", "more": "MEDIUM", "tail": "MEDIUM",
        "env": "CRITICAL", "cp": "HIGH", "mv": "HIGH", "cat": "MEDIUM",
        "tee": "HIGH", "dd": "HIGH", "strace": "HIGH", "gdb": "HIGH",
        "pkexec": "HIGH", "docker": "CRITICAL", "newgrp": "LOW",
    }

    out, _ = run_cmd("find / -perm -4000 -o -perm -2000 2>/dev/null -type f", shell=True, timeout=60)
    suid_files = [l.strip() for l in out.splitlines() if l.strip()]

    known_suid_ok = {"/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/newgrp", "/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/gpasswd", "/usr/bin/su", "/bin/su", "/usr/lib/openssh/ssh-keysign", "/usr/lib/dbus-1.0/dbus-daemon-launch-helper", "/sbin/mount.nfs", "/usr/bin/mount", "/usr/bin/umount", "/bin/mount", "/bin/umount", "/usr/bin/pkexec"}

    unexpected_suid = []
    dangerous_found = []

    for f in suid_files:
        basename = os.path.basename(f)
        if f not in known_suid_ok:
            unexpected_suid.append(f)
            if basename in dangerous_suid:
                level = dangerous_suid[basename]
                finding(level, "Dangerous SUID Binary", f"{f} — can be used for privilege escalation via GTFOBins", fix=f"Remove SUID: chmod u-s {f}")
                dangerous_found.append(f)

    if not dangerous_found:
        finding("INFO", "Dangerous SUID", "No dangerous SUID binaries found")

    if unexpected_suid and len(unexpected_suid) > len(dangerous_found):
        for f in unexpected_suid[:10]:
            if f not in dangerous_found:
                finding("LOW", "Unexpected SUID/SGID", f"{f}", fix=f"Verify if SUID is needed: chmod u-s {f}")

    out, _ = run_cmd("find /etc /bin /sbin /usr -perm -0002 -type f 2>/dev/null", shell=True, timeout=30)
    if out:
        world_writable = [l.strip() for l in out.splitlines() if l.strip()]
        for f in world_writable[:10]:
            finding("HIGH", "World-Writable System File", f"{f}", fix=f"Fix: chmod o-w {f}")
    else:
        finding("INFO", "World-Writable", "No world-writable files in /etc, /bin, /sbin, /usr")

    out, _ = run_cmd("find /etc -name '*.bak' -o -name '*.old' -o -name '*.orig' 2>/dev/null", shell=True, timeout=15)
    if out:
        for f in out.splitlines()[:5]:
            finding("LOW", "Backup Config File", f"{f} — may contain sensitive data", fix=f"Review and remove: rm {f}")

    out, _ = run_cmd("find /home /root -name '.ssh' -type d 2>/dev/null", shell=True, timeout=10)
    if out:
        for ssh_dir in out.splitlines():
            auth_keys = os.path.join(ssh_dir, "authorized_keys")
            if os.path.exists(auth_keys):
                try:
                    with open(auth_keys, "r", errors="ignore") as f:
                        keys = [l.strip() for l in f if l.strip() and not l.startswith("#")]
                    finding("LOW" if len(keys) <= 3 else "MEDIUM", "SSH Authorized Keys", f"{auth_keys} — {len(keys)} key(s) authorized", fix="Audit: are all these keys legitimate?")
                except Exception:
                    pass

def scan_cron_and_startup():
    section("Cron Jobs, Startup Scripts & Persistence", "⏱")

    cron_locations = [
        "/etc/crontab", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
        "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/var/spool/cron/crontabs",
    ]

    suspicious_cron_patterns = [
        (r'(curl|wget)\s+.*\|\s*(bash|sh|python)', "CRITICAL", "Downloading and executing code from the internet"),
        (r'(curl|wget)\s+http://', "HIGH", "HTTP (not HTTPS) download in cron"),
        (r'/tmp/[a-zA-Z0-9]+', "HIGH", "Cron job running something from /tmp"),
        (r'/dev/shm/', "CRITICAL", "Cron job running from /dev/shm — common malware staging"),
        (r'base64\s*-d', "HIGH", "Base64 decoding in cron — obfuscation technique"),
        (r'(nc|ncat|netcat)\s+', "CRITICAL", "Netcat in cron — likely reverse shell"),
        (r'chmod\s+[0-9]*7[0-9]*\s+/', "HIGH", "Cron modifying root permissions"),
        (r'>/dev/null\s+2>&1\s+&|2>&1\s*&\s*$', "LOW", "Cron hiding all output — minor concern"),
    ]

    found_suspicious = False

    for loc in cron_locations:
        if not os.path.exists(loc):
            continue
        if os.path.isfile(loc):
            files = [loc]
        else:
            try:
                files = [os.path.join(loc, f) for f in os.listdir(loc) if os.path.isfile(os.path.join(loc, f))]
            except PermissionError:
                continue

        for fp in files:
            try:
                with open(fp, "r", errors="ignore") as f:
                    content = f.read()
                for pattern, level, desc in suspicious_cron_patterns:
                    for line in content.splitlines():
                        if re.search(pattern, line, re.IGNORECASE) and not line.strip().startswith("#"):
                            finding(level, "Suspicious Cron Entry", f"{fp}: {line.strip()[:100]}", fix=f"Review and remove from {fp}")
                            found_suspicious = True
            except PermissionError:
                pass

    if not found_suspicious:
        finding("INFO", "Cron Jobs", "No suspicious patterns found in cron jobs")

    systemd_persistent = []
    out, _ = run_cmd("systemctl list-units --type=service --state=enabled --no-legend 2>/dev/null", shell=True)
    known_legit = {"ssh", "sshd", "nginx", "apache2", "ufw", "cron", "rsyslog", "systemd", "dbus", "network", "ntp", "snapd", "accounts-daemon", "udisks2", "ModemManager", "avahi-daemon", "bluetooth"}

    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        svc = parts[0].replace(".service", "").lower()
        if not any(leg in svc for leg in known_legit):
            unit_file_path = f"/etc/systemd/system/{parts[0]}"
            if os.path.exists(unit_file_path):
                try:
                    with open(unit_file_path, "r", errors="ignore") as f:
                        svc_content = f.read()
                    for pattern, level, desc in suspicious_cron_patterns:
                        if re.search(pattern, svc_content, re.IGNORECASE):
                            finding(level, "Suspicious Systemd Service", f"{parts[0]}: {desc}", fix=f"Inspect: cat {unit_file_path} && systemctl disable {parts[0]}")
                except Exception:
                    pass

    rc_local = "/etc/rc.local"
    if os.path.exists(rc_local):
        try:
            with open(rc_local, "r", errors="ignore") as f:
                content = f.read()
            commands = [l.strip() for l in content.splitlines() if l.strip() and not l.startswith("#") and l.strip() != "exit 0"]
            if commands:
                for cmd in commands:
                    finding("MEDIUM", "rc.local Entry", f"Startup command: {cmd[:80]}", fix="Verify this startup command is legitimate")
            else:
                finding("INFO", "rc.local", "rc.local exists but is empty/clean")
        except Exception:
            pass

    profile_files = glob.glob("/etc/profile.d/*.sh") + ["/etc/profile", "/etc/bashrc", "/etc/bash.bashrc"]
    for pf in profile_files:
        if os.path.exists(pf):
            try:
                with open(pf, "r", errors="ignore") as f:
                    content = f.read()
                for pattern, level, desc in suspicious_cron_patterns[:5]:
                    if re.search(pattern, content, re.IGNORECASE):
                        finding(level, "Suspicious Shell Profile", f"{pf}: {desc}", fix=f"Inspect: cat {pf}")
            except Exception:
                pass

def scan_file_integrity():
    section("Critical File Integrity Checks", "⬡")

    critical_files = [
        "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/hosts",
        "/etc/resolv.conf", "/etc/crontab", "/etc/ssh/sshd_config",
        "/bin/login", "/bin/su", "/usr/bin/sudo", "/sbin/init",
        "/usr/bin/passwd",
    ]

    for fp in critical_files:
        if not os.path.exists(fp):
            continue
        s = os.stat(fp)
        mode = stat.filemode(s.st_mode)
        try:
            owner = pwd.getpwuid(s.st_uid).pw_name
        except Exception:
            owner = str(s.st_uid)

        mtime = datetime.datetime.fromtimestamp(s.st_mtime)
        age = (datetime.datetime.now() - mtime).days

        if s.st_uid != 0 and fp in ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/bin/su", "/usr/bin/sudo"]:
            finding("CRITICAL", "Critical File Ownership", f"{fp} owned by '{owner}' not root!", fix=f"chown root:root {fp}")
        if age < 2:
            finding("HIGH", "Recently Modified Critical File", f"{fp} was modified {age} day(s) ago", fix="Verify this change was authorized")
        else:
            finding("INFO", f"File: {fp}", f"owner={owner} mode={mode} last_modified={age}d ago")

    out, _ = run_cmd("debsums -c 2>/dev/null", shell=True, timeout=30)
    if out:
        changed = [l for l in out.splitlines() if "FAILED" in l.upper() or "changed" in l.lower()]
        if changed:
            for c in changed[:5]:
                finding("HIGH", "Package File Modified", f"debsums: {c}", fix="Package binary may have been replaced by rootkit — reinstall package")
    else:
        out, _ = run_cmd("rpm -Va 2>/dev/null | grep -E '^.{8}M'", shell=True, timeout=30)
        if out:
            for line in out.splitlines()[:5]:
                finding("MEDIUM", "RPM File Modified", f"{line}", fix="Reinstall package to restore original binary")

    interesting_extensions = [".py", ".sh", ".pl", ".rb", ".php"]
    out, _ = run_cmd("find /tmp /var/tmp /dev/shm -maxdepth 3 -type f 2>/dev/null", shell=True, timeout=15)
    for fp in out.splitlines():
        if any(fp.endswith(ext) for ext in interesting_extensions):
            finding("HIGH", "Script in Temp Location", f"{fp}", fix=f"Inspect: cat {fp}")

def scan_network_config():
    section("Network & DNS Security", "⬡")

    with open("/etc/resolv.conf", "r", errors="ignore") as f:
        resolv_content = f.read()

    for line in resolv_content.splitlines():
        if line.startswith("nameserver"):
            ns = line.split()[-1]
            try:
                ip = ipaddress.ip_address(ns)
                if ip.is_private:
                    finding("INFO", "DNS Server", f"Using local/private DNS: {ns}")
                else:
                    known_safe = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220"}
                    if ns not in known_safe:
                        finding("MEDIUM", "Unknown DNS Server", f"Nameserver {ns} is public but unknown — possible DNS hijack", fix="Verify your DNS settings are legitimate")
                    else:
                        finding("INFO", "DNS Server", f"Using well-known public DNS: {ns}")
            except Exception:
                pass

    hosts_file = "/etc/hosts"
    with open(hosts_file, "r", errors="ignore") as f:
        hosts_content = f.read()

    suspicious_hosts = []
    for line in hosts_content.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            parts = stripped.split()
            if len(parts) >= 2:
                ip_str = parts[0]
                try:
                    ip = ipaddress.ip_address(ip_str)
                    hostnames = parts[1:]
                    for hostname in hostnames:
                        if any(legit in hostname for legit in ["localhost", "localhost6", "ip6"]):
                            continue
                        if not ip.is_loopback and not ip.is_private:
                            suspicious_hosts.append((ip_str, hostname))
                except Exception:
                    pass

    if suspicious_hosts:
        for ip, hostname in suspicious_hosts[:5]:
            finding("HIGH", "Suspicious /etc/hosts Entry", f"{ip} -> {hostname} — possible DNS hijack", fix=f"Remove suspicious entry from /etc/hosts")
    else:
        finding("INFO", "/etc/hosts", "No suspicious host redirects found")

    out, _ = run_cmd("arp -n 2>/dev/null", shell=True)
    arp_entries = [l for l in out.splitlines() if "ether" in l]
    finding("INFO", "ARP Table", f"{len(arp_entries)} entries in ARP cache")

    out, _ = run_cmd("cat /proc/sys/net/ipv4/ip_forward 2>/dev/null", shell=True)
    if out.strip() == "1":
        finding("MEDIUM", "IP Forwarding Enabled", "This system is forwarding IP packets (acting as a router)", fix="Disable unless needed: echo 0 > /proc/sys/net/ipv4/ip_forward")
    else:
        finding("INFO", "IP Forwarding", "IP forwarding disabled")

    out, _ = run_cmd("iptables -L -n 2>/dev/null | head -5", shell=True)
    if "ACCEPT" in out and "DROP" not in out and "REJECT" not in out:
        finding("MEDIUM", "Firewall Policy", "Default iptables ACCEPT policy with no DROP rules — system is wide open", fix="Configure ufw or iptables with restrictive rules")
    elif not out:
        out2, _ = run_cmd("ufw status 2>/dev/null", shell=True)
        if "inactive" in out2.lower():
            finding("MEDIUM", "Firewall Inactive", "UFW firewall is installed but inactive", fix="Enable: ufw enable && ufw default deny incoming")
        elif out2:
            finding("INFO", "Firewall (UFW)", out2.splitlines()[0] if out2 else "Active")
    else:
        finding("INFO", "Firewall", "Firewall rules detected")

def scan_sensitive_data_exposure():
    section("Sensitive Data & Configuration Exposure", "⬡")

    home_dirs = glob.glob("/home/*") + ["/root"]

    for home in home_dirs:
        if not os.path.isdir(home):
            continue
        user = os.path.basename(home)

        bash_history = os.path.join(home, ".bash_history")
        if os.path.exists(bash_history):
            try:
                with open(bash_history, "r", errors="ignore") as f:
                    hist = f.read()
                patterns = [
                    (r'(password|passwd|pass|pwd)\s*=\s*\S+', "HIGH", "Password in bash history"),
                    (r'mysql\s+.*-p\S+', "HIGH", "MySQL password in bash history"),
                    (r'aws\s+configure', "MEDIUM", "AWS configuration in bash history"),
                    (r'export\s+AWS_SECRET', "CRITICAL", "AWS secret key in bash history"),
                    (r'(token|api_key|secret)\s*=\s*\S+', "HIGH", "API key/token in bash history"),
                    (r'(curl|wget)\s+.*:(.*@)', "HIGH", "Credentials in URL in bash history"),
                ]
                for pattern, level, desc in patterns:
                    if re.search(pattern, hist, re.IGNORECASE):
                        finding(level, "Sensitive Data in History", f"{user}: {desc}", fix=f"Clear history: cat /dev/null > {bash_history}")
            except PermissionError:
                pass

    env_sensitive = ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "GITLAB_TOKEN", "DATABASE_URL", "DB_PASSWORD", "SECRET_KEY", "API_KEY", "PRIVATE_KEY"]
    found_env = []
    for key in env_sensitive:
        if os.getenv(key):
            found_env.append(key)

    if found_env:
        finding("HIGH", "Sensitive Env Variables", f"Sensitive keys in environment: {', '.join(found_env)}", fix="Don't store credentials in environment — use vaults or .env files not in $PATH")
    else:
        finding("INFO", "Env Variables", "No obviously sensitive variables in current environment")

    private_key_patterns = ["/root/.ssh/id_rsa", "/root/.ssh/id_ecdsa", "/root/.ssh/id_ed25519"]
    for kp in private_key_patterns:
        if os.path.exists(kp):
            s = os.stat(kp)
            if s.st_mode & 0o077:
                finding("HIGH", "SSH Private Key Permissions", f"{kp} has overly permissive permissions {oct(s.st_mode)}", fix=f"chmod 600 {kp}")
            else:
                finding("INFO", "SSH Key Permissions", f"{kp} permissions OK")

    config_files_with_secrets = glob.glob("/etc/*.conf") + glob.glob("/etc/**/*.conf", recursive=False)
    for cfg in config_files_with_secrets[:20]:
        try:
            with open(cfg, "r", errors="ignore") as f:
                content = f.read(4096)
            if re.search(r'password\s*=\s*\S{3,}', content, re.IGNORECASE):
                finding("MEDIUM", "Password in Config File", f"{cfg} contains a password= line", fix=f"Review: grep -i password {cfg}")
        except Exception:
            pass

def print_summary_and_actions():
    print(f"\n\n{BG_MAG}{BOLD}  ◈  SCAN COMPLETE — SUMMARY & THREAT REPORT  {RST}\n")
    rprint("\n\n" + "=" * 70)
    rprint("SUMMARY")
    rprint("=" * 70)

    counts = defaultdict(int)
    for f in FINDINGS:
        counts[f["level"]] += 1

    level_colors = {"CRITICAL": f"{BG_RED}{BOLD}", "HIGH": R + BOLD, "MEDIUM": Y + BOLD, "LOW": C}
    for lvl in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count = counts.get(lvl, 0)
        bar = "█" * min(count, 40)
        color = level_colors.get(lvl, W)
        print(f"  {color}{lvl:10s}{RST}  {color}{bar}{RST} {count}")
        rprint(f"  {lvl:10s}: {count}")

    total = sum(counts.values())
    print(f"\n  {DIM}Total findings (excluding INFO): {W}{BOLD}{total}{RST}")

    if counts["CRITICAL"] > 0:
        score_msg = f"{BG_RED}{BOLD}  CRITICAL RISK — Immediate action required!  {RST}"
    elif counts["HIGH"] > 5:
        score_msg = f"{R}{BOLD}  HIGH RISK — Multiple serious issues found.  {RST}"
    elif counts["HIGH"] > 0 or counts["MEDIUM"] > 5:
        score_msg = f"{Y}{BOLD}  MODERATE RISK — Several issues to address.  {RST}"
    else:
        score_msg = f"{G}{BOLD}  LOW RISK — System looks mostly clean.  {RST}"

    print(f"\n  {score_msg}\n")

    actionable = [f for f in FINDINGS if f["level"] in ("CRITICAL", "HIGH")]

    if actionable:
        print(f"\n{BG_RED}{BOLD}  ◈  CRITICAL / HIGH PRIORITY ACTIONS  {RST}\n")
        for i, f in enumerate(actionable, 1):
            level_color = BG_RED if f["level"] == "CRITICAL" else R
            print(f"  {level_color}{BOLD} {i} {RST} {W}{f['category']}{RST}")
            print(f"     {DIM}{f['detail'][:90]}{RST}")
            if f["fix"]:
                print(f"     {Y}→ {f['fix']}{RST}")
            if f.get("auto_fix_cmd"):
                print(f"     {G}[A] Auto-fix available: {f['auto_fix_cmd']}{RST}")
            print()

        print(f"\n{C}Do you want to attempt auto-fixes for applicable issues? {Y}(y/N){RST}: ", end="")
        try:
            answer = input().strip().lower()
        except Exception:
            answer = "n"

        if answer == "y":
            print(f"\n{Y}Applying auto-fixes...{RST}\n")
            for f in actionable:
                if f.get("auto_fix_cmd"):
                    print(f"  {G}Fixing:{RST} {f['category']}")
                    print(f"  {DIM}Running: {f['auto_fix_cmd']}{RST}")
                    confirm = input(f"  {Y}Confirm? (y/N): {RST}").strip().lower()
                    if confirm == "y":
                        out, err = run_cmd(f['auto_fix_cmd'], shell=True)
                        if err:
                            print(f"  {R}Error: {err}{RST}")
                        else:
                            print(f"  {G}✔ Done{RST}")
                    else:
                        print(f"  {DIM}Skipped.{RST}")
        else:
            print(f"\n{DIM}No auto-fixes applied. Review findings manually.{RST}")

    now = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = f"/tmp/sentinel_report_{now}.txt"
    with open(report_path, "w") as f:
        f.write("\n".join(REPORT_LINES))

    print(f"\n\n  {G}✔ Full report saved:{RST} {W}{BOLD}{report_path}{RST}")
    print(f"  {DIM}View with: cat {report_path} | less{RST}\n")

def main():
    banner()
    check_root()

    print(f"  {Y}Starting full security scan...{RST}\n")
    time.sleep(0.5)

    spinner_task("Scanning for rootkit signatures", scan_rootkit_signatures)
    spinner_task("Scanning open ports and connections", scan_open_ports)
    spinner_task("Auditing SSH configuration", scan_ssh_config)
    spinner_task("Inspecting running processes", scan_processes)
    spinner_task("Checking users and privileges", scan_users_and_privileges)
    spinner_task("Scanning SUID/SGID and file permissions", scan_suid_sgid)
    spinner_task("Inspecting cron and startup persistence", scan_cron_and_startup)
    spinner_task("Checking critical file integrity", scan_file_integrity)
    spinner_task("Auditing network configuration", scan_network_config)
    spinner_task("Checking for sensitive data exposure", scan_sensitive_data_exposure)

    print_summary_and_actions()

if __name__ == "__main__":
    main()
