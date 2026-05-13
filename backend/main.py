from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import nmap
import socket
import re

app = FastAPI(title="Network Security Scanner API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Models ────────────────────────────────────────────────────────────────────

class ScanRequest(BaseModel):
    target: str
    port_range: str = "1-1024"
    scan_type: str = "full-connect"   # tcp-syn | full-connect | udp | ping

class FirewallRule(BaseModel):
    priority: int
    action: str        # allow | deny
    src: str = "any"
    dst: str = "any"
    port: str = "any"
    proto: str = "any"

class FirewallTestRequest(BaseModel):
    rules: list[FirewallRule]
    src_ip: str
    dst_ip: str
    port: str
    proto: str

# ── Helpers ───────────────────────────────────────────────────────────────────

VULN_DB = {
    21:  {"cve": "CVE-2021-3156",  "note": "Anonymous FTP or outdated server risk"},
    22:  {"cve": "CVE-2023-38408", "note": "OpenSSH pre-auth double-free (check version)"},
    23:  {"cve": "INSECURE",       "note": "Telnet transmits credentials in plaintext"},
    25:  {"cve": "CVE-2020-7247",  "note": "SMTP relay misconfiguration risk"},
    445: {"cve": "CVE-2017-0144",  "note": "EternalBlue / SMB RCE risk"},
    3389:{"cve": "CVE-2019-0708",  "note": "BlueKeep — pre-auth RCE (unpatched RDP)"},
    6379:{"cve": "INSECURE",       "note": "Redis: no authentication by default"},
    27017:{"cve":"INSECURE",       "note": "MongoDB: unauthenticated access possible"},
}

def resolve_host(target: str) -> str:
    """Resolve hostname to IP; return as-is if already an IP."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail=f"Cannot resolve host: {target}")

def ip_to_int(ip: str) -> int:
    parts = ip.strip().split(".")
    if len(parts) != 4:
        return -1
    try:
        return sum(int(p) << (8 * (3 - i)) for i, p in enumerate(parts))
    except ValueError:
        return -1

def ip_in_cidr(ip: str, cidr: str) -> bool:
    if not cidr or cidr.lower() == "any":
        return True
    if "/" not in cidr:
        return ip == cidr
    base, bits = cidr.split("/")
    mask = ~((1 << (32 - int(bits))) - 1) & 0xFFFFFFFF
    return (ip_to_int(ip) & mask) == (ip_to_int(base) & mask)

# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scan")
def scan_ports(req: ScanRequest):
    """
    Runs an Nmap scan against the target.
    scan_type values:
        full-connect  →  -sT  (no root needed)
        tcp-syn       →  -sS  (requires root/sudo)
        udp           →  -sU  (requires root/sudo)
        ping          →  -sn  (host discovery only)
    """
    target_ip = resolve_host(req.target)

    # Validate port range
    if not re.match(r"^\d+(-\d+)?(,\d+(-\d+)?)*$", req.port_range):
        raise HTTPException(status_code=400, detail="Invalid port range format. Use e.g. 1-1024 or 22,80,443")

    args_map = {
        "tcp-syn":      "-sS -sV --version-intensity 3",
        "full-connect": "-sT -sV --version-intensity 3",
        "udp":          "-sU --version-intensity 3",
        "ping":         "-sn",
    }
    nmap_args = args_map.get(req.scan_type, "-sT -sV --version-intensity 3")

    nm = nmap.PortScanner()
    try:
        nm.scan(hosts=target_ip, ports=req.port_range, arguments=nmap_args)
    except nmap.PortScannerError as e:
        raise HTTPException(status_code=500, detail=f"Nmap error: {str(e)}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")

    results = []
    host_info = {}

    for host in nm.all_hosts():
        host_info = {
            "ip": host,
            "hostname": nm[host].hostname(),
            "state": nm[host].state(),
            "os_guess": "",
        }
        # OS detection if available
        if "osmatch" in nm[host] and nm[host]["osmatch"]:
            host_info["os_guess"] = nm[host]["osmatch"][0].get("name", "")

        for proto in nm[host].all_protocols():
            for port in sorted(nm[host][proto].keys()):
                info = nm[host][proto][port]
                banner = " ".join(filter(None, [
                    info.get("product", ""),
                    info.get("version", ""),
                    info.get("extrainfo", ""),
                ])).strip()
                vuln = VULN_DB.get(port, {})
                results.append({
                    "port":    port,
                    "proto":   proto.upper(),
                    "service": info.get("name", "unknown"),
                    "status":  info.get("state", "unknown"),
                    "banner":  banner,
                    "cve":     vuln.get("cve", ""),
                    "vuln_note": vuln.get("note", ""),
                })

    open_count     = sum(1 for r in results if r["status"] == "open")
    filtered_count = sum(1 for r in results if r["status"] == "filtered")
    closed_count   = sum(1 for r in results if r["status"] == "closed")

    return {
        "target":         req.target,
        "resolved_ip":    target_ip,
        "scan_type":      req.scan_type,
        "host_info":      host_info,
        "results":        results,
        "summary": {
            "total":    len(results),
            "open":     open_count,
            "filtered": filtered_count,
            "closed":   closed_count,
        },
    }


@app.post("/firewall/test")
def test_firewall(req: FirewallTestRequest):
    """
    Evaluates a packet against an ordered list of firewall rules.
    Rules are evaluated by ascending priority; first match wins.
    """
    rules_sorted = sorted(req.rules, key=lambda r: r.priority)
    evaluation = []

    for rule in rules_sorted:
        src_match   = ip_in_cidr(req.src_ip, rule.src)
        dst_match   = ip_in_cidr(req.dst_ip, rule.dst)
        port_match  = rule.port  in ("any", "", req.port)
        proto_match = rule.proto in ("any", "", req.proto)
        hit = src_match and dst_match and port_match and proto_match

        evaluation.append({
            "priority":    rule.priority,
            "action":      rule.action,
            "src":         rule.src,
            "dst":         rule.dst,
            "port":        rule.port,
            "proto":       rule.proto,
            "src_match":   src_match,
            "dst_match":   dst_match,
            "port_match":  port_match,
            "proto_match": proto_match,
            "matched":     hit,
        })

        if hit:
            return {
                "verdict":        rule.action,
                "matched_rule":   rule.priority,
                "evaluation":     evaluation,
                "default_policy": False,
            }

    # No rule matched → default allow
    return {
        "verdict":        "allow",
        "matched_rule":   None,
        "evaluation":     evaluation,
        "default_policy": True,
    }
