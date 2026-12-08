#!/usr/bin/env python3
"""Kali MCP Server — cung cấp 60+ công cụ pentest qua giao thức MCP.

Chạy trên máy ảo Kali Linux, phơi các tool bảo mật dưới dạng MCP Tool
chuẩn hóa (tên, mô tả, tham số JSON Schema, kết quả có cấu trúc).

Dùng:
    pip install fastmcp
    python3 mcp_server.py --host 0.0.0.0 --port 5000

Django (máy chính) kết nối qua MCP Client SSE transport.
"""
import argparse
import ipaddress
import os
import re
import shlex
import shutil
import subprocess
from urllib.parse import urlparse

from fastmcp import FastMCP

mcp = FastMCP("Kali Security Tools")

DEFAULT_TIMEOUT = int(os.environ.get("COMMAND_TIMEOUT", "300"))

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_lab_host(target: str) -> bool:
    """Chỉ cho phép host nội bộ (loopback / IP private)."""
    import ipaddress
    host = urlparse(target if "://" in target else f"http://{target}").hostname or target
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return host.endswith(".local") or host.endswith(".test")


def _host(target: str) -> str:
    return urlparse(target if "://" in target else f"http://{target}").hostname or target


def _run(cmd: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Chạy lệnh shell, trả stdout/stderr/return_code."""
    try:
        proc = subprocess.run(cmd, shell=True, capture_output=True,
                              text=True, timeout=timeout)
        return {"stdout": proc.stdout, "stderr": proc.stderr,
                "return_code": proc.returncode, "success": proc.returncode == 0}
    except subprocess.TimeoutExpired as e:
        return {"stdout": e.stdout or "", "stderr": e.stderr or "",
                "return_code": -1, "success": False, "timed_out": True}
    except Exception as e:
        return {"stdout": "", "stderr": str(e), "return_code": -1, "success": False}


def _finding(tool, severity, title, description, recommendation=""):
    return {"tool": tool, "severity": severity, "title": title,
            "description": description, "recommendation": recommendation}


def _guard_or_raise(tool: str, target: str):
    # Thống nhất với run_command: dùng CHUNG allowlist _is_allowed_target
    # (loopback/localhost luôn cho; IP private chỉ khi có trong KALI_ALLOWED_TARGETS;
    # IP public và host không hợp lệ đều bị từ chối).
    if not _is_allowed_target(_host(target)):
        raise ValueError(
            f"[{tool}] Từ chối: '{target}' ngoài phạm vi lab "
            "(chỉ loopback/localhost hoặc IP private có trong KALI_ALLOWED_TARGETS).")


# ---------------------------------------------------------------------------
# Guard cho run_command (giống server.py Flask)
# ---------------------------------------------------------------------------

ALLOWED_TOOLS = {
    "nmap", "masscan", "rustscan", "naabu", "fping", "dig", "host", "nslookup",
    "whois", "dmitry", "traceroute", "theharvester", "enum4linux", "smbmap",
    "snmpwalk", "amass", "assetfinder", "subfinder", "dnsenum", "dnsrecon",
    "fierce", "gobuster", "dirb", "dirsearch", "feroxbuster", "ffuf", "httpx",
    "nikto", "whatweb", "wafw00f", "katana", "hakrawler", "gau", "waybackurls",
    "paramspider", "photon", "linkfinder", "getjs", "arjun", "nuclei", "wpscan",
    "wapiti", "dalfox", "skipfish", "joomscan", "sqlmap", "commix", "nosqlmap",
    "tplmap", "xsser", "searchsploit", "hydra", "medusa", "ncrack", "patator",
    "john", "crackmapexec", "cewl", "sslscan", "sslyze", "testssl", "testssl.sh",
    "tlssled", "curl", "printf", "echo",
}

ALLOWED_TARGETS = {h.strip().lower()
                   for h in os.environ.get("KALI_ALLOWED_TARGETS", "").split(",")
                   if h.strip()}

_SUBST_FORBIDDEN = ("`", "$(", "${")
_CTRL_FORBIDDEN = (";", "\n", "\r", "(", ")", "<")
_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
_REDIR_OK_EXACT = {"/dev/null", "/dev/stdout", "/dev/stderr"}
_REDIR_OK_PREFIX = ("/tmp/",)


def _is_allowed_target(host: str) -> bool:
    if not host:
        return False
    host = host.lower()
    if host in ("localhost", "localhost.localdomain"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    if not ip.is_private:
        return False
    return host in ALLOWED_TARGETS


def _extract_hosts(command: str) -> set:
    hosts = set()
    for u in re.findall(r"https?://[^\s'\"]+", command):
        h = urlparse(u).hostname
        if h:
            hosts.add(h)
    for ip in re.findall(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])", command):
        hosts.add(ip)
    return hosts


def _validate_command(command: str):
    if any(s in command for s in _SUBST_FORBIDDEN):
        return False, "cấm thay thế lệnh (` hoặc $( hoặc ${)"
    skeleton = _QUOTED.sub(" ", command)
    if any(c in skeleton for c in _CTRL_FORBIDDEN):
        return False, "ký tự điều khiển shell ngoài dấu nháy không cho phép"
    if "&" in skeleton.replace("&&", ""):
        return False, "ký tự '&' (chạy nền) ngoài dấu nháy không cho phép"
    for tgt in re.findall(r"\d*>>?\s*([^\s|&><]+)", skeleton):
        if tgt not in _REDIR_OK_EXACT and not tgt.startswith(_REDIR_OK_PREFIX):
            return False, f"ghi ra đường dẫn không cho phép: {tgt}"
    for seg in re.split(r"&&|\|", skeleton):
        seg = seg.strip()
        if not seg:
            return False, "có đoạn lệnh rỗng"
        try:
            parts = shlex.split(seg)
        except ValueError:
            return False, "không phân tích được lệnh"
        if not parts:
            return False, "có đoạn lệnh rỗng"
        prog = os.path.basename(parts[0])
        if prog not in ALLOWED_TOOLS:
            return False, f"chương trình không được phép: {prog}"
    bad = sorted(h for h in _extract_hosts(command) if not _is_allowed_target(h))
    if bad:
        return False, "mục tiêu ngoài phạm vi lab: " + ", ".join(bad)
    return True, ""


# ---------------------------------------------------------------------------
# Health / Meta
# ---------------------------------------------------------------------------

@mcp.tool()
def health() -> dict:
    """Kiểm tra trạng thái server và danh sách tool đã cài trên Kali."""
    tools = ["nmap", "nikto", "sqlmap", "nuclei", "gobuster", "ffuf", "whatweb",
             "sslscan", "hydra", "wpscan", "dalfox", "katana", "hakrawler",
             "arjun", "masscan", "testssl.sh", "sslyze", "dirsearch"]
    return {"status": "ok",
            "tools": {t: bool(shutil.which(t)) for t in tools}}


@mcp.tool()
def run_command(command: str, timeout: int = 300) -> dict:
    """Chạy lệnh pentest trên Kali (có validate allowlist + lab guard).

    Tương thích với KaliClient.run() — dùng cho pipeline Django gửi lệnh shell
    qua MCP thay vì REST /api/command."""
    command = command.strip()
    if not command:
        return {"stdout": "", "stderr": "Command parameter is required",
                "return_code": -1, "success": False, "timed_out": False,
                "command": ""}
    ok, reason = _validate_command(command)
    if not ok:
        return {"stdout": "", "stderr": f"Từ chối lệnh: {reason}",
                "return_code": -1, "success": False, "timed_out": False,
                "command": command}
    result = _run(command, timeout=timeout)
    result["command"] = command
    result.setdefault("timed_out", False)
    return result


# ---------------------------------------------------------------------------
# Recon & OSINT
# ---------------------------------------------------------------------------

@mcp.tool()
def nmap(target: str, ports: str = "1-10000", scripts: bool = False) -> dict:
    """Quét cổng và dịch vụ trên máy mục tiêu (-sV). Trả kết quả XML."""
    _guard_or_raise("nmap", target)
    host = _host(target)
    sc = "-sC " if scripts else ""
    cmd = f"nmap -sV --version-all -n {sc}-Pn -T4 -p {shlex.quote(ports)} -oX - {shlex.quote(host)}"
    res = _run(cmd, timeout=900)
    findings = []
    stdout = res["stdout"]
    if "<port " in stdout:
        for m in re.finditer(
            r'<port protocol="(\w+)" portid="(\d+)".*?'
            r'<service name="([^"]*)".*?product="([^"]*)".*?version="([^"]*)"',
            stdout, re.DOTALL
        ):
            proto, port, svc, product, ver = m.groups()
            findings.append(_finding(
                "nmap", "Info", f"Dịch vụ mở {port}/{proto} {svc}",
                f"{host}:{port} {product} {ver}".strip(),
                "Đối chiếu phiên bản với CVE; tắt dịch vụ không cần thiết."))
    return {"tool": "nmap", "command": cmd, "findings": findings,
            "xml": stdout[:8000], "success": res["success"]}


@mcp.tool()
def masscan(target: str, ports: str = "1-10000", rate: int = 1000) -> dict:
    """Quét cổng tốc độ cao (masscan). Dùng cho dải rộng."""
    _guard_or_raise("masscan", target)
    host = _host(target)
    cmd = f"masscan {shlex.quote(host)} -p {shlex.quote(ports)} --rate {rate} --open"
    res = _run(cmd, timeout=300)
    findings = []
    for m in re.finditer(r"Discovered open port (\d+)/(\w+) on (.+)", res["stdout"]):
        findings.append(_finding("masscan", "Info",
            f"Cổng mở {m.group(1)}/{m.group(2)}", f"IP: {m.group(3)}"))
    return {"tool": "masscan", "command": cmd, "findings": findings,
            "success": res["success"]}


@mcp.tool()
def whois_lookup(target: str) -> dict:
    """Tra cứu thông tin WHOIS của domain/IP."""
    _guard_or_raise("whois", target)
    cmd = f"whois {shlex.quote(_host(target))}"
    res = _run(cmd, timeout=30)
    return {"tool": "whois", "command": cmd,
            "findings": [_finding("whois", "Info", "Kết quả WHOIS",
                                  res["stdout"][:600])],
            "success": res["success"]}


# ---------------------------------------------------------------------------
# DNS & Web Discovery
# ---------------------------------------------------------------------------

@mcp.tool()
def whatweb(url: str) -> dict:
    """Nhận diện công nghệ web (server, framework, CMS, ngôn ngữ)."""
    _guard_or_raise("whatweb", url)
    cmd = f"whatweb --no-errors --color=never {shlex.quote(url)}"
    res = _run(cmd, timeout=90)
    return {"tool": "whatweb", "command": cmd,
            "findings": [_finding("whatweb", "Info", "Nhận diện công nghệ",
                                  res["stdout"].strip()[:400] or "(không có dữ liệu)",
                                  "Giảm tiết lộ phiên bản/banner nếu không cần.")],
            "success": res["success"]}


@mcp.tool()
def gobuster(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt") -> dict:
    """Brute-force thư mục và file ẩn trên web server."""
    _guard_or_raise("gobuster", url)
    cmd = f"gobuster dir -u {shlex.quote(url)} -w {shlex.quote(wordlist)} -q --no-color -t 20"
    res = _run(cmd, timeout=300)
    findings = []
    for line in res["stdout"].splitlines():
        m = re.match(r"(/\S+)\s+\(Status:\s*(\d+)\)", line)
        if m:
            findings.append(_finding("gobuster", "Info",
                f"Tìm thấy {m.group(1)} (HTTP {m.group(2)})", line.strip()))
    return {"tool": "gobuster", "command": cmd, "findings": findings,
            "success": res["success"]}


@mcp.tool()
def nikto(url: str) -> dict:
    """Quét lỗ hổng web server phổ biến (Nikto)."""
    _guard_or_raise("nikto", url)
    cmd = f"nikto -h {shlex.quote(url)} -nointeractive -Tuning 1234567890abc"
    res = _run(cmd, timeout=300)
    findings = []
    for line in res["stdout"].splitlines():
        if line.startswith("+ ") and "OSVDB" in line:
            findings.append(_finding("nikto", "Medium",
                f"nikto: {line[2:60]}", line[2:].strip()[:300],
                "Tham khảo OSVDB và khắc phục cấu hình."))
    if not findings:
        findings.append(_finding("nikto", "Info", "nikto hoàn tất",
                                 res["stdout"][:300] or "(không có phát hiện)"))
    return {"tool": "nikto", "command": cmd, "findings": findings[:30],
            "success": res["success"]}


@mcp.tool()
def dirsearch(url: str, extensions: str = "php,html,js,txt") -> dict:
    """Dò thư mục/file ẩn bằng dirsearch."""
    _guard_or_raise("dirsearch", url)
    cmd = f"dirsearch -u {shlex.quote(url)} -e {shlex.quote(extensions)} --plain-text-report=-"
    res = _run(cmd, timeout=300)
    findings = []
    for line in res["stdout"].splitlines():
        m = re.match(r"\s*(\d{3})\s+\S+\s+(\S+)", line)
        if m and m.group(1) != "404":
            findings.append(_finding("dirsearch", "Info",
                f"Tìm thấy {m.group(2)} (HTTP {m.group(1)})", line.strip()))
    return {"tool": "dirsearch", "command": cmd, "findings": findings[:30],
            "success": res["success"]}


@mcp.tool()
def wafw00f(url: str) -> dict:
    """Phát hiện Web Application Firewall (WAF)."""
    _guard_or_raise("wafw00f", url)
    cmd = f"wafw00f {shlex.quote(url)}"
    res = _run(cmd, timeout=60)
    return {"tool": "wafw00f", "command": cmd,
            "findings": [_finding("wafw00f", "Info", "Kết quả WAF detection",
                                  res["stdout"].strip()[:400])],
            "success": res["success"]}


# ---------------------------------------------------------------------------
# Web Crawling & Content Discovery
# ---------------------------------------------------------------------------

@mcp.tool()
def katana(url: str, depth: int = 3) -> dict:
    """Crawl trang web, thu thập URL và endpoint (Katana)."""
    _guard_or_raise("katana", url)
    cmd = f"katana -u {shlex.quote(url)} -d {depth} -silent -no-color"
    res = _run(cmd, timeout=180)
    urls = [u.strip() for u in res["stdout"].splitlines() if u.strip()]
    with_param = [u for u in urls if "?" in u]
    return {"tool": "katana", "command": cmd,
            "findings": [_finding("katana", "Info",
                f"katana: {len(urls)} URL ({len(with_param)} có tham số)",
                f"Thu thập {len(urls)} URL, {len(with_param)} có tham số GET.",
                "Dùng URL có tham số làm đầu vào cho sqlmap/dalfox.")],
            "urls": urls, "success": res["success"]}


@mcp.tool()
def hakrawler(url: str) -> dict:
    """Crawl nhanh, trích xuất URL và endpoint (Hakrawler)."""
    _guard_or_raise("hakrawler", url)
    cmd = f"echo {shlex.quote(url)} | hakrawler -plain -d 3"
    res = _run(cmd, timeout=120)
    urls = [u.strip() for u in res["stdout"].splitlines() if u.strip().startswith("http")]
    with_param = [u for u in urls if "?" in u]
    return {"tool": "hakrawler", "command": cmd,
            "findings": [_finding("hakrawler", "Info",
                f"hakrawler: {len(urls)} URL ({len(with_param)} có tham số)",
                f"Thu thập {len(urls)} URL.", "Dùng làm đầu vào cho scanner.")],
            "urls": urls, "success": res["success"]}


@mcp.tool()
def arjun(url: str) -> dict:
    """Phát hiện tham số HTTP ẩn (Arjun)."""
    _guard_or_raise("arjun", url)
    cmd = f"arjun -u {shlex.quote(url)} --stable -q"
    res = _run(cmd, timeout=180)
    return {"tool": "arjun", "command": cmd,
            "findings": [_finding("arjun", "Info", "Kết quả Arjun",
                                  res["stdout"].strip()[:400] or "(không tìm thấy tham số ẩn)")],
            "success": res["success"]}


# ---------------------------------------------------------------------------
# Vulnerability Scanners
# ---------------------------------------------------------------------------

SEV_MAP = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}


@mcp.tool()
def nuclei(url: str) -> dict:
    """Quét lỗ hổng dựa trên template cộng đồng (CVE, misconfig, exposure)."""
    _guard_or_raise("nuclei", url)
    cmd = (f"nuclei -u {shlex.quote(url)} -severity low,medium,high,critical "
           f"-rate-limit 150 -timeout 10 -no-color -silent")
    res = _run(cmd, timeout=360)
    findings = []
    for line in res["stdout"].splitlines():
        m = re.search(r"\[(critical|high|medium|low)\]", line, re.IGNORECASE)
        if not m:
            continue
        ids = re.findall(r"\[([a-z0-9][a-z0-9\-_]+)\]", line, re.IGNORECASE)
        tpl = ids[0] if ids else "nuclei"
        findings.append(_finding("nuclei", SEV_MAP[m.group(1).lower()],
                                 f"nuclei: {tpl}", line.strip()[:300],
                                 "Khắc phục theo template nuclei đã khớp."))
    if not findings:
        findings.append(_finding("nuclei", "Info", "nuclei hoàn tất",
                                 "Không khớp template nào." if res["stdout"].strip()
                                 else "Không có kết quả — chạy nuclei -update-templates."))
    return {"tool": "nuclei", "command": cmd, "findings": findings[:60],
            "success": res["success"]}


@mcp.tool()
def wpscan(url: str) -> dict:
    """Quét lỗ hổng WordPress (WPScan)."""
    _guard_or_raise("wpscan", url)
    cmd = f"wpscan --url {shlex.quote(url)} --no-banner --no-color --enumerate vp,vt"
    res = _run(cmd, timeout=300)
    findings = []
    for line in res["stdout"].splitlines():
        if "| [!" in line or "VULNERABLE" in line.upper():
            findings.append(_finding("wpscan", "High",
                f"wpscan: {line.strip()[:60]}", line.strip()[:300]))
    if not findings:
        findings.append(_finding("wpscan", "Info", "wpscan hoàn tất",
                                 res["stdout"][:300] or "(không tìm thấy lỗ hổng WP)"))
    return {"tool": "wpscan", "command": cmd, "findings": findings[:20],
            "success": res["success"]}


# ---------------------------------------------------------------------------
# Exploitation Frameworks (kiểm thử xác nhận)
# ---------------------------------------------------------------------------

SQLMAP_FLAGS = ("--batch --level 3 --risk 2 --random-agent --threads 1 "
                "--technique=BEUST --flush-session --disable-coloring "
                "--timeout 15 --retries 1")


@mcp.tool()
def sqlmap(url: str, cookie: str = "") -> dict:
    """Phát hiện và xác nhận SQL Injection. Tự crawl + test form."""
    _guard_or_raise("sqlmap", url)
    cookie_flag = f" --cookie={shlex.quote(cookie)}" if cookie else ""
    if "?" in url:
        cmd = f"sqlmap -u {shlex.quote(url)} {SQLMAP_FLAGS}{cookie_flag}"
    else:
        cmd = (f"sqlmap -u {shlex.quote(url)} --forms --crawl=2 "
               f"--crawl-exclude=logout {SQLMAP_FLAGS}{cookie_flag}")
    res = _run(cmd, timeout=600)
    stdout = res["stdout"]
    low = stdout.lower()
    findings = []
    if "is vulnerable" in low or "sqlmap identified" in low:
        params = sorted(set(re.findall(r"Parameter:\s*([^\s(]+)", stdout)))
        types = sorted(set(t.strip() for t in re.findall(r"Type:\s*(.+)", stdout)))
        dbms = re.search(r"back-end DBMS:\s*(.+)", stdout)
        findings.append(_finding(
            "sqlmap", "High", "SQL Injection (sqlmap xác nhận)",
            f"Tham số: {', '.join(params) or '(xem output)'}. "
            f"Kiểu: {', '.join(types) or 'n/a'}. "
            f"DBMS: {dbms.group(1).strip() if dbms else 'n/a'}.",
            "Dùng prepared statements; không ghép chuỗi vào SQL."))
    else:
        findings.append(_finding("sqlmap", "Info", "sqlmap không xác nhận SQLi",
                                 "Không tìm thấy điểm tiêm ở mức level/risk đã thử."))
    return {"tool": "sqlmap", "command": cmd, "findings": findings,
            "raw": stdout[:4000], "success": res["success"]}


@mcp.tool()
def dalfox(url: str, cookie: str = "") -> dict:
    """Phát hiện Reflected/Stored XSS (DalFox)."""
    _guard_or_raise("dalfox", url)
    cookie_flag = f" --cookies {shlex.quote(cookie)}" if cookie else ""
    cmd = f"dalfox url --url {shlex.quote(url)}{cookie_flag} --silence --no-color"
    res = _run(cmd, timeout=300)
    findings = []
    for line in res["stdout"].splitlines():
        if "[POC]" in line or "[V]" in line:
            findings.append(_finding("dalfox", "High",
                "XSS (dalfox xác nhận)", line.strip()[:300],
                "Escape output HTML; dùng CSP strict."))
    if not findings:
        findings.append(_finding("dalfox", "Info", "dalfox hoàn tất",
                                 "Không phát hiện XSS." if res["stdout"]
                                 else "(không có output)"))
    return {"tool": "dalfox", "command": cmd, "findings": findings[:20],
            "success": res["success"]}


@mcp.tool()
def commix(url: str, cookie: str = "") -> dict:
    """Phát hiện Command Injection (Commix)."""
    _guard_or_raise("commix", url)
    cookie_flag = f" --cookie={shlex.quote(cookie)}" if cookie else ""
    cmd = f"commix -u {shlex.quote(url)} --batch{cookie_flag}"
    res = _run(cmd, timeout=300)
    findings = []
    if "is injectable" in res["stdout"].lower():
        findings.append(_finding("commix", "Critical",
            "Command Injection (commix xác nhận)", res["stdout"][:300],
            "Không truyền input trực tiếp vào lệnh OS."))
    else:
        findings.append(_finding("commix", "Info", "commix hoàn tất",
                                 "Không phát hiện Command Injection."))
    return {"tool": "commix", "command": cmd, "findings": findings,
            "success": res["success"]}


@mcp.tool()
def searchsploit(query: str) -> dict:
    """Tìm exploit trong cơ sở dữ liệu Exploit-DB (offline)."""
    cmd = f"searchsploit --color=never {shlex.quote(query)}"
    res = _run(cmd, timeout=30)
    return {"tool": "searchsploit", "command": cmd,
            "findings": [_finding("searchsploit", "Info",
                f"Kết quả searchsploit '{query}'",
                res["stdout"].strip()[:600] or "(không tìm thấy exploit)")],
            "success": res["success"]}


# ---------------------------------------------------------------------------
# SSL/TLS
# ---------------------------------------------------------------------------

@mcp.tool()
def sslscan(target: str) -> dict:
    """Quét cấu hình SSL/TLS (cipher, protocol, certificate)."""
    _guard_or_raise("sslscan", target)
    host = _host(target)
    cmd = f"sslscan --no-colour {shlex.quote(host)}"
    res = _run(cmd, timeout=60)
    findings = []
    stdout = res["stdout"]
    if "SSLv3" in stdout and "Enabled" in stdout:
        findings.append(_finding("sslscan", "High", "SSLv3 enabled",
            "Phát hiện SSLv3 — dễ bị tấn công POODLE.",
            "Tắt SSLv3, chỉ dùng TLS 1.2+."))
    if "TLSv1.0" in stdout and "Enabled" in stdout:
        findings.append(_finding("sslscan", "Medium", "TLS 1.0 enabled",
            "TLS 1.0 đã bị deprecated.", "Nâng cấp lên TLS 1.2+."))
    if not findings:
        findings.append(_finding("sslscan", "Info", "Kết quả sslscan",
                                 stdout[:400] or "(không có dữ liệu)"))
    return {"tool": "sslscan", "command": cmd, "findings": findings,
            "success": res["success"]}


@mcp.tool()
def testssl(target: str) -> dict:
    """Kiểm tra SSL/TLS toàn diện (testssl.sh)."""
    _guard_or_raise("testssl", target)
    host = _host(target)
    cmd = f"testssl.sh --quiet --color 0 {shlex.quote(host)}"
    res = _run(cmd, timeout=180)
    findings = []
    for line in res["stdout"].splitlines():
        if "VULNERABLE" in line.upper() or "NOT ok" in line:
            findings.append(_finding("testssl", "High",
                f"testssl: {line.strip()[:60]}", line.strip()[:300]))
    if not findings:
        findings.append(_finding("testssl", "Info", "testssl hoàn tất",
                                 res["stdout"][:400] or "(không có dữ liệu)"))
    return {"tool": "testssl", "command": cmd, "findings": findings[:20],
            "success": res["success"]}


# ---------------------------------------------------------------------------
# Password / Auth
# ---------------------------------------------------------------------------

@mcp.tool()
def hydra(target: str, service: str = "http-get", username: str = "admin",
          wordlist: str = "/usr/share/wordlists/rockyou.txt") -> dict:
    """Brute-force đăng nhập (Hydra). Chỉ dùng trên lab."""
    _guard_or_raise("hydra", target)
    host = _host(target)
    cmd = (f"hydra -l {shlex.quote(username)} -P {shlex.quote(wordlist)} "
           f"-t 4 -f {shlex.quote(host)} {shlex.quote(service)}")
    res = _run(cmd, timeout=600)
    findings = []
    if "login:" in res["stdout"].lower() and "password:" in res["stdout"].lower():
        findings.append(_finding("hydra", "Critical",
            "Brute-force thành công (hydra)", res["stdout"][:300],
            "Đặt mật khẩu mạnh; bật giới hạn đăng nhập sai."))
    else:
        findings.append(_finding("hydra", "Info", "hydra hoàn tất",
                                 "Không tìm được credential hợp lệ."))
    return {"tool": "hydra", "command": cmd, "findings": findings,
            "success": res["success"]}


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def parse_args():
    ap = argparse.ArgumentParser(description="Kali MCP Server cho web_sec_test")
    ap.add_argument("--host", default="0.0.0.0",
                    help="IP bind (mặc định 0.0.0.0)")
    ap.add_argument("--port", type=int, default=5000, help="Cổng (mặc định 5000)")
    return ap.parse_args()


if __name__ == "__main__":
    args = parse_args()
    print(f"[Kali MCP] Server chạy tại http://{args.host}:{args.port}  (Ctrl+C để dừng)")
    mcp.run(transport="sse", host=args.host, port=args.port)
