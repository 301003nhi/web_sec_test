"""Checklist bảo mật SAU ĐĂNG NHẬP.

Luồng: AI đọc prompt -> chọn mục checklist -> mỗi mục chạy một công cụ Kali/engine
trên vùng đã xác thực (dùng cookie phiên) -> chấm 1 trong 4 trạng thái kèm bằng chứng.

Bốn trạng thái (ChecklistStatus):
    DETECTED              - công cụ xác nhận có dấu hiệu lỗ hổng.
    NOT_DETECTED          - công cụ chạy xong, không thấy dấu hiệu.
    INSUFFICIENT_EVIDENCE - không đủ đầu vào để kiểm (vd không có URL có tham số).
    EXECUTION_ERROR       - công cụ lỗi / Kali offline / timeout.

Mọi công cụ chủ động vẫn đi qua guard() trong từng tool nên chỉ chạy host lab.
Phần build_context()/run_checklist() cần Kali; phần interpret_* là thuần (test được).
"""
import re
import shlex
from dataclasses import dataclass, field
from urllib.parse import urljoin

from analyzer.kali import build_registry
from analyzer.kali.base import target_host
from analyzer.kali.orchestrator import (DISCOVERY_TOOLS, select_param_urls,
                                        _alive, _default_url, _ask_llm)


class ChecklistStatus:
    DETECTED = "DETECTED"
    NOT_DETECTED = "NOT_DETECTED"
    INSUFFICIENT = "INSUFFICIENT_EVIDENCE"
    ERROR = "EXECUTION_ERROR"


# kind — quyết định đầu vào & cách chạy của mục:
#   "kali_param"    : tool Kali cần URL CÓ THAM SỐ (sqlmap/dalfox/commix) + cookie.
#   "kali_base"     : tool Kali chạy trên base_url (nuclei/nikto).
#   "engine_headers": kiểm HTTP security headers (SecurityTestEngine), chạy local_url.
#   "engine_cookies": kiểm cookie flags (SecurityTestEngine), chạy local_url.
@dataclass
class ChecklistItem:
    id: str
    name: str
    owasp: str
    tool: str
    kind: str
    severity: str
    recommendation: str


CHECKLIST = [
    ChecklistItem("sqli", "SQL Injection", "A03", "sqlmap", "kali_param", "High",
                  "Dùng truy vấn tham số hóa (prepared statements); không ghép chuỗi đầu vào vào SQL."),
    ChecklistItem("xss_reflected", "Reflected XSS", "A03", "dalfox", "kali_param", "High",
                  "Mã hóa output theo ngữ cảnh (HTML/JS/attr); bật CSP; khử trùng đầu vào."),
    ChecklistItem("cmd_injection", "Command Injection", "A03", "commix", "kali_param", "High",
                  "Không truyền đầu vào vào lệnh hệ thống; dùng API an toàn, whitelist tham số."),
    ChecklistItem("missing_headers", "Thiếu HTTP Security Headers", "A05",
                  "nuclei", "nuclei_headers", "Medium",
                  "Bổ sung HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy."),
    ChecklistItem("cookie_flags", "Cookie phiên thiếu cờ an toàn", "A05",
                  "nuclei", "nuclei_cookies", "Low",
                  "Đặt cookie với Secure, HttpOnly và SameSite=Lax/Strict."),
    ChecklistItem("known_vulns", "Lỗ hổng theo template/CVE", "A06", "nuclei", "kali_base", "Medium",
                  "Vá/cập nhật thành phần theo template nuclei đã khớp; theo dõi thông báo bảo mật."),
    ChecklistItem("server_misconfig", "Cấu hình sai máy chủ", "A05", "nikto", "kali_base", "Low",
                  "Rà soát cấu hình web server; tắt lộ thông tin/file nhạy cảm nikto nêu."),
]

CHECKLIST_BY_ID = {it.id: it for it in CHECKLIST}

# Template nuclei SCOPED theo mục (chỉ chạy đúng nhóm template, KHÔNG quét toàn bộ).
# Các id đã xác nhận có trên Kali (nuclei-templates): headers + cookie misconfiguration.
NUCLEI_HEADER_IDS = "http-missing-security-headers,weak-hsts-detect,weak-csp-detect"
NUCLEI_COOKIE_IDS = ("cookies-without-secure,cookies-without-httponly,"
                     "missing-cookie-samesite-strict")
NUCLEI_TPL_SEVERITY = "info,low,medium,high,critical"   # template headers/cookie ở mức info
# known_vulns: giới hạn nuclei theo tag CVE/exposure/misconfig (tránh quét toàn bộ ->
# timeout); headers/cookies đã có mục riêng (nuclei_headers/nuclei_cookies).
NUCLEI_KNOWN_TAGS = "cve,exposure"
NUCLEI_KNOWN_TIMEOUT = 180    # giây — 1 lượt nuclei cho known_vulns
COMMIX_TIMEOUT = 90    # bound cho commix ở cmd_injection: đo thực tế commix KHÔNG hội tụ
                       # trên DVWA exec (ping -c 4 ~3s/req) -> cho 1 lần thử rồi probe curl
                       # (trên Kali) đảm bảo kết quả; 90s để demo không quá lâu.


@dataclass
class ScanContext:
    """Ngữ cảnh một phiên checklist (đã đăng nhập)."""
    host: str                 # host mà Kali quét (đã map qua KALI_LAB_HOST)
    scan_url: str             # base_url Kali vào được (vd http://<KALI_LAB_HOST>:4280/...)
    local_url: str            # base_url loopback cho engine passive (vd http://127.0.0.1:4280/...)
    cookie: str = ""          # cookie phiên dạng "k=v; k2=v2"
    login_url: str = ""       # URL đăng nhập (Kali vào được) - dùng soi Set-Cookie cho cookie_flags
    param_urls: list = field(default_factory=list)   # URL có ?param (Kali vào được)
    https: bool = False
    services: list = field(default_factory=list)
    alive: bool = True


# ---------------------------------------------------------------------------
# Khám phá ngữ cảnh (cần Kali)
# ---------------------------------------------------------------------------
def build_context(target, url=None, cookie="", local_url=None, client=None, login_url=""):
    """Recon nhẹ + crawl để tìm URL có tham số -> ScanContext cho checklist.

    target/url là host/URL Kali quét. local_url (nếu có) là URL loopback để engine
    passive đọc được từ máy Django. login_url (Kali vào được) dùng cho mục cookie_flags
    (soi Set-Cookie trên trang cấp cookie, không gửi cookie).
    """
    client = client or build_registry().client
    reg = build_registry(client)
    host = target_host(target)

    # KHÔNG chạy nmap ở đây: với mục tiêu qua loopback/reverse-tunnel (vd Juice Shop ở
    # 127.0.0.1) nmap chỉ quét loopback của chính Kali -> vô nghĩa và TUYỆT ĐỐI không
    # được dùng làm bằng chứng đánh giá. https suy ra từ scheme/cổng của URL.
    low = (url or "").lower()
    https = low.startswith("https") or ":443" in low
    scan_url = url or _default_url(host, https)

    discovered = []
    for tool in DISCOVERY_TOOLS:
        try:
            discovered.extend(reg.call(tool, url=scan_url).get("urls", []) or [])
        except Exception:
            continue
    param_urls = select_param_urls(discovered, host, base_url=scan_url)

    # A/C: bổ sung URL tham số suy từ FORM GET của trang đã đăng nhập (dùng cookie).
    # Giúp prompt MÔ TẢ hoạt động dù chỉ đứng ở trang chức năng (param lộ qua form,
    # không phải link crawl được). App-agnostic, không hardcode đường dẫn.
    try:
        for fu in _get_form_urls(client, scan_url, cookie):
            if fu not in param_urls:
                param_urls.append(fu)
    except Exception:
        pass

    try:
        alive = _alive(client, scan_url)
    except Exception:
        alive = True

    return ScanContext(host=host, scan_url=scan_url, local_url=local_url or scan_url,
                       cookie=cookie, login_url=login_url, param_urls=param_urls,
                       https=https, services=[], alive=alive)


# ---------------------------------------------------------------------------
# AI chọn mục từ prompt
# ---------------------------------------------------------------------------
def select_items(prompt, items=None):
    """LLM đọc prompt người dùng -> chọn các mục checklist cần quét.

    Prompt rỗng, LLM lỗi hoặc không chọn được -> trả TẤT CẢ mục (fallback an toàn).
    """
    items = list(items or CHECKLIST)
    if not (prompt or "").strip():
        return items
    catalog = "\n".join(f"- {it.id}: {it.name} ({it.owasp})" for it in items)
    p = ("Bạn là trợ lý chọn mục kiểm thử bảo mật web. Dựa trên YÊU CẦU của người dùng, "
         "chọn các mục checklist phù hợp để quét. Chỉ trả JSON dạng "
         '{"items": ["id1","id2"]}. Nếu yêu cầu chung chung hoặc "quét hết"/"toàn bộ", '
         "chọn tất cả id.\n\nDanh sách mục (id: tên):\n" + catalog +
         "\n\nYêu cầu người dùng: " + prompt.strip())
    try:
        data = _ask_llm(p)
        ids = data.get("items") if isinstance(data, dict) else None
        picked = [CHECKLIST_BY_ID[i] for i in (ids or []) if i in CHECKLIST_BY_ID]
        return picked or items
    except Exception:
        return items


# ---------------------------------------------------------------------------
# Chấm trạng thái từ kết quả công cụ (THUẦN — test được không cần Kali)
# ---------------------------------------------------------------------------
def _has_real_finding(res):
    """True nếu có finding mức khác 'Info' (áp dụng sqlmap/dalfox/nuclei/nikto)."""
    for f in res.get("findings", []) or []:
        if str(f.get("severity", "Info")).lower() != "info":
            return True
    return False


def _first_evidence(res, fallback=""):
    for f in res.get("findings", []) or []:
        if str(f.get("severity", "Info")).lower() != "info":
            return (f.get("title", "") + ": " + f.get("description", "")).strip(": ")
    return fallback


def interpret_severity(res):
    """sqlmap / dalfox / nuclei / nikto: finding khác Info -> DETECTED.

    Phân biệt 3 trường hợp "không phát hiện":
      - Tool timeout (timed_out) -> EXECUTION_ERROR (chưa kết luận được).
      - Tool crash/lỗi (ok=False, raw rỗng, không finding) -> EXECUTION_ERROR.
      - Tool chạy xong bình thường, không finding -> NOT_DETECTED (kết luận chính đáng).
    """
    if res.get("error"):
        return ChecklistStatus.ERROR, str(res.get("error"))[:300]
    if res.get("timed_out"):
        return (ChecklistStatus.ERROR,
                "Công cụ quá thời gian cho phép (timeout) — chưa đủ cơ sở kết luận.")
    if _has_real_finding(res):
        return ChecklistStatus.DETECTED, _first_evidence(res)
    if not res.get("ok", True) and not (res.get("raw") or "").strip():
        return (ChecklistStatus.ERROR,
                "Công cụ kết thúc bất thường (không có output) — chưa đủ cơ sở kết luận.")
    return ChecklistStatus.NOT_DETECTED, "Công cụ chạy xong, không thấy dấu hiệu lỗ hổng."


def interpret_commix(res):
    """commix dùng raw_parse (luôn High) -> phải đọc raw để phân biệt.

    Dựa trên marker rõ ràng của commix; loại dương-tính-giả dạng 'not injectable'."""
    if res.get("error"):
        return ChecklistStatus.ERROR, str(res.get("error"))[:300]
    # Timeout/bị kill -> KHÔNG kết luận "sạch": chấm EXECUTION_ERROR (không che lỗi).
    if res.get("timed_out"):
        return (ChecklistStatus.ERROR,
                "commix quá thời gian cho phép (timeout) — chưa đủ cơ sở kết luận.")
    raw = (res.get("raw") or "").lower()
    neg = any(x in raw for x in ("not injectable", "do not appear", "does not appear",
                                 "not vulnerable"))
    pos = any(x in raw for x in ("is vulnerable", "injection point",
                                 "seems to be injectable", "appears to be injectable"))
    if pos and not neg:
        return ChecklistStatus.DETECTED, "commix: tham số có dấu hiệu command injection."
    return ChecklistStatus.NOT_DETECTED, "commix chạy xong, không xác nhận command injection."


def interpret_engine(res):
    """SecurityTestEngine: có finding (thiếu header / cookie) -> DETECTED."""
    if res.get("error"):
        return ChecklistStatus.ERROR, str(res.get("error"))[:300]
    fs = res.get("findings") or []
    if fs:
        f = fs[0]
        return ChecklistStatus.DETECTED, f.get("description", "")
    if res.get("insufficient"):
        return ChecklistStatus.INSUFFICIENT, res.get("note", "Không có dữ liệu để kiểm.")
    return ChecklistStatus.NOT_DETECTED, "Không phát hiện vấn đề ở mục này."


def _nuclei_hits(res):
    """Các finding là template nuclei THẬT (title 'nuclei: <id>'), bỏ dòng 'nuclei hoàn tất'."""
    return [f for f in (res.get("findings") or [])
            if str(f.get("title", "")).startswith("nuclei:")]


def interpret_nuclei_tpl(res):
    """Mục dùng nuclei template SCOPED (headers/cookie): có template khớp -> DETECTED
    (dù mức info); res['insufficient'] -> INSUFFICIENT; còn lại NOT_DETECTED."""
    if res.get("error"):
        return ChecklistStatus.ERROR, str(res.get("error"))[:300]
    if res.get("timed_out"):
        return ChecklistStatus.ERROR, "nuclei quá thời gian cho phép (timeout)."
    if res.get("insufficient"):
        return ChecklistStatus.INSUFFICIENT, res.get("note", "Không đủ dữ liệu để kiểm.")
    hits = _nuclei_hits(res)
    if hits:
        names = ", ".join(sorted({f["title"].split(":", 1)[1].strip() for f in hits}))
        return ChecklistStatus.DETECTED, ("nuclei khớp template: " + names)[:400]
    return ChecklistStatus.NOT_DETECTED, "nuclei chạy template tương ứng, không thấy vấn đề."


def interpret(item, res):
    if item.kind == "kali_param" and item.tool == "commix":
        return interpret_commix(res)
    if item.kind.startswith("nuclei"):
        return interpret_nuclei_tpl(res)
    if item.kind.startswith("engine"):
        return interpret_engine(res)
    return interpret_severity(res)


# ---------------------------------------------------------------------------
# Chạy một mục (cần Kali/engine)
# ---------------------------------------------------------------------------
def _set_cookie_raw(resp):
    """Gộp mọi header Set-Cookie của response (kể cả nhiều dòng) -> chuỗi, '' nếu không có."""
    try:
        multi = resp.raw.headers.getlist("Set-Cookie")
        if multi:
            return "\n".join(multi)
    except Exception:  # noqa: BLE001
        pass
    return resp.headers.get("Set-Cookie", "") or ""


def _run_engine(item, context):
    """Chạy kiểm passive headers/cookies bằng SecurityTestEngine trên local_url."""
    import requests
    from core_agent.security_engine import SecurityTestEngine
    engine = SecurityTestEngine()

    if item.kind == "engine_headers":
        headers = {"Cookie": context.cookie} if context.cookie else {}
        try:
            resp = requests.get(context.local_url, headers=headers, timeout=10)
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc), "findings": []}
        f = engine._check_headers(resp.headers)
        return {"findings": [f] if f else []}

    # engine_cookies: PHẢI fetch KHÔNG gửi cookie để server CẤP Set-Cookie mới rồi soi
    # cờ Secure/HttpOnly/SameSite. Dùng allow_redirects=False vì server (vd DVWA) hay
    # đặt cookie phiên NGAY trên phản hồi 302 đầu tiên; nếu để requests tự theo redirect
    # thì cookie đã nằm ở response trung gian, response cuối không còn Set-Cookie để soi.
    try:
        resp = requests.get(context.local_url, timeout=10, allow_redirects=False)
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc), "findings": []}
    if not _set_cookie_raw(resp):
        return {"findings": [], "insufficient": True,
                "note": "Server không cấp Set-Cookie (fetch không kèm phiên) để kiểm cờ an toàn."}
    f = engine._check_cookies(resp)
    if f:
        return {"findings": [f]}
    return {"findings": []}


_POST_FORM_RE = re.compile(r'<form\b[^>]*method=["\']?post["\']?[^>]*>(.*?)</form>',
                           re.IGNORECASE | re.DOTALL)
# FORM GET: method=get HOẶC không có method (HTML mặc định GET). Loại trừ method=post.
_GET_FORM_RE = re.compile(r'<form\b(?![^>]*method=["\']?post)[^>]*>(.*?)</form>',
                          re.IGNORECASE | re.DOTALL)
_ACTION_RE = re.compile(r'action=["\']([^"\']*)["\']', re.IGNORECASE)
_INPUT_RE = re.compile(r'<(?:input|textarea|select)\b[^>]*>', re.IGNORECASE)


def _get_form_urls(client, url, cookie, limit=5):
    """Dò các FORM GET ở url (fetch qua Kali curl, CÓ cookie) -> URL có ?param ứng viên.

    App-agnostic: nhiều app chỉ lộ tham số SQLi/XSS qua FORM GET (vd DVWA ?id=, ?name=)
    chứ KHÔNG phải link tĩnh crawl được. Ô trống điền giá trị benign '1'. Không hardcode
    đường dẫn — chỉ đọc đúng form của trang đã điều hướng tới."""
    try:
        cmd = (f"curl -s -m 10 --cookie {shlex.quote(cookie)} {shlex.quote(url)}"
               if cookie else f"curl -s -m 10 {shlex.quote(url)}")
        html = client.run(cmd, timeout=20).get("stdout", "") or ""
    except Exception:
        return []
    out = []
    for m in _GET_FORM_RE.finditer(html):
        tag_and_inner = m.group(0)
        am = _ACTION_RE.search(tag_and_inner)
        action = (am.group(1).strip() if am else "")
        base = url.split("#", 1)[0] if action in ("", "#") else urljoin(url, action)
        pairs = []
        for inp in _INPUT_RE.findall(m.group(1)):
            name = re.search(r'name=["\']([^"\']+)["\']', inp, re.IGNORECASE)
            if not name:
                continue
            val = re.search(r'value=["\']([^"\']*)["\']', inp, re.IGNORECASE)
            v = (val.group(1) if val else "") or "1"
            pairs.append(f"{name.group(1)}={v}")
        if not pairs:
            continue
        sep = "&" if "?" in base else "?"
        candidate = base + sep + "&".join(pairs)
        if candidate not in out:
            out.append(candidate)
        if len(out) >= limit:
            break
    return out


def _has_set_cookie(client, url):
    """True nếu url (fetch qua Kali curl, KHÔNG gửi cookie) trả header Set-Cookie.

    Dùng cho cookie_flags: không có Set-Cookie nghĩa là không quan sát được cờ ->
    INSUFFICIENT (không kết luận NOT_DETECTED)."""
    try:
        raw = client.run(f"curl -s -i -m 10 {shlex.quote(url)}", timeout=20)
        hdr = (raw.get("stdout", "") or "")
    except Exception:
        return False
    # Chỉ xét phần header (trước dòng trống đầu tiên).
    head = re.split(r"\r?\n\r?\n", hdr, 1)[0]
    return bool(re.search(r"(?im)^set-cookie:", head))


def _post_form_data(client, url, cookie):
    """Dò FORM POST đầu tiên ở url (fetch qua Kali curl) -> chuỗi body 'a=v&b=v'.

    Dùng cho commix với trang dạng POST (vd DVWA exec). Ô trống điền giá trị benign
    '127.0.0.1'. Trả '' nếu không có form POST (commix test tham số GET như cũ)."""
    try:
        cmd = (f"curl -s -m 10 --cookie {shlex.quote(cookie)} {shlex.quote(url)}"
               if cookie else f"curl -s -m 10 {shlex.quote(url)}")
        html = client.run(cmd, timeout=20).get("stdout", "") or ""
    except Exception:
        return ""
    m = _POST_FORM_RE.search(html)
    if not m:
        return ""
    pairs = []
    for inp in _INPUT_RE.findall(m.group(1)):
        name = re.search(r'name=["\']([^"\']+)["\']', inp, re.IGNORECASE)
        if not name:
            continue
        val = re.search(r'value=["\']([^"\']*)["\']', inp, re.IGNORECASE)
        v = (val.group(1) if val else "") or "127.0.0.1"
        pairs.append(f"{name.group(1)}={v}")
    return "&".join(pairs)


# Marker benign cho probe command-injection (chuỗi hiếm, không gây hại, chỉ để echo).
_CMDI_MARKER = "ZCMDI7X9Q42"


def _inject_body(body, marker):
    """Chèn payload ';echo <marker>' vào GIÁ TRỊ field đầu tiên (bỏ nút Submit).

    Trả (body_đã_tiêm, field_bị_tiêm) hoặc ('', '') nếu không có field phù hợp."""
    for part in (body or "").split("&"):
        if "=" not in part:
            continue
        k, _v = part.split("=", 1)
        if k.lower() in ("submit", "btnsubmit"):
            continue
        payload = f"127.0.0.1;echo {marker}"
        pairs = []
        for p in body.split("&"):
            key = p.split("=", 1)[0]
            pairs.append(f"{key}={payload}" if key == k else p)
        return "&".join(pairs), k
    return "", ""


def _cmdi_probe(client, url, cookie, body):
    """Gửi 1 request benign (POST form) có payload '<ip>;echo <marker>' qua Kali curl.

    marker phản hồi trong output => XÁC NHẬN OS command injection (bằng chứng thật, nhanh).
    Trả (detected, evidence, command)."""
    inj, field = _inject_body(body, _CMDI_MARKER)
    if not inj:
        return (False, "", "")
    cmd = (f"curl -s -m 20 --cookie {shlex.quote(cookie)} --data {shlex.quote(inj)} {shlex.quote(url)}"
           if cookie else f"curl -s -m 20 --data {shlex.quote(inj)} {shlex.quote(url)}")
    try:
        out = client.run(cmd, timeout=45).get("stdout", "") or ""
    except Exception as exc:  # noqa: BLE001
        return (False, f"Lỗi probe: {exc}", cmd)
    if _CMDI_MARKER in out:
        return (True, f"Payload benign ở tham số '{field}' (…;echo {_CMDI_MARKER}) phản hồi "
                      f"marker → xác nhận OS command injection.", cmd)
    return (False, "", cmd)


def _run_cmd_injection(reg, context, item):
    """Chấm Command Injection bằng CÔNG CỤ KALI (qua MCP):
      (1) commix (framework chuyên dụng) chạy TRƯỚC — `-p <field>` + bound timeout +
          heuristics; xác nhận -> DETECTED, tool=commix.
      (2) commix không hội tụ / timeout -> probe benign bằng `curl` TRÊN KALI
          (ip=…;echo <marker>) để đảm bảo kết quả thật -> DETECTED, ghi rõ nguồn.
    Cả hai đều qua Kali MCP (không module nội bộ). Không form POST lẫn GET param ->
    INSUFFICIENT."""
    client = reg.client
    # Mục tiêu: ưu tiên URL có GET param; nếu không, dùng trang đã đăng nhập (form POST).
    target = context.param_urls[0] if context.param_urls else context.scan_url
    body = _post_form_data(client, target, context.cookie)
    if not body and not context.param_urls:
        return (ChecklistStatus.INSUFFICIENT,
                "Không tìm được form POST hay URL tham số để kiểm command injection.",
                item.tool, "", "")

    # Field khả nghi (field đầu không phải Submit) -> commix chỉ test tham số đó.
    field = _inject_body(body, _CMDI_MARKER)[1] if body else ""

    # (1) commix TRƯỚC (có giới hạn thời gian).
    try:
        res = reg.call("commix", url=target, cookie=context.cookie, data=body,
                       param=field, timeout=COMMIX_TIMEOUT)
    except Exception as exc:  # noqa: BLE001
        res = {"error": str(exc), "findings": [], "raw": ""}
    status, evidence = interpret_commix(res)
    if status == ChecklistStatus.DETECTED:
        return status, evidence, "commix", res.get("command", ""), (res.get("raw") or "")[:2000]

    # (2) commix KHÔNG xác nhận/timeout -> probe benign bằng curl trên Kali.
    if body:
        detected, ev, cmd = _cmdi_probe(client, target, context.cookie, body)
        if detected:
            extra = " (commix không hội tụ trong thời gian cho phép)" if res.get("timed_out") else ""
            return (ChecklistStatus.DETECTED, ev + extra, "commix+curl-probe (Kali)",
                    cmd, (res.get("raw") or "")[:2000])

    # (3) Cả hai không xác nhận.
    if res.get("timed_out"):
        return (ChecklistStatus.ERROR,
                "commix timeout và probe không xác nhận command injection.",
                "commix", res.get("command", ""), (res.get("raw") or "")[:2000])
    return status, evidence, "commix", res.get("command", ""), (res.get("raw") or "")[:2000]


def _run_nuclei_item(reg, context, item):
    """missing_headers / cookie_flags bằng nuclei SCOPED (chỉ template tương ứng, KHÔNG
    quét toàn bộ). Bằng chứng đến từ nuclei chạy trên Kali MCP."""
    client = reg.client
    if item.kind == "nuclei_headers":
        # Soi HTTP security headers của trang ĐÃ ĐĂNG NHẬP (gửi cookie phiên).
        try:
            res = reg.call("nuclei", url=context.scan_url, ids=NUCLEI_HEADER_IDS,
                           cookie=context.cookie, severity=NUCLEI_TPL_SEVERITY)
        except Exception as exc:  # noqa: BLE001
            return (ChecklistStatus.ERROR, f"Lỗi khi chạy nuclei: {exc}", item.tool, "", "")
        status, evidence = interpret_nuclei_tpl(res)
        return status, evidence, item.tool, res.get("command", ""), (res.get("raw") or "")[:2000]

    # nuclei_cookies: soi cờ Set-Cookie trên trang CẤP cookie (login_url), KHÔNG gửi cookie.
    target = context.login_url or context.scan_url
    if not _has_set_cookie(client, target):
        return (ChecklistStatus.INSUFFICIENT,
                "Trang không trả Set-Cookie (fetch không kèm phiên) nên không soi được cờ cookie.",
                item.tool, "", "")
    try:
        res = reg.call("nuclei", url=target, ids=NUCLEI_COOKIE_IDS,
                       cookie="", severity=NUCLEI_TPL_SEVERITY)
    except Exception as exc:  # noqa: BLE001
        return (ChecklistStatus.ERROR, f"Lỗi khi chạy nuclei: {exc}", item.tool, "", "")
    status, evidence = interpret_nuclei_tpl(res)
    return status, evidence, item.tool, res.get("command", ""), (res.get("raw") or "")[:2000]


def _run_item(reg, context, item):
    """Chạy công cụ của một mục, trả (status, evidence, tool, command, raw)."""
    # Command Injection đi theo nhánh riêng (probe form POST + commix), không đòi GET param.
    if item.kind == "kali_param" and item.tool == "commix":
        return _run_cmd_injection(reg, context, item)
    # missing_headers / cookie_flags: nuclei scoped (thay SecurityTestEngine).
    if item.kind.startswith("nuclei"):
        return _run_nuclei_item(reg, context, item)
    # Mục cần URL có tham số nhưng chưa khám phá được -> thiếu bằng chứng.
    if item.kind == "kali_param" and not context.param_urls:
        return (ChecklistStatus.INSUFFICIENT,
                "Không tìm được URL có tham số (?param) ở vùng đã đăng nhập để kiểm mục này.",
                item.tool, "", "")
    try:
        if item.kind == "kali_param":
            first = context.param_urls[0]
            if item.tool == "sqlmap":
                res = reg.call("sqlmap", url=first, urls=context.param_urls,
                               cookie=context.cookie, crawl=False)
            else:  # dalfox
                res = reg.call("dalfox", url=first, urls=context.param_urls,
                               cookie=context.cookie)
        elif item.kind == "kali_base":
            if item.tool == "nuclei":
                # known_vulns: quét CHỈ base URL với tag scoped (cve,exposure) để
                # tránh quét toàn bộ template → timeout. Headers/cookies đã có mục riêng.
                res = reg.call("nuclei", url=context.scan_url,
                               cookie=context.cookie,
                               tags=NUCLEI_KNOWN_TAGS,
                               timeout=NUCLEI_KNOWN_TIMEOUT)
            else:
                res = reg.call(item.tool, url=context.scan_url)
        else:  # engine_*
            res = _run_engine(item, context)
    except Exception as exc:  # noqa: BLE001
        return (ChecklistStatus.ERROR, f"Lỗi khi chạy {item.tool}: {exc}",
                item.tool, "", "")
    status, evidence = interpret(item, res)
    return status, evidence, item.tool, res.get("command", ""), (res.get("raw") or "")[:2000]


def run_checklist(context, items=None, client=None):
    """Chạy checklist trên một ScanContext, trả {items:[...], summary:{...}}."""
    items = list(items or CHECKLIST)
    client = client or build_registry().client
    reg = build_registry(client)

    results, counts = [], {ChecklistStatus.DETECTED: 0, ChecklistStatus.NOT_DETECTED: 0,
                           ChecklistStatus.INSUFFICIENT: 0, ChecklistStatus.ERROR: 0}
    for item in items:
        status, evidence, tool, command, raw = _run_item(reg, context, item)
        counts[status] = counts.get(status, 0) + 1
        results.append({
            "id": item.id, "name": item.name, "owasp": item.owasp,
            "tool": tool, "status": status,
            "severity": item.severity if status == ChecklistStatus.DETECTED else "",
            "evidence": evidence, "command": command, "raw": raw,
            "recommendation": item.recommendation,
        })
    summary = {"total": len(results), **counts}
    return {"items": results, "summary": summary,
            "param_urls": context.param_urls, "target": context.host,
            "url": context.scan_url}
