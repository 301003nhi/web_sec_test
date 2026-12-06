"""Dalfox – quét XSS (hỗ trợ batch nhiều URL + cookie phiên)."""
import re
import shlex

from analyzer.kali.base import guard, blocked, finding

NAME = "dalfox"
# Cờ cho dalfox v3.3.0 (bản viết lại — khác v2): --silence chỉ in PoC, --workers giảm
# đồng thời để không làm target quá tải, --timeout theo giây. (v2 cũ dùng --worker/
# --delay/--skip-bav/--no-color đã bị v3 loại bỏ -> gây lỗi "unexpected argument".)
OPTS = "--silence --workers 5 --timeout 10"


def _parse(stdout):
    pocs = [ln.strip() for ln in stdout.splitlines()
            if "[POC]" in ln or ln.strip().startswith("[V]") or "[VULN]" in ln]
    findings = []
    for ln in pocs[:15]:
        findings.append(finding(NAME, "High", "XSS (dalfox xác nhận)", ln[:400],
                                "Mã hóa output theo ngữ cảnh (HTML/JS/attr); áp dụng CSP."))
    if not findings:
        findings.append(finding(NAME, "Info", "dalfox không xác nhận XSS",
                                "Không tìm thấy điểm XSS phản hồi ở các tham số đã thử.",
                                "Kiểm thử thêm DOM-XSS/stored hoặc thủ công."))
    return findings


def register(reg, client):
    @reg.tool(name=NAME, title="Dalfox – quét XSS", category="vuln_scanners",
              description="Quét XSS trên tham số URL. Chạy batch nhiều URL, hỗ trợ cookie.",
              params=["url"])
    def dalfox(url, urls=None, cookie=""):
        targets = [u for u in (urls or []) if u] or ([url] if url else [])
        targets = list(dict.fromkeys(targets))
        if not targets:
            return {"ok": False, "tool": NAME, "command": "",
                    "findings": [finding(NAME, "Info", "Bỏ qua dalfox",
                                         "Không có URL mục tiêu.", "")], "raw": ""}
        for t in targets:
            if not guard(t):
                return blocked(NAME, t)

        # dalfox v3.2 (Rust rewrite): --url <URL> bắt buộc, URL thêm truyền positional.
        # Cookie dùng --cookies (số nhiều).
        cookie_flag = f" --cookies {shlex.quote(cookie)}" if cookie else ""
        extra = " ".join(shlex.quote(t) for t in targets[1:])
        cmd = f"dalfox url --url {shlex.quote(targets[0])} {OPTS}{cookie_flag}"
        if extra:
            cmd += f" {extra}"

        res = client.run(cmd, timeout=360)
        stdout = res.get("stdout", "") or ""
        return {"ok": res.get("success", False), "tool": NAME, "command": cmd,
                "findings": _parse(stdout), "raw": stdout[:4000],
                "timed_out": bool(res.get("timed_out"))}
    return dalfox
