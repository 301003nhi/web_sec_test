import re
import shlex

from analyzer.kali.base import guard, blocked, finding, run_tool

SEV = {"critical": "Critical", "high": "High", "medium": "Medium",
       "low": "Low", "info": "Info"}


def register(reg, client):
    @reg.tool(name="nuclei", title="Nuclei – quét lỗ hổng theo template", category="vuln_scanners",
              description="Quét lỗ hổng dựa trên template cộng đồng (CVE, misconfig, exposure).",
              params=["url"])
    def nuclei(url, ids="", cookie="", severity="low,medium,high,critical",
               tags="", timeout=360):
        """url bắt buộc. ids: danh sách template-id ngăn bởi dấu phẩy -> quét SCOPED chỉ
        các template này (nhanh); để trống = quét theo severity như cũ (known_vulns).
        cookie: 'k=v; k2=v2' -> gắn header Cookie (quét vùng đã đăng nhập). severity:
        lọc mức; thêm 'info' khi cần bắt template headers/cookie (vốn ở mức info).
        tags: lọc template theo tag (vd 'cve,exposure')."""
        if not guard(url):
            return blocked("nuclei", url)
        parts = [f"nuclei -u {shlex.quote(url)}"]
        if ids:
            parts.append(f"-id {shlex.quote(ids)}")
        if tags:
            parts.append(f"-tags {shlex.quote(tags)}")
        parts.append(f"-severity {shlex.quote(severity)}")
        if cookie:
            parts.append(f"-H {shlex.quote('Cookie: ' + cookie)}")
        parts.append("-rate-limit 150 -timeout 10 -no-color -silent")
        cmd = " ".join(parts)

        def parse(stdout):
            out = []
            for line in stdout.splitlines():
                m = re.search(r"\[(critical|high|medium|low|info)\]", line, re.IGNORECASE)
                if not m:
                    continue
                # Dòng nuclei: [template-id[:matcher]] [proto] [severity] url ...
                tid = re.search(r"\[([a-z0-9][a-z0-9\-_]+(?::[a-z0-9\-_]+)?)\]",
                                line, re.IGNORECASE)
                tpl = tid.group(1) if tid else "nuclei"
                out.append(finding("nuclei", SEV[m.group(1).lower()],
                                   f"nuclei: {tpl}", line.strip()[:300],
                                   "Khắc phục theo template nuclei đã khớp."))
            if not out:
                msg = ("Không khớp template nào." if stdout.strip()
                       else "nuclei không trả kết quả — có thể THIẾU TEMPLATE "
                            "(chạy `nuclei -update-templates` trên Kali; cần internet).")
                out.append(finding("nuclei", "Info", "nuclei hoàn tất", msg))
            return out[:60]
        return run_tool(client, "nuclei", cmd, timeout, parse)
