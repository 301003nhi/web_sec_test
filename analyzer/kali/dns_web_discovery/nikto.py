import shlex

from analyzer.kali.base import guard, blocked, finding, run_tool

# Dòng tổng kết/nhiễu của nikto — KHÔNG phải phát hiện.
NIKTO_NOISE = ("requests:", "end time", "start time", "host(s) tested", "target ",
               "no cgi directories", "no banner retrieved", "scan terminated",
               "items reported", "0 host(s)", "ssl info", "ip address",
               # Lỗi KHÔNG kết nối được — không phải phát hiện (tránh dương tính giả).
               "no web server found", "unable to connect", "connection refused",
               "cannot resolve", "failed to connect")


def register(reg, client):
    @reg.tool(name="nikto", title="Nikto – quét web server", category="dns_web_discovery",
              description="Rà dấu hiệu misconfig/web server, file nhạy cảm, header.",
              params=["url"])
    def nikto(url):
        if not guard(url):
            return blocked("nikto", url)
        cmd = f"nikto -host {shlex.quote(url)} -maxtime 120 -ask no -nointeractive"

        def parse(stdout):
            seen, out = set(), []
            for line in stdout.splitlines():
                line = line.strip()
                if not line.startswith("+ ") or len(line) <= 10:
                    continue
                body = line[2:].strip()
                low = body.lower()
                if any(n in low for n in NIKTO_NOISE):
                    continue
                key = body[:120]
                if key in seen:
                    continue
                seen.add(key)
                # Nikto chỉ phát hiện DẤU HIỆU (nhiều false-positive với SPA) -> để Low,
                # ghi rõ cần xác minh; không đẩy lên Medium/High để tránh báo động giả.
                out.append(finding("nikto", "Low", "Dấu hiệu (nikto)", body[:300],
                                   "Nikto chỉ phát hiện dấu hiệu — cần xác minh thủ công trước khi kết luận."))
            if not out and stdout:
                out.append(finding("nikto", "Info", "nikto hoàn tất", "Không có mục '+' đáng chú ý."))
            return out[:30]
        return run_tool(client, "nikto", cmd, 200, parse)
