"""Sinh BÁO CÁO Markdown từ một SecurityScan checklist (có AI tổng hợp).

Dữ liệu lấy TỪ DB (ChecklistResult + SecurityFinding cve-rag) nên báo cáo luôn
khớp bản đã lưu. Phần "Đánh giá của AI" dùng ai_analyze_results (LLM qwen2.5) —
lỗi/không có LLM thì bỏ qua, KHÔNG chặn việc xuất báo cáo. Không bịa số liệu.
"""
from django.utils import timezone

_STATUS_VN = {
    "DETECTED": "Phát hiện",
    "NOT_DETECTED": "Không phát hiện",
    "INSUFFICIENT_EVIDENCE": "Thiếu bằng chứng",
    "EXECUTION_ERROR": "Lỗi thực thi",
}
_STATUS_ICON = {
    "DETECTED": "🔴", "NOT_DETECTED": "🟢",
    "INSUFFICIENT_EVIDENCE": "🟡", "EXECUTION_ERROR": "⚪",
}
# Mục mức High: DETECTED mục này -> rủi ro tổng thể CAO.
_HIGH_ITEMS = {"sqli", "xss_reflected", "cmd_injection"}


def _cell(s):
    """Làm sạch chuỗi cho ô bảng Markdown (thoát | và xuống dòng)."""
    return (s or "").replace("|", "\\|").replace("\n", " ").replace("\r", " ").strip()


def build_markdown_report(scan):
    """Trả chuỗi Markdown báo cáo cho một SecurityScan (checklist)."""
    rows = list(scan.checklist_results.all())
    counts = {"DETECTED": 0, "NOT_DETECTED": 0,
              "INSUFFICIENT_EVIDENCE": 0, "EXECUTION_ERROR": 0}
    for r in rows:
        counts[r.status] = counts.get(r.status, 0) + 1

    detected_rows = [r for r in rows if r.status == "DETECTED"]
    # Mức rủi ro tổng thể (suy từ mục DETECTED, không bịa).
    if any(r.item_id in _HIGH_ITEMS for r in detected_rows):
        risk = "CAO"
    elif detected_rows:
        risk = "TRUNG BÌNH"
    else:
        risk = "THẤP"

    # AI + nhật ký agent lấy TỪ DB (đã tổng hợp lúc quét) -> xuất tức thì, KHÔNG gọi LLM.
    data = scan.report_data or {}
    ai_text = (data.get("ai_analysis") or "").strip()
    agent_log = data.get("agent_log") or []

    when = timezone.localtime(scan.finished_at or scan.created_at)
    L = []
    L.append(f"# Báo cáo kiểm thử bảo mật — Scan #{scan.pk}")
    L.append("")
    L.append(f"- **Mục tiêu:** `{scan.target}`")
    L.append(f"- **Phương thức:** {scan.scan_method}")
    L.append(f"- **Trạng thái:** {scan.get_status_display()}")
    L.append(f"- **Thời điểm:** {when.strftime('%d/%m/%Y %H:%M')}")
    L.append(f"- **Mức rủi ro tổng thể:** **{risk}**")
    L.append("")

    # 1. Thống kê
    L.append("## 1. Tổng quan kết quả")
    L.append("")
    L.append("| Chỉ số | Số lượng |")
    L.append("|---|---|")
    L.append(f"| Tổng số mục kiểm tra | {len(rows)} |")
    L.append(f"| 🔴 Phát hiện (DETECTED) | {counts['DETECTED']} |")
    L.append(f"| 🟢 Không phát hiện | {counts['NOT_DETECTED']} |")
    L.append(f"| 🟡 Thiếu bằng chứng | {counts['INSUFFICIENT_EVIDENCE']} |")
    L.append(f"| ⚪ Lỗi thực thi | {counts['EXECUTION_ERROR']} |")
    L.append("")

    # Bộ đếm mục (chỉ thêm mục khi có nội dung) để đánh số liền mạch.
    _n = [1]

    def _sec(title):
        _n[0] += 1
        L.append(f"## {_n[0]}. {title}")
        L.append("")

    # Đánh giá của AI (lấy từ DB — đã sinh lúc quét).
    if ai_text:
        _sec("Đánh giá của AI")
        L.append(ai_text)
        L.append("")

    # Nhật ký AI Agent (ReAct: Suy nghĩ → Hành động → Kết quả).
    if agent_log:
        _sec("Nhật ký AI Agent")
        for i, st in enumerate(agent_log, 1):
            L.append(f"{i}. **{_cell(st.get('action', ''))}** — *{_cell(st.get('status', ''))}*")
            if st.get("thought"):
                L.append(f"   - Suy nghĩ: {_cell(st['thought'])}")
            if st.get("evidence"):
                L.append(f"   - Kết quả: {_cell(st['evidence'])[:200]}")
        L.append("")

    # Bảng checklist chi tiết
    _sec("Checklist chi tiết")
    L.append("| # | Mục kiểm tra | OWASP | Công cụ | Trạng thái | Bằng chứng |")
    L.append("|---|---|---|---|---|---|")
    for i, r in enumerate(rows, 1):
        icon = _STATUS_ICON.get(r.status, "")
        st = f"{icon} {_STATUS_VN.get(r.status, r.status)}"
        L.append(f"| {i} | {_cell(r.item_name)} | {_cell(r.owasp)} | "
                 f"`{_cell(r.tool)}` | {st} | {_cell(r.evidence)[:220]} |")
    L.append("")

    # Chi tiết mục DETECTED
    if detected_rows:
        _sec("Phát hiện & khuyến nghị khắc phục")
        for r in detected_rows:
            L.append(f"### 🔴 {r.item_name} ({r.owasp} · `{r.tool}`)")
            L.append("")
            L.append(f"- **Bằng chứng:** {_cell(r.evidence)}")
            if r.command:
                L.append(f"- **Lệnh đã chạy:** `{_cell(r.command)[:300]}`")
            L.append(f"- **Khắc phục:** {_cell(r.recommendation)}")
            L.append("")

    # CVE theo phiên bản (RAG) — từ SecurityFinding category='cve-rag'
    cve_findings = list(scan.findings.filter(category="cve-rag"))
    if cve_findings:
        _sec("CVE theo phiên bản (RAG + nuclei)")
        L.append("| Dịch vụ | Mức độ | Xác thực | CVE liên quan |")
        L.append("|---|---|---|---|")
        for f in cve_findings:
            cves = ", ".join(f.related_cve or [])
            L.append(f"| {_cell(f.title)} | {f.get_severity_display()} | "
                     f"{f.get_confidence_display()} | {_cell(cves)} |")
        L.append("")

    # Ghi chú trung thực về mục chưa đủ kết luận.
    pend = [r for r in rows if r.status in ("INSUFFICIENT_EVIDENCE", "EXECUTION_ERROR")]
    if pend:
        names = ", ".join(r.item_name for r in pend)
        L.append("> **Lưu ý:** các mục sau *chưa đủ cơ sở kết luận* (không phải \"an toàn\"): "
                 + names + ". Nên chạy lại hoặc nhập đúng URL trang chức năng để có bằng chứng.")
        L.append("")

    L.append("---")
    L.append("*Báo cáo sinh tự động bởi hệ thống kiểm thử bảo mật AI Agent + MCP Kali. "
             "Số liệu lấy từ công cụ chạy thật, không suy diễn.*")
    return "\n".join(L)
