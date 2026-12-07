"""Lưu kết quả orchestrator (pipeline/agent) vào DB dùng chung với luồng cũ.

Tái dùng các model sẵn có: SecurityScan -> TargetAsset -> SecurityFinding,
nên không cần migration mới và kết quả Kali vào chung báo cáo với luồng nmap/CVE.
"""
from django.utils import timezone

from analyzer.models import (SecurityScan, TargetAsset, Service, SecurityFinding,
                             ChecklistResult)

# orchestrator dùng 'Critical/High/Medium/Low/Info' -> model dùng chữ thường.
SEV_MAP = {"critical": SecurityFinding.Severity.CRITICAL,
           "high": SecurityFinding.Severity.HIGH,
           "medium": SecurityFinding.Severity.MEDIUM,
           "low": SecurityFinding.Severity.LOW,
           "info": SecurityFinding.Severity.INFO}


def save_orchestrator_result(project, result, run_cve=True):
    """Tạo một SecurityScan từ dict kết quả orchestrator. Trả về scan đã lưu.

    run_cve=True: sau khi lưu dịch vụ (từ nmap-Kali), tự đối chiếu CVE qua RAG
    (deterministic, không LLM). Thống kê gắn vào scan.cve_stats cho bên gọi hiển thị.
    """
    status = (SecurityScan.Status.COMPLETED if result.get("ok")
              else SecurityScan.Status.PARTIAL)
    now = timezone.now()
    scan = SecurityScan.objects.create(
        project=project, target=result.get("target", "") or "",
        status=status, scan_method=f"kali-{result.get('mode') or 'pipeline'}",
        started_at=now, finished_at=now,
    )
    asset = TargetAsset.objects.create(
        project=project, scan=scan,
        ip_address=result.get("target", "") or "-", hostname="",
    )

    # Dịch vụ từ nmap (nếu có) -> bảng Service, để đối chiếu CVE sau này.
    for s in result.get("services", []) or []:
        try:
            Service.objects.get_or_create(
                asset=asset, port=int(s.get("port") or 0),
                protocol=s.get("protocol", "tcp") or "tcp",
                defaults={
                    "service_name": (s.get("name") or "")[:100],
                    "product": (s.get("product") or "")[:100],
                    "service_version": (s.get("version") or "")[:100] or None,
                },
            )
        except (ValueError, TypeError):
            continue

    # Mỗi finding của mỗi bước -> SecurityFinding (bằng chứng = lệnh + output thô).
    for step in result.get("steps", []) or []:
        tool = step.get("tool", "")
        raw = (step.get("raw") or "")[:2000]
        cmd = step.get("command", "")
        for f in step.get("findings", []) or []:
            sev = (f.get("severity") or "Info").lower()
            SecurityFinding.objects.create(
                scan=scan, asset=asset,
                title=(f.get("title") or tool or "Phát hiện")[:255],
                category=tool[:100],
                severity=SEV_MAP.get(sev, SecurityFinding.Severity.INFO),
                confidence=SecurityFinding.Confidence.TOOL_VERIFIED,
                evidence=(f"$ {cmd}\n{raw}" if cmd else raw)[:4000],
                description=(f.get("description") or "")[:4000],
                recommendation=(f.get("recommendation") or "")[:2000],
            )

    # Đối chiếu CVE qua RAG + xác minh bằng nuclei trên Kali (nếu có client).
    scan.cve_stats = None
    if run_cve:
        try:
            from analyzer.analysis import match_cves_for_scan
            from analyzer.kali import build_registry
            kali_client = build_registry().client
            target_url = result.get("target_url") or result.get("target") or ""
            if target_url and "://" not in target_url:
                target_url = f"http://{target_url}"
            scan.cve_stats = match_cves_for_scan(
                scan, kali_client=kali_client, scan_url=target_url or None)
        except Exception as exc:  # noqa: BLE001
            scan.cve_stats = {"error": str(exc)}
    return scan


def save_checklist_result(project, target, mode, checklist, url="",
                          services=None, kali_client=None, scan_url="", run_cve=False,
                          ai_analysis="", agent_log=None):
    """Lưu kết quả một phiên CHECKLIST (sau đăng nhập) thành SecurityScan +
    nhiều ChecklistResult. Trả về scan đã lưu để bên gọi gắn link.

    run_cve=True + services (list {product,version,port}): tạo TargetAsset/Service
    từ phiên bản đã nhận diện rồi đối chiếu CVE qua RAG (match_cves_for_scan) +
    xác minh nuclei (nếu có kali_client). Thống kê gắn vào scan.cve_stats."""
    counts = checklist.get("summary", {}) or {}
    status = (SecurityScan.Status.PARTIAL
              if counts.get("EXECUTION_ERROR") else SecurityScan.Status.COMPLETED)
    now = timezone.now()
    scan = SecurityScan.objects.create(
        project=project, target=(target or url or "")[:255], status=status,
        scan_method=f"checklist-{mode or 'auth'}", started_at=now, finished_at=now,
    )
    for it in checklist.get("items", []) or []:
        ChecklistResult.objects.create(
            scan=scan,
            item_id=str(it.get("id", ""))[:50],
            item_name=str(it.get("name", ""))[:255],
            owasp=str(it.get("owasp", ""))[:20],
            tool=str(it.get("tool", ""))[:100],
            status=it.get("status", ChecklistResult.Status.NOT_DETECTED),
            evidence=(it.get("evidence") or "")[:4000],
            recommendation=(it.get("recommendation") or "")[:2000],
            command=(it.get("command") or "")[:2000],
        )

    # RAG CVE: tạo Service từ version đã nhận diện rồi đối chiếu CVE (deterministic).
    scan.cve_stats = None
    if run_cve and services:
        try:
            host = (target or "").strip() or "-"
            for s in services:
                # Mỗi sản phẩm một asset để không vướng ràng buộc (asset,port,protocol).
                a = TargetAsset.objects.create(project=project, scan=scan,
                                               ip_address=host[:50], hostname="")
                Service.objects.create(
                    asset=a, port=int(s.get("port") or 0), protocol="tcp",
                    service_name=str(s.get("name", ""))[:100],
                    product=str(s.get("product", ""))[:100],
                    service_version=(str(s.get("version"))[:100] if s.get("version") else None),
                )
            from analyzer.analysis import match_cves_for_scan
            scan.cve_stats = match_cves_for_scan(
                scan, kali_client=kali_client, scan_url=scan_url or url or None)
        except Exception as exc:  # noqa: BLE001
            scan.cve_stats = {"error": str(exc)}

    # Lưu dữ liệu báo cáo (AI + nhật ký agent + CVE) để xuất .md TỨC THÌ sau này.
    scan.report_data = {
        "ai_analysis": ai_analysis or "",
        "agent_log": agent_log or [],
        "cve_stats": scan.cve_stats or None,
    }
    scan.save(update_fields=["report_data"])
    return scan
