import json
import re
import time

import requests
from django.conf import settings
from django.db import transaction
from django.core.exceptions import ValidationError
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.contrib import messages
from django.utils import timezone
from django.shortcuts import get_object_or_404, render
from analyzer.models import TargetAsset, Service, SecurityFinding
from django.views.decorators.http import require_POST
from analyzer.cve_matcher import run_nmap_cve_pipeline
from .models import (TestProject, FunctionalTestCase, FunctionalTestRun, TestStepResult,
                     SecurityScan, TargetAsset, Service, SecurityFinding)
from .forms import NmapImportForm, ProjectForm
from .parse_nmap import parse_nmap_xml
from .analysis import DEFENSIVE_RULES, analyze_scan, plain_text


# ---------------------------------------------------------------------------
# Trang chủ hợp nhất: Dự án + Kiểm thử chức năng + Trinh sát bảo mật
# ---------------------------------------------------------------------------

DEMO_ACTIONS = {'run_agent', 'run_security', 'run_auth_scan'}


def _demo_defaults():
    return {
        'target_url': 'http://127.0.0.1:4280/login.php',
        'user_requirement': ('Điền admin vào ô Username, password vào ô Password, bấm Login; '
                             'xác nhận đăng nhập thành công khi trang có chữ Logout'),
        'func_results': None,
        'sec_report': None,
        'saved_run_id': None,
        'save_error': None,
        'login_url': 'http://127.0.0.1:4280/login.php',
        'login_goal': ('Điền admin vào ô Username, password vào ô Password, bấm Login; '
                       'xác nhận đăng nhập thành công khi trang có chữ Logout'),
        'sec_prompt': 'Vào mục SQL Injection và kiểm tra lỗ hổng SQLi',
    }


def _save_functional_run(target_url, user_requirement, test_cases, func_results, model_name):
    """Nối pipeline demo vào DB Django: lưu kịch bản + lần chạy + từng bước."""
    project, _ = TestProject.objects.get_or_create(
        target_url=target_url or '',
        defaults={'name': f"Demo: {target_url or 'không rõ URL'}"},
    )
    case = FunctionalTestCase.objects.create(
        project=project,
        name=(user_requirement or 'Kịch bản AI')[:255],
        steps=test_cases or [],
        expected_result='',
        source=FunctionalTestCase.Source.AI,
        approved=True,
    )
    overall = (
        FunctionalTestRun.Status.PASS
        if func_results and all(r.get('status') == 'PASS' for r in func_results)
        else FunctionalTestRun.Status.FAIL
    )
    run = FunctionalTestRun.objects.create(
        test_case=case,
        status=overall,
        model_name=model_name or '',
        started_at=timezone.now(),
        finished_at=timezone.now(),
    )
    for index, res in enumerate(func_results or [], start=1):
        step_status = (
            TestStepResult.Status.PASS
            if res.get('status') == 'PASS'
            else TestStepResult.Status.FAIL
        )
        TestStepResult.objects.create(
            run=run,
            step_no=index,
            action=str(res.get('action', '')),
            tool='browser_mcp',
            input={'value': res.get('value', ''), 'expected': res.get('expected', '')},
            result={'detail': res.get('detail', ''), 'status': res.get('status', '')},
            screenshot=str(res.get('evidence', '')),
            status=step_status,
            duration_ms=res.get('duration_ms'),
        )
    return run


def _demo_dashboard(request, action_type):
    """Xử lý các tab demo (chức năng / bảo mật) trên trang chủ hợp nhất."""
    context = {
        'form': ProjectForm(),
        'projects': TestProject.objects.order_by('-created_at'),
    }
    context.update(_demo_defaults())
    target_url = request.POST.get('target_url', context['target_url'])
    context['target_url'] = target_url

    if action_type == 'run_agent':
        context['active_tab'] = 'functional'
        goal = request.POST.get('user_requirement', '')
        if goal:
            context['user_requirement'] = goal
        func_results, run_status = _run_agent(target_url, goal or 'Kiểm thử truy cập trang')
        context['func_results'] = func_results
        context['agent_mode'] = True
        context['agent_status'] = run_status
        try:
            run = _save_functional_run(target_url, goal, [], func_results, settings.OLLAMA_MODEL)
            context['saved_run_id'] = run.pk
        except Exception as exc:
            context['save_error'] = str(exc)

    elif action_type == 'run_security':
        from core_agent.security_engine import SecurityTestEngine
        context['active_tab'] = 'security'
        engine = SecurityTestEngine()
        context['sec_report'] = engine.run_security_scan(target_url=target_url)

    elif action_type == 'run_auth_scan':
        context['active_tab'] = 'security'
        login_url = request.POST.get('login_url', context['login_url'])
        login_goal = request.POST.get('login_goal', context['login_goal'])
        sec_prompt = request.POST.get('sec_prompt', context['sec_prompt'])
        context['login_url'] = login_url
        context['login_goal'] = login_goal
        context['sec_prompt'] = sec_prompt
        if request.POST.get('confirm_authorized') != 'on':
            context['sec_report'] = {
                'ai_summary': 'Bạn phải tích xác nhận được phép kiểm thử mục tiêu lab trước khi quét.',
                'findings': [],
            }
        else:
            context['sec_report'] = _auth_agent_scan(login_url, login_goal, sec_prompt)

    return render(request, 'dashboard.html', context)

def generate_security_report(request, target_id=None):
    if target_id:
        asset = get_object_or_404(TargetAsset, id=target_id)
        services = Service.objects.filter(asset=asset)
        findings = SecurityFinding.objects.filter(asset=asset)
    else:
        asset = TargetAsset.objects.last()
        services = Service.objects.all()
        findings = SecurityFinding.objects.all()

    context = {
        'asset': asset,
        'services': services,
        'findings': findings,
        'total_findings': findings.count(),
        'high_severity_count': findings.filter(severity__iexact='High').count(),
        'medium_severity_count': findings.filter(severity__iexact='Medium').count(),
        'low_severity_count': findings.filter(severity__iexact='Low').count(),
    }
    return render(request, 'analyzer/report_template.html', context)

def _to_kali_url(url):
    """Đổi host loopback (agent đăng nhập qua 127.0.0.1) sang host mà Kali vào được.

    Ưu tiên KALI_LAB_MAP theo CỔNG (khi DVWA/Juice ở địa chỉ khác nhau từ Kali),
    rồi fallback KALI_LAB_HOST. Giữ nguyên port và nếu host đã khác loopback."""
    from urllib.parse import urlsplit, urlunsplit
    sp = urlsplit(url)
    if (sp.hostname or '').lower() in ('127.0.0.1', 'localhost', '::1'):
        port = sp.port
        host = (settings.KALI_LAB_MAP.get(str(port)) if port else None) or settings.KALI_LAB_HOST
        portseg = f":{port}" if port else ''
        return urlunsplit((sp.scheme, f"{host}{portseg}", sp.path, sp.query, ''))
    return url


_AUTH_REC = {
    'sql injection': 'Dùng truy vấn tham số hóa (prepared statements), không ghép chuỗi đầu vào.',
    'sqli': 'Dùng truy vấn tham số hóa (prepared statements), không ghép chuỗi đầu vào.',
    'xss': 'Mã hóa đầu ra theo ngữ cảnh (HTML entity encode) và bật CSP.',
}


def _kali_blocks_to_findings(blocks):
    """Chuyển finding của sqlmap/dalfox (severity/title/description) -> shape báo cáo UI."""
    findings = []
    for tool, res in blocks:
        for f in (res.get('findings') or []):
            title = str(f.get('title', tool))
            low = title.lower()
            rec = next((v for k, v in _AUTH_REC.items() if k in low),
                       'Rà soát và vá theo loại lỗ hổng được phát hiện.')
            findings.append({
                'cve': f"KALI-{tool.upper()}",
                'severity': f.get('severity', 'Info'),
                'description': f"{title}. {str(f.get('description', ''))[:300]}".strip(),
                'recommendation': rec,
            })
    return findings


def _checklist_to_findings(items):
    """Chỉ mục DETECTED mới thành finding ở phần 'Phát hiện & khuyến nghị' (không bịa)."""
    findings = []
    for it in items:
        if it.get('status') != 'DETECTED':
            continue
        findings.append({
            'cve': f"CHK-{str(it.get('tool', '')).upper()}",
            'severity': it.get('severity') or 'Medium',
            'description': f"{it.get('name', '')}: "
                           f"{str(it.get('evidence', ''))[:300]}".strip(),
            'recommendation': it.get('recommendation', ''),
        })
    return findings


def _checklist_summary_text(login_txt, scan_url, checklist):
    """Dòng tóm tắt đếm 4 trạng thái cho phần 'Đánh giá tổng quan'."""
    s = checklist.get('summary', {})
    return (login_txt + "\n✅ Đã chạy CHECKLIST qua Kali trên trang sau đăng nhập: " + scan_url
            + f"\n- Tổng {s.get('total', 0)} mục · "
            f"DETECTED {s.get('DETECTED', 0)} · NOT_DETECTED {s.get('NOT_DETECTED', 0)} · "
            f"INSUFFICIENT {s.get('INSUFFICIENT_EVIDENCE', 0)} · "
            f"ERROR {s.get('EXECUTION_ERROR', 0)}.")


_SEV_RANK = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}


def _checklist_report(checklist):
    """Tổng hợp BÁO CÁO từ kết quả checklist ĐÃ CÓ (không chạy lại tool, không bịa).

    Trả cấu trúc cho template: mức rủi ro tổng thể (suy từ severity các mục DETECTED),
    thống kê 4 trạng thái, nhóm mục theo trạng thái, và câu đánh giá tổng quan."""
    items = checklist.get('items', []) or []
    counts = checklist.get('summary', {}) or {}
    by = {'DETECTED': [], 'NOT_DETECTED': [], 'INSUFFICIENT_EVIDENCE': [], 'EXECUTION_ERROR': []}
    for it in items:
        by.get(it.get('status'), by['NOT_DETECTED']).append(it)

    detected = by['DETECTED']
    maxrank = max((_SEV_RANK.get(it.get('severity') or 'Low', 1) for it in detected), default=0)
    level, label = ('none', 'Chưa phát hiện rủi ro')
    if maxrank >= 3:
        level, label = ('high', 'CAO')
    elif maxrank == 2:
        level, label = ('medium', 'TRUNG BÌNH')
    elif maxrank == 1:
        level, label = ('low', 'THẤP')

    # Chỉ số THỰC TẾ cho "Thống kê kết quả kiểm thử" (không hardcode/suy diễn):
    #  - tested: tổng mục đã chạy; detected: số mục DETECTED;
    #  - evidence: số mẩu bằng chứng thu được (mục có evidence & đã thực thi, bỏ INSUFFICIENT);
    #  - severity: đếm mức nghiêm trọng của các mục DETECTED (chỉ khi có dữ liệu).
    evidence_count = sum(1 for it in items
                         if it.get('evidence') and it.get('status') != 'INSUFFICIENT_EVIDENCE')
    sev_counts = {}
    for it in detected:
        sev = it.get('severity') or 'Medium'
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
    severity = [{'label': s, 'count': sev_counts[s]}
                for s in ('Critical', 'High', 'Medium', 'Low') if sev_counts.get(s)]

    nd = len(detected)
    total = counts.get('total', len(items))
    metrics = {'tested': total, 'detected': nd,
               'evidence': evidence_count, 'severity': severity}
    if nd:
        sev_label = {'high': 'nghiêm trọng (High+)', 'medium': 'trung bình',
                     'low': 'thấp'}.get(level, '')
        overview = (f"Đã kiểm {total} mục checklist; xác nhận {nd} vấn đề bảo mật "
                    f"(mức cao nhất: {sev_label}). Mức rủi ro tổng thể: {label}.")
    else:
        overview = (f"Đã kiểm {total} mục checklist; chưa xác nhận vấn đề nào có đủ bằng chứng. "
                    "Lưu ý các mục INSUFFICIENT_EVIDENCE/EXECUTION_ERROR là CHƯA kết luận "
                    "được, không phải đã an toàn.")

    return {
        'risk_level': level, 'risk_label': label, 'overview': overview,
        'counts': counts, 'total': total, 'metrics': metrics,
        'detected': detected, 'insufficient': by['INSUFFICIENT_EVIDENCE'],
        'errors': by['EXECUTION_ERROR'], 'not_detected': by['NOT_DETECTED'],
    }


def _auth_agent_scan(login_url, login_goal, sec_prompt):
    """Agent đăng nhập -> điều hướng tới vùng cần test -> chạy CÔNG CỤ KALI THẬT
    (sqlmap + dalfox) trên trang sau đăng nhập bằng cookie phiên. Nếu Kali offline
    thì fallback quét benign nội bộ (ActiveScanner)."""
    from urllib.parse import urlsplit
    from analyzer.agent_runner import FunctionalAgent, cookies_to_header
    host = urlsplit(login_url).hostname or '127.0.0.1'
    run_id = 'authagent-' + re.sub(r'[^0-9]', '', '%.3f' % time.time())[-14:]
    agent = FunctionalAgent(ollama_model=settings.OLLAMA_MODEL,
                            ollama_url=settings.OLLAMA_URL, allowed_hosts=[host])
    # Nếu "prompt" là URL -> điều hướng THẲNG (tin cậy); nếu là mô tả -> để model tự đi.
    p = (sec_prompt or '').strip()
    nav_url = p if p.lower().startswith(('http://', 'https://')) else None
    try:
        login_outcome, nav_outcome, url, cookies = agent.run_auth_security(
            run_id, login_url, login_goal, sec_prompt,
            nav_url=nav_url, set_cookies={'security': 'low'})
    except Exception as exc:
        return {'ai_summary': f'Lỗi khi đăng nhập/điều hướng bằng Agent: {exc}', 'findings': []}
    if not url:
        return {'ai_summary': f"Đăng nhập: {login_outcome.get('status')}; không lấy được URL sau điều hướng.",
                'findings': []}

    login_txt = (f"Đăng nhập: {login_outcome.get('status')}"
                 + (' (xác nhận khách quan)' if login_outcome.get('status_source') == 'objective' else '')
                 + f" | Điều hướng: {nav_outcome.get('status')} | {len(cookies)} cookie phiên.")
    cookie = cookies_to_header(cookies, url=login_url)
    scan_url = _to_kali_url(url)

    from analyzer.kali import build_registry
    reg = build_registry()
    if reg.client.health().get('error'):
        # Kali không kết nối được -> quét benign nội bộ để vẫn có kết quả.
        from analyzer.active_scan import ActiveScanner
        report = ActiveScanner(cookies=cookies).scan_page(url)
        report['ai_summary'] = (login_txt + "\n⚠️ KHÔNG kết nối được Kali ("
                                + reg.client.base_url + ") -> dùng quét benign nội bộ.\n"
                                + report.get('ai_summary', ''))
        return report

    # Kali online -> chấm CHECKLIST 7 mục (tái dùng sqlmap/dalfox + nuclei/nikto/commix/
    # engine; mỗi mục 1 tool cố định nên KHÔNG chạy trùng). AI chọn mục từ prompt; mục
    # thiếu đầu vào/bằng chứng -> INSUFFICIENT_EVIDENCE (không bịa NOT_DETECTED).
    from analyzer.kali.checklist import build_context, select_items, run_checklist
    context = build_context(scan_url, url=scan_url, cookie=cookie,
                            local_url=url, client=reg.client,
                            login_url=_to_kali_url(login_url))
    # Nếu trang sau điều hướng đã có tham số (?param) thì dùng luôn làm bề mặt tấn công
    # -> cho phép nhập prompt MÔ TẢ mà không cần dán URL cụ thể.
    if urlsplit(scan_url).query and scan_url not in context.param_urls:
        context.param_urls.insert(0, scan_url)
    items = select_items(sec_prompt)
    checklist = run_checklist(context, items, client=reg.client)

    findings = _checklist_to_findings(checklist['items'])
    ai_summary = _checklist_summary_text(login_txt, scan_url, checklist)
    out = {'ai_summary': ai_summary, 'findings': findings,
           'checklist': checklist['items'], 'summary': checklist['summary'],
           'report': _checklist_report(checklist),
           'selected_items': [it.id for it in items]}

    # Lưu DB: SecurityScan + ChecklistResult (gắn vào 1 project mặc định của Dashboard).
    # Lỗi lưu KHÔNG được chặn hiển thị kết quả cho người dùng.
    try:
        from django.urls import reverse
        from analyzer.models import TestProject
        from analyzer.kali.persist import save_checklist_result
        project, _ = TestProject.objects.get_or_create(
            name='Dashboard — Kiểm thử bảo mật sau đăng nhập',
            defaults={'description': 'Các phiên checklist chạy từ form Dashboard '
                                     '(tab Trinh sát & Bảo mật).'})
        scan = save_checklist_result(project, host, 'auth', checklist, url=scan_url)
        out['scan_id'] = scan.pk
        out['scan_detail_url'] = reverse('scan_detail', args=[scan.pk])
    except Exception as exc:  # noqa: BLE001
        out['save_error'] = str(exc)
    return out


def _run_agent(target_url, goal):
    """Chạy tác tử LLM + browser_tools MCP, trả (results, status)."""
    from urllib.parse import urlsplit
    from analyzer.agent_runner import FunctionalAgent

    host = urlsplit(target_url).hostname or '127.0.0.1'
    run_id = 'agent-' + re.sub(r'[^0-9]', '', '%.3f' % time.time())[-14:]
    agent = FunctionalAgent(ollama_model=settings.OLLAMA_MODEL,
                            ollama_url=settings.OLLAMA_URL, allowed_hosts=[host])
    try:
        outcome = agent.run(run_id, target_url, goal)
        return outcome.get('results', []), outcome.get('status', 'FAIL')
    except Exception as exc:
        return ([{'step_id': 1, 'action': 'agent', 'value': target_url,
                  'expected': goal, 'status': 'FAIL',
                  'detail': f'Lỗi chạy agent: {exc}', 'evidence': ''}], 'FAIL')


def dashboard_view(request):
    action_type = request.POST.get('action_type') if request.method == 'POST' else None

    # Nhánh demo (kiểm thử chức năng / bảo mật)
    if action_type in DEMO_ACTIONS:
        return _demo_dashboard(request, action_type)

    # Nhánh quản lý dự án (hành vi gốc, giữ nguyên để test pass)
    form = ProjectForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        project = form.save(commit=False)
        if request.user.is_authenticated:
            project.owner = request.user
        project.save()
        messages.success(request, 'Đã tạo dự án.')
        return redirect('project_detail', project_id=project.pk)
    projects = TestProject.objects.order_by('-created_at')
    context = {'projects': projects, 'form': form, 'active_tab': 'project'}
    context.update(_demo_defaults())
    return render(request, 'dashboard.html', context,
                  status=400 if request.method == 'POST' else 200)


def project_context(project, import_form=None, tab='functional'):
    return {'project': project, 'import_form': import_form or NmapImportForm(),
            'tab': tab, 'test_cases': project.test_cases.all(), 'scans': project.scans.all()}


def project_detail(request, project_id):
    project = get_object_or_404(TestProject, pk=project_id)
    tab = 'security' if request.GET.get('tab') == 'security' else 'functional'
    return render(request, 'project_detail.html', project_context(project, tab=tab))


@require_POST
def project_import_nmap(request, project_id):
    project = get_object_or_404(TestProject, pk=project_id)
    form = NmapImportForm(request.POST, request.FILES)
    if form.is_valid():
        try:
            scan = import_nmap_file(form.cleaned_data['nmap_file'], project=project)
        except (ValueError, ValidationError) as exc:
            form.add_error('nmap_file', str(exc))
        else:
            messages.success(request, 'Đã nhập kết quả Nmap.')
            return redirect('scan_detail', scan_id=scan.pk)
    messages.error(request, 'Không thể nhập file Nmap. Vui lòng kiểm tra lỗi bên dưới.')
    return render(request, 'project_detail.html',
                  project_context(project, form, 'security'), status=400)


def scan_detail(request, scan_id):
    scan = get_object_or_404(SecurityScan.objects.select_related('project'), pk=scan_id)
    assets = scan.assets.prefetch_related('services__findings')
    findings_without_service = scan.findings.filter(service__isnull=True).select_related('asset')
    return render(request, 'scan_detail.html', {
        'scan': scan, 'assets': assets, 'findings_without_service': findings_without_service,
    })


@require_POST
def scan_analyze(request, scan_id):
    scan = get_object_or_404(SecurityScan, pk=scan_id)
    result = analyze_scan(scan)
    if result['status'] == SecurityScan.Status.COMPLETED:
        messages.success(request, 'Đánh giá rủi ro hoàn tất.')
    else:
        messages.error(request, f"Trạng thái {result['status']}: {len(result['errors'])} dịch vụ đánh giá lỗi.")
    return redirect('scan_detail', scan_id=scan.pk)


@require_POST
def project_recon(request, project_id):
    """Recon TỰ ĐỘNG: chạy nmap thật trên Kali rồi nạp dịch vụ vào DB (thay upload XML)."""
    project = get_object_or_404(TestProject, pk=project_id)
    target = (request.POST.get('target') or project.target_url or '').strip()
    back = f'/projects/{project_id}/?tab=security'
    if not target:
        messages.error(request, 'Hãy nhập mục tiêu recon (IP/host/URL lab nội bộ).')
        return redirect(back)
    from io import BytesIO
    from analyzer.kali import build_registry
    try:
        res = build_registry().call('nmap', target=target)
    except Exception as exc:
        messages.error(request, f'Không gọi được Kali: {exc}. Kiểm tra kali_server + KALI_URL.')
        return redirect(back)
    if res.get('findings') and res['findings'][0].get('title') == 'Ngoài phạm vi lab':
        messages.error(request, 'Mục tiêu không phải host nội bộ (chỉ recon lab được phép).')
        return redirect(back)
    xml = res.get('xml') or ''
    if '<nmaprun' not in xml:
        messages.error(request, 'nmap qua Kali không trả kết quả. Kiểm tra kali_server đang chạy và mục tiêu đúng.')
        return redirect(back)
    try:
        scan = import_nmap_file(BytesIO(xml.encode('utf-8', 'ignore')),
                                project=project, scan_method='nmap-kali')
    except (ValueError, ValidationError) as exc:
        messages.error(request, f'Không phân tích được kết quả nmap: {exc}')
        return redirect(back)
    
    try:
        from analyzer.cve_matcher import run_nmap_cve_pipeline
        run_nmap_cve_pipeline()
    except Exception as e:
        print(f"Lỗi chạy RAG: {e}")

    messages.success(request, 'Recon tự động (nmap qua Kali) hoàn tất. Bấm "Đánh giá rủi ro bằng AI".')
    return redirect('scan_detail', scan_id=scan.pk)


def kali_status(request):
    """Kiểm tra kết nối tới máy Kali (gọi /health của kali_server). Trả JSON để
    dashboard hiển thị badge 'Kali: online/offline'."""
    from analyzer.kali.mcp_client import KaliMCPClient
    client = KaliMCPClient()
    health = client.health()
    ok = isinstance(health, dict) and 'error' not in health
    return JsonResponse({'ok': ok, 'url': client.base_url, 'health': health})


def _shape_result(result):
    """Rút gọn dict kết quả orchestrator thành payload JSON cho UI."""
    steps = [{
        'tool': s['tool'], 'title': s['title'], 'ok': s['ok'],
        'n_findings': s['n_findings'],
        'findings': [{
            'severity': f.get('severity', 'Info'),
            'title': f.get('title', ''),
            'description': (f.get('description') or '')[:400],
        } for f in s['findings']],
    } for s in result['steps']]
    return {
        'ok': result.get('ok', False), 'lab': result.get('lab', True),
        'mode': result.get('mode'), 'target': result.get('target'),
        'url': result.get('url'), 'summary': result['summary'],
        'attack_surface': (result.get('attack_surface') or [])[:25],
        'steps': steps, 'error': result.get('error'),
    }


def _run_and_save(project, target, url, cookie, mode):
    """Chạy orchestrator, LƯU vào DB (SecurityScan) rồi trả payload kèm link scan."""
    from django.urls import reverse
    from analyzer.kali.orchestrator import run_pipeline, run_agent
    from analyzer.kali.persist import save_orchestrator_result
    runner = run_agent if mode == 'agent' else run_pipeline
    result = runner(target, url=url, cookie=cookie)
    payload = _shape_result(result)
    if result.get('lab', True):
        try:
            scan = save_orchestrator_result(project, result)
            payload['scan_id'] = scan.pk
            payload['scan_url'] = reverse('scan_detail', args=[scan.pk])
            payload['cve_stats'] = getattr(scan, 'cve_stats', None)
        except Exception as exc:  # noqa: BLE001
            payload['save_error'] = str(exc)
    return payload


def _parse_cookie_pairs(raw):
    """'security=low; foo=bar' -> {'security': 'low', 'foo': 'bar'} (bỏ cặp rỗng)."""
    out = {}
    for part in (raw or '').replace(',', ';').split(';'):
        if '=' in part:
            k, v = part.split('=', 1)
            k = k.strip()
            if k:
                out[k] = v.strip()
    return out


def _run_auth_pentest(project, login_url, login_goal, sec_prompt, target, url, mode,
                      sec_cookie='security=low'):
    """Nối trọn luồng: Agent tự đăng nhập -> điều hướng THẲNG tới trang quét bằng
    phiên đã xác thực (đặt sẵn cookie bảo mật, vd DVWA security=low) -> lấy cookie
    phiên -> chạy pipeline Kali (sqlmap/dalfox...) trên vùng SAU đăng nhập, lưu DB."""
    from urllib.parse import urlsplit
    from analyzer.agent_runner import FunctionalAgent, cookies_to_header
    lu = urlsplit(login_url)
    host = lu.hostname or '127.0.0.1'
    # Trang cần quét nằm trên host Kali (KALI_LAB_HOST), nhưng agent phải MỞ nó
    # trên host ĐĂNG NHẬP (vd 127.0.0.1) để dùng đúng phiên -> ánh xạ path sang host login.
    nav_url = None
    if url:
        su = urlsplit(url)
        nav_url = f"{lu.scheme}://{lu.netloc}{su.path}" + (f"?{su.query}" if su.query else '')
    set_cookies = _parse_cookie_pairs(sec_cookie)
    run_id = 'authpentest-' + re.sub(r'[^0-9]', '', '%.3f' % time.time())[-14:]
    agent = FunctionalAgent(ollama_model=settings.OLLAMA_MODEL,
                            ollama_url=settings.OLLAMA_URL, allowed_hosts=[host])
    login_outcome, nav_outcome, auth_url, cookies = agent.run_auth_security(
        run_id, login_url, login_goal, sec_prompt,
        nav_url=nav_url, set_cookies=set_cookies)
    scan_url = url or auth_url                       # ưu tiên URL chỉ định, nếu không dùng trang sau điều hướng
    # Lọc cookie theo HOST ĐĂNG NHẬP (nơi cookie được tạo), không theo host quét:
    # trong lab agent đăng nhập qua 127.0.0.1 còn Kali quét qua KALI_LAB_HOST.
    cookie = cookies_to_header(cookies, url=login_url)
    payload = _run_and_save(project, target, scan_url, cookie, mode)
    # Khi đi thẳng tới trang gated mà KHÔNG bị đẩy về login -> chứng minh đã xác thực,
    # kể cả khi self-verdict đăng nhập của model (7B) báo FAIL nhầm.
    authenticated = bool(nav_url) and nav_outcome.get('status') == 'PASS'
    payload['auth'] = {
        'login_status': login_outcome.get('status'),
        'login_verified': login_outcome.get('verified_login', False),
        'login_note': login_outcome.get('verify_note', ''),
        'login_by_objective': login_outcome.get('status_source') == 'objective',
        'nav_status': nav_outcome.get('status'),
        'authenticated': authenticated,
        'auth_url': auth_url, 'scan_url': scan_url, 'nav_url': nav_url,
        'cookies': len(cookies), 'cookie_used': bool(cookie),
        'sec_cookie': '; '.join(f'{k}={v}' for k, v in set_cookies.items()),
    }
    return payload


@require_POST
def project_pentest(request, project_id):
    """Chạy orchestrator qua Kali cho một project, lưu DB rồi trả JSON cho UI.

    Nếu POST có 'login_url': Agent tự đăng nhập trước, lấy cookie phiên rồi quét
    vùng sau xác thực bằng phiên đó (cần tích 'confirm_authorized')."""
    project = get_object_or_404(TestProject, pk=project_id)
    target = (request.POST.get('target') or project.target_url or '').strip()
    url = (request.POST.get('url') or '').strip() or None
    cookie = (request.POST.get('cookie') or '').strip()
    login_url = (request.POST.get('login_url') or '').strip()
    mode = request.POST.get('mode')
    sec_prompt = (request.POST.get('sec_prompt') or '').strip()
    if not target:
        return JsonResponse({'ok': False, 'error': 'Thiếu mục tiêu kiểm thử.'}, status=400)
    try:
        if login_url:
            if request.POST.get('confirm_authorized') != 'on':
                return JsonResponse({'ok': False,
                    'error': 'Phải xác nhận được phép kiểm thử trước khi đăng nhập & quét.'}, status=400)
            login_goal = (request.POST.get('login_goal') or '').strip()
            sec_cookie = (request.POST.get('sec_cookie') or 'security=low').strip()
            return JsonResponse(_run_auth_pentest(
                project, login_url, login_goal, sec_prompt, target, url, mode, sec_cookie=sec_cookie))
        return JsonResponse(_run_and_save(project, target, url, cookie, mode))
    except Exception as exc:  # noqa: BLE001
        return JsonResponse({'ok': False, 'error': f'Lỗi khi chạy: {exc}'}, status=500)


def import_nmap_file(nmap_file, project=None, project_name='Dự án mới', scan_method='nmap-import'):
    hosts = parse_nmap_xml(nmap_file)
    target = ', '.join(host['ip'] for host in hosts)
    if len(target) > 255:
        raise ValueError('Danh sách IP vượt giới hạn 255 ký tự của mục tiêu scan.')
    with transaction.atomic():
        if project is None:
            project = TestProject(name=project_name)
            project.full_clean()
            project.save()
        scan = SecurityScan.objects.create(
            project=project, target=target, scan_method=scan_method,
            status=SecurityScan.Status.COMPLETED,
            started_at=timezone.now(), finished_at=timezone.now(),
        )
        for host in hosts:
            asset = TargetAsset(
                project=project, scan=scan, ip_address=host['ip'],
                hostname=host['hostname'], os_info=host['os'],
            )
            asset.full_clean()
            asset.save()
            for data in host['services']:
                service = Service(
                    asset=asset, port=data['port'], protocol=data['protocol'],
                    service_name=data['name'], product=data['product'],
                    service_version=data['version'], cpe=data['cpe'],
                )
                service.full_clean()
                service.save()
    return scan


@require_POST
def upload_nmap_log(request):
    nmap_file = request.FILES.get('nmap_file')
    if not nmap_file:
        return JsonResponse({'status': 'error', 'message': 'Vui lòng chọn file XML Nmap.'}, status=400)
    project_id = request.POST.get('project_id')
    project = get_object_or_404(TestProject, pk=project_id) if project_id else None
    try:
        scan = import_nmap_file(nmap_file, project, request.POST.get('project_name', 'Dự án mới'))
    except (ValueError, ValidationError) as exc:
        return JsonResponse({'status': 'error', 'message': str(exc)}, status=400)
    return JsonResponse({'status': 'success', 'project_id': scan.project_id, 'scan_id': scan.pk})


@require_POST
def analyze_target_asset(request, asset_id):
    asset = get_object_or_404(TargetAsset, pk=asset_id)
    if asset.scan_id is None:
        return JsonResponse({'status': 'error', 'message': 'Máy chưa gắn với lần quét.'}, status=400)
    result = analyze_scan(asset.scan)
    return JsonResponse(result, status=200 if not result['errors'] else 502)


@require_POST
def chat_with_asset_ai(request, asset_id):
    asset = get_object_or_404(TargetAsset.objects.prefetch_related('services', 'findings'), pk=asset_id)
    try:
        data = json.loads(request.body)
        if not isinstance(data, dict):
            raise ValueError
        text = data.get('message')
        if not isinstance(text, str) or not text.strip() or len(text) > 4000:
            raise ValueError
    except (ValueError, TypeError):
        return JsonResponse({'status': 'error', 'message': 'Câu hỏi không hợp lệ.'}, status=400)
    context = {
        'ip': asset.ip_address,
        'services': list(asset.services.values('port', 'protocol', 'service_name',
                                               'product', 'service_version', 'cpe')),
        'findings': list(asset.findings.values('title', 'severity', 'confidence',
                                               'evidence', 'related_cve',
                                               'description', 'recommendation')),
        'question': text.strip(),
    }
    prompt = (DEFENSIVE_RULES + '\nHỏi đáp chỉ dựa trên máy được chọn. '
              'Trả JSON duy nhất có trường reply là văn bản giải thích rủi ro hoặc khắc phục.\n'
              + json.dumps(context, ensure_ascii=False))
    try:
        response = requests.post(settings.OLLAMA_URL, json={
            'model': settings.OLLAMA_MODEL, 'stream': False, 'format': 'json', 'prompt': prompt,
        }, timeout=60)
        response.raise_for_status()
        result = json.loads(response.json()['response'])
        if not isinstance(result, dict) or set(result) != {'reply'}:
            raise ValueError
        reply = plain_text(result['reply'])
        if not reply:
            raise ValueError
        return JsonResponse({'status': 'success', 'reply': reply})
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return JsonResponse({'status': 'error', 'message': 'Không thể trả lời câu hỏi lúc này.'}, status=502)


def get_asset_detail(request, asset_id):
    asset = get_object_or_404(TargetAsset.objects.prefetch_related('services__findings'), pk=asset_id)
    services = [{
        'port': service.port, 'protocol': service.protocol,
        'service_name': service.service_name, 'product': service.product,
        'service_version': service.service_version, 'cpe': service.cpe,
        'findings': list(service.findings.values(
            'title', 'category', 'severity', 'confidence', 'evidence',
            'related_cve', 'description', 'recommendation')),
    } for service in asset.services.all()]
    return JsonResponse({'ip': asset.ip_address, 'services': services})
