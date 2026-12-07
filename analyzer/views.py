import json
import re
import time

import requests
from django.conf import settings
from django.db import transaction
from django.core.exceptions import ValidationError
from django.http import JsonResponse, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.contrib import messages
from django.utils import timezone
from django.shortcuts import get_object_or_404, render
from analyzer.models import TargetAsset, Service, SecurityFinding
from django.views.decorators.http import require_POST
from analyzer.cve_matcher import run_nmap_cve_pipeline
from .models import (TestProject, SecurityScan, TargetAsset, Service, SecurityFinding)
from .forms import NmapImportForm, ProjectForm
from .parse_nmap import parse_nmap_xml
from .analysis import DEFENSIVE_RULES, analyze_scan, plain_text


# ---------------------------------------------------------------------------
# Trang chủ hợp nhất: Dự án + Kiểm thử bảo mật
# ---------------------------------------------------------------------------

DEMO_ACTIONS = {'run_security', 'run_auth_scan', 'run_noauth_scan',
                 'run_cookie_scan'}


def _demo_defaults():
    return {
        'target_url': '',
        'sec_report': None,
        'login_url': '',
        'login_user': '',
        'login_pass': '',
        'sec_prompt': '',
    }


def _demo_dashboard(request, action_type):
    """Xử lý các tab demo (bảo mật) trên trang chủ hợp nhất."""
    context = {
        'form': ProjectForm(),
        'projects': TestProject.objects.order_by('-created_at'),
    }
    context.update(_demo_defaults())
    target_url = request.POST.get('target_url', context['target_url'])
    context['target_url'] = target_url

    if action_type == 'run_security':
        from core_agent.security_engine import SecurityTestEngine
        context['active_tab'] = 'security'
        engine = SecurityTestEngine()
        context['sec_report'] = engine.run_security_scan(target_url=target_url)

    elif action_type == 'run_noauth_scan':
        context['active_tab'] = 'security'
        noauth_url = request.POST.get('noauth_url', '').strip()
        sec_prompt = request.POST.get('sec_prompt', context['sec_prompt'])
        context['noauth_url'] = noauth_url
        context['sec_prompt'] = sec_prompt
        if request.POST.get('confirm_authorized') != 'on':
            context['sec_report'] = {
                'ai_summary': 'Bạn phải tích xác nhận được phép kiểm thử mục tiêu lab trước khi quét.',
                'findings': [],
            }
        elif not noauth_url:
            context['sec_report'] = {
                'ai_summary': 'Vui lòng nhập URL mục tiêu cần quét.',
                'findings': [],
            }
        else:
            context['sec_report'] = _noauth_scan(noauth_url, sec_prompt)

    elif action_type == 'run_auth_scan':
        context['active_tab'] = 'security'
        login_url = request.POST.get('login_url', context['login_url'])
        login_user = request.POST.get('login_user', context.get('login_user', ''))
        login_pass = request.POST.get('login_pass', context.get('login_pass', ''))
        sec_prompt = request.POST.get('sec_prompt', context['sec_prompt'])
        context['login_url'] = login_url
        context['login_user'] = login_user
        context['login_pass'] = login_pass
        context['sec_prompt'] = sec_prompt
        if request.POST.get('confirm_authorized') != 'on':
            context['sec_report'] = {
                'ai_summary': 'Bạn phải tích xác nhận được phép kiểm thử mục tiêu lab trước khi quét.',
                'findings': [],
            }
        else:
            context['sec_report'] = _auth_agent_scan(login_url, login_user, login_pass, sec_prompt)

    elif action_type == 'run_cookie_scan':
        context['active_tab'] = 'security'
        cookie_url = request.POST.get('cookie_url', '').strip()
        cookie_str = request.POST.get('cookie_str', '').strip()
        sec_prompt = request.POST.get('sec_prompt', context['sec_prompt'])
        context['cookie_url'] = cookie_url
        context['cookie_str'] = cookie_str
        context['sec_prompt'] = sec_prompt
        if request.POST.get('confirm_authorized') != 'on':
            context['sec_report'] = {
                'ai_summary': 'Bạn phải tích xác nhận được phép kiểm thử mục tiêu lab trước khi quét.',
                'findings': [],
            }
        elif not cookie_url or not cookie_str:
            context['sec_report'] = {
                'ai_summary': 'Vui lòng nhập cả URL và cookie.',
                'findings': [],
            }
        else:
            context['sec_report'] = _cookie_scan(cookie_url, cookie_str, sec_prompt)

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


def _noauth_scan(target_url, sec_prompt):
    """Quét checklist KHÔNG cần đăng nhập — chạy trực tiếp trên URL công khai."""
    from urllib.parse import urlsplit
    scan_url = _to_kali_url(target_url)

    from analyzer.kali import build_registry
    reg = build_registry()
    if reg.client.health().get('error'):
        return {'ai_summary': '⚠️ KHÔNG kết nối được Kali.', 'findings': []}

    from analyzer.kali.checklist import build_context, run_checklist_agent, ai_analyze_results, detect_services
    context = build_context(scan_url, url=scan_url, cookie="",
                            local_url=target_url, client=reg.client,
                            login_url="")
    if urlsplit(scan_url).query and scan_url not in context.param_urls:
        context.param_urls.insert(0, scan_url)
    checklist = run_checklist_agent(context, client=reg.client, prompt=sec_prompt)
    services = detect_services(reg, scan_url)

    findings = _checklist_to_findings(checklist['items'])
    login_txt = "Chế độ: Quét KHÔNG đăng nhập (không cookie phiên)."
    ai_summary = _checklist_summary_text(login_txt, scan_url, checklist)
    ai_analysis = ai_analyze_results(checklist)
    if ai_analysis:
        ai_summary += "\n\n" + ai_analysis
    out = {'ai_summary': ai_summary, 'findings': findings,
           'checklist': checklist['items'], 'summary': checklist['summary'],
           'report': _checklist_report(checklist),
           'selected_items': [it['id'] for it in checklist['items']],
           'agent_log': checklist.get('agent_log')}

    try:
        from django.urls import reverse
        from analyzer.models import TestProject
        from analyzer.kali.persist import save_checklist_result
        host = urlsplit(target_url).hostname or target_url
        project, _ = TestProject.objects.get_or_create(
            name='Dashboard — Kiểm thử bảo mật sau đăng nhập',
            defaults={'description': 'Các phiên checklist chạy từ form Dashboard '
                                     '(tab Trinh sát & Bảo mật).'})
        scan = save_checklist_result(project, host, 'noauth', checklist, url=scan_url,
                                     services=services, kali_client=reg.client,
                                     scan_url=scan_url, run_cve=True,
                                     ai_analysis=ai_analysis, agent_log=checklist.get('agent_log'))
        out['cve_stats'] = scan.cve_stats
        out['scan_id'] = scan.pk
        out['scan_detail_url'] = reverse('scan_detail', args=[scan.pk])
    except Exception as exc:  # noqa: BLE001
        out['save_error'] = str(exc)
    return out


def _cookie_scan(target_url, cookie_str, sec_prompt):
    """Quét checklist với cookie dán thẳng — không đăng nhập, không parse form."""
    from urllib.parse import urlsplit
    scan_url = _to_kali_url(target_url)

    from analyzer.kali import build_registry
    reg = build_registry()
    if reg.client.health().get('error'):
        return {'ai_summary': '⚠️ KHÔNG kết nối được Kali.', 'findings': []}

    from analyzer.kali.checklist import (build_context, run_checklist_agent,
                                         ai_analyze_results, detect_services)
    context = build_context(scan_url, url=scan_url, cookie=cookie_str,
                            local_url=target_url, client=reg.client, login_url="")
    if urlsplit(scan_url).query and scan_url not in context.param_urls:
        context.param_urls.insert(0, scan_url)
    checklist = run_checklist_agent(context, client=reg.client, prompt=sec_prompt)
    services = detect_services(reg, scan_url)

    findings = _checklist_to_findings(checklist['items'])
    login_txt = f"Chế độ: Quét bằng cookie dán thẳng ({len(cookie_str.split(';'))} cookie)."
    ai_summary = _checklist_summary_text(login_txt, scan_url, checklist)
    ai_analysis = ai_analyze_results(checklist)
    if ai_analysis:
        ai_summary += "\n\n" + ai_analysis
    out = {'ai_summary': ai_summary, 'findings': findings,
           'checklist': checklist['items'], 'summary': checklist['summary'],
           'report': _checklist_report(checklist),
           'selected_items': [it['id'] for it in checklist['items']],
           'agent_log': checklist.get('agent_log')}

    try:
        from django.urls import reverse
        from analyzer.models import TestProject
        from analyzer.kali.persist import save_checklist_result
        host = urlsplit(target_url).hostname or target_url
        project, _ = TestProject.objects.get_or_create(
            name='Dashboard — Kiểm thử bảo mật sau đăng nhập',
            defaults={'description': 'Các phiên checklist chạy từ form Dashboard '
                                     '(tab Trinh sát & Bảo mật).'})
        scan = save_checklist_result(project, host, 'cookie', checklist, url=scan_url,
                                     services=services, kali_client=reg.client,
                                     scan_url=scan_url, run_cve=True,
                                     ai_analysis=ai_analysis, agent_log=checklist.get('agent_log'))
        out['cve_stats'] = scan.cve_stats
        out['scan_id'] = scan.pk
        out['scan_detail_url'] = reverse('scan_detail', args=[scan.pk])
    except Exception as exc:  # noqa: BLE001
        out['save_error'] = str(exc)
    return out


def _simple_login(login_url, username, password, extra_cookies=None):
    """Đăng nhập deterministic bằng requests — thay thế Browser Agent + LLM."""
    from urllib.parse import urlsplit
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    s = requests.Session()
    if extra_cookies:
        for k, v in extra_cookies.items():
            s.cookies.set(k, v)

    try:
        r = s.get(login_url, timeout=15, verify=False)
        r.raise_for_status()
    except Exception as exc:
        return False, '', login_url, f'Không mở được trang đăng nhập: {exc}'

    data = {}
    user_set = pw_set = False
    for m in re.finditer(r'<input\b([^>]*)/?>', r.text, re.I):
        attrs = m.group(1)
        nm = re.search(r'name=["\']([^"\']+)', attrs)
        if not nm:
            continue
        name = nm.group(1)
        tp = re.search(r'type=["\']([^"\']+)', attrs)
        itype = (tp.group(1) if tp else 'text').lower()
        vm = re.search(r'value=["\']([^"\']*)', attrs)
        val = vm.group(1) if vm else ''

        if itype == 'password' and not pw_set:
            data[name] = password
            pw_set = True
        elif itype in ('text', 'email') and not user_set:
            data[name] = username
            user_set = True
        elif itype == 'hidden':
            data[name] = val
        elif itype == 'submit':
            data[name] = val or name

    if not user_set or not pw_set:
        return False, '', login_url, 'Không tìm thấy form username/password trên trang.'

    try:
        r = s.post(login_url, data=data, timeout=15, verify=False, allow_redirects=True)
    except Exception as exc:
        return False, '', login_url, f'Lỗi POST đăng nhập: {exc}'

    low = r.text.lower()
    ok = any(h in low for h in ('logout', 'log out', 'sign out', 'welcome',
                                'dashboard', 'đăng xuất', 'my account'))
    cookie = '; '.join(f'{c.name}={c.value}' for c in s.cookies)
    note = '' if ok else 'Không tìm thấy dấu hiệu đăng nhập thành công trên trang.'
    return ok, cookie, r.url, note


def _agent_login_nav(login_url, username, password, sec_prompt, nav_url):
    """AI Agent (Playwright + LLM) đăng nhập rồi ĐIỀU HƯỚNG tùy ý tới vùng cần quét.

    Trả (cookie, final_url, login_txt, agent_steps) khi lấy được cookie + URL;
    None nếu agent lỗi/không ra kết quả -> để caller lùi về _simple_login."""
    from urllib.parse import urlsplit
    try:
        from analyzer.agent_runner import FunctionalAgent, cookies_to_header
    except Exception:
        return None

    host = urlsplit(login_url).hostname or '127.0.0.1'
    run_id = 'authagent-' + re.sub(r'[^0-9]', '', '%.3f' % time.time())[-14:]
    login_goal = (f"Điền {username} vào ô Username, {password} vào ô Password, bấm Login; "
                  "xác nhận đăng nhập thành công khi trang có chữ Logout")
    agent = FunctionalAgent(ollama_model=settings.OLLAMA_MODEL,
                            ollama_url=settings.OLLAMA_URL, allowed_hosts=[host])
    try:
        login_outcome, nav_outcome, url, cookies = agent.run_auth_security(
            run_id, login_url, login_goal, sec_prompt,
            nav_url=nav_url, set_cookies={'security': 'low'})
    except Exception:
        return None
    if not url:
        return None
    cookie = cookies_to_header(cookies, url=login_url)
    if not cookie:
        return None

    login_status = login_outcome.get('status', 'FAIL')
    nav_status = nav_outcome.get('status', 'FAIL') if nav_outcome else 'FAIL'
    login_txt = (f"AI Agent đăng nhập: {login_status}"
                 + (' (xác nhận khách quan)' if login_outcome.get('status_source') == 'objective' else '')
                 + f" | Điều hướng: {nav_status} | {len(cookies)} cookie phiên.")
    agent_steps = [
        {'thought': 'Đăng nhập bằng tài khoản được cấp để vào vùng sau xác thực.',
         'action': f'Agent đăng nhập tại {login_url}', 'item': 'login', 'tool': 'browser',
         'status': 'DONE' if login_status == 'PASS' else 'WARN',
         'evidence': login_outcome.get('verify_note', '') or login_txt},
        {'thought': f'Điều hướng tới vùng cần kiểm thử theo yêu cầu: “{sec_prompt}”.',
         'action': f'Agent điều hướng tới {url}', 'item': 'nav', 'tool': 'browser',
         'status': 'DONE' if nav_status == 'PASS' else 'WARN',
         'evidence': f'URL sau điều hướng: {url}'},
    ]
    return cookie, url, login_txt, agent_steps


def _auth_agent_scan(login_url, username, password, sec_prompt):
    """AI Agent đăng nhập + điều hướng (Playwright/LLM) rồi chạy checklist Kali.
    Agent lỗi -> lùi về đăng nhập deterministic (_simple_login)."""
    from urllib.parse import urlsplit

    p = (sec_prompt or '').strip()
    nav_url = p if p.lower().startswith(('http://', 'https://')) else None

    agent_steps = []
    agent_res = _agent_login_nav(login_url, username, password, sec_prompt, nav_url)
    if agent_res is not None:
        cookie, final_url, login_txt, agent_steps = agent_res
    else:
        ok, cookie, final_url, note = _simple_login(login_url, username, password)
        if not cookie:
            return {'ai_summary': f'Đăng nhập thất bại (agent lẫn requests): {note}',
                    'findings': []}
        login_txt = (f"Đăng nhập (dự phòng requests): {'OK' if ok else 'CẢNH BÁO'} | "
                     f"{len(cookie.split(';'))} cookie.")
        if note:
            login_txt += f" ({note})"

    scan_url = _to_kali_url(nav_url or final_url)
    host = urlsplit(login_url).hostname or '127.0.0.1'

    from analyzer.kali import build_registry
    reg = build_registry()
    if reg.client.health().get('error'):
        return {'ai_summary': login_txt + '\n⚠️ KHÔNG kết nối được Kali.', 'findings': []}

    from analyzer.kali.checklist import (build_context, run_checklist_agent,
                                         ai_analyze_results, detect_services)
    context = build_context(scan_url, url=scan_url, cookie=cookie,
                            local_url=nav_url or final_url, client=reg.client,
                            login_url=_to_kali_url(login_url))
    if urlsplit(scan_url).query and scan_url not in context.param_urls:
        context.param_urls.insert(0, scan_url)
    checklist = run_checklist_agent(context, client=reg.client, prompt=sec_prompt)
    services = detect_services(reg, scan_url)

    findings = _checklist_to_findings(checklist['items'])
    ai_summary = _checklist_summary_text(login_txt, scan_url, checklist)
    ai_analysis = ai_analyze_results(checklist)
    if ai_analysis:
        ai_summary += "\n\n" + ai_analysis
    # Nhật ký agent = bước đăng nhập/điều hướng (nếu dùng AI Agent) + bước chọn/chạy mục.
    full_log = list(agent_steps) + list(checklist.get('agent_log') or [])
    out = {'ai_summary': ai_summary, 'findings': findings,
           'checklist': checklist['items'], 'summary': checklist['summary'],
           'report': _checklist_report(checklist),
           'selected_items': [it['id'] for it in checklist['items']],
           'agent_log': full_log}

    try:
        from django.urls import reverse
        from analyzer.models import TestProject
        from analyzer.kali.persist import save_checklist_result
        project, _ = TestProject.objects.get_or_create(
            name='Dashboard — Kiểm thử bảo mật sau đăng nhập',
            defaults={'description': 'Các phiên checklist chạy từ form Dashboard '
                                     '(tab Trinh sát & Bảo mật).'})
        scan = save_checklist_result(project, host, 'auth', checklist, url=scan_url,
                                     services=services, kali_client=reg.client,
                                     scan_url=scan_url, run_cve=True,
                                     ai_analysis=ai_analysis, agent_log=full_log)
        out['cve_stats'] = scan.cve_stats
        out['scan_id'] = scan.pk
        out['scan_detail_url'] = reverse('scan_detail', args=[scan.pk])
    except Exception as exc:  # noqa: BLE001
        out['save_error'] = str(exc)
    return out


def dashboard_view(request):
    action_type = request.POST.get('action_type') if request.method == 'POST' else None

    # Nhánh demo (kiểm thử bảo mật)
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


def project_context(project, import_form=None):
    return {'project': project, 'import_form': import_form or NmapImportForm(),
            'scans': project.scans.all()}


def project_detail(request, project_id):
    project = get_object_or_404(TestProject, pk=project_id)
    return render(request, 'project_detail.html', project_context(project))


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
                  project_context(project, form), status=400)


def scan_detail(request, scan_id):
    scan = get_object_or_404(SecurityScan.objects.select_related('project'), pk=scan_id)
    assets = scan.assets.prefetch_related('services__findings')
    findings_without_service = scan.findings.filter(service__isnull=True).select_related('asset')
    return render(request, 'scan_detail.html', {
        'scan': scan, 'assets': assets, 'findings_without_service': findings_without_service,
    })


def scan_report_md(request, scan_id):
    """Xuất BÁO CÁO Markdown (.md) cho một scan checklist — AI tổng hợp, tải về."""
    scan = get_object_or_404(SecurityScan, pk=scan_id)
    from analyzer.report_md import build_markdown_report
    md = build_markdown_report(scan)
    resp = HttpResponse(md, content_type="text/markdown; charset=utf-8")
    resp["Content-Disposition"] = f'attachment; filename="bao_cao_scan_{scan.pk}.md"'
    return resp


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


def _run_and_save(project, target, url, cookie, mode):
    """Chạy checklist Kali, LƯU vào DB rồi trả payload JSON cho UI."""
    from urllib.parse import urlsplit
    from django.urls import reverse
    from analyzer.kali import build_registry
    from analyzer.kali.checklist import (build_context, run_checklist_agent,
                                         ai_analyze_results, detect_services)
    from analyzer.kali.persist import save_checklist_result

    scan_url = _to_kali_url(url or f"http://{target}")
    local_url = url or f"http://{target}"
    host = urlsplit(scan_url).hostname or target

    reg = build_registry()
    if reg.client.health().get('error'):
        return {'ok': False, 'error': 'KHÔNG kết nối được Kali.'}

    context = build_context(scan_url, url=scan_url, cookie=cookie,
                            local_url=local_url, client=reg.client)
    if url and urlsplit(scan_url).query and scan_url not in context.param_urls:
        context.param_urls.insert(0, scan_url)
    checklist = run_checklist_agent(context, client=reg.client, prompt='')
    services = detect_services(reg, scan_url)

    ai_analysis = ai_analyze_results(checklist)
    payload = {
        'ok': True, 'lab': True, 'target': host,
        'summary': checklist['summary'],
        'checklist': checklist['items'],
        'attack_surface': (checklist.get('param_urls') or [])[:25],
        'ai_analysis': ai_analysis,
    }
    try:
        scan = save_checklist_result(project, host, 'pentest', checklist, url=scan_url,
                                     services=services, kali_client=reg.client,
                                     scan_url=scan_url, run_cve=True,
                                     ai_analysis=ai_analysis, agent_log=checklist.get('agent_log'))
        payload['cve_stats'] = scan.cve_stats
        payload['scan_id'] = scan.pk
        payload['scan_url'] = reverse('scan_detail', args=[scan.pk])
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


def _run_auth_pentest(project, login_url, login_user, login_pass, sec_prompt,
                      target, url, mode, sec_cookie=''):
    """Đăng nhập bằng requests + chạy checklist Kali cho project detail page."""
    extra_cookies = _parse_cookie_pairs(sec_cookie)
    ok, cookie, final_url, note = _simple_login(login_url, login_user, login_pass,
                                                extra_cookies=extra_cookies)
    if not cookie:
        return {'ok': False, 'error': f'Đăng nhập thất bại: {note}'}

    scan_url = url or final_url
    payload = _run_and_save(project, target, scan_url, cookie, mode)
    payload['auth'] = {
        'login_ok': ok,
        'n_cookies': len(cookie.split(';')),
        'cookie_used': bool(cookie),
        'scan_url': scan_url,
        'sec_cookie': sec_cookie,
        'note': note,
    }
    return payload


@require_POST
def project_pentest(request, project_id):
    """Chạy checklist Kali cho một project, lưu DB rồi trả JSON cho UI.

    Nếu POST có 'login_url': đăng nhập bằng requests trước, lấy cookie phiên rồi quét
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
            login_user = (request.POST.get('login_user') or 'admin').strip()
            login_pass = (request.POST.get('login_pass') or 'password').strip()
            sec_cookie = (request.POST.get('sec_cookie') or '').strip()
            return JsonResponse(_run_auth_pentest(
                project, login_url, login_user, login_pass, sec_prompt,
                target, url, mode, sec_cookie=sec_cookie))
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
