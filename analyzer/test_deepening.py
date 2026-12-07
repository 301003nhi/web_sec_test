"""Test cho các phần đào sâu: khớp CVE theo khoảng phiên bản và chống bịa CVE."""
from django.test import SimpleTestCase, override_settings

from .analysis import version_in_range, matching_cves, grounded_cves, validate_review
from .fetch_nvd_cve import parse_cve_item


def _review(**changes):
    base = {'title': 'Xem xét dịch vụ', 'category': 'service_configuration',
            'severity': 'medium', 'evidence': 'Phiên bản lấy từ dữ liệu quét',
            'related_cve': [], 'description': 'Rà soát hỗ trợ nhà cung cấp',
            'recommendation': 'Cập nhật bản vá được hỗ trợ'}
    base.update(changes)
    return base


class FakeService:
    def __init__(self, product="openssh", version="9.6p1", cpe=""):
        self.product = product
        self.service_version = version
        self.cpe = cpe


class VersionRangeTests(SimpleTestCase):
    def test_version_in_range_operators(self):
        self.assertTrue(version_in_range("9.6p1", "8.5", "ge", "9.8", "lt"))
        self.assertTrue(version_in_range("8.5", "8.5", "ge", "9.8", "lt"))      # biên dưới inclusive
        self.assertFalse(version_in_range("8.5", "8.5", "gt", "9.8", "lt"))     # biên dưới exclusive
        self.assertFalse(version_in_range("9.8", "8.5", "ge", "9.8", "lt"))     # biên trên exclusive
        self.assertTrue(version_in_range("9.8", "8.5", "ge", "9.8", "le"))      # biên trên inclusive
        self.assertFalse(version_in_range("10.0", "8.5", "ge", "9.8", "lt"))    # ngoài khoảng
        self.assertFalse(version_in_range("abc", "8.5", "ge", "9.8", "lt"))     # không parse được
        self.assertFalse(version_in_range("9.0", "", None, "", None))           # không có khoảng

    def test_matching_cves_uses_range(self):
        meta = {"cve_id": "CVE-2024-6387", "product": "openssh",
                "version_start": "8.5", "version_start_op": "ge",
                "version_end": "9.8", "version_end_op": "lt"}
        records = [("CVE-2024-6387 OpenSSH advisory", meta, "collection_cve")]
        # 9.6p1 nằm trong [8.5, 9.8) -> khớp
        self.assertEqual(matching_cves(FakeService(version="9.6p1"), records), {"CVE-2024-6387"})
        # 10.0 ngoài khoảng -> không khớp
        self.assertEqual(matching_cves(FakeService(version="10.0"), records), set())
        # khác sản phẩm -> không khớp dù cùng khoảng
        self.assertEqual(matching_cves(FakeService(product="nginx", version="9.6"), records), set())


class GroundedCveTests(SimpleTestCase):
    def test_grounded_only_from_rag(self):
        records = [("Liên quan CVE-2024-1111 trong tài liệu",
                    {"cve_id": "CVE-2024-2222"}, "collection_cve")]
        grounded = grounded_cves(records)
        self.assertEqual(grounded, {"CVE-2024-1111", "CVE-2024-2222"})
        self.assertNotIn("CVE-2099-9999", grounded)  # CVE model bịa ra sẽ bị loại


class ValidateReviewTests(SimpleTestCase):
    def test_valid_review_passes(self):
        out = validate_review(_review())
        self.assertEqual(out['related_cve'], [])
        self.assertEqual(out['severity'], 'medium')

    def test_missing_evidence_rejected(self):
        with self.assertRaises(ValueError):
            validate_review(_review(evidence=''))

    def test_cve_in_prose_must_be_declared(self):
        # CVE nêu trong mô tả nhưng không khai báo -> loại
        with self.assertRaises(ValueError):
            validate_review(_review(description='Liên quan CVE-2024-5555'))
        # cùng CVE đó nhưng đã khai báo -> hợp lệ
        out = validate_review(_review(description='Liên quan CVE-2024-5555',
                                      related_cve=['CVE-2024-5555']))
        self.assertIn('CVE-2024-5555', out['related_cve'])

    def test_too_many_cves_rejected(self):
        many = [f'CVE-2024-{i:04d}' for i in range(1, 12)]  # 11 CVE
        with self.assertRaises(ValueError):
            validate_review(_review(related_cve=many))


class ActiveScanTests(SimpleTestCase):
    def _scanner(self, fetch):
        from .active_scan import ActiveScanner
        s = ActiveScanner()
        s._fetch = fetch
        return s

    def test_lab_host_guard_blocks_public(self):
        from .active_scan import ActiveScanner, is_lab_host
        self.assertTrue(is_lab_host("127.0.0.1"))
        self.assertTrue(is_lab_host("192.168.1.10"))
        self.assertTrue(is_lab_host("localhost"))
        self.assertFalse(is_lab_host("8.8.8.8"))
        self.assertFalse(is_lab_host("example.com"))
        rep = ActiveScanner().scan("http://8.8.8.8/x?q=1")  # công khai -> từ chối, KHÔNG gửi request
        self.assertEqual([f["cve"] for f in rep["findings"]], ["BLOCKED-SCOPE"])

    def test_no_param(self):
        from .active_scan import ActiveScanner
        rep = ActiveScanner().scan("http://127.0.0.1:3000/")
        self.assertEqual(rep["findings"][0]["cve"], "INFO-NO-PARAM")

    def test_detects_sqli_and_xss_html(self):
        from urllib.parse import urlparse, parse_qs
        def fetch(url):
            val = parse_qs(urlparse(url).query).get("q", [""])[0]
            if "<x>" in val:
                return (f"<html><body>echo {val}</body></html>", "text/html")
            if val.endswith("'"):
                return ("you have an error in your SQL syntax near ''", "text/html")
            return ("<html>normal</html>", "text/html")
        rep = self._scanner(fetch).scan("http://127.0.0.1:3000/search?q=test")
        cves = [f["cve"] for f in rep["findings"]]
        self.assertIn("ACTIVE-XSS-REFLECTED", cves)
        self.assertIn("ACTIVE-SQLI-ERROR", cves)

    def test_json_reflection_not_high_xss(self):
        from urllib.parse import urlparse, parse_qs
        def fetch(url):
            val = parse_qs(urlparse(url).query).get("q", [""])[0]
            if "<x>" in val:
                return ('{"q":"' + val + '"}', "application/json")
            return ('{"ok":1}', "application/json")
        rep = self._scanner(fetch).scan("http://127.0.0.1:3000/rest/products/search?q=test")
        cves = [f["cve"] for f in rep["findings"]]
        self.assertIn("ACTIVE-XSS-REFLECT-INPUT", cves)   # hạ mức vì không phải HTML
        self.assertNotIn("ACTIVE-XSS-REFLECTED", cves)


class FakeClient:
    """KaliClient giả: ghi lại lệnh cuối, trả stdout định sẵn (không gọi mạng)."""
    def __init__(self, stdout="", success=True):
        self.stdout, self.success, self.last_cmd = stdout, success, None

    def run(self, command, timeout=None):
        self.last_cmd = command
        return {"stdout": self.stdout, "success": self.success, "command": command}


def _reg_with(module_register, client):
    from analyzer.kali.registry import ToolRegistry
    reg = ToolRegistry(client)
    module_register(reg, client)
    return reg


class AttackSurfaceTests(SimpleTestCase):
    def test_extract_urls_same_host_and_dedup(self):
        from analyzer.kali.base import extract_urls
        out = extract_urls(
            "http://127.0.0.1:3000/a?x=1\nhttp://127.0.0.1:3000/a?x=1\n"
            "http://evil.com/b?y=2\nhttp://127.0.0.1:3000/c",
            host="127.0.0.1")
        self.assertEqual(out, ["http://127.0.0.1:3000/a?x=1", "http://127.0.0.1:3000/c"])

    def test_select_param_urls_filters_and_orders(self):
        from analyzer.kali.orchestrator import select_param_urls
        urls = ["http://127.0.0.1/p?a=1", "http://127.0.0.1/noparam",
                "http://other/x?b=2", "http://127.0.0.1/p?a=1"]
        out = select_param_urls(urls, "127.0.0.1",
                                base_url="http://127.0.0.1/search?q=t")
        self.assertEqual(out, ["http://127.0.0.1/search?q=t", "http://127.0.0.1/p?a=1"])

    def test_select_param_urls_limit(self):
        from analyzer.kali.orchestrator import select_param_urls
        urls = [f"http://127.0.0.1/p?a={i}" for i in range(40)]
        self.assertEqual(len(select_param_urls(urls, "127.0.0.1", limit=25)), 25)


class SqlmapCommandTests(SimpleTestCase):
    def _run(self, stdout="", **kw):
        from analyzer.kali.exploitation_frameworks.sqlmap import register
        client = FakeClient(stdout=stdout)
        reg = _reg_with(register, client)
        res = reg.call("sqlmap", **kw)
        return client.last_cmd, res

    def test_single_url_with_param_direct(self):
        cmd, _ = self._run(url="http://127.0.0.1:3000/s?q=1")
        self.assertIn("-u ", cmd)
        self.assertIn("--level 3", cmd)
        self.assertNotIn("--crawl", cmd)

    def test_single_url_no_param_uses_forms_crawl(self):
        cmd, _ = self._run(url="http://127.0.0.1:3000/")
        self.assertIn("--forms", cmd)
        self.assertIn("--crawl=2", cmd)

    def test_batch_list_uses_m_file_and_cookie(self):
        cmd, _ = self._run(url="http://127.0.0.1/base",
                           urls=["http://127.0.0.1/a?x=1", "http://127.0.0.1/b?y=2"],
                           cookie="PHPSESSID=abc; security=low")
        self.assertIn("-m /tmp/wst_sqlmap_targets.txt", cmd)
        self.assertIn("--cookie=", cmd)

    def test_public_host_blocked(self):
        _, res = self._run(url="http://8.8.8.8/s?q=1")
        self.assertEqual(res["findings"][0]["title"], "Ngoài phạm vi lab")

    def test_parses_confirmed_sqli_as_high(self):
        stdout = ("Parameter: q (GET)\n    Type: boolean-based blind\n"
                  "sqlmap identified the following injection point\nback-end DBMS: MySQL")
        _, res = self._run(stdout=stdout, url="http://127.0.0.1/s?q=1")
        self.assertEqual(res["findings"][0]["severity"], "High")


class DalfoxCommandTests(SimpleTestCase):
    def _run(self, stdout="", **kw):
        from analyzer.kali.vuln_scanners.dalfox import register
        client = FakeClient(stdout=stdout)
        reg = _reg_with(register, client)
        return client, reg.call("dalfox", **kw)

    def test_single_url_mode(self):
        client, _ = self._run(url="http://127.0.0.1/s?q=1")
        self.assertIn("dalfox url ", client.last_cmd)

    def test_batch_multi_url_positional(self):
        # dalfox v3.3.0: nhiều URL truyền POSITIONAL (không còn file tạm/‘dalfox file’).
        client, _ = self._run(url="http://127.0.0.1/b",
                              urls=["http://127.0.0.1/a?x=1", "http://127.0.0.1/b?y=2"])
        self.assertIn("dalfox url ", client.last_cmd)
        self.assertIn("http://127.0.0.1/a?x=1", client.last_cmd)
        self.assertIn("http://127.0.0.1/b?y=2", client.last_cmd)
        self.assertNotIn("dalfox file", client.last_cmd)

    def test_poc_parsed_as_high(self):
        _, res = self._run(stdout="[POC][G][BUILT-IN/dalfox] http://127.0.0.1/s?q=<script>",
                           url="http://127.0.0.1/s?q=1")
        self.assertEqual(res["findings"][0]["severity"], "High")


class CrawlerUrlTests(SimpleTestCase):
    def test_katana_returns_urls(self):
        from analyzer.kali.web_crawling_content.katana import register
        client = FakeClient(stdout="http://127.0.0.1:3000/a?id=1\nhttp://127.0.0.1:3000/b")
        reg = _reg_with(register, client)
        res = reg.call("katana", url="http://127.0.0.1:3000/")
        self.assertIn("http://127.0.0.1:3000/a?id=1", res["urls"])
        self.assertIn("-jc", client.last_cmd)


class JsMinerTests(SimpleTestCase):
    def _reg(self, stdout=""):
        from analyzer.kali.web_crawling_content.jsminer import register
        client = FakeClient(stdout=stdout)
        return client, _reg_with(register, client)

    def test_command_fetches_js_and_greps_endpoints(self):
        client, reg = self._reg()
        reg.call("jsminer", url="http://127.0.0.1:3000")
        cmd = client.last_cmd
        self.assertIn(".js", cmd)          # lọc file .js
        self.assertIn("/rest", cmd)        # regex endpoint
        self.assertIn("grep -hoE", cmd)

    def test_returns_param_urls_same_host(self):
        # Mô phỏng stdout (đã ghép base_url) do shell sinh ra.
        stdout = ("http://127.0.0.1:3000/rest/products/search?q=test\n"
                  "http://127.0.0.1:3000/api/Challenges/?key=test\n"
                  "http://evil.com/rest/x?y=test")
        client, reg = self._reg(stdout=stdout)
        res = reg.call("jsminer", url="http://127.0.0.1:3000")
        self.assertIn("http://127.0.0.1:3000/rest/products/search?q=test", res["urls"])
        self.assertNotIn("http://evil.com/rest/x?y=test", res["urls"])  # khác host -> loại

    def test_public_host_blocked(self):
        _, reg = self._reg()
        res = reg.call("jsminer", url="http://8.8.8.8/")
        self.assertEqual(res["findings"][0]["title"], "Ngoài phạm vi lab")


class ExploitLoadTests(SimpleTestCase):
    def test_sqlmap_single_thread(self):
        from analyzer.kali.exploitation_frameworks.sqlmap import register
        client = FakeClient()
        reg = _reg_with(register, client)
        reg.call("sqlmap", url="http://127.0.0.1/s?q=1")
        self.assertIn("--threads 1", client.last_cmd)
        self.assertNotIn("--threads 4", client.last_cmd)

    def test_dalfox_low_worker(self):
        from analyzer.kali.vuln_scanners.dalfox import register
        client = FakeClient()
        reg = _reg_with(register, client)
        reg.call("dalfox", url="http://127.0.0.1/s?q=1")
        self.assertIn("--workers 5", client.last_cmd)      # dalfox v3: --workers (số nhiều)
        self.assertNotIn("--workers 20", client.last_cmd)

    def test_http_status_and_alive(self):
        from analyzer.kali.orchestrator import _http_status, _alive
        self.assertEqual(_http_status(FakeClient(stdout="200"), "http://127.0.0.1/"), 200)
        self.assertEqual(_http_status(FakeClient(stdout="000"), "http://127.0.0.1/"), 0)
        self.assertTrue(_alive(FakeClient(stdout="200"), "http://127.0.0.1/"))
        self.assertFalse(_alive(FakeClient(stdout="000"), "http://127.0.0.1/"))


class AuthPentestGlueTests(SimpleTestCase):
    def test_auth_pentest_builds_cookie_and_calls_checklist(self):
        from unittest import mock
        import analyzer.views as views
        login_ret = (True, "PHPSESSID=s1; security=low",
                     "http://127.0.0.1:4280/vulnerabilities/sqli/", "ok")
        with mock.patch("analyzer.views._simple_login", return_value=login_ret), \
             mock.patch("analyzer.views._run_and_save", return_value={"ok": True}) as m:
            payload = views._run_auth_pentest(
                project=None, login_url="http://127.0.0.1:4280/login.php",
                login_user="admin", login_pass="password",
                sec_prompt="vào mục SQL Injection",
                target="127.0.0.1", url=None, mode="checklist")
        args, _ = m.call_args
        self.assertEqual(args[2], "http://127.0.0.1:4280/vulnerabilities/sqli/")
        self.assertIn("PHPSESSID=s1", args[3])
        self.assertIn("security=low", args[3])
        self.assertTrue(payload["auth"]["login_ok"])
        self.assertEqual(payload["auth"]["n_cookies"], 2)

    def test_auth_pentest_prefers_explicit_url(self):
        from unittest import mock
        import analyzer.views as views
        login_ret = (True, "PHPSESSID=s1",
                     "http://127.0.0.1:4280/home", "ok")
        with mock.patch("analyzer.views._simple_login", return_value=login_ret), \
             mock.patch("analyzer.views._run_and_save", return_value={"ok": True}) as m:
            views._run_auth_pentest(
                project=None, login_url="http://127.0.0.1:4280/login.php",
                login_user="admin", login_pass="password",
                sec_prompt="y",
                target="127.0.0.1", url="http://127.0.0.1:4280/vulnerabilities/sqli/",
                mode="checklist")
        args, _ = m.call_args
        self.assertEqual(args[2], "http://127.0.0.1:4280/vulnerabilities/sqli/")

    def test_auth_pentest_sec_cookie_forwarded(self):
        from unittest import mock
        import analyzer.views as views
        login_ret = (True, "PHPSESSID=s1; security=low",
                     "http://127.0.0.1:4280/x", "ok")
        with mock.patch("analyzer.views._simple_login", return_value=login_ret) as m_login, \
             mock.patch("analyzer.views._run_and_save", return_value={"ok": True}):
            payload = views._run_auth_pentest(
                project=None, login_url="http://127.0.0.1:4280/login.php",
                login_user="admin", login_pass="password",
                sec_prompt="y", target="127.0.0.1", url=None,
                mode="checklist", sec_cookie="security=low")
        _, kw = m_login.call_args
        self.assertEqual(kw["extra_cookies"], {"security": "low"})
        self.assertEqual(payload["auth"]["sec_cookie"], "security=low")

    def test_login_failure_returns_error(self):
        from unittest import mock
        import analyzer.views as views
        login_ret = (False, "", "http://127.0.0.1:4280/login.php", "wrong password")
        with mock.patch("analyzer.views._simple_login", return_value=login_ret):
            payload = views._run_auth_pentest(
                project=None, login_url="http://127.0.0.1:4280/login.php",
                login_user="admin", login_pass="bad",
                sec_prompt="y", target="127.0.0.1", url=None, mode="checklist")
        self.assertFalse(payload["ok"])
        self.assertIn("thất bại", payload["error"])


class AuthAgentScanKaliTests(SimpleTestCase):
    """Luồng dashboard 'quét sau đăng nhập' phải đi qua Kali, không phải scanner nội bộ."""

    @override_settings(KALI_LAB_HOST="192.168.85.1", KALI_LAB_MAP={})
    def test_to_kali_url_maps_loopback(self):
        import analyzer.views as views
        self.assertEqual(
            views._to_kali_url("http://127.0.0.1:4280/vulnerabilities/sqli/?id=1"),
            "http://192.168.85.1:4280/vulnerabilities/sqli/?id=1")

    @override_settings(KALI_LAB_MAP={"4280": "172.28.245.115", "3000": "127.0.0.1"},
                       KALI_LAB_HOST="10.9.9.9")
    def test_to_kali_url_maps_per_port_dvwa_juice(self):
        """DVWA và Juice ở hai địa chỉ khác nhau từ Kali -> map theo cổng."""
        import analyzer.views as views
        # DVWA (4280) -> IP WSL
        self.assertEqual(
            views._to_kali_url("http://127.0.0.1:4280/vulnerabilities/sqli/?id=1"),
            "http://172.28.245.115:4280/vulnerabilities/sqli/?id=1")
        # Juice (3000) -> loopback (reverse tunnel)
        self.assertEqual(
            views._to_kali_url("http://127.0.0.1:3000/rest/products/search?q=a"),
            "http://127.0.0.1:3000/rest/products/search?q=a")
        # Cổng không khai báo -> fallback KALI_LAB_HOST
        self.assertEqual(views._to_kali_url("http://127.0.0.1:9999/x"),
                         "http://10.9.9.9:9999/x")
        # Host không phải loopback -> giữ nguyên
        self.assertEqual(views._to_kali_url("http://10.0.0.5:8080/y"),
                         "http://10.0.0.5:8080/y")

    def test_to_kali_url_keeps_other_host(self):
        import analyzer.views as views
        self.assertEqual(views._to_kali_url("http://10.0.0.5:8080/x?y=1"),
                         "http://10.0.0.5:8080/x?y=1")

    def test_blocks_to_findings_maps_sqlmap(self):
        import analyzer.views as views
        out = views._kali_blocks_to_findings([
            ("sqlmap", {"ok": True, "findings": [
                {"severity": "High", "title": "SQL Injection (sqlmap xác nhận)",
                 "description": "param id"}]}),
            ("dalfox", {"ok": True, "findings": []})])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["cve"], "KALI-SQLMAP")
        self.assertEqual(out[0]["severity"], "High")
        self.assertIn("tham số hóa", out[0]["recommendation"])

    @override_settings(KALI_LAB_HOST="192.168.85.1", KALI_LAB_MAP={})
    def test_auth_agent_scan_runs_checklist(self):
        from unittest import mock
        import analyzer.views as views
        reg = mock.Mock()
        reg.client.health.return_value = {"status": "ok"}
        fake_ctx = mock.Mock()
        fake_ctx.param_urls = []
        checklist = {"items": [
            {"id": "sqli", "name": "SQL Injection", "owasp": "A03", "tool": "sqlmap",
             "status": "DETECTED", "severity": "High", "evidence": "param id dính SQLi",
             "command": "", "raw": "", "recommendation": "Dùng prepared statements."}],
            "summary": {"total": 1, "DETECTED": 1, "NOT_DETECTED": 0,
                        "INSUFFICIENT_EVIDENCE": 0, "EXECUTION_ERROR": 0}}
        login_ret = (True, "PHPSESSID=s1; security=low",
                     "http://127.0.0.1:4280/vulnerabilities/sqli/?id=1&Submit=Submit", "")
        with mock.patch("analyzer.views._agent_login_nav", return_value=None), \
             mock.patch("analyzer.views._simple_login", return_value=login_ret), \
             mock.patch("analyzer.kali.build_registry", return_value=reg), \
             mock.patch("analyzer.kali.checklist.build_context", return_value=fake_ctx) as bc, \
             mock.patch("analyzer.kali.checklist.detect_services", return_value=[]), \
             mock.patch("analyzer.kali.checklist.ai_analyze_results", return_value=""), \
             mock.patch("analyzer.kali.checklist.run_checklist_agent", return_value=checklist) as rc:
            rep = views._auth_agent_scan("http://127.0.0.1:4280/login.php",
                                         "admin", "password", "vào SQLi")
        self.assertTrue(bc.call_args.kwargs["url"].startswith("http://192.168.85.1:4280/"))
        self.assertIn("PHPSESSID=s1", bc.call_args.kwargs["cookie"])
        self.assertIn("http://192.168.85.1:4280/vulnerabilities/sqli/?id=1&Submit=Submit",
                      fake_ctx.param_urls)
        rc.assert_called_once()
        self.assertEqual(rc.call_args.kwargs.get("prompt"), "vào SQLi")
        self.assertEqual(rep["summary"]["DETECTED"], 1)
        self.assertTrue(any(it["status"] == "DETECTED" for it in rep["checklist"]))
        self.assertTrue(any(f["cve"] == "CHK-SQLMAP" for f in rep["findings"]))
        self.assertIn("CHECKLIST", rep["ai_summary"])

    def test_auth_agent_scan_falls_back_when_kali_down(self):
        from unittest import mock
        import analyzer.views as views
        reg = mock.Mock()
        reg.client.health.return_value = {"error": "connection refused"}
        reg.client.base_url = "http://192.168.56.10:5000"
        login_ret = (True, "PHPSESSID=s1; security=low",
                     "http://127.0.0.1:4280/vulnerabilities/sqli/", "")
        with mock.patch("analyzer.views._agent_login_nav", return_value=None), \
             mock.patch("analyzer.views._simple_login", return_value=login_ret), \
             mock.patch("analyzer.kali.build_registry", return_value=reg):
            rep = views._auth_agent_scan("http://127.0.0.1:4280/login.php",
                                         "admin", "password", "x")
        reg.call.assert_not_called()
        self.assertIn("KHÔNG kết nối được Kali", rep["ai_summary"])


class MarkdownReportTests(SimpleTestCase):
    """Xuất báo cáo .md từ scan checklist (AI tổng hợp bị mock để không gọi LLM)."""

    def test_build_report_sections(self):
        from types import SimpleNamespace as NS
        from unittest import mock
        from django.utils import timezone
        import analyzer.report_md as rm

        rows = [
            NS(item_id='sqli', item_name='SQL Injection', owasp='A03', tool='sqlmap',
               status='DETECTED', evidence='param id dính SQLi', command='sqlmap -u ...',
               recommendation='Dùng prepared statements'),
            NS(item_id='known_vulns', item_name='CVE', owasp='A06', tool='nuclei',
               status='NOT_DETECTED', evidence='không khớp', command='', recommendation='vá'),
        ]

        class QS(list):
            def all(self):
                return list(self)

        scan = NS(pk=99, target='127.0.0.1', scan_method='checklist-auth',
                  finished_at=None, created_at=timezone.now(),
                  checklist_results=QS(rows),
                  findings=mock.Mock(**{'filter.return_value': []}),
                  report_data={'ai_analysis': 'ĐÁNH GIÁ AI',
                               'agent_log': [{'action': 'Chạy sqlmap', 'status': 'DETECTED',
                                              'thought': 'kiểm SQLi', 'evidence': 'param id'}],
                               'cve_stats': None},
                  get_status_display=lambda: 'Hoàn tất')

        md = rm.build_markdown_report(scan)

        self.assertIn('Scan #99', md)
        self.assertIn('Nhật ký AI Agent', md)
        self.assertIn('Mức rủi ro tổng thể:** **CAO', md)   # sqli DETECTED -> CAO
        self.assertIn('| SQL Injection |', md)
        self.assertIn('ĐÁNH GIÁ AI', md)
        self.assertIn('Phát hiện & khuyến nghị', md)

    def test_no_detected_is_low_risk(self):
        from types import SimpleNamespace as NS
        from unittest import mock
        from django.utils import timezone
        import analyzer.report_md as rm
        rows = [NS(item_id='known_vulns', item_name='CVE', owasp='A06', tool='nuclei',
                   status='NOT_DETECTED', evidence='', command='', recommendation='')]

        class QS(list):
            def all(self):
                return list(self)
        scan = NS(pk=1, target='127.0.0.1', scan_method='checklist-noauth',
                  finished_at=None, created_at=timezone.now(), checklist_results=QS(rows),
                  findings=mock.Mock(**{'filter.return_value': []}),
                  report_data={}, get_status_display=lambda: 'Hoàn tất')
        md = rm.build_markdown_report(scan)
        self.assertIn('Mức rủi ro tổng thể:** **THẤP', md)


class ParseCookiePairsTests(SimpleTestCase):
    def test_parses_and_strips(self):
        import analyzer.views as views
        self.assertEqual(views._parse_cookie_pairs("security=low; PHPSESSID=abc"),
                         {"security": "low", "PHPSESSID": "abc"})

    def test_empty_and_malformed(self):
        import analyzer.views as views
        self.assertEqual(views._parse_cookie_pairs(""), {})
        self.assertEqual(views._parse_cookie_pairs("novalue; =bad; ok=1"), {"ok": "1"})


class NvdParseRangeTests(SimpleTestCase):
    def test_parse_extracts_version_range(self):
        item = {"cve": {"id": "CVE-2024-6387",
                        "descriptions": [{"lang": "en", "value": "race condition"}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH", "baseScore": 8.1}}]},
                        "configurations": [{"nodes": [{"cpeMatch": [{
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                            "versionStartIncluding": "8.5",
                            "versionEndExcluding": "9.8"}]}]}]}}
        rec = parse_cve_item(item)
        self.assertEqual(rec["version_start"], "8.5")
        self.assertEqual(rec["version_start_op"], "ge")
        self.assertEqual(rec["version_end"], "9.8")
        self.assertEqual(rec["version_end_op"], "lt")
        self.assertEqual(rec["product"], "openssh")
