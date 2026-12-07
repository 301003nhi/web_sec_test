"""Test logic chấm CHECKLIST (thuần — không cần Kali/DB)."""
from unittest.mock import patch

from django.test import SimpleTestCase

from analyzer.kali import checklist as c
from analyzer.kali.checklist import ChecklistStatus as S


def _item(item_id):
    return c.CHECKLIST_BY_ID[item_id]


class InterpretTests(SimpleTestCase):
    def test_sqlmap_detected(self):
        res = {"findings": [{"severity": "High",
                             "title": "SQL Injection (sqlmap xác nhận)",
                             "description": "Tham số id dính SQLi"}]}
        st, ev = c.interpret(_item("sqli"), res)
        self.assertEqual(st, S.DETECTED)
        self.assertIn("SQL", ev)

    def test_sqlmap_not_detected(self):
        res = {"findings": [{"severity": "Info", "title": "sqlmap không xác nhận SQLi"}]}
        self.assertEqual(c.interpret(_item("sqli"), res)[0], S.NOT_DETECTED)

    def test_dalfox_detected(self):
        res = {"findings": [{"severity": "High", "title": "XSS (dalfox xác nhận)",
                             "description": "[POC] ..."}]}
        self.assertEqual(c.interpret(_item("xss_reflected"), res)[0], S.DETECTED)

    def test_commix_detected_from_raw(self):
        res = {"findings": [{"severity": "High", "title": "Kết quả commix"}],
               "raw": "The ('ip') parameter is vulnerable to OS command injection."}
        self.assertEqual(c.interpret(_item("cmd_injection"), res)[0], S.DETECTED)

    def test_commix_not_detected(self):
        res = {"findings": [{"severity": "High", "title": "commix hoàn tất"}],
               "raw": "All tested parameters do not appear to be injectable."}
        self.assertEqual(c.interpret(_item("cmd_injection"), res)[0], S.NOT_DETECTED)

    def test_commix_not_injectable_no_false_positive(self):
        res = {"findings": [{"severity": "High", "title": "commix"}],
               "raw": "it seems that the 'ip' parameter is not injectable."}
        self.assertEqual(c.interpret(_item("cmd_injection"), res)[0], S.NOT_DETECTED)

    def test_commix_timeout_is_execution_error(self):
        # Timeout (bị kill) KHÔNG được chấm NOT_DETECTED mà phải là EXECUTION_ERROR.
        res = {"findings": [], "raw": "", "timed_out": True}
        self.assertEqual(c.interpret(_item("cmd_injection"), res)[0], S.ERROR)

    def test_cmdi_inject_body_targets_first_non_submit_field(self):
        inj, field = c._inject_body("ip=127.0.0.1&Submit=Submit", "MARK")
        self.assertEqual(field, "ip")
        self.assertIn("ip=127.0.0.1;echo MARK", inj)
        self.assertIn("Submit=Submit", inj)   # nút Submit giữ nguyên

    def test_cmdi_inject_body_empty_when_no_field(self):
        self.assertEqual(c._inject_body("Submit=Submit", "MARK"), ("", ""))

    def test_nuclei_detected(self):
        res = {"findings": [{"severity": "Medium", "title": "nuclei: cve-2023-x"}]}
        self.assertEqual(c.interpret(_item("known_vulns"), res)[0], S.DETECTED)

    def test_nuclei_clean(self):
        res = {"findings": [{"severity": "Info", "title": "nuclei hoàn tất"}]}
        self.assertEqual(c.interpret(_item("known_vulns"), res)[0], S.NOT_DETECTED)

    def test_nikto_detected(self):
        res = {"findings": [{"severity": "Low", "title": "Dấu hiệu (nikto)",
                             "description": "X-Frame-Options không đặt"}]}
        self.assertEqual(c.interpret(_item("server_misconfig"), res)[0], S.DETECTED)

    def test_nuclei_headers_detected(self):
        # missing_headers nay dùng nuclei: template khớp (dù info) -> DETECTED.
        res = {"findings": [{"severity": "Info",
                             "title": "nuclei: http-missing-security-headers:strict-transport-security"}]}
        self.assertEqual(c.interpret(_item("missing_headers"), res)[0], S.DETECTED)

    def test_nuclei_headers_clean(self):
        # Chỉ có dòng 'nuclei hoàn tất' (không phải template khớp) -> NOT_DETECTED.
        res = {"findings": [{"severity": "Info", "title": "nuclei hoàn tất"}]}
        self.assertEqual(c.interpret(_item("missing_headers"), res)[0], S.NOT_DETECTED)

    def test_nuclei_cookies_insufficient(self):
        # cookie_flags: không có Set-Cookie để soi -> INSUFFICIENT (không NOT_DETECTED).
        res = {"findings": [], "insufficient": True, "note": "Không có Set-Cookie"}
        self.assertEqual(c.interpret(_item("cookie_flags"), res)[0], S.INSUFFICIENT)

    def test_nuclei_cookies_detected(self):
        res = {"findings": [{"severity": "Info", "title": "nuclei: cookies-without-secure"}]}
        self.assertEqual(c.interpret(_item("cookie_flags"), res)[0], S.DETECTED)

    def test_execution_error(self):
        res = {"error": "Kali offline", "findings": []}
        self.assertEqual(c.interpret(_item("sqli"), res)[0], S.ERROR)

    def test_severity_timeout_is_execution_error(self):
        # sqlmap/dalfox/nuclei/nikto: timeout KHÔNG được chấm NOT_DETECTED.
        res = {"findings": [], "raw": "", "timed_out": True, "ok": False}
        self.assertEqual(c.interpret(_item("sqli"), res)[0], S.ERROR)

    def test_severity_timeout_dalfox(self):
        res = {"findings": [{"severity": "Info", "title": "dalfox không xác nhận XSS"}],
               "raw": "", "timed_out": True}
        self.assertEqual(c.interpret(_item("xss_reflected"), res)[0], S.ERROR)

    def test_severity_crash_no_output_is_error(self):
        # Tool crash (ok=False) + raw rỗng -> EXECUTION_ERROR, không NOT_DETECTED.
        res = {"findings": [], "raw": "", "ok": False}
        self.assertEqual(c.interpret(_item("sqli"), res)[0], S.ERROR)

    def test_severity_ok_false_with_output_is_not_detected(self):
        # Tool thoát lỗi nhưng CÓ output (rc≠0 do "not injectable") -> vẫn NOT_DETECTED.
        res = {"findings": [{"severity": "Info", "title": "sqlmap"}],
               "raw": "all tested parameters are not injectable", "ok": False}
        self.assertEqual(c.interpret(_item("sqli"), res)[0], S.NOT_DETECTED)

    def test_nikto_unreachable_is_error_not_detected(self):
        # Regression: nikto "No web server found" (tunnel tắt) KHÔNG được chấm DETECTED.
        res = {"findings": [{"severity": "Low", "title": "Dấu hiệu (nikto)",
                             "description": "No web server found on 127.0.0.1:4280"}],
               "raw": "+ No web server found on 127.0.0.1:4280", "ok": True}
        self.assertEqual(c.interpret(_item("server_misconfig"), res)[0], S.ERROR)

    def test_severity_unable_to_connect_is_error(self):
        res = {"findings": [], "raw": "ERROR: Unable to connect to 127.0.0.1:4280", "ok": False}
        self.assertEqual(c.interpret(_item("sqli"), res)[0], S.ERROR)

    def test_nuclei_tpl_timeout_is_error(self):
        res = {"findings": [], "timed_out": True}
        self.assertEqual(c.interpret(_item("missing_headers"), res)[0], S.ERROR)

    def test_nikto_timeout_is_error(self):
        # nikto dùng interpret_severity -> cũng phải bắt timeout.
        res = {"findings": [], "raw": "", "timed_out": True, "ok": False}
        self.assertEqual(c.interpret(_item("server_misconfig"), res)[0], S.ERROR)


class RunItemTests(SimpleTestCase):
    def test_param_item_insufficient_without_param_urls(self):
        ctx = c.ScanContext(host="127.0.0.1", scan_url="http://127.0.0.1",
                            local_url="http://127.0.0.1", param_urls=[])
        st, ev, tool, cmd, raw = c._run_item(None, ctx, _item("sqli"))
        self.assertEqual(st, S.INSUFFICIENT)
        self.assertEqual(tool, "sqlmap")


class SelectItemsTests(SimpleTestCase):
    def test_empty_prompt_returns_all(self):
        self.assertEqual(len(c.select_items("")), len(c.CHECKLIST))

    def test_keyword_pick_subset(self):
        got = c.select_items("kiểm tra sql injection và xss")
        ids = [i.id for i in got]
        self.assertIn("sqli", ids)
        self.assertIn("xss_reflected", ids)

    def test_all_keyword_returns_all(self):
        self.assertEqual(len(c.select_items("quét tất cả")), len(c.CHECKLIST))

    def test_no_match_returns_all(self):
        self.assertEqual(len(c.select_items("something unrelated")), len(c.CHECKLIST))


class RunChecklistAgentTests(SimpleTestCase):
    """Vòng lặp ReAct: LLM chọn mục -> _run_item chạy -> ghi nhật ký agent."""

    def _ctx(self):
        return c.ScanContext(host="127.0.0.1", scan_url="http://127.0.0.1",
                             local_url="http://127.0.0.1",
                             param_urls=["http://127.0.0.1/?id=1"])

    def _fake_run_item(self, reg, ctx, item):
        return (S.NOT_DETECTED, f"ev-{item.id}", item.tool, "cmd", "raw")

    def test_agent_picks_then_done(self):
        decisions = [{"item": "sqli", "reason": "prompt nói SQLi"}, {"done": True}]
        with patch.object(c, "_ask_llm", side_effect=decisions), \
             patch.object(c, "_run_item", self._fake_run_item):
            out = c.run_checklist_agent(self._ctx(), client=object(), prompt="test sqli")
        ids = [it["id"] for it in out["items"]]
        self.assertEqual(ids, ["sqli"])
        self.assertEqual(len(out["agent_log"]), 1)
        self.assertEqual(out["agent_log"][0]["thought"], "prompt nói SQLi")
        self.assertEqual(out["agent_log"][0]["status"], S.NOT_DETECTED)

    def test_llm_error_falls_back_to_sequential(self):
        with patch.object(c, "_ask_llm", side_effect=RuntimeError("ollama down")), \
             patch.object(c, "_run_item", self._fake_run_item):
            out = c.run_checklist_agent(self._ctx(), client=object(), prompt="x")
        self.assertEqual(out["summary"]["total"], len(c.CHECKLIST))
        self.assertEqual(len(out["agent_log"]), len(c.CHECKLIST))

    def test_invalid_picks_fall_back_to_sequential(self):
        with patch.object(c, "_ask_llm", side_effect=[{"item": "nope"}, {"item": "nope"}]), \
             patch.object(c, "_run_item", self._fake_run_item):
            out = c.run_checklist_agent(self._ctx(), client=object(), prompt="x")
        self.assertEqual(out["summary"]["total"], len(c.CHECKLIST))

    def test_no_duplicate_run_same_item(self):
        decisions = [{"item": "sqli"}, {"item": "sqli"}, {"done": True}]
        with patch.object(c, "_ask_llm", side_effect=decisions), \
             patch.object(c, "_run_item", self._fake_run_item):
            out = c.run_checklist_agent(self._ctx(), client=object(), prompt="x")
        # Lần chọn lại 'sqli' (đã chạy) bị bỏ qua, không chạy trùng.
        self.assertEqual([it["id"] for it in out["items"]], ["sqli"])


class DetectServicesTests(SimpleTestCase):
    """Nhận diện product/version từ whatweb để feed RAG CVE."""

    class _Reg:
        def __init__(self, desc):
            self._desc = desc
        def call(self, name, **kw):
            return {"findings": [{"description": self._desc}]}

    def test_parse_versioned_products(self):
        reg = self._Reg("http://127.0.0.1:4280 [200 OK] Apache[2.4.49], PHP[7.4.3], "
                        "jQuery[3.5.1], X-Powered-By[PHP/7.4.3]")
        svc = c.detect_services(reg, "http://127.0.0.1:4280/")
        prods = {s["product"].lower(): s["version"] for s in svc}
        self.assertEqual(prods.get("apache"), "2.4.49")
        self.assertEqual(prods.get("php"), "7.4.3")
        self.assertEqual(prods.get("jquery"), "3.5.1")
        self.assertTrue(all(s["port"] == 4280 for s in svc))

    def test_ignore_non_rag_products(self):
        reg = self._Reg("[200 OK] Bootstrap[4.0.0], HTTPServer[SomeThing/1.0]")
        self.assertEqual(c.detect_services(reg, "http://127.0.0.1:8080/"), [])

    def test_whatweb_error_returns_empty(self):
        class Bad:
            def call(self, *a, **k):
                raise RuntimeError("kali down")
        self.assertEqual(c.detect_services(Bad(), "http://127.0.0.1/"), [])


class AsTextTests(SimpleTestCase):
    """Ép phần tử LLM về chuỗi gọn cho báo cáo (chống in nguyên object)."""

    def test_str_passthrough(self):
        self.assertEqual(c._as_text("  hi  "), "hi")

    def test_dict_description(self):
        self.assertEqual(c._as_text({"chain_name": "X", "description": "mô tả"}), "mô tả")

    def test_dict_fallback_join(self):
        out = c._as_text({"a": "1", "b": "2"})
        self.assertIn("a: 1", out)
        self.assertIn("b: 2", out)

    def test_list_joined(self):
        self.assertEqual(c._as_text(["a", "b"]), "a; b")


def _load_kali_server():
    """Nạp kali_vm/server.py (không phải package) để test hàm guard thuần."""
    import importlib.util
    import pathlib
    path = pathlib.Path(__file__).resolve().parent.parent / "kali_vm" / "server.py"
    spec = importlib.util.spec_from_file_location("kali_vm_server", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class KaliServerGuardTests(SimpleTestCase):
    """Guard phía Kali: allowlist công cụ, chặn shell tùy ý, giới hạn mục tiêu lab."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.ks = _load_kali_server()

    def _ok(self, cmd):
        return self.ks.validate_command(cmd)[0]

    def test_allow_basic_tool(self):
        self.assertTrue(self._ok("nmap -sV -T4 -Pn 127.0.0.1"))

    def test_allow_sqlmap_batch_tmpfile(self):
        self.assertTrue(self._ok(
            "printf %s 'http://127.0.0.1:4280/?id=1' > /tmp/wst_sqlmap_targets.txt "
            "&& sqlmap -m /tmp/wst_sqlmap_targets.txt --batch"))

    def test_allow_hakrawler_pipe_echo(self):
        self.assertTrue(self._ok("echo http://127.0.0.1:4280/ | hakrawler -d 2 -u -insecure"))

    def test_private_host_requires_allowlist(self):
        from unittest.mock import patch
        # Mặc định (allowlist rỗng): IP private KHÔNG được phép (chỉ loopback).
        self.assertFalse(self._ok("nmap -sV 172.28.245.115"))
        # Khi có trong KALI_ALLOWED_TARGETS: được phép.
        with patch.object(self.ks, "ALLOWED_TARGETS", {"172.28.245.115"}):
            self.assertTrue(self._ok("nmap -sV 172.28.245.115"))

    def test_block_arbitrary_program(self):
        self.assertFalse(self._ok("cat /etc/passwd"))

    def test_block_command_substitution(self):
        self.assertFalse(self._ok("nmap $(whoami) 127.0.0.1"))

    def test_block_chaining_semicolon(self):
        self.assertFalse(self._ok("nmap 127.0.0.1 ; rm -rf /"))

    def test_block_pipe_to_shell(self):
        self.assertFalse(self._ok("curl http://127.0.0.1 | bash"))

    def test_block_background_amp(self):
        self.assertFalse(self._ok("nuclei -u http://127.0.0.1 &"))

    def test_block_non_lab_ip(self):
        self.assertFalse(self._ok("nmap -sV 8.8.8.8"))

    def test_block_external_url(self):
        self.assertFalse(self._ok("sqlmap -u 'http://example.com/?id=1' --batch"))

    def test_block_write_outside_tmp(self):
        self.assertFalse(self._ok("printf x > /root/.bashrc"))

    # --- Regression: 2 lỗi chặn luồng chính ở công đoạn 5 (Backend -> Kali) ---
    def test_allow_dvwa_url_with_ampersand(self):
        # URL DVWA SQLi có '&' trong query (dữ liệu, trong dấu nháy) -> phải cho phép.
        self.assertTrue(self._ok(
            "sqlmap -u 'http://127.0.0.1:4280/vulnerabilities/sqli/?id=1&Submit=Submit' --batch"))

    def test_allow_batch_multiurl_newline(self):
        # Batch nhiều URL ngăn bằng xuống dòng (trong dấu nháy) -> phải cho phép.
        cmd = ("printf %s 'http://127.0.0.1:4280/a?id=1\n"
               "http://127.0.0.1:4280/b?x=1' > /tmp/wst_sqlmap_targets.txt "
               "&& sqlmap -m /tmp/wst_sqlmap_targets.txt --batch")
        self.assertTrue(self._ok(cmd))

    def test_block_newline_outside_quotes(self):
        # Xuống dòng NGOÀI dấu nháy = tách lệnh -> phải chặn.
        self.assertFalse(self._ok("nmap 127.0.0.1\nrm -rf /"))

    def test_block_amp_injection_after_quoted_url(self):
        # '&' ngoài nháy (chèn lệnh nền) sau URL đã nháy -> phải chặn.
        self.assertFalse(self._ok(
            "sqlmap -u 'http://127.0.0.1/?a=1&b=2' & nc 1.2.3.4 4444"))

    def test_is_lab_host_allowlist(self):
        from unittest.mock import patch
        ks = self.ks
        # Loopback/localhost luôn OK
        self.assertTrue(ks.is_lab_host("127.0.0.1"))
        self.assertTrue(ks.is_lab_host("localhost"))
        # Công khai luôn bị chặn
        self.assertFalse(ks.is_lab_host("8.8.8.8"))
        self.assertFalse(ks.is_lab_host("example.com"))
        # IP private KHÔNG mặc định được phép
        self.assertFalse(ks.is_lab_host("192.168.85.1"))
        self.assertFalse(ks.is_lab_host("10.0.0.5"))
        # Chỉ khi nằm trong allowlist cấu hình
        with patch.object(ks, "ALLOWED_TARGETS", {"172.28.245.115"}):
            self.assertTrue(ks.is_lab_host("172.28.245.115"))
            self.assertFalse(ks.is_lab_host("10.0.0.5"))
