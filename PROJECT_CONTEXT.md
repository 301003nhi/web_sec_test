# PROJECT_CONTEXT — Hệ thống kiểm thử Web tự động bằng AI Agent & MCP (Nhóm 4, PTIT)

> File lưu ngữ cảnh để phiên làm việc sau tiếp tục ĐÚNG vị trí đang dừng.
> KHÔNG chứa token/mật khẩu (các bí mật nằm ở `.env`, đã .gitignore).
> Cập nhật lần cuối: THÊM AI AGENT ReAct cho checklist (`run_checklist_agent`):
> LLM quan sát kết quả → chọn MỤC tiếp theo → chạy công cụ Kali → chấm trạng thái,
> lặp tới khi tự dừng; LLM lỗi → chạy tuần tự mục còn lại (dự phòng). Nhật ký agent
> (Suy nghĩ→Hành động→Kết quả) hiển thị trên Dashboard. Tái dùng nguyên `_run_item`.
> (Trước đó: xss_reflected dalfox --url; known_vulns nuclei tags scoped; pipeline MCP
> KaliMCPClient; RAG CVE; verify_cves() xác minh CVE thật qua nuclei/MCP Kali.)

## 0. AI AGENT ReAct (MỚI NHẤT — trọng tâm hiện tại)
- `analyzer/kali/checklist.py::run_checklist_agent(context, items=None, client=None, prompt="", on_step=None)`:
  vòng lặp **Suy nghĩ (LLM chọn mục qua `_agent_decide`) → Hành động (`_run_item`) → Quan sát
  (chấm 4 trạng thái)**, tối đa `len(items)+2` bước; agent tự trả `{"done":true}` khi đủ.
  Dự phòng: LLM lỗi hoặc chọn id sai ≥2 lần → chạy TUẦN TỰ mục còn lại. Trả thêm khóa
  `agent_log` = [{thought, action, item, tool, status, evidence}].
- `analyzer/views.py`: 3 hàm quét (`_noauth_scan`, `_cookie_scan`, `_auth_agent_scan`) +
  `_run_and_save` nay gọi `run_checklist_agent(context, client=reg.client, prompt=sec_prompt)`
  thay cho `select_items`+`run_checklist`; payload thêm `agent_log`. (`select_items`/`run_checklist`
  GIỮ NGUYÊN trong checklist.py, vẫn test được, dùng làm dự phòng/đơn vị.)
- `analyzer/templates/dashboard.html`: block "Nhật ký AI Agent" (`.agent-log`, trong nhánh
  `{% if sec_report.report %}`) hiển thị từng bước ReAct, ngay trên bảng Checklist chi tiết.
- Test: `analyzer/test_checklist.py::RunChecklistAgentTests` (4 test: chọn-rồi-dừng, LLM lỗi→tuần tự,
  chọn sai→tuần tự, không chạy trùng mục). `test_deepening` cập nhật patch sang `run_checklist_agent`.
  **103 test pass** (trừ `KaliServerGuardTests` cần Flask trên máy chạy), `manage.py check` sạch.
- ĐĂNG NHẬP + ĐIỀU HƯỚNG = AI AGENT (đã khôi phục `agent_runner.py`): `_auth_agent_scan` gọi
  `_agent_login_nav` → `FunctionalAgent.run_auth_security` (Playwright + LLM: đăng nhập theo
  user/pass, điều hướng tùy ứng theo prompt qua `_semantic_nav`/`_pick_link`), lấy cookie phiên.
  Agent lỗi/không ra cookie → lùi về `_simple_login` (requests + regex). Bước đăng nhập & điều
  hướng của agent được ghi vào ĐẦU `agent_log` (tool=browser) → Nhật ký AI Agent hiển thị trọn
  luồng: Đăng nhập → Điều hướng → chọn/chạy từng mục checklist.
- `_run_auth_pentest` (trang Dự án) vẫn dùng `_simple_login`. `scripts/benchmark_lab.py` import
  `agent_runner` → nay chạy lại được (file đã khôi phục).

## 1. Mục tiêu & yêu cầu tổng thể
- Hệ thống Django + AI Agent + công cụ Kali Linux để kiểm thử bảo mật web theo **checklist OWASP**, trong lab được phép (DVWA, OWASP Juice Shop).
- **Phần đang tập trung (nhiệm vụ của người dùng):** tầng **CHECKLIST BẢO MẬT SAU ĐĂNG NHẬP** — AI đọc prompt → chọn mục cần quét → chuẩn hoá tham số → gọi công cụ Kali → nhận kết quả → **chấm từng mục** theo bằng chứng → lưu DB → hiển thị Frontend.
- Nguyên tắc: chỉ host lab (loopback/IP private), có xác nhận "được phép", **không bịa DETECTED** khi chưa có bằng chứng thật.

## 2. Kiến trúc & luồng xử lý
```
AI Agent (Playwright/Chromium đăng nhập DVWA)  →  cookie phiên
        → Backend Django (WSL) dựng tham số + ánh xạ địa chỉ (_to_kali_url)
        → KaliClient  --(SSH tunnel 127.0.0.1:5000)-->  Kali Flask /api/command (có token)
        → Kali THỰC THI tool (sqlmap/dalfox/commix/nuclei/nikto/…)
        → stdout về Backend → parser từng tool → run_checklist chấm 4 trạng thái
        → save_checklist_result (DB: SecurityScan + ChecklistResult, project mặc định)
        → Frontend (dashboard.html: bảng 4 màu DƯỚI form + link "/scans/<id>/" xem bản lưu DB)
```
**VỊ TRÍ ĐÚNG:** Checklist chạy trong form **Dashboard → tab "Trinh sát & Bảo mật" →
"Kiểm thử bảo mật SAU ĐĂNG NHẬP (prompt)"** (hàm `_auth_agent_scan`). KHÔNG còn ở trang Dự án.
**Đã nối ĐỦ 11 bước (gồm bước 10 lưu DB)** và kiểm chứng END-TO-END qua browser: submit form →
sqlmap thật → DETECTED → bảng hiển thị + **SecurityScan #122 (checklist-auth) lưu DB**, trang
`/scans/122/` render ChecklistResult.
Bốn trạng thái mỗi mục: **DETECTED / NOT_DETECTED / INSUFFICIENT_EVIDENCE / EXECUTION_ERROR**.

### Môi trường mạng (QUAN TRỌNG)
- Backend chạy trong **WSL**, IP `172.28.245.115` (ĐỘNG — đổi khi WSL khởi động lại).
- **Kali VM (VMware)** IP `192.168.85.138`; Windows VMnet8 `192.168.85.1` (KHÔNG vào được DVWA).
- Kali Flask bind **127.0.0.1:5000**; Backend tới Kali qua **SSH tunnel** (`KALI_URL=http://127.0.0.1:5000`).
- DVWA ở `127.0.0.1:4280` (từ Backend) nhưng Kali vào qua `172.28.245.115:4280`; Juice `127.0.0.1:3000` (Kali vào qua reverse tunnel `127.0.0.1:3000`).
- Ánh xạ cổng→host-Kali bằng `KALI_LAB_MAP="4280=172.28.245.115,3000=127.0.0.1"` (trong `.env`).

## 3. Công nghệ & môi trường
- Django 6.0.7, SQLite (`db.sqlite3`), ChromaDB 1.5.9 (RAG), Ollama `qwen2.5:7b-instruct`, Playwright 1.63 (Chromium), MCP 1.30, requests 2.34.
- Kali: Flask server (`kali_vm/server.py`), tool: **sqlmap 1.9.2, dalfox v3.3.0, commix v4.0, nuclei, nikto, katana, hakrawler, arjun** (15/15 nhận diện ở `/health`).
- Chạy: Python 3.14 venv tại `.venv` (tạo trong WSL) — **chỉ chạy được bằng WSL**, không phải Python Windows.

## 4. Cấu trúc & chức năng file (trọng tâm Checklist)
- `analyzer/kali/checklist.py` — **LÕI CHECKLIST** (mới): `CHECKLIST` (7 mục) + `ChecklistStatus` (4) + `ScanContext` + `build_context()` (crawl + dò FORM GET lấy param, bỏ nmap) + `select_items(prompt)` (AI chọn mục) + `run_checklist()` + `interpret_*` (chấm) + `_post_form_data()` (form POST cho commix) + `_get_form_urls()` (form GET→URL `?param`, app-agnostic) + `_run_item()` / `_run_cmd_injection()` / `_cmdi_probe()`.
- `analyzer/agent_runner.py` — `FunctionalAgent.run_auth_security()` (đăng nhập + điều hướng + cookie); **`_semantic_nav()`/`_pick_link()`** (điều hướng tùy ứng: LLM chọn link theo ý định, không hardcode); `_deterministic_nav()` (khi dán URL); `cookies_to_header()`.
- `analyzer/models.py` — model **`ChecklistResult`** (FK SecurityScan) + migration `0002` **GIỮ LẠI** nhưng hiện CHƯA dùng (form Dashboard render trực tiếp, không lưu DB). `persist.save_checklist_result()` cũng giữ, chưa gọi.
- `analyzer/views.py` — **`_auth_agent_scan(login_url, login_goal, sec_prompt)`** = NƠI TÍCH HỢP: đăng nhập→điều hướng→(nếu Kali online) `build_context` + `select_items(sec_prompt)` + `run_checklist` → lưu DB → trả `{ai_summary, findings, checklist, summary, report, selected_items, scan_id, scan_detail_url}`. Nếu Kali offline → fallback `ActiveScanner` (giữ nguyên). Helper: `_checklist_to_findings()` (chỉ DETECTED→finding), `_checklist_summary_text()` (đếm 4 trạng thái), **`_checklist_report()`** (TỔNG HỢP BÁO CÁO từ checklist đã có: mức rủi ro tổng thể suy từ severity DETECTED, thống kê 4 trạng thái, nhóm mục theo trạng thái, câu đánh giá tổng quan — KHÔNG chạy lại tool, không bịa). `_to_kali_url()` ánh xạ loopback→Kali.
- `analyzer/templates/dashboard.html` — **BÁO CÁO sau kiểm thử** (4 phần): (1) Đánh giá tổng quan + banner Mức rủi ro (CAO/TRUNG BÌNH/THẤP/none, CSS `.risk-*`), (2) **Thống kê kết quả kiểm thử** = thẻ NGANG (`.metric-row`/`.metric-card`, flex): Mục đã kiểm thử · Lỗ hổng phát hiện · Bằng chứng thu thập · Mức độ nghiêm trọng (chỉ khi có DETECTED) — số liệu từ `rp.metrics` (tính trong `_checklist_report`, không hardcode), (3) Checklist chi tiết (giữ bảng + 4 trạng thái), (4) Phát hiện & khuyến nghị khắc phục (card mỗi mục DETECTED) + ghi chú "chưa đủ kết luận" cho INSUFFICIENT/ERROR. Fallback giữ bản cũ khi Kali offline.
- **ĐÃ HOÀN TÁC (đặt nhầm ở trang Dự án):** xoá `_checklist_payload()`, `_run_auth_checklist()`, nhánh `project_pentest mode=='checklist'`, option "Checklist" + `checklistHtml` JS trong `project_detail.html`, block checklist trong `scan_detail.html`. (Giữ nguyên tab Quản lý dự án / Kiểm thử chức năng / mục Security / Trinh sát thụ động.)
- `analyzer/kali/client.py` — `KaliClient` gửi header `X-Auth-Token`.
- `kali_vm/server.py` — Flask gia cố: token bắt buộc, allowlist công cụ, guard **nhận biết dấu nháy** (phân biệt dữ liệu vs cú pháp shell), giới hạn mục tiêu lab (`KALI_ALLOWED_TARGETS`), `/health` liệt kê 15 tool.
- `analyzer/kali/exploitation_frameworks/commix.py` — nhận `cookie` + `--data` (form POST) + `-p <field>` + `timeout`; GIỮ heuristics (`--technique=c --skip-waf --skip-empty`), TIMEOUT mặc định 200s (checklist truyền bound 90s).
- `analyzer/kali/vuln_scanners/dalfox.py` — cờ **dalfox v3.3.0** (`--silence --workers --timeout --cookies`, nhiều URL positional).
- `analyzer/templates/dashboard.html` — bảng Checklist 4 trạng thái (`sec_report.checklist` + `sec_report.summary`) render ngay DƯỚI form "Kiểm thử bảo mật SAU ĐĂNG NHẬP"; CSS `.chk-*` tô màu theo trạng thái.
- `core/settings.py` — `KALI_URL`, `KALI_API_TOKEN`, `KALI_LAB_HOST`, `KALI_LAB_MAP` (đều từ env; default trung tính, đã bỏ IP cũ 192.168.56.x).
- `analyzer/agent_runner.py` — `FunctionalAgent.run_auth_security()` (đăng nhập + điều hướng + lấy cookie); `cookies_to_header()`.
- `analyzer/kali/orchestrator.py` — pipeline/agent cũ (dùng chung crawl/`_to...`/`_alive`). `analyzer/analysis.py` — RAG CVE (đối chiếu, chống bịa) + `verify_cves()` (nuclei -id qua Kali xác minh CVE thật) + `match_cves_for_scan()` (nay nhận kali_client → gọi verify).
- Script kiểm chứng (scratch, NGOÀI repo tại `D:\_rp\`): `real_one.py <item_id>` chạy 1 mục thật; `real_sqli_check.py`, `real_xss_check.py`, `dryrun_checklist.py`, `integration_checklist.py`.

## 5. Đã hoàn thành
- **TÍCH HỢP Checklist vào form Dashboard "Kiểm thử bảo mật SAU ĐĂNG NHẬP"** (`_auth_agent_scan`): tái dùng sqlmap/dalfox (chạy TRONG `run_checklist`, không trùng lặp), giữ nguyên login/điều hướng/giao tiếp Kali MCP + fallback offline. Bảng checklist render ngay dưới form. **105 unit test pass** (trừ KaliServerGuard cần Flask trên Kali), `manage.py check` sạch.
- **EXECUTION_ERROR cho MỌI interpret_* (sửa triệt để):**
  - `interpret_severity` (sqlmap/dalfox/nuclei full/nikto): nay kiểm `timed_out` → ERROR; `ok=False` + raw rỗng → ERROR; chỉ tool chạy xong mới kết luận NOT_DETECTED.
  - `dalfox.py`: truyền `timed_out` từ `client.run` (trước đây bị mất cờ → che timeout).
  - `interpret_commix` và `interpret_nuclei_tpl` đã xử lý từ trước.
  - **7 regression test mới:** `test_severity_timeout_*`, `test_severity_crash_*`, `test_nikto_timeout_*`, `test_nuclei_tpl_timeout_*`.
- **nuclei known_vulns (kali_base) cải thiện:**
  - Nay truyền cookie phiên → quét endpoint gated (vùng đã đăng nhập).
  - Quét THÊM param_urls (ngoài scan_url gốc) → tăng khả năng phủ template CVE.
  - Kết quả ghép từ nhiều URL (finding + raw), loại trùng.
- **Kiểm chứng THẬT từng mục trên DVWA (qua `_auth_agent_scan`, chạy 1 mục/lần, URL trang phù hợp):**
  - `sqli` (sqlmap) **DETECTED** · `xss_reflected` (dalfox, có POC) **DETECTED** · `missing_headers` (**nuclei scoped**) **DETECTED** · `server_misconfig` (nikto) **DETECTED** · `cookie_flags` (**nuclei scoped**) **DETECTED** (`cookies-without-secure`) · `cmd_injection` (**commix + curl-probe trên Kali**) **DETECTED** · `known_vulns` (nuclei full) **NOT_DETECTED** (chạy xong, không khớp template ≥low — ĐÚNG bản chất, KHÔNG bịa DETECTED).
  - **CẢ 7 MỤC đều thực thi qua Kali MCP (`client.run`→Kali `/api/command`), KHÔNG dùng module quét nội bộ.** SecurityTestEngine chỉ còn phục vụ tab Trinh sát thụ động.
  - **Đổi engine→Nuclei (xác minh THẬT):** `missing_headers` khớp `http-missing-security-headers` (CSP/HSTS/COEP…); `cookie_flags` khớp `cookies-without-secure` trên `login.php` (không gửi cookie). Chạy scoped `-id` (~3–4s/mục). Lệnh `nuclei …` lưu trong kết quả = bằng chứng chạy trên Kali. Không Set-Cookie → INSUFFICIENT. SecurityTestEngine chỉ còn cho tab Trinh sát thụ động.
  - **→ 6/7 DETECTED thật; nuclei NOT_DETECTED là chính xác.** Prompt MÔ TẢ (không URL), agent nav FAIL/không thấy param → mục kali_param trả **INSUFFICIENT_EVIDENCE** (không bịa NOT_DETECTED).
- **3 FIX cho kết quả demo chính xác:**
  - `cookie_flags`: `_run_engine` fetch KHÔNG kèm cookie + `allow_redirects=False` để soi `Set-Cookie` server cấp trên phản hồi 302 đầu → bắt được DVWA `PHPSESSID` thiếu Secure. Không có Set-Cookie → INSUFFICIENT.
  - `cmd_injection` (CẬP NHẬT — commix TRƯỚC, curl-probe SAU; cả hai qua Kali MCP, không module nội bộ): `_run_cmd_injection` chạy **commix** `-p <field>` + heuristics + bound 90s; **đo thực tế commix KHÔNG hội tụ trên DVWA exec** (ping -c 4 ~3s/req) → timeout → **probe benign `curl` TRÊN KALI** (`ip=…;echo <marker>`) xác nhận → DETECTED, tool `commix+curl-probe (Kali)` (~150s). commix hội tụ (nếu có) → tool `commix`. Cả hai timeout → EXECUTION_ERROR; không form/param → INSUFFICIENT.
  - commix timeout: `run_tool` truyền `timed_out`; `interpret_commix` map timeout → **EXECUTION_ERROR** (không che lỗi).
  - Unit test mới: `test_commix_timeout_is_execution_error`, `test_cmdi_inject_body_*`.
- **BÁO CÁO sau kiểm thử (mới):** phát triển từ kết quả checklist đã có (không chạy lại tool, không bịa) — `_checklist_report()` + block 4 phần trong `dashboard.html`. Kiểm chứng END-TO-END qua browser: scan #123 → banner "Mức rủi ro tổng thể: CAO", overview "xác nhận 1 vấn đề (High+)", thống kê 4 trạng thái, card phát hiện SQLi + khuyến nghị, lưu DB `/scans/123/`.
- Tầng Checklist 7 mục + 4 trạng thái + AI chọn mục (lõi `checklist.py` giữ nguyên, tái dùng).
- **ĐIỀU HƯỚNG TÙY ỨNG theo prompt (AI Agent, không hardcode) — ĐÃ LÀM:**
  - `agent_runner.py::_semantic_nav` + `_pick_link`: mỗi bước cho LLM **chọn 1 link khớp Ý ĐỊNH** (ngữ nghĩa, hiểu cả phủ định) từ các link THẬT của trang → click → tối đa 3 hop; fallback `_loop` tự do nếu không chọn được. Nối vào `run_auth_security` nhánh prompt-mô-tả. App-agnostic (khác `_keyword_nav` cũ đã gỡ vì khớp chuỗi thô).
  - `checklist.py::_get_form_urls` (A/C): sau khi tới trang chức năng, fetch trang bằng cookie (Kali curl) → dò **FORM GET** → dựng URL `?param` (vd `?id=1&Submit=Submit`, `?name=1`). Nối vào `build_context` → cung cấp bề mặt tấn công dù prompt chỉ là mô tả (param DVWA lộ qua form, không phải link crawl).
  - **Kiểm chứng THẬT (prompt MÔ TẢ, KHÔNG URL):** "Vào mục SQL Injection…" → điều hướng PASS → `sqli` **DETECTED**; "Kiểm tra XSS phản hồi…" → `xss_reflected` **DETECTED**; qua Web UI scan #128 (SQLi DETECTED, báo cáo đầy đủ). Kali KHÔNG phải sửa.
- Gia cố Kali server: token (401 nếu thiếu), allowlist tool (403 lệnh lạ), lab-only (403 public), guard quote-aware.
- Hạ tầng: SSH tunnel + `KALI_LAB_MAP` + `KALI_ALLOWED_TARGETS`; bỏ hardcode 192.168.56.x.
- **Kiểm chứng THẬT trên DVWA (7/7 mục đã chạy, công cụ chạy trên Kali):**
  - SQL Injection (sqlmap) → **DETECTED** — scan #112
  - Reflected XSS (dalfox v3) → **DETECTED** — scan #114
  - Missing Headers (engine) → **DETECTED** — scan #117
  - Server Misconfig (nikto) → **DETECTED** — scan #120
  - Command Injection (commix) → NOT_DETECTED (timeout) — scan #115/#116
  - Cookie Flags (engine) → NOT_DETECTED — scan #118
  - Known CVE (nuclei) → NOT_DETECTED — scan #119
  - (scan #111 = mock; #113 = XSS trước khi vá dalfox — bỏ qua)

## 6. Đang triển khai dở
- **verify_cves() — xác minh CVE từ RAG trên mục tiêu thật:**
  - `analyzer/analysis.py::verify_cves(url, cve_ids, client, timeout)` gom CVE-ID thành 1 lệnh `nuclei -id cve1,cve2,...` qua MCP Kali → trả dict `{cve_id: {verified, evidence}}`.
  - `match_cves_for_scan()` nay nhận thêm `kali_client` + `scan_url`; khi có → gọi `verify_cves` sau RAG matching → confidence=TOOL_VERIFIED (nuclei xác nhận) hoặc VERSION_INFERRED (chỉ suy từ phiên bản).
  - `persist.py::save_orchestrator_result()` truyền Kali client xuống `match_cves_for_scan`.
  - **Dữ liệu RAG:** 942 CVE (sau dedup) = 560 cũ + ~393 mới (2018–2026) từ NVD API v2.0.
    Sản phẩm mới: Apache httpd 2.4.x (50), PHP 7.x/8.x (50), MySQL (40), MariaDB (30), nginx (15), WordPress (40), phpMyAdmin (30), OpenSSL (40), jQuery (9), Tomcat (40), Log4j (19), Node.js (30).
    JSON mới: `cve_*_modern.json` trong `analyzer/knowledge_base/cve_data/`.
  - 30/30 test pass, chưa commit.

## 7. Lỗi hiện tại — nguyên nhân — khắc phục
1. **commix timeout (cmd_injection)** — ĐÃ SỬA HOÀN TOÀN:
   - commix v4 vẫn vượt timeout trên DVWA → **curl-probe fallback** (1 request benign `ip=…;echo <marker>`) xác nhận → **DETECTED**. commix timeout → EXECUTION_ERROR (không che lỗi).
2. **Timeout/lỗi tool bị chấm NOT_DETECTED (che lỗi)** — ĐÃ SỬA:
   - `interpret_severity` (sqlmap/dalfox/nuclei/nikto) nay kiểm tra `timed_out` → EXECUTION_ERROR; `ok=False` + raw rỗng → EXECUTION_ERROR. Tool chạy xong bình thường mới kết luận NOT_DETECTED.
   - `dalfox.py` nay truyền `timed_out` từ `client.run` (trước đây bị mất cờ).
   - `interpret_commix` và `interpret_nuclei_tpl` đã kiểm `timed_out` từ trước.
   - 7 regression test mới đảm bảo mọi interpret_* đều KHÔNG che timeout/crash.
3. **cookie_flags** — ĐÃ SỬA (từ trước): nuclei scoped trên trang cấp cookie → DETECTED.
4. **nuclei known_vulns** — ĐÃ SỬA:
   - Nay quét VỚI cookie phiên + scoped `-tags cve,exposure` (tránh toàn bộ template → timeout).
   - Timeout riêng 180s (trước 360s × nhiều URL tuần tự → quá lâu).
   - Chỉ quét base URL (headers/cookies đã có mục riêng; param_urls do tool riêng phủ).
   - **DETECTED** trên DVWA (phpinfo-files exposure).
5. **dalfox xss_reflected** — ĐÃ SỬA:
   - dalfox v3.2 (Rust rewrite) yêu cầu `--url <URL>` flag thay vì positional.
   - Cũ: `dalfox url 'URL' ...` → lỗi usage (rc=2, no output → EXECUTION_ERROR).
   - Mới: `dalfox url --url 'URL' ...` → chạy đúng → **DETECTED** XSS trên DVWA.
6. **MCP pipeline** — ĐÃ NỐI:
   - `KaliMCPClient` thay `KaliClient` (MCP/SSE transport, `run_command` tool).
   - Kali server: `mcp_server.py` (FastMCP 4.2.7) chạy 192.168.56.102:5000.
   - RAG CVE store rebuilt: 942 CVE documents (40 JSON files, 953 records, 11 dedup). Thêm 12 file `cve_*_modern.json` (2018–2026) từ NVD API v2.0.

## 8. Quyết định kỹ thuật đã thống nhất
- Checklist định nghĩa trong **Python module** + lưu kết quả bằng **model DB mới `ChecklistResult`** (giữ nguyên DB cũ, chỉ thêm bảng).
- AI **chọn mục từ prompt** rồi **chạy deterministic** mỗi mục (1 mục = 1 tool cố định).
- Kết nối Backend↔Kali: **SSH tunnel (A)** + Kali bind 127.0.0.1; **xác thực token** `X-Auth-Token`; **allowlist tool + lab-only** ở server; guard **nhận biết dấu nháy**.
- Ánh xạ địa chỉ theo **cổng** (`KALI_LAB_MAP`) vì DVWA/Juice ở host khác nhau từ Kali.
- Kiểm chứng DVWA: chạy **từng mục một** (không gộp), không mock khi xác minh thật.

## 9. Lệnh cài đặt / khởi chạy / kiểm thử
Tất cả chạy qua **WSL** (đường dẫn `/mnt/d/DoAn_WebSec/web_sec_test`):
```bash
# (A) Trên KALI: chạy server gia cố (đặt token + allowlist mục tiêu; token KHÔNG ghi ở đây)
export KALI_API_TOKEN="<đặt-token-bí-mật>"
export KALI_ALLOWED_TARGETS="172.28.245.115"     # IP WSL hiện tại (DVWA); cập nhật nếu WSL đổi IP
python3 server.py --ip 127.0.0.1 --port 5000

# (B) Trên WSL: SSH tunnel tới Kali
ssh -fN -L 5000:127.0.0.1:5000 kali@192.168.85.138

# (C) .env của Backend (WSL) cần có (KHÔNG commit token):
#   KALI_URL=http://127.0.0.1:5000
#   KALI_API_TOKEN=<giống hệt token trên Kali>
#   KALI_LAB_MAP=4280=172.28.245.115,3000=127.0.0.1
#   KALI_LAB_HOST=127.0.0.1

# (D) Chạy Django (khởi động chậm ~15s do import chromadb/playwright)
cd /mnt/d/DoAn_WebSec/web_sec_test
./.venv/bin/python manage.py migrate
./.venv/bin/python manage.py runserver 127.0.0.1:8000 --noreload

# (E) Lab Docker: DVWA http://127.0.0.1:4280 (Security=low, admin/password) ; Juice http://127.0.0.1:3000

# (F) Kiểm tra kết nối có xác thực
curl -s http://127.0.0.1:8000/api/kali-status/        # mong ok:true, auth_required:true, 15 tools

# (G) Test
./.venv/bin/python manage.py check
./.venv/bin/python manage.py test analyzer            # 105 test (+ KaliServerGuard cần Flask)

# (H) Chạy THẬT 1 mục checklist trên DVWA (script scratch ở D:\_rp, NGOÀI repo):
#   item_id ∈ sqli|xss_reflected|cmd_injection|missing_headers|cookie_flags|known_vulns|server_misconfig
./.venv/bin/python -u /mnt/d/_rp/real_one.py missing_headers
```
> Nếu WSL đổi IP (khác 172.28.245.115): cập nhật `KALI_LAB_MAP` (.env) và `KALI_ALLOWED_TARGETS` (Kali).

## 10. Việc tiếp theo (ưu tiên giảm dần)
1. ~~Dứt điểm Command Injection~~ ✅ (curl-probe fallback + EXECUTION_ERROR cho timeout)
2. ~~Phân biệt EXECUTION_ERROR vs NOT_DETECTED~~ ✅ (interpret_severity/commix/nuclei_tpl đều kiểm timed_out/ok)
3. ~~Cải thiện cookie_flags & nuclei~~ ✅ (nuclei scoped + quét authenticated + multi-URL)
4. Chạy **luồng chuẩn đầy đủ qua Web UI** để demo end-to-end (code đã sẵn sàng, chưa kiểm chứng browser).
5. (Tuỳ chọn) Đồng bộ dữ liệu phiên bản dịch vụ → RAG CVE; dọn `cve_matcher.py` cũ (lỗi field) nếu còn dùng.

## 11. Vị trí mã nguồn đang làm việc
- Trọng tâm: `analyzer/kali/checklist.py` (`run_checklist`, `_run_item`, `interpret_*`, `_post_form_data`) và `analyzer/views.py` (**`_auth_agent_scan`** — điểm tích hợp, `_checklist_to_findings`, `_checklist_summary_text`, `_to_kali_url`) + `analyzer/templates/dashboard.html` (bảng checklist).
- Các interpret_* đã hoàn chỉnh (tất cả kiểm timed_out/ok). `_run_item` kali_base (nuclei known_vulns) nay truyền cookie + scoped tags.
- Pipeline dùng **KaliMCPClient** (MCP/SSE) thay KaliClient (REST). Kali server: `kali_vm/mcp_server.py`.
- dalfox.py: dùng `--url` flag (v3.2 Rust). nuclei.py: thêm `tags`+`timeout` param.
- `analyzer/analysis.py`: thêm `verify_cves()` (nuclei -id qua MCP) + `match_cves_for_scan()` nhận `kali_client`/`scan_url` để xác minh CVE thật trên target.

## 12. Tiến độ tích hợp AI Agent & chấm checklist (ghi chú chi tiết)
- **AI Agent đăng nhập:** `FunctionalAgent.run_auth_security` (browser_tools/Playwright) → đăng nhập DVWA, đặt `security=low`, trả cookie phiên. Đã xác minh PASS, cookie dùng được cross-host (127.0.0.1 ↔ 172.28.245.115 cùng DVWA).
- **AI chọn công cụ/mục:** `checklist.select_items(prompt)` gọi Ollama (JSON `{"items":[...]}`), lỗi/không rõ → chạy tất cả. Mỗi mục ánh xạ **cố định** 1 tool (sqli→sqlmap, xss→dalfox, cmd→commix+probe, **headers→nuclei**, **cookie→nuclei**, cve→nuclei, misconfig→nikto).
- **Chuẩn hoá & truyền tham số xuống Kali:** `_run_item` dựng input theo `kind`:
  - `kali_param` (sqlmap/dalfox/commix): URL có tham số (từ `param_urls`) + cookie; commix thêm `--data` (dò form POST qua `_post_form_data`).
  - `kali_base` nuclei (known_vulns): `scan_url` + `param_urls` (đã `_to_kali_url`) + cookie phiên → quét authenticated multi-URL.
  - `kali_base` nikto (server_misconfig): `scan_url` (đã `_to_kali_url`), nikto không nhận cookie.
  - **`nuclei_headers`**: nuclei SCOPED `-id http-missing-security-headers,weak-hsts-detect,weak-csp-detect` trên `scan_url` + cookie phiên (`-H "Cookie:…"`), `-severity info,…`. Template khớp → DETECTED.
  - **`nuclei_cookies`**: trước tiên `_has_set_cookie(login_url)` (curl -i, KHÔNG cookie) — không có Set-Cookie → **INSUFFICIENT**; có thì nuclei SCOPED `-id cookies-without-secure,cookies-without-httponly,missing-cookie-samesite-strict` trên `login_url` (không cookie). Chốt: cookie_flags soi trên trang CẤP cookie, không hardcode login.php (lấy từ `context.login_url` = `_to_kali_url(login_url)` người dùng nhập).
  - (SecurityTestEngine KHÔNG còn dùng cho checklist — **chỉ giữ cho tab Trinh sát THỤ ĐỘNG**.)
  - Lệnh gửi qua `KaliClient.run` (token) → Kali `/api/command` (allowlist + lab-guard) → thực thi. **Kali MCP KHÔNG phải sửa** (guard allowlist theo tên chương trình, cho qua `-id/-H`; template đã cài sẵn).
- **Nhận kết quả & parser:** mỗi tool có `_parse(stdout)` → `findings`; raw lưu kèm.
- **Chấm checklist:** `interpret(item,res)` → 4 trạng thái; `run_checklist` tổng hợp `summary`. `save_checklist_result` ghi DB; payload trả Frontend render bảng.
- **Đã chứng minh công cụ chạy THẬT trên Kali:** tool không có trên WSL backend; version (sqlmap 1.9.2 / dalfox 3.3.0) trả về từ Kali; lệnh lưu trong `ChecklistResult.command`.
