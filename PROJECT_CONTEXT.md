# PROJECT_CONTEXT — Hệ thống kiểm thử Web tự động bằng AI Agent & MCP (Nhóm 4, PTIT)

> File lưu ngữ cảnh để phiên làm việc sau tiếp tục ĐÚNG vị trí đang dừng.
> KHÔNG chứa token/mật khẩu (các bí mật nằm ở `.env`, đã .gitignore).
> **Cập nhật lần cuối: 2026-12-08** — rà soát lại TOÀN BỘ mã nguồn (nhánh `pmh`,
> HEAD `0b521e5 ban_demo_lan_1`). Lấy MÃ NGUỒN HIỆN TẠI làm căn cứ, KHÔNG mặc định
> theo ghi chú phiên cũ. Thay đổi lớn đã hợp nhất: MCP/SSE là giao thức mặc định;
> 4 chế độ quét ở Dashboard; AGENT ReAct chọn mục; RAG CVE + xuất báo cáo `.md`;
> interpret_* phân biệt EXECUTION_ERROR.

---

## 1. Mục tiêu & phạm vi
- Hệ thống **Django + AI Agent (LLM cục bộ) + công cụ Kali Linux** để kiểm thử bảo mật web
  theo **checklist OWASP** trong lab được phép (DVWA, OWASP Juice Shop).
- Hai mảng chức năng:
  1. **Kiểm thử bảo mật** (trọng tâm): checklist 7 mục + RAG CVE + báo cáo.
  2. **Quản lý dự án / đánh giá dịch vụ** (nền cũ): import nmap, đánh giá rủi ro dịch vụ bằng RAG+LLM.
- Nguyên tắc bất biến: chỉ host lab (loopback/IP private đã allowlist), có xác nhận "được phép",
  **KHÔNG bịa DETECTED** khi chưa có bằng chứng thật; timeout/lỗi tool phải nêu rõ (EXECUTION_ERROR),
  không giả vờ "sạch" (NOT_DETECTED).

## 2. Kiến trúc tổng thể & luồng xử lý
```
Trình duyệt người dùng ──► Django (WSL, dev server)
   Dashboard (1 trang, 2 tab) ├─ Tab "Quản lý dự án"
                              └─ Tab "Kiểm thử bảo mật" (4 form/chế độ, xem mục 5)

Chế độ quét checklist (noauth / cookie / auth):
  [run_auth_scan]  AI Agent (Playwright/Chromium) đăng nhập + điều hướng ngữ nghĩa ─► cookie phiên
                   (agent lỗi ─► fallback _simple_login bằng requests)
  [run_noauth_scan] / [run_cookie_scan]  không cần Agent (URL công khai / cookie dán sẵn)
        │
        ▼
  build_context()  ─► recon nhẹ (crawler) + dò FORM GET/POST ─► ScanContext (param_urls, cookie, login_url…)
        │
        ▼
  run_checklist_agent()  ─► AGENT ReAct: LLM chọn MỤC tiếp theo ─► _run_item() chạy công cụ Kali
        │                         (LLM lỗi/chọn sai ≥2 lần ─► chạy tuần tự các mục còn lại)
        ▼
  KaliMCPClient.run(cmd)  ──(MCP/SSE 127.0.0.1:5000/sse)──►  Kali mcp_server.py : run_command
        │                   (fallback: KaliClient HTTP POST /api/command tới server.py Flask)
        ▼
  Kali THỰC THI tool thật (sqlmap/dalfox/commix/nuclei/nikto/whatweb/curl…)
        ▼
  parser từng tool ─► interpret_*() chấm 1/4 trạng thái kèm bằng chứng
        ▼
  detect_services() (whatweb) ─► save_checklist_result() ─► DB (SecurityScan + ChecklistResult)
        │                           └─ run_cve=True ─► match_cves_for_scan() (RAG ChromaDB) + nuclei xác minh
        ▼
  ai_analyze_results() (LLM tổng hợp) + _checklist_report() ─► Frontend (dashboard.html)
        └─ lưu report_data (JSON) ─► xuất .md TỨC THÌ qua /scans/<id>/report.md
```

**Bốn trạng thái mỗi mục** (`ChecklistStatus` / `ChecklistResult.Status`):
`DETECTED / NOT_DETECTED / INSUFFICIENT_EVIDENCE / EXECUTION_ERROR`.

### Môi trường mạng (QUAN TRỌNG)
- Backend chạy trong **WSL**, IP `172.28.245.115` (ĐỘNG — đổi khi WSL khởi động lại).
- **Kali VM (VMware)** IP `192.168.85.138`; Kali server bind **127.0.0.1:5000**; Backend tới Kali
  qua **SSH tunnel** (`KALI_URL=http://127.0.0.1:5000`).
- DVWA ở `127.0.0.1:4280` (từ Backend), Kali vào qua `172.28.245.115:4280`; Juice `127.0.0.1:3000`
  (Kali vào qua reverse tunnel `127.0.0.1:3000`).
- Ánh xạ cổng→host-Kali bằng `KALI_LAB_MAP="4280=172.28.245.115,3000=127.0.0.1"` (`.env`);
  fallback `KALI_LAB_HOST`. Hàm `_to_kali_url()` (views.py) đổi loopback→host Kali theo CỔNG.

## 3. Công nghệ & công cụ
- Django 6.0.7, SQLite (`db.sqlite3`), ChromaDB (RAG 2 collection), Ollama `qwen2.5:7b-instruct`,
  Playwright/Chromium (browser_tools), **MCP SDK (SSE transport)** + FastMCP (Kali), requests, python-dotenv.
- Python 3.14 venv tại `.venv` (tạo trong WSL) — **chỉ chạy bằng WSL**, không phải Python Windows.
- Kali: 2 server (xem mục 7) phơi tool: sqlmap 1.9.2, dalfox v3.3.0, commix v4, nuclei, nikto,
  katana, hakrawler, arjun, whatweb, curl… (health liệt kê ~18 tool).

## 4. Cấu trúc thư mục & file quan trọng
```
core/                settings.py (KALI_URL, KALI_API_TOKEN, KALI_LAB_HOST, KALI_LAB_MAP,
                       OLLAMA_*, CHROMA_PATH), urls.py, wsgi/asgi
analyzer/            App chính
  views.py             Dashboard + 4 chế độ quét + API + project/scan views  (~891 dòng)
  models.py            TestProject, FunctionalTestCase/Run/StepResult, SecurityScan,
                       TargetAsset, Service, SecurityFinding, ChecklistResult
  agent_runner.py      FunctionalAgent: đăng nhập + điều hướng ngữ nghĩa (Playwright+LLM)
  analysis.py          RAG CVE (match_cves_for_scan, verify_cves bằng nuclei) + đánh giá dịch vụ LLM
  active_scan.py       is_lab_host() (guard host) + quét benign nội bộ (fallback khi Kali offline)
  report_md.py         build_markdown_report() — xuất .md từ DB (KHÔNG gọi lại LLM)
  cve_matcher.py       run_nmap_cve_pipeline() (đối chiếu CVE sau recon nmap)
  fetch_nvd_cve.py / rebuild_rag.py / init_rag.py   nạp & cập nhật RAG
  kali/
    __init__.py          build_registry() (MCP mặc định + fallback HTTP) / build_mcp_registry()
    mcp_client.py        KaliMCPClient (SSE) + MCPToolRegistry   ◄── CLIENT MẶC ĐỊNH
    client.py            KaliClient (HTTP POST /api/command)      ◄── FALLBACK / legacy
    registry.py          ToolRegistry (wrapper nội bộ → client.run(shell cmd))
    base.py              guard(), finding(), run_tool(), raw_parse(), run_url_tool()…
    checklist.py         ◄── LÕI CHECKLIST (~808 dòng, xem mục 6)
    orchestrator.py      run_pipeline()/run_agent() (pentest cũ; cung cấp DISCOVERY_TOOLS,
                         select_param_urls, _alive, _default_url, _ask_llm cho checklist)
    persist.py           save_checklist_result(), save_orchestrator_result()
    <7 nhóm tool>/       recon_osint, dns_web_discovery, web_crawling_content, vuln_scanners,
                         exploitation_frameworks, passwords_auth, ssl_tls (mỗi file = 1 wrapper)
  knowledge_base/cve_data/*.json  CVE RAG (nhiều file *_modern.json: apache, php, mysql, mariadb,
                         nginx, tomcat, wordpress, nodejs, openssl, log4j, jquery, phpmyadmin)
  templates/           base.html, dashboard.html, project_detail.html, scan_detail.html,
                       finding.html, report.html, analyzer/report_template.html
  management/commands/ kali_health.py (dùng KaliClient legacy), kali_pentest.py (orchestrator)
  tests.py (29) / test_checklist.py (58) / test_deepening.py (44)   ≈ 131 hàm test
browser_tools/       MCP server trình duyệt độc lập: session.py, tools.py (7 tool có giới hạn scope)
core_agent/          security_engine.py (SecurityTestEngine — trinh sát THỤ ĐỘNG: headers/cookie/TLS/robots)
kali_vm/             mcp_server.py (FastMCP/SSE — MẶC ĐỊNH) · server.py (Flask /api/command — legacy) ·
                     install_tools.sh, setup.sh, README.md
scripts/             demo_dvwa.py, demo_juice.py, smoke_lab.py, benchmark_lab.py, make_report.py,
                     run_all.sh, update_rag.sh, install_rag_cron.sh
docker-compose.lab.yml   DVWA (127.0.0.1:4280) + MariaDB + Juice Shop (127.0.0.1:3000)
```

### Model DB (analyzer/models.py)
- `SecurityScan` (status PENDING/RUNNING/COMPLETED/PARTIAL/FAILED; `scan_method`; **`report_data` JSON**
  — migration 0003, lưu ai_analysis/agent_log/cve_stats để xuất .md tức thì).
- `ChecklistResult` (FK scan; item_id/name/owasp/tool/status/evidence/recommendation/command) — migration 0002.
- `TargetAsset`/`Service`/`SecurityFinding` (dùng chung cho nmap + RAG CVE; finding category `cve-rag`).
- Migrations: `0001_initial`, `0002_checklistresult`, `0003_securityscan_report_data`.

## 5. Bốn chế độ quét ở Dashboard (tab "Kiểm thử bảo mật")
`dashboard_view` → `_demo_dashboard(request, action_type)`; mỗi chế độ cần tích `confirm_authorized`
(trừ trinh sát thụ động). `DEMO_ACTIONS = {run_security, run_auth_scan, run_noauth_scan, run_cookie_scan}`.

| action_type | Hàm views | Mô tả |
|---|---|---|
| `run_security` | `SecurityTestEngine.run_security_scan` | **Trinh sát THỤ ĐỘNG** (chỉ đọc): headers, cookie flags, TLS, robots + RAG gợi ý. KHÔNG qua Kali. |
| `run_noauth_scan` | `_noauth_scan` | Checklist Kali trên **URL công khai**, không đăng nhập. |
| `run_auth_scan` | `_auth_agent_scan` | **AI Agent đăng nhập** (login_url + username + password) + điều hướng theo prompt, rồi checklist. Agent lỗi → `_simple_login` (requests, deterministic, dò form regex). |
| `run_cookie_scan` | `_cookie_scan` | Checklist với **cookie dán sẵn** (DevTools) — không parse form đăng nhập. |

- Chữ ký MỚI: `_auth_agent_scan(login_url, username, password, sec_prompt)` (KHÁC phiên cũ dùng `login_goal`).
- Prompt là URL `http(s)://…` → đi THẲNG (deterministic nav); prompt mô tả → Agent điều hướng ngữ nghĩa.
- Trang **Project Detail** có luồng riêng `project_pentest` (trả JSON) → `_run_and_save` /
  `_run_auth_pentest` (đăng nhập bằng `_simple_login`), mode mặc định `checklist`.

## 6. Lõi checklist (`analyzer/kali/checklist.py`)
- **CHECKLIST = 7 mục cố định**, mỗi mục 1 công cụ (`item.kind` quyết định cách chạy):
  `sqli`→sqlmap (kali_param) · `xss_reflected`→dalfox (kali_param) · `cmd_injection`→commix (nhánh riêng
  `_run_cmd_injection`) · `missing_headers`→nuclei SCOPED (nuclei_headers) · `cookie_flags`→nuclei SCOPED
  (nuclei_cookies) · `known_vulns`→nuclei tag `cve,exposure` (kali_base) · `server_misconfig`→nikto (kali_base).
- `build_context()` — recon nhẹ (DISCOVERY_TOOLS crawl) + `_get_form_urls()` (dò FORM GET → URL `?param`)
  → `ScanContext(param_urls, cookie, login_url, scan_url, local_url…)`. **KHÔNG chạy nmap** (vô nghĩa qua loopback).
- `select_items(prompt)` — **chọn mục bằng KEYWORD matching, KHÔNG LLM** (`_ITEM_KEYWORDS`). Rỗng/"tất cả/all"
  → tất cả. ⚠ KHÁC phiên cũ (trước gọi Ollama). Chỉ dùng trong `run_checklist` tuần tự / test.
- `run_checklist_agent()` — **AGENT ReAct** (đường chính của views): mỗi bước `_agent_decide()` cho **LLM chọn
  mục tiếp theo** theo prompt + kết quả đã có → `_run_item()` → chấm; tối đa `len(items)+2` bước; LLM lỗi/chọn
  sai ≥2 lần → chạy tuần tự. Trả thêm `agent_log` (thought/action/item/tool/status/evidence). `run_checklist()`
  = bản tuần tự thuần (test).
- `_run_item()` phân nhánh: `kali_param` sqlmap/dalfox; `commix`→`_run_cmd_injection` (commix `-p <field>`
  heuristics nhanh TRƯỚC → **curl-probe benign** `;echo <marker>` SAU); `nuclei_headers/nuclei_cookies`→
  `_run_nuclei_item` (scoped `-id`, cookie_flags soi `login_url` không gửi cookie, không Set-Cookie→INSUFFICIENT);
  `kali_base` nuclei tag/nikto; `engine_*`→`_run_engine` (**hiện KHÔNG mục nào dùng** vì headers/cookie đã sang nuclei).
- `interpret_*()` (THUẦN, test được, không cần Kali) — đã **PHÂN BIỆT EXECUTION_ERROR**: `timed_out`,
  `_UNREACHABLE_MARKERS` (không kết nối được), crash (raw rỗng) → ERROR; chạy xong không finding → NOT_DETECTED.
- `detect_services()` — whatweb → `(product, version)` khớp `_RAG_PRODUCTS` → feed `match_cves_for_scan`.
- `ai_analyze_results()` — LLM (timeout 90s) tổng hợp risk/attack-chain/priority-fix; lỗi → '' (không chặn hiển thị).

## 7. Tích hợp Kali / MCP / Agent (căn cứ mã nguồn — ĐỌC KỸ)
- **Giao thức MẶC ĐỊNH là MCP/SSE.** `build_registry(client=None)` tạo `KaliMCPClient` (SSE tới
  `KALI_URL/sse`); import MCP lỗi mới fallback `KaliClient` (HTTP `/api/command`).
- **Luồng checklist/orchestrator KHÔNG gọi MCP tool có kiểu** (nmap/sqlmap/nuclei… trong `mcp_server.py`).
  Chúng gọi **wrapper nội bộ** (ToolRegistry trong `analyzer/kali/<nhóm>/*.py`) → wrapper tự dựng chuỗi
  shell → `client.run(cmd)` → MCP tool **`run_command`** (có allowlist `ALLOWED_TOOLS` + lab-guard `_validate_command`).
  Hệ quả quan trọng:
  - `run_command` + `health` là 2 MCP tool THỰC SỰ dùng trong luồng chính.
  - `MCPToolRegistry` / `build_mcp_registry()` được định nghĩa nhưng **chưa nối vào view nào** (dormant).
  - `kali_status` view gọi thẳng `KaliMCPClient().health()`.
  - `kali_health` management command vẫn dùng `KaliClient` (Flask `/health`).
- **Hai server trên Kali** (`kali_vm/`):
  - `mcp_server.py` (FastMCP, `mcp.run(transport="sse")`, `--host 0.0.0.0 --port 5000`): allowlist tool,
    `KALI_ALLOWED_TARGETS`, guard quote-aware, cấm thay-thế-lệnh (`` ` `` `$(` `${`). ◄── server mặc định.
  - `server.py` (Flask `/api/command` + `/health`, token `X-Auth-Token`): legacy, giữ cho fallback + test guard.
- **AI Agent** (`agent_runner.py::FunctionalAgent`): `run_auth_security()` đăng nhập (`_loop`) → nâng FAIL→PASS
  bằng kiểm chứng khách quan (`_login_ok`) → đặt cookie (vd `security=low`) → điều hướng **ngữ nghĩa**
  (`_semantic_nav`/`_pick_link`: LLM chọn link theo ý định, hiểu phủ định) hoặc `_deterministic_nav` (prompt là URL).
  `cookies_to_header()` lọc cookie theo host (chống rò sang target khác).

## 8. Lưu trữ, đánh giá & xuất báo cáo
- **DB:** `save_checklist_result()` → 1 `SecurityScan` (scan_method `checklist-<mode>`, status COMPLETED /
  PARTIAL nếu có EXECUTION_ERROR) + nhiều `ChecklistResult`. `run_cve=True` + services: tạo `TargetAsset`/`Service`
  theo phiên bản → `match_cves_for_scan`. Lưu `report_data` (JSON: ai_analysis, agent_log, cve_stats).
- **RAG CVE** (`analysis.py`): chỉ giữ CVE VỪA khớp product/version/CPE/khoảng (`matching_cves`) VỪA thực sự có
  trong tài liệu RAG (`grounded_cves`) → chống bịa. `verify_cves()` chạy `nuclei -id <cve…>` xác minh →
  confidence TOOL_VERIFIED (nuclei xác nhận) / VERSION_INFERRED (chỉ suy từ phiên bản).
- **Báo cáo UI** (`_checklist_report` + `dashboard.html`): banner mức rủi ro, thẻ thống kê
  (tested/detected/evidence/severity), nhật ký AI Agent, bảng checklist 4 trạng thái, khối CVE (RAG+nuclei),
  card phát hiện DETECTED + ghi chú INSUFFICIENT/ERROR.
- **Xuất .md** (`report_md.py`, route `/scans/<id>/report.md`): dựng từ DB, KHÔNG gọi lại LLM. Mức rủi ro CAO
  nếu DETECTED mục thuộc `{sqli, xss_reflected, cmd_injection}`. Có nút tải trên dashboard + scan_detail.
- Bằng chứng gần nhất đối chiếu: `bao_cao_scan_10_viet_lai.md` (DVWA scan #10): SQLi DETECTED (CAO),
  missing_headers + cookie_flags DETECTED, server_misconfig → "cần xác minh", known_vulns NOT_DETECTED.

## 9. Lệnh cài đặt / khởi chạy / kiểm thử
Tất cả chạy qua **WSL** (`/mnt/d/DoAn_WebSec/web_sec_test`):
```bash
# (A) Trên KALI: chạy MCP server (mặc định) HOẶC Flask (legacy); đặt token + allowlist target.
export KALI_API_TOKEN="<token-bí-mật>"                 # (Flask cần; MCP guard theo allowlist/target)
export KALI_ALLOWED_TARGETS="172.28.245.115"            # IP WSL hiện tại (DVWA); cập nhật nếu WSL đổi IP
python3 mcp_server.py --host 127.0.0.1 --port 5000      # MCP/SSE (mặc định)  — hoặc:
# python3 server.py --ip 127.0.0.1 --port 5000          # Flask /api/command (fallback/legacy)

# (B) Trên WSL: SSH tunnel tới Kali
ssh -fN -L 5000:127.0.0.1:5000 kali@192.168.85.138

# (C) .env của Backend (WSL) — KHÔNG commit token:
#   KALI_URL=http://127.0.0.1:5000
#   KALI_API_TOKEN=<giống hệt token trên Kali (dùng cho fallback Flask)>
#   KALI_LAB_MAP=4280=172.28.245.115,3000=127.0.0.1
#   KALI_LAB_HOST=127.0.0.1

# (D) Chạy Django (khởi động chậm ~15s do import chromadb/playwright; dùng --noreload)
./.venv/bin/python manage.py migrate
./.venv/bin/python manage.py runserver 127.0.0.1:8000 --noreload

# (E) Lab Docker: DVWA http://127.0.0.1:4280 (Security=low, admin/password) ; Juice http://127.0.0.1:3000
#     docker-compose.lab.yml đã có sẵn 2 service.

# (F) Kiểm tra kết nối Kali (gọi MCP health qua KaliMCPClient)
curl -s http://127.0.0.1:8000/api/kali-status/          # mong ok:true

# (G) Test & check (CHƯA chạy trong phiên rà soát 2026-12-08 — người dùng yêu cầu không chạy)
./.venv/bin/python manage.py check
./.venv/bin/python manage.py test analyzer              # ~131 hàm test (29+58+44);
#   lưu ý: nhóm test guard nạp kali_vm/server.py (Flask) — cần file đó tồn tại khi chạy.
```
> Nếu WSL đổi IP (khác 172.28.245.115): cập nhật `KALI_LAB_MAP` (.env) và `KALI_ALLOWED_TARGETS` (Kali).

## 10. Trạng thái chức năng (đã xong / chưa chắc / hạn chế)
**Đã hoàn thiện trong mã (kiểm chứng gần nhất qua báo cáo scan #10 — DVWA):**
- 4 chế độ quét Dashboard + Project pentest. Checklist 7 mục + 4 trạng thái.
- AGENT ReAct chọn mục (LLM) + fallback tuần tự. Điều hướng ngữ nghĩa của Agent + fallback `_simple_login`.
- Phân biệt **EXECUTION_ERROR vs NOT_DETECTED** ở mọi `interpret_*` (trước là TODO — nay DONE).
- `cookie_flags`/`missing_headers` dùng **nuclei SCOPED** (bỏ SecurityTestEngine khỏi checklist).
- `cmd_injection`: commix (`-p <field>` + heuristics nhanh) TRƯỚC, **curl-probe benign** SAU.
- RAG CVE theo phiên bản + xác minh nuclei (confidence 2 mức). Xuất **báo cáo .md** từ DB (`report_data`).

**Chưa chắc / cần kiểm chứng THẬT lại (chưa chạy trong phiên này):**
- Hiệu năng `cmd_injection` qua mạng lab (commix v4 chậm; curl-probe là đường chốt).
- `known_vulns` tag `cve,exposure` trên DVWA (scan #10 = NOT_DETECTED — đúng bản chất).
- Độ ổn định điều hướng ngữ nghĩa của Agent khi prompt chỉ là mô tả.

**Hạn chế / nợ kỹ thuật:**
- MCP tool có kiểu trong `mcp_server.py` (nmap/sqlmap/nuclei…) **trùng chức năng** với wrapper nội bộ nhưng
  KHÔNG được luồng checklist dùng (chỉ dùng `run_command`); typed `nuclei()` thiếu tham số `ids/tags`.
- `MCPToolRegistry`/`build_mcp_registry` dormant. `_run_engine` (engine_*) không còn mục nào gọi.
- Hai client song song: `kali_health` + một số test còn trỏ `KaliClient` (Flask).
- README / kali_vm/README còn mô tả Flask `server.py` là chính (thực tế mặc định là MCP).

## 11. Vị trí mã nguồn đang làm việc
- Bảo mật (trọng tâm): `analyzer/kali/checklist.py` (run_checklist_agent, _run_item, interpret_*,
  _run_cmd_injection, _run_nuclei_item, detect_services, ai_analyze_results) + `analyzer/views.py`
  (_auth_agent_scan / _noauth_scan / _cookie_scan / _run_and_save, _to_kali_url, _checklist_report) +
  `analyzer/kali/persist.py` + `analyzer/report_md.py` + `analyzer/templates/dashboard.html`.
- Kali: `kali_vm/mcp_server.py` (server mặc định) ; `analyzer/kali/mcp_client.py` (client SSE).

## 12. Việc tiếp theo (gợi ý — chưa làm)
1. Kiểm chứng THẬT lại từng mục trên DVWA/Juice qua từng chế độ (auth/noauth/cookie), **1 mục/lần**, không mock.
2. (Theo yêu cầu người dùng) Mở rộng môi trường lab (Vulhub/Mutillidae…) để demo CVE thật — triển khai lab
   độc lập trên WSL Docker, cô lập mạng, không đụng DVWA/Juice; mỗi cổng mới thêm 1 dòng `KALI_LAB_MAP`.
3. Dọn nợ kỹ thuật MCP (mục 10): hợp nhất đường gọi tool / bỏ phần dormant / hoặc nối MCPToolRegistry đúng cách.
4. Đồng bộ README + kali_vm/README theo thực tế (MCP mặc định).

## 13. BA CHỨC NĂNG NGƯỜI DÙNG (giao diện Security) + CƠ CHẾ KỸ THUẬT + YÊU CẦU PoC
> Viết lại 2026-12-08 theo yêu cầu: "3 chức năng" = 3 nút/form THỰC TẾ trên giao diện
> Security, KHÔNG phải 3 cơ chế kỹ thuật. Đối chiếu trực tiếp `analyzer/views.py`.
> AI Agent / Checklist ReAct / RAG CVE + Nuclei là CƠ CHẾ bên trong, dùng chung.

### A. PHÂN BIỆT: chức năng NGƯỜI DÙNG vs cơ chế KỸ THUẬT
- **3 chức năng người dùng** = 3 form trên UK Security (ảnh giao diện):
  CN-1 **Quét KHÔNG đăng nhập** · CN-2 **Quét bằng cookie có sẵn** · CN-3 **Kiểm thử SAU ĐĂNG NHẬP**.
  (Ngoài ra còn tab `run_security` = trinh sát thụ động `SecurityTestEngine` — KHÔNG thuộc 3 form này,
  không gọi Kali/checklist; chỉ là phần phụ, bỏ qua khi bàn 3 chức năng.)
- **Cơ chế kỹ thuật bên trong** (dùng chung, không phải "chức năng"):
  (M1) **AI Agent đăng nhập/điều hướng** (`FunctionalAgent`, Playwright+LLM) — CHỈ CN-3 dùng.
  (M2) **Checklist bảo mật ReAct 7 mục/4 trạng thái** (`run_checklist_agent`) — **CẢ 3** dùng.
  (M3) **Công cụ Kali** (sqlmap/dalfox/commix/nuclei/nikto/whatweb/curl) — **CẢ 3** dùng.
  (M4) **RAG CVE + xác minh Nuclei** (`detect_services` + `save_checklist_result(run_cve=True)`) — **CẢ 3** dùng.
- **ĐIỂM MẤU CHỐT:** 3 chức năng chạy CÙNG một lõi (M2+M3+M4). Khác biệt DUY NHẤT là
  **cách thiết lập phiên/ngữ cảnh TRƯỚC khi chạy checklist** (không phiên / cookie dán / AI Agent đăng nhập).

### CN-1 — Quét bảo mật KHÔNG cần đăng nhập  (`run_noauth_scan` → `_noauth_scan`)
- **Đầu vào UI:** `noauth_url` (URL mục tiêu) + `sec_prompt` (mô tả, rỗng = quét tất cả) + checkbox xác nhận lab.
- **Luồng:** `build_context(scan_url, cookie="", login_url="")` (crawl + `_get_form_urls` dò form GET) →
  `run_checklist_agent` (M2) → `detect_services` (M4) → `save_checklist_result(mode='noauth', run_cve=True)`.
- **Cơ chế dùng:** M2 ✔ · M3 ✔ · M4 ✔ · **M1 ✘ (KHÔNG có AI Agent, không phiên đăng nhập).**
- **Đầu ra:** checklist 7 mục + findings + report + `cve_stats` + scan_id (lưu DB mode `noauth`).

### CN-2 — Quét bảo mật bằng cookie có sẵn  (`run_cookie_scan` → `_cookie_scan`)
- **Đầu vào UI:** `cookie_url` + `cookie_str` (dán nguyên từ DevTools) + `sec_prompt` + checkbox xác nhận.
- **Luồng:** `build_context(scan_url, cookie=cookie_str, login_url="")` → `run_checklist_agent` → `detect_services`
  → `save_checklist_result(mode='cookie', run_cve=True)`. Dùng cookie để quét vùng ĐÃ xác thực mà KHÔNG đăng nhập.
- **Cơ chế dùng:** M2 ✔ · M3 ✔ · M4 ✔ · **M1 ✘ (không đăng nhập, không parse/submit form login).**
  (Lưu ý: docstring code ghi "không parse form" nhưng `build_context` VẪN gọi `_get_form_urls` để lấy param
  từ form GET sau cookie — chỉ KHÔNG có bước đăng nhập; đây là điểm docstring hơi lệch, không phải bug.)
- **Đầu ra:** như CN-1, mode DB = `cookie`. Phù hợp SSO/OAuth hoặc form login POST mà agent không xử lý được.

### CN-3 — Kiểm thử bảo mật SAU ĐĂNG NHẬP  (`run_auth_scan` → `_auth_agent_scan`)
- **Đầu vào UI:** `login_url` + `login_user` + `login_pass` + `sec_prompt` (rỗng=quét tất; nếu là URL → nav tới đó) + checkbox.
- **Luồng:** `_agent_login_nav` (M1: `FunctionalAgent` Playwright+LLM đăng nhập + điều hướng ngữ nghĩa, đặt cookie
  `security=low`) → lỗi thì **fallback `_simple_login`** (requests+regex dò form) → lấy cookie + final_url →
  `build_context(cookie=cookie, login_url=…)` → `run_checklist_agent` → `detect_services` →
  `save_checklist_result(mode='auth', run_cve=True)`. agent_log = bước đăng nhập/điều hướng + bước checklist.
- **Cơ chế dùng:** **M1 ✔ (DUY NHẤT chức năng dùng AI Agent)** · M2 ✔ · M3 ✔ · M4 ✔.
- **Đầu ra:** như CN-1/CN-2 + nhật ký agent đăng nhập/điều hướng, mode DB = `auth`.

### B. BẢNG CƠ CHẾ THEO CHỨC NĂNG
| Cơ chế | CN-1 noauth | CN-2 cookie | CN-3 auth |
|---|---|---|---|
| M1 AI Agent đăng nhập/điều hướng | ✘ | ✘ | ✔ (fallback `_simple_login`) |
| M2 Checklist ReAct (7 mục, 4 trạng thái) | ✔ | ✔ | ✔ |
| M3 Công cụ Kali (sqlmap/dalfox/commix/nuclei/nikto/whatweb) | ✔ | ✔ | ✔ |
| M4 RAG CVE + Nuclei verify | ✔ | ✔ | ✔ |
| Phiên trước khi quét | không | cookie dán | agent đăng nhập |

### C. CHI TIẾT 4 CƠ CHẾ (giữ từ phân tích trước — vẫn đúng)
- **M2 Checklist ReAct — 7 mục thực tế:** A03× (sqli→sqlmap, xss_reflected→dalfox, cmd_injection→commix+curl-probe);
  A05× (missing_headers→nuclei scoped, cookie_flags→nuclei scoped, server_misconfig→nikto); A06 (known_vulns→nuclei tag cve,exposure).
  `build_context`→LLM `_agent_decide` chọn mục (fallback tuần tự)→`_run_item`→`interpret_*` chấm
  {DETECTED, NOT_DETECTED, INSUFFICIENT_EVIDENCE, EXECUTION_ERROR}. sqli/xss/cmd cần URL `?param` hoặc FORM GET/POST.
- **M4 RAG CVE — ĐIỀU KIỆN THEN CHỐT:** whatweb phải lộ product+version VÀ product ∈ `_RAG_PRODUCTS` =
  **apache/httpd, php, mysql, mariadb, nginx, wordpress, phpmyadmin, openssl, jquery, tomcat, log4j, node**.
  CVE phải có trong RAG + có template nuclei → confidence TOOL_VERIFIED, ngược lại VERSION_INFERRED.
  ⚠ Grafana/Joomla có CVE nhưng tên whatweb KHÔNG ∈ `_RAG_PRODUCTS` → KHÔNG kích hoạt RAG, chỉ ra ở known_vulns (M2/M3).

### D. KHÁC BIỆT BÁO CÁO ↔ CODE (để không hiểu nhầm khi demo)
1. "Bám đủ 10 OWASP Top 10" → code chỉ **7 mục** A03/A05/A06; các mục khác CHƯA có code (báo cáo tự ghi "minh hoạ").
2. "60+ công cụ Kali" → registry/wrapper; checklist **chỉ dùng 7 tool**.
3. "Ba tầng kiểm thử" → checklist CHỈ chạy Tầng 3 (Kali); Tầng 1 passive là tab `run_security` riêng; Tầng 2 benign chỉ fallback.
4. LLM: báo cáo nói 3b+7b; code dùng MỘT model `settings.OLLAMA_MODEL` (mặc định 7b) cho tất cả.
5. Hình 9 ghi "MCP Server (Flask)" → thực tế `mcp_server.py` FastMCP/SSE; `server.py` Flask là legacy. Mạng 192.168.56 (1.3.2) ≠ 192.168.85 (Ch.3).
6. "942 CVE" theo báo cáo — CHƯA đếm trực tiếp từ ChromaDB.
7. Nhất quán: commix→curl-probe, sqlmap `--technique=BEUST --level 3 --risk 2`, EXECUTION_ERROR, ~131 test.

### E. YÊU CẦU PoC — để demo ĐỦ 3 CHỨC NĂNG + kiểm chứng các cơ chế báo cáo
Vì 3 chức năng chung lõi, PoC cần hỗ trợ ĐỦ 3 cách thiết lập phiên + làm "sáng" các cơ chế:
- **Chung (mạng/an toàn):** loopback/IP private; mỗi cổng mới thêm `KALI_LAB_MAP` (.env) + `KALI_ALLOWED_TARGETS` (Kali);
  WSL Docker cô lập, không đụng DVWA/Juice.
- **Để demo CN-1 (noauth):** PoC có bề mặt CÔNG KHAI không cần đăng nhập — URL `?param` hoặc form GET + component
  có CVE (để M3/M4 sáng ngay trên trang public). Vd: Apache httpd 2.4.49, phpMyAdmin/WordPress public.
- **Để demo CN-2 (cookie):** PoC có vùng CẦN cookie phiên (nội dung chỉ hiện khi có cookie hợp lệ) để chứng minh
  quét-bằng-cookie khác quét public; ưu tiên app dùng SSO/OAuth hoặc login JS mà agent khó tự đăng nhập.
- **Để demo CN-3 (auth):** PoC có **form login POST cổ điển** (user/pass) + vùng sau đăng nhập có bề mặt tham số —
  để AI Agent (M1) tự đăng nhập/điều hướng rồi checklist chạy. Vd: Mutillidae, Joomla `/administrator`, WordPress admin.
- **Để M2 (checklist) có DETECTED:** cần tham số GET/POST (sqli/xss/cmd) + CVE khớp nuclei (known_vulns) + bản VÁ đối chứng (NOT_DETECTED).
- **Để M4 (RAG CVE) sáng:** component ∈ `_RAG_PRODUCTS`, whatweb lộ version, CVE có template nuclei.
- **Dự kiến vài PoC bổ trợ:** (a) app có login + tham số (Mutillidae) → CN-3 + M1/M2; (b) service versioned ∈ `_RAG_PRODUCTS`
  (httpd 2.4.49 / WordPress / phpMyAdmin cũ) → CN-1 + M3/M4; (c) app cần cookie phiên → CN-2; (d) bản vá tương ứng để đối chứng.
- **Ưu tiên 2024–2026:** chọn CVE/phiên bản mới trong nhóm `_RAG_PRODUCTS` (vd WordPress plugin CVE mới, phpMyAdmin,
  Apache/nginx bản gần đây) có template nuclei — để vừa thực tế vừa kiểm chứng M4. (Bước tìm PoC cụ thể làm sau khi người dùng duyệt.)

## 14. KẾT QUẢ KIỂM CHỨNG THỰC TẾ — PoC WordPress (phiên 2026-12-08)

> Mọi số liệu dưới đây là **output THẬT** từ Kali MCP (`run_command`) + Ollama, KHÔNG hard-code.
> Lỗi/timeout được nêu rõ, không chấm DETECTED khi thiếu bằng chứng.

### A. Môi trường PoC (Docker trên WSL, NGOÀI repo — `/mnt/d/_labs/wp-poc/`)
- **WordPress** tại `http://127.0.0.1:8090` (Kali: `http://172.28.245.115:8090`), DB container `wppoc-db`, network `wppoc_net`.
- **Plugin lỗi:** HTML5 Video Player **2.5.26** — **CVE-2024-5522** (unauth UNION SQLi qua tham số `id`,
  raw SQL `WHERE id='$id'`). Endpoint demo: `/wp-json/h5vp/v1/video/0?id=1`.
- Admin lab (credential dùng-một-lần, KHÔNG phải secret .env): `admin` / `password` tại `/wp-login.php` (đổi 2026-12-08 theo yêu cầu demo; trước là Demo@Pass123).
- `.env` đã thêm cổng 8090: `KALI_LAB_MAP=...,8090=172.28.245.115`; Kali `KALI_ALLOWED_TARGETS=172.28.245.115`.
- KHÔNG đụng DVWA (4280) / Juice (3000) / mã nguồn backend.

### B. Hạ tầng đã xác minh
- Django server khởi động qua WSL venv; `GET /api/kali-status/` → `ok:true`, health `status:ok` (17 tool, chỉ `testssl.sh`/`dirsearch` = false).
- MCP server Kali bản mới (SHA khớp WSL↔Kali) đã **thống nhất kiểm soát target** giữa typed tools và `run_command`
  (`_guard_or_raise` dùng chung `_is_allowed_target`). 8/8 case allow/deny đạt.
- `_to_kali_url("http://127.0.0.1:8090/...?id=1")` → `http://172.28.245.115:8090/...?id=1` (ánh xạ cổng đúng).

### C. CN-1 — Quét KHÔNG đăng nhập (luồng web THẬT `_noauth_scan`, loopback 8090)
Scan DB `#163` (`/scans/163/`), prompt "Kiểm tra SQL Injection", agent chọn đủ 7 mục. Tổng: 7 (DETECTED 4, NOT_DETECTED 2, INSUFFICIENT 1):

| Mục | Verdict | Bằng chứng |
|---|---|---|
| sqli | **DETECTED** | sqlmap: UNION + boolean + time-based, backend MySQL (qua `id`) |
| missing_headers | **DETECTED** | nuclei: thiếu security headers |
| known_vulns | **DETECTED** | nuclei wp-user-enum → user `admin` |
| server_misconfig | **DETECTED** | nikto: lộ cấu hình/đường dẫn |
| cookie_flags | INSUFFICIENT_EVIDENCE | trang public không set cookie phiên (đúng kỳ vọng CN-1) |
| xss_reflected | NOT_DETECTED | dalfox: không có PoC XSS (đã bỏ XSS theo quyết định) |
| cmd_injection | NOT_DETECTED | commix: không có bề mặt cmd injection (đã bỏ theo quyết định) |

RAG CVE: 2 service, 1 có CVE, 2 CVE tổng. Không `save_error`. (≈470s do chạy cả 7 mục gồm sqlmap/commix chậm.)

### C-bis. CN-2 — Quét bằng cookie dán sẵn (luồng web THẬT `_cookie_scan`)
Scan DB `#164` (`/scans/164/`). Lấy **5 cookie thật** qua đăng nhập (gồm `wordpress_logged_in_*`) rồi dán thẳng vào `_cookie_scan`
(thiết kế `login_url=""`). Kết quả KHỚP CN-1: sqli / missing_headers / known_vulns / server_misconfig = **DETECTED**,
cookie_flags = INSUFFICIENT (do CN-2 không set `login_url`), xss/cmd = NOT_DETECTED. Không `save_error` (≈429s).
→ Xác nhận lõi quét chạy end-to-end với cookie người dùng cung cấp, tách biệt với CN-1 (public) và CN-3 (agent tự đăng nhập).

### D. CN-3 — AI Agent đăng nhập THẬT (Playwright + Ollama qwen2.5:7b-instruct)
`_agent_login_nav` (KHÔNG fallback `_simple_login`): Đăng nhập **PASS (xác nhận khách quan)**, điều hướng wp-admin **PASS**,
lấy **6 cookie phiên** gồm `wordpress_logged_in_*`, `wordpress_*`, `security`, `wp-settings-time`, `wordpress_test_cookie` (≈90s).
Trước đó KB-4 (cookie đã có): `cookie_flags=DETECTED`, `missing_headers=DETECTED` (nuclei soi Set-Cookie trên `/wp-login.php`).
→ **cookie_flags chỉ DETECTED khi có `login_url`** (CN-3), đúng thiết kế.

**CN-3 ĐẦY ĐỦ (`_auth_agent_scan` end-to-end)** — scan DB `#165` (`/scans/165/`), ≈458s. agent_log xác nhận:
login DONE → nav DONE tới `/wp-json/h5vp/v1/video/0?id=1` → sqli DETECTED. Kết quả **MẠNH NHẤT: 5/7 DETECTED**
(sqli, missing_headers, cookie_flags, known_vulns, server_misconfig), xss/cmd NOT_DETECTED, 0 INSUFFICIENT.
> ⚠️ **QUAN TRỌNG — mục tiêu quét của CN-3 = NƠI AGENT ĐIỀU HƯỚNG TỚI.** `nav_url = prompt nếu prompt là URL, ngược lại None`;
> `scan_url = _to_kali_url(nav_url or final_url)`. Nếu prompt chỉ là CHỮ → agent dừng ở `wp-admin/` (KHÔNG có tham số `?id=`)
> → sqli/xss/cmd NOT_DETECTED (không có bề mặt), chỉ mục cấp host sáng → nhìn như "quét được ít".
> Để CN-3 phát hiện sqli: **dán URL lỗ hổng vào ô prompt** (hoặc để agent điều hướng tới đó) → scan_url = endpoint `?id=1` kèm cookie.

### E. RAG CVE
- `chroma_data/` đã rebuild đúng path: **942 bản ghi CVE** (trước đó 108 cũ/sai path), metadata `product+version`.
- Suy luận version: PHP 8.1.x → khớp `CVE-2024-1874`, `CVE-2024-4577` (đánh dấu `VERSION_INFERRED`).
- Lưu ý khớp EXACT product: Apache dùng product `http_server` ≠ whatweb "Apache" → KHÔNG khớp RAG (hạn chế đã biết).

### F. Lỗi/hạn chế còn tồn tại
- **XSS & cmd_injection**: không có PoC chạy được trên WordPress 8090 → luôn NOT_DETECTED (đã thống nhất bỏ, PoC trung thực 5/7 mục DETECTED thực chất qua các chức năng).
- **Server background phụ thuộc phiên:** Django dev server chạy qua `run_in_background` của phiên này; demo sau phiên cần người dùng tự khởi động (xem mục 9-D) — autoreload KHÔNG bắt sửa đổi qua ranh giới Windows↔WSL.
- Kali thiếu `testssl.sh`, `dirsearch` (health=false) — không ảnh hưởng 7 mục checklist hiện dùng.
- Mọi lần thêm cổng/host mới vẫn phải cập nhật cả `KALI_LAB_MAP` (.env WSL) lẫn `KALI_ALLOWED_TARGETS` (Kali).
