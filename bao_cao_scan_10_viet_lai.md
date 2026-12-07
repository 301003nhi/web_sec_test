# Báo cáo kiểm thử bảo mật — Scan #10

| Thông tin | Giá trị |
|---|---|
| Mục tiêu | `http://127.0.0.1:4280` (DVWA — môi trường lab) |
| Phạm vi | Checklist sau đăng nhập (`checklist-auth`), mức bảo mật DVWA: `low` |
| Thời điểm quét | 07/12/2026 14:31 |
| Trạng thái | Hoàn tất — 7/7 mục chạy xong, không có lỗi thực thi |
| **Mức rủi ro tổng thể** | **CAO** (do SQL Injection đã được xác nhận khai thác được) |

---

## 1. Tóm tắt

Phát hiện nghiêm trọng nhất là **SQL Injection** tại tham số `id` của trang `/vulnerabilities/sqli/`. sqlmap đã xác nhận cả 4 kỹ thuật khai thác. Lỗ hổng này cho phép đọc toàn bộ cơ sở dữ liệu. Ngoài ra, máy chủ **thiếu nhiều HTTP security header** và **cookie phiên không có cờ `Secure`**. Hai lỗi này đều là sai sót cấu hình mức thấp.

Mục *Cấu hình sai máy chủ* (nikto) ban đầu bị chấm là "Phát hiện". Tuy nhiên, bằng chứng duy nhất của nó chỉ là dòng thông tin `Platform: Linux/Unix`, không phải dấu hiệu cấu hình sai. Báo cáo này chuyển mục đó sang **Cần xác minh**.

| Kết quả | Số mục |
|---|---|
| 🔴 Phát hiện | 3 |
| 🟡 Cần xác minh | 1 |
| 🟢 Không phát hiện | 3 |
| ⚪ Lỗi thực thi | 0 |
| **Tổng** | **7** |

## 2. Bảng checklist

| # | Mục kiểm tra | OWASP 2021 | Công cụ | Kết quả | Mức độ |
|---|---|---|---|---|---|
| 1 | SQL Injection | A03 Injection | sqlmap | 🔴 Phát hiện | **Nghiêm trọng** |
| 2 | Reflected XSS | A03 Injection | dalfox | 🟢 Không phát hiện | — |
| 3 | Command Injection | A03 Injection | commix | 🟢 Không phát hiện | — |
| 4 | Thiếu HTTP Security Headers | A05 Security Misconfiguration | nuclei | 🔴 Phát hiện | Thấp |
| 5 | Cookie phiên thiếu cờ an toàn | A05 Security Misconfiguration | nuclei | 🔴 Phát hiện | Thấp |
| 6 | Lỗ hổng theo template/CVE | A06 Vulnerable Components | nuclei | 🟢 Không phát hiện | — |
| 7 | Cấu hình sai máy chủ | A05 Security Misconfiguration | nikto | 🟡 Cần xác minh | Thông tin |

## 3. Chi tiết phát hiện

### 3.1 🔴 SQL Injection — Nghiêm trọng

- **Vị trí:** `GET /vulnerabilities/sqli/?id=1&Submit=Submit`, tham số `id`
- **Bằng chứng (sqlmap xác nhận):** tham số `id` khai thác được bằng cả 4 kỹ thuật:
  - UNION query
  - Boolean-based blind
  - Error-based
  - Time-based blind
- **DBMS:** MySQL ≥ 5.1 (bản fork MariaDB)
- **Tác động:** kẻ tấn công có thể đọc, sửa hoặc xoá dữ liệu trong cơ sở dữ liệu, bao gồm bảng người dùng và hash mật khẩu. Vì lỗi error-based khai thác được, ứng dụng còn đang trả thông báo lỗi SQL ra ngoài.
- **Lệnh đã chạy:**
  ```
  sqlmap -u 'http://127.0.0.1:4280/vulnerabilities/sqli/?id=1&Submit=Submit' --batch --level 3 --risk 2 --random-agent --threads 1 --technique=BEUST --flush-session --disable-coloring --timeout 15 --retries 1 --cookie='PHPSESSID=<đã ẩn>; security=low'
  ```
- **Khắc phục:**
  1. Dùng truy vấn tham số hoá (prepared statements qua PDO hoặc mysqli), không ghép chuỗi đầu vào vào câu SQL.
  2. Kiểm tra kiểu dữ liệu đầu vào (`id` phải là số nguyên).
  3. Tắt hiển thị lỗi SQL ra phía người dùng.
  4. Cấp quyền tối thiểu cho tài khoản DB mà ứng dụng sử dụng.

### 3.2 🔴 Thiếu HTTP Security Headers — Thấp

- **Vị trí:** `/vulnerabilities/sqli/` (đã đăng nhập)
- **Bằng chứng (template nuclei `http-missing-security-headers`):** phản hồi thiếu các header sau:
  - `Content-Security-Policy`
  - `Cross-Origin-Embedder-Policy`
  - `Cross-Origin-Opener-Policy`
  - `Cross-Origin-Resource-Policy`
  - `Permissions-Policy`
  - `Referrer-Policy`
  - `Strict-Transport-Security`

  > ⚠️ Output gốc của công cụ bị cắt sau `strict-transport-s…`, nên danh sách trên có thể chưa đầy đủ.
- **Tác động:** thiếu CSP làm tăng hậu quả nếu có lỗi XSS. Thiếu các header cross-origin và Referrer-Policy làm yếu khả năng cô lập trang và có thể lộ URL. HSTS chỉ có tác dụng khi site chạy HTTPS.
- **Lệnh đã chạy:**
  ```
  nuclei -u http://127.0.0.1:4280/vulnerabilities/sqli/ -id http-missing-security-headers,weak-hsts-detect,weak-csp-detect -severity info,low,medium,high,critical -H 'Cookie: PHPSESSID=<đã ẩn>; security=low' -rate-limit 150 -timeout 10 -no-color -silent
  ```
- **Khắc phục:** cấu hình web server hoặc ứng dụng để trả các header trên. Ví dụ tối thiểu:
  ```
  Content-Security-Policy: default-src 'self'
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Cross-Origin-Opener-Policy: same-origin
  Strict-Transport-Security: max-age=31536000; includeSubDomains   (khi đã có HTTPS)
  ```

### 3.3 🔴 Cookie phiên thiếu cờ `Secure` — Thấp

- **Vị trí:** `/login.php`
- **Bằng chứng (nuclei):** chỉ khớp template `cookies-without-secure`. Hai template `cookies-without-httponly` và `missing-cookie-samesite-strict` cũng được chạy nhưng **không** khớp.
- **Tác động:** nếu ứng dụng chạy song song HTTP và HTTPS, cookie phiên có thể bị gửi qua kênh không mã hoá và bị đánh cắp. Hiện lab chạy HTTP thuần nên rủi ro thực tế thấp.
- **Lệnh đã chạy:**
  ```
  nuclei -u http://127.0.0.1:4280/login.php -id cookies-without-secure,cookies-without-httponly,missing-cookie-samesite-strict -severity info,low,medium,high,critical -rate-limit 150 -timeout 10 -no-color -silent
  ```
- **Khắc phục:** triển khai HTTPS và đặt cookie phiên với `Secure; HttpOnly; SameSite=Lax` (hoặc `Strict`). Với PHP: `session.cookie_secure=1`, `session.cookie_httponly=1`, `session.cookie_samesite=Lax`.

### 3.4 🟡 Cấu hình sai máy chủ — Cần xác minh

- **Vị trí:** `/vulnerabilities/sqli/`
- **Bằng chứng ghi nhận:** `Platform: Linux/Unix`
- **Đánh giá:** đây là dòng thông tin nikto in ở phần đầu kết quả, không phải phát hiện lỗ hổng. Hệ thống không thu được mục cấu hình sai cụ thể nào (file nhạy cảm, thư mục liệt kê, banner phiên bản…). Vì vậy chưa đủ căn cứ để kết luận "Phát hiện".
- **Lệnh đã chạy:**
  ```
  nikto -host http://127.0.0.1:4280/vulnerabilities/sqli/ -maxtime 120 -ask no -nointeractive
  ```
  > Lưu ý: nikto bị giới hạn 120 giây (`-maxtime 120`), nên có thể chưa quét hết.
- **Đề xuất:** đọc output đầy đủ của nikto để tìm các dòng phát hiện thật (thường bắt đầu bằng `+ /…`). Có thể chạy lại không giới hạn thời gian, hoặc chạy trên gốc `http://127.0.0.1:4280/`.

## 4. Các mục không phát hiện

| Mục | Công cụ | Ghi chú |
|---|---|---|
| Reflected XSS | dalfox | Công cụ chạy xong, không có payload nào được phản chiếu thành công. |
| Command Injection | commix | Công cụ chạy xong, không xác nhận được command injection. |
| Lỗ hổng theo template/CVE | nuclei | Không khớp template CVE nào. |

> "Không phát hiện" chỉ có nghĩa là công cụ không tìm thấy trong phạm vi và cấu hình đã chạy. Kết quả này không đảm bảo ứng dụng không có lỗi đó.

## 5. Thứ tự ưu tiên khắc phục

1. **Ngay lập tức:** sửa SQL Injection (mục 3.1).
2. **Ngắn hạn:** bổ sung HTTP security headers (3.2) và cấu hình cookie phiên an toàn kèm HTTPS (3.3).
3. **Xác minh:** đọc lại output nikto đầy đủ (3.4).

## 6. Giới hạn của lần quét

- Mục tiêu là DVWA ở mức `security=low`, vốn được thiết kế cố ý để có lỗ hổng phục vụ học tập.
- Mỗi mục chỉ quét trên một vài endpoint đại diện, không phải toàn bộ ứng dụng.
- Giá trị `PHPSESSID` trong lệnh đã được ẩn trong báo cáo này.

---
*Báo cáo sinh bởi hệ thống kiểm thử bảo mật AI Agent + MCP Kali, có rà soát lại thủ công. Số liệu lấy từ output công cụ thật; mục 7 được điều chỉnh từ "Phát hiện" sang "Cần xác minh" do bằng chứng không đủ.*
