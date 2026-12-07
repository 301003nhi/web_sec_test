# LỜI CẢM ƠN

Trước hết, nhóm chúng em xin gửi lời cảm ơn chân thành và sâu sắc nhất tới [học hàm, học vị, họ tên giảng viên hướng dẫn], người đã tận tình hướng dẫn và định hướng cho nhóm trong suốt quá trình thực hiện đồ án. Thầy/Cô đã góp ý cho nhóm ngay từ khi chọn hướng nghiên cứu, khi thiết kế kiến trúc hệ thống, cho tới khi đánh giá kết quả thực nghiệm. Những nhận xét của Thầy/Cô đã giúp nhóm hoàn thiện đồ án, đồng thời rèn cho chúng em cách làm việc nghiêm túc và trung thực với kết quả. Đây là điều đặc biệt quan trọng trong lĩnh vực an toàn thông tin.

Nhóm xin trân trọng cảm ơn các thầy cô giáo trong [tên Khoa] nói riêng và Học viện Công nghệ Bưu chính Viễn thông nói chung. Trong những năm học tập tại Học viện, các thầy cô đã truyền đạt cho chúng em những kiến thức nền tảng về mạng máy tính, lập trình, an toàn ứng dụng web và kiểm thử xâm nhập. Đó là cơ sở để nhóm có thể thực hiện đề tài này.

Nhóm cũng xin cảm ơn cộng đồng phát triển mã nguồn mở. Đồ án được xây dựng dựa trên nhiều công cụ và dự án mã nguồn mở như Kali Linux, sqlmap, nuclei, nikto, dalfox, commix, Django, Playwright, Ollama và ChromaDB, cùng với các ứng dụng thực hành DVWA và OWASP Juice Shop. Nếu không có những đóng góp đó, nhóm khó có thể hoàn thành đồ án trong khoảng thời gian cho phép.

Cuối cùng, chúng em xin gửi lời cảm ơn tới gia đình và bạn bè. Mọi người đã luôn động viên, ủng hộ và tạo điều kiện để chúng em yên tâm học tập và hoàn thành đồ án.

Do thời gian và kiến thức còn hạn chế, đồ án chắc chắn không tránh khỏi thiếu sót. Nhóm rất mong nhận được ý kiến đóng góp của các thầy cô để đề tài được hoàn thiện hơn.

Nhóm chúng em xin chân thành cảm ơn!

*Hà Nội, ngày … tháng … năm 2026*
*Nhóm sinh viên thực hiện — Nhóm 4*

---

# KẾT LUẬN

## 1. Kết quả đạt được

Đồ án đặt ra bài toán tự động hoá kiểm thử bảo mật ứng dụng web sau đăng nhập. Nhóm đã thiết kế và xây dựng thành công một hệ thống kiểm thử bảo mật web tự động, kết hợp tác tử trí tuệ nhân tạo, giao thức MCP và các công cụ kiểm thử chuyên dụng trên Kali Linux. Hệ thống hoạt động trong môi trường phòng thí nghiệm được phép. Đối chiếu với các mục tiêu đã đề ra ở Chương 1, đồ án đạt được những kết quả chính sau.

**Thứ nhất,** nhóm đã xây dựng được tác tử đăng nhập và điều hướng tự động. Người dùng chỉ cần cung cấp trang đăng nhập, tài khoản và một mô tả bằng ngôn ngữ tự nhiên về khu vực cần kiểm thử. Tác tử kết hợp trình duyệt tự động với mô hình ngôn ngữ để tự đăng nhập và tìm đường tới đúng chức năng theo ngữ nghĩa. Trạng thái đăng nhập được kiểm chứng bằng dấu hiệu khách quan trên trang, và tác tử có cơ chế dự phòng khi mô hình ngôn ngữ gặp sự cố.

**Thứ hai,** nhóm đã hiện thực vòng lặp chấm checklist bảo mật theo cơ chế ReAct. Trong vòng lặp, tác tử quan sát kết quả đã có, chọn mục kiểm tra tiếp theo, gọi công cụ tương ứng trên Kali qua MCP, rồi chấm mục đó theo một trong bốn trạng thái: phát hiện, không phát hiện, thiếu bằng chứng và lỗi thực thi. Checklist bám theo OWASP Top 10. Việc tách bạch bốn trạng thái giúp hệ thống không nhầm lỗi hạ tầng hay lỗi công cụ thành kết luận bảo mật. Toàn bộ quá trình ra quyết định được ghi lại trong nhật ký để người kiểm thử theo dõi và kiểm chứng.

**Thứ ba,** nhóm đã xây dựng mô-đun đối chiếu CVE bằng kỹ thuật truy hồi tăng cường sinh. Kho tri thức gồm 942 bản ghi CVE được lưu trên cơ sở dữ liệu vector. Mô-đun chỉ giữ lại các CVE khớp theo phiên bản, sau đó xác minh lại trên mục tiêu thật bằng công cụ và gắn mức tin cậy cho từng CVE. Kho tri thức được cập nhật tự động theo lịch hằng tuần.

**Thứ tư,** hệ thống tự tổng hợp kết quả thành báo cáo có cấu trúc. Báo cáo gồm mức rủi ro tổng thể, thống kê theo trạng thái, checklist chi tiết, các phát hiện kèm lệnh đã chạy và khuyến nghị khắc phục. Báo cáo được hiển thị trên giao diện, lưu vào cơ sở dữ liệu và có thể xuất ra tệp.

**Thứ năm,** hệ thống bảo đảm an toàn và đạo đức nhờ hai lớp kiểm soát độc lập. Phía Backend giới hạn mục tiêu trong phạm vi lab. Phía máy chủ Kali yêu cầu xác thực bằng token, chỉ cho phép một danh sách công cụ nhất định, chỉ cho phép mục tiêu trong lab và chặn các cú pháp shell nguy hiểm. Nhờ vậy hệ thống đủ mạnh để kiểm thử thật mà không bị lợi dụng ra ngoài phạm vi cho phép.

Hệ thống đã được kiểm chứng thực nghiệm trên ứng dụng DVWA. Một phiên quét sau đăng nhập được thực hiện trọn vẹn và tự động. Các lỗ hổng mà hệ thống báo phát hiện đều có bằng chứng từ công cụ thật, kèm lệnh cụ thể để tái lập. Trên phiên quét đánh giá, hệ thống không đưa ra dương tính giả nào. Điều này phù hợp với nguyên tắc xuyên suốt của đồ án là không kết luận vượt quá bằng chứng. Bộ kiểm thử tự động cho phần lõi xử lý đều đạt, củng cố thêm độ tin cậy của hệ thống.

## 2. Hạn chế

Bên cạnh các kết quả trên, đồ án vẫn còn một số hạn chế:

- **Độ phủ phát hiện chưa cao.** Một số công cụ, điển hình là công cụ dò chèn lệnh hệ thống, chạy chậm qua môi trường mạng của phòng thí nghiệm nên không hội tụ kịp thời gian cho phép. Vì vậy hệ thống vẫn bỏ sót một số lỗ hổng thực sự tồn tại.
- **Một số hạng mục OWASP Top 10 mới ở mức khung.** Các hạng mục mở rộng chưa được hiện thực đầy đủ và chưa có đủ dữ liệu thực nghiệm.
- **Chất lượng diễn giải còn phụ thuộc vào bộ phân tích đầu ra của từng công cụ.** Một số dòng mang tính thông tin trong đầu ra có thể bị hiểu là dấu hiệu lỗ hổng. Cần tiếp tục tinh chỉnh tiêu chí chấm.
- **Năng lực suy luận bị giới hạn bởi mô hình ngôn ngữ.** Để chạy ngoại tuyến, hệ thống dùng một mô hình kích thước nhỏ chạy cục bộ, nên khả năng suy luận chưa thật mạnh.
- **Hạ tầng triển khai còn nhiều bước thủ công.** Người vận hành vẫn phải tự thiết lập đường hầm SSH, cập nhật địa chỉ IP động và khởi động các dịch vụ.
- **Phạm vi thực nghiệm còn hẹp.** Hệ thống mới được đánh giá chủ yếu trên ứng dụng có lỗ hổng chủ đích, chưa được thử trên các ứng dụng thực tế quy mô lớn.

## 3. Hướng phát triển

Từ những hạn chế trên, nhóm đề xuất một số hướng phát triển tiếp theo:

1. **Nâng cao độ phủ phát hiện:** tinh chỉnh tham số và thời gian chạy của các công cụ chậm, tối ưu đường kết nối, và bổ sung bước xác minh thay thế khi công cụ chính không hội tụ.
2. **Hoàn thiện đầy đủ mười hạng mục OWASP Top 10**, đồng thời mở rộng thực nghiệm sang nhiều ứng dụng mục tiêu khác nhau.
3. **Nâng cao chất lượng suy luận và chấm điểm:** cho phép dùng mô hình ngôn ngữ mạnh hơn khi hạ tầng cho phép, và chặt chẽ hơn trong việc phân biệt dòng thông tin với dấu hiệu lỗ hổng thật trong đầu ra công cụ.
4. **Hoàn thiện trải nghiệm vận hành:** tự động hoá việc thiết lập đường hầm và kiểm tra sẵn sàng, trình bày nhật ký tác tử trực quan hơn, và hỗ trợ xuất báo cáo theo nhiều định dạng.

Tóm lại, đồ án đã cho thấy hướng tiếp cận kết hợp tác tử trí tuệ nhân tạo với giao thức MCP và các công cụ bảo mật chuyên dụng là khả thi. Hướng tiếp cận này giúp tự động hoá đáng kể quy trình kiểm thử bảo mật web, đồng thời giữ được tính trung thực của kết quả. Đây là nền tảng để tiếp tục phát triển thành một công cụ hỗ trợ hữu ích cho người làm kiểm thử bảo mật trong thực tế.
