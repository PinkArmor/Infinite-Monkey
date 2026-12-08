# Mục F2: phần của năm họ phân tích bằng luật trong phép đối chứng với ZAP

Chốt lúc 12:20 ngày 07/12/2026, trước khi chạy. Lý do thêm: bộ 115 ca của mục B và F chỉ gồm tám họ có luồng kiểm thử chủ động theo kế hoạch, nên bảng đối chứng với ZAP thiếu năm họ phân tích bằng luật.

Trong năm họ đó, chỉ SQL Injection có lab cục bộ với cặp tuyến có lỗi và đã vá (`labs.sql_injection`, cổng 9009). NoSQL Injection, MFA/2FA, Account Recovery/Password Reset và Vertical Access Control không có lab cục bộ nào như vậy; số đo của bốn họ này nằm ở Juice Shop và PortSwigger Academy. Bốn họ đó được ghi "không đo được" trong bảng đối chứng, kèm lý do này.

Bộ ca: `F2_sql_injection.csv`, 4 ca là mọi tuyến SQL của lab 9009 (2 tuyến có lỗi, 2 tuyến đã vá). Nhãn lấy từ mã nguồn lab. Cả 4 ca là in-sample: lab và dịch vụ phép thử chủ động của SQL Injection do cùng một người viết trong cùng một commit.

Hệ thống (`scripts/adapters/sql_injection.py`): đúng chuỗi lời gọi của Extension từ một request sạch với lựa chọn mặc định: `/triage`, `/preliminary/inputs`, `/preliminary/runs`, rồi `/family/sql_injection/probe` (hộp thoại Run Recommended Tests giữ tick Active probing). Chế độ `rule`, mô hình không tham gia. Hệ thống dương khi và chỉ khi giao diện ghi `Confirmed` (`ui/JobSummary.probeVerification`: có bằng chứng ở vị trí `probe.confirmation`).

ZAP: như `F_zap_quy_tac.md`, tập CWE tính là phát hiện của SQL Injection là {89}.

Mỗi công cụ chạy một lượt. Không chạy lại để lấy kết quả tốt hơn.
