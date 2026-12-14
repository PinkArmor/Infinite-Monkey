# Mục F: đối chứng với ZAP, luật tính chốt trước khi quét

Công cụ: ZAP 2.17.0 đã cài sẵn trên máy (`/usr/bin/zaproxy`, add-on `ascanrules-release-78`),
chạy ở chế độ daemon với `-silent` để ZAP không tự gửi request nào ra ngoài máy.

Bộ ca: đúng 115 ca của mục B (`B_<họ>.csv`), cùng nhãn.

Cách quét mỗi ca (`scripts/f_zap.py`):

1. Chuẩn bị lab như mục B (đặt lại trạng thái, lấy token mẫu, tạo tài khoản).
2. Gửi request bình thường của ca qua proxy của ZAP để ZAP có đúng request đó, kèm cookie
   và header.
3. Gọi `ascan/action/scan` cho đúng URL, phương thức và thân request đó, `recurse=false`,
   chính sách quét mặc định của ZAP, không chỉnh ngưỡng hay cường độ.
4. Chờ lượt quét kết thúc, rồi lấy mọi alert có URL cùng đường dẫn với ca.

Luật tính:

- ZAP **phát hiện** một ca khi có ít nhất một alert trên đường dẫn của ca mà mã CWE của alert
  thuộc tập CWE của họ ở bảng dưới, độ rủi ro từ Low trở lên và độ tin cậy khác
  False Positive. Alert thụ động về header (ví dụ thiếu CSP) không tính vì CWE không khớp.
- Ca dương được ZAP phát hiện là TP của ZAP, ca âm bị ZAP phát hiện là FP của ZAP.

| Họ | CWE tính là phát hiện |
|---|---|
| XSS | 79 |
| SSTI | 94, 1336, 74 |
| OS Command Injection | 78 |
| XXE | 611 |
| Authentication Logic | 287, 306, 697, 843 |
| JWT và OAuth 2.0 | 345, 347, 601 |
| Authorization Logic | 639, 284, 285 |
| Context-Dependent Access Control | 841, 284, 285, 425 |

Giới hạn biết trước của phép so sánh: chính sách quét mặc định của ZAP không có luật chủ động
cho lỗi logic xác thực, JWT/OAuth và kiểm soát truy cập, nên bốn họ sau được quét để ghi nhận
số 0 nếu có, không phải để kết luận ZAP kém hơn ở lớp lỗi mà nó không nhắm tới. ZAP cũng
không có bước xác nhận như nút Confirm của hệ thống: một alert của ZAP tương đương mức
"Needs verification" hoặc "Confirmed" tùy luật quét.
