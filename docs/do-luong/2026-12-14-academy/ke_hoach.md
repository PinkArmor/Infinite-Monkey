# Kế hoạch đo trên PortSwigger Web Security Academy, ngày 14/12/2026

Phạm vi: năm họ do Tài phụ trách (SQL Injection, NoSQL Injection, MFA/2FA, Account Recovery/Password Reset, Vertical Access Control). Đích: 36 bài thực hành của Academy thuộc năm họ này (`cases/labs.json`), gồm 18 bài SQL Injection, 4 bài NoSQL Injection, 3 bài 2FA, 3 bài đặt lại/đổi mật khẩu và 8 bài kiểm soát truy cập theo chiều dọc. Năm bài IDOR theo chiều ngang thuộc họ Authorization Logic nên không nằm trong lượt này.

Tệp này được viết trước lượt đo đầu tiên. Quy tắc đếm ở mục 3 không đổi sau đó.

## 1. Mục đích và thứ tự

1. **Lượt nền (`truoc`)**: đo cây mã tại commit `0021ecd`, chưa sửa gì.
2. Sửa mã theo các ca hỏng của lượt nền.
3. **Lượt sau sửa (`sau`)**: đo lại đúng các bài đó, cùng quy tắc.

Academy đã được dùng để sửa bộ phân tích từ vòng một (28/11/2026) và lại được dùng để sửa ở lượt này, nên **mọi số đo ở đây là số trong mẫu**. Chúng cho biết công cụ xử lý được những dạng bài nào, không chứng minh khả năng tổng quát hóa.

## 2. Nhãn

Nhãn lấy từ mô tả công khai của từng bài (`cases/mo_ta_lab.json`, lấy bằng `scripts/lay_mo_ta.py`), không lấy từ đầu ra của công cụ:

- Bài SQL Injection, NoSQL Injection: mô tả nêu chức năng có lỗi (bộ lọc danh mục, cookie theo dõi, chức năng đăng nhập, kiểm tra tồn kho, tra cứu người dùng). Đầu vào của chức năng đó là ca dương; mọi đầu vào khác của các request sạch là ca âm. Danh sách ở `cases/probe_cases.json`.
- Bài 2FA, đặt lại mật khẩu, kiểm soát truy cập: nhãn theo giao dịch, suy từ cột "Kích hoạt" của `docs/family_analyzers.md` như các vòng trước. Danh sách ở `cases/passive_cases.json`.

## 3. Quy tắc đếm

### 3.1. Phép thử chủ động từ request sạch (SQL Injection, NoSQL Injection)

Mỗi bài cho hai request sạch, không mang payload: request của chức năng được mô tả có lỗi và request xem một trang sản phẩm (`GET /product?productId=1`). Mỗi request đi qua `POST /api/v1/preliminary/inputs` rồi `POST /api/v1/family/<họ>/probe`, là hai route mà tiện ích mở rộng gọi.

Hai chế độ, báo cáo riêng:

- `mac_dinh`: không gửi `input_ids`, không gửi `request_budget`. Đầu vào và ngân sách do dịch vụ tự chọn. Đây là số chính.
- `moi_dau_vao`: mỗi đầu vào thay được một lời gọi riêng với ngân sách mặc định, tức người kiểm thử tự chọn từng đầu vào.

Đơn vị ca là cặp (request, đầu vào). Một ca được hệ thống báo **dương** khi và chỉ khi có một Finding mang bằng chứng `probe.confirmation` và bằng chứng đầu vào của Finding đó trỏ đúng đầu vào của ca. Đây là quy tắc "dương khi và chỉ khi giao diện ghi Confirmed" của đợt 07/12.

- Ca dương được báo dương: TP. Ca dương không được báo dương, kể cả khi đầu vào không được dịch vụ chọn để thử: FN.
- Ca âm được báo dương: FP. Ngược lại: TN.
- Finding không có `probe.confirmation` (mức cần kiểm chứng) được đếm ở cột riêng "báo, chưa xác nhận", tách theo ca dương và ca âm, không vào TP hay FP.
- Lời gọi lỗi (HTTP khác 200, instance hết hạn) là lỗi hạ tầng: ghi lại, chạy lại bài đó dưới tag mới, không tính vào bảng.

Độ phủ theo bài: một bài đạt khi có ít nhất một ca dương của bài đó là TP.

Ca âm chéo họ (`--cheo`): phép thử của họ còn lại chạy trên cùng các request. Mọi Finding có `probe.confirmation` ở đây là FP.

### 3.2. Phân tích thụ động và chuỗi (2FA, đặt lại mật khẩu, kiểm soát truy cập)

Mỗi giao dịch có nhãn đi qua `POST /api/v1/family/<họ>/analyze`; mỗi cặp có nhãn đi qua `POST /api/v1/sequence/analyze`. Dự đoán của một ca là tập tên weakness của các Finding không phải chẩn đoán. Đếm theo ca như đợt 08/12: ca dương là TP khi tập dự đoán giao với tập mong đợi khác rỗng; ca âm là FP khi tập dự đoán khác rỗng.

Độ phủ theo bài: một bài đạt khi có ít nhất một ca dương của bài đó là TP, ở đường một giao dịch hoặc đường chuỗi; bảng ghi rõ đường nào.

## 4. Môi trường

Backend khởi động không đặt biến môi trường (`ANALYZER_MODE=rule`, `FAMILY_REVIEW=none`), cổng 8000, trên máy đo của các đợt trước. Bài thực hành chạy trên máy chủ của PortSwigger, nên thời gian phản hồi gồm cả độ trễ mạng. Phiên đăng nhập portswigger.net nằm ngoài repo (`PSW_STATE`). Tệp trong `raw/` không chứa thân response; cookie phiên và token csrf của instance được che.

## 5. Biết trước là không làm được

Hai bài out-of-band (`sqli-oob`, `sqli-oob-exfil`): mô tả ghi truy vấn chạy bất đồng bộ và không ảnh hưởng response. Dịch vụ phân tích không có máy chủ nhận tương tác DNS, nên hai bài này được đo và ghi là không đạt, không loại khỏi mẫu số.
