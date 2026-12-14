# Giao thức đánh giá độc lập cho năm họ của Đặng Đức Tài

Tài liệu này định nghĩa cách lấy số đo khả năng phát hiện cho SQL injection, NoSQL
injection, MFA, password reset và vertical access control. Mục 4.1.4 và 4.3 của báo cáo
dẫn lại đúng giao thức ở đây.

## Vì sao không dùng bộ 72 case hiện có

Bộ `plan/tai-evaluation/20261111-rule-offline/` có 72 case, kết quả 45 TP / 27 TN / 0 FP /
0 FN ở mode `rule`. Bộ đó do chính người viết analyzer soạn, mỗi case sinh ra từ đúng cái
marker mà rule đang tìm. Nó là bộ **regression**: nhiệm vụ của nó là báo động khi một thay
đổi làm hỏng hành vi cũ. Dùng nó làm độ chính xác sẽ luôn ra xấp xỉ 1,0 và con số đó không
nói gì về dữ liệu chưa gặp. Bộ regression được giữ nguyên và vẫn chạy, nhưng **không** xuất
hiện trong bảng độ chính xác của chương 4.

## Nguồn nhãn độc lập

Điều kiện để một case được coi là độc lập: nhãn của nó phải suy ra từ tài liệu của ứng dụng
bia, không suy ra từ đầu ra của analyzer.

Nguồn chính là **OWASP Juice Shop** chạy cục bộ bằng Docker. Juice Shop công bố danh sách
challenge kèm họ lỗ hổng cho từng challenge trong `data/static/challenges.yml` của chính
nó; nhãn của mỗi case lấy từ đó. Năm họ của Tài đều có challenge tương ứng: SQL injection
(đăng nhập admin, UNION trên tìm kiếm), NoSQL injection (thao tác dữ liệu review),
password reset (câu hỏi bảo mật), MFA (luồng TOTP) và vertical access control (khu vực
quản trị). Phiên bản image và ngày chạy được ghi vào mỗi lần đo.

Nguồn phụ, nếu còn thời gian: PortSwigger Web Security Academy, nhãn lấy từ mô tả lab.
Nhóm đã dùng Academy cho XSS nên cách ghi nhận giống nhau.

## Hình thức một case

Mỗi case là một file JSON: `transaction` theo đúng `HttpTransaction` của contract v0.0, kèm
khối nhãn gồm `family` (một trong năm họ), `expected` (`vulnerable` hoặc `benign`),
`source` (tên challenge hoặc lab, kèm đường dẫn tài liệu và ngày truy cập) và `note` mô tả
tại sao ca này mang nhãn đó.

Mỗi họ cần cả hai phía. Ca `vulnerable` lấy từ challenge đã giải được. Ca `benign` lấy từ
**cùng ứng dụng đó**, cùng kiểu endpoint, nhưng là luồng bình thường không có lỗ hổng của
họ đang xét; ca benign là thứ sinh ra false positive, nên thiếu nó thì precision vô nghĩa.

## Tách dữ liệu và quy tắc không được phá

Bộ độc lập chỉ dùng để **đo**, không dùng để sửa rule. Nếu sau khi xem một case mà rule được
sửa theo nó, case đó mất tính độc lập: phải chuyển sang bộ regression và thu lại case mới.
Mỗi lần đo ghi lại commit của mã nguồn, phiên bản image bia, mode chạy và model.

## Chỉ số

Tính riêng từng họ: TP, FP, FN, TN, precision, recall. Finding mà analyzer tự đánh dấu là
chưa kiểm chứng vẫn tính là một khẳng định dương; không được bỏ nó ra để làm đẹp precision.
Ngoài bảng chính còn hai bảng mục 5.4 đã hứa: thời gian một vòng phân tích và danh sách
false positive kèm nguyên nhân.

So sánh mode: `rule`, `family` và `family` + LLM/RAG trên cùng bộ case. Model LLM là
`qwen3.5:2b` theo cấu hình mặc định của dự án, chạy trên GPU qua Ollama; mục 4.1.2 phải nêu
rõ trần phần cứng (WSL2 giới hạn 4 GB RAM, 2 core, GPU 4 GB) vì con số LLM gắn với đúng
model và trần đó.
