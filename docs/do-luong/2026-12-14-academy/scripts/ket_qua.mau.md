# Kết quả đo trên PortSwigger Web Security Academy, ngày 14/12/2026

Tệp này sinh bằng `scripts/viet_ket_qua.py` từ mẫu `scripts/ket_qua.mau.md`. Mọi bảng số được tính lại từ tệp trong `raw/` mỗi lần sinh, không gõ tay. Quy tắc đếm và nhãn: `ke_hoach.md`, viết trước lượt đo đầu tiên.

## Thông tin chung

| Mục | Giá trị |
|---|---|
| Ngày đo | 14/12/2026, giờ Việt Nam (UTC+7) |
| Đích | 36 bài thực hành của PortSwigger Web Security Academy thuộc năm họ do Tài phụ trách (`cases/labs.json`); mô tả công khai của từng bài ở `cases/mo_ta_lab.json` |
| Lượt `trước` | commit `0021ecd` của nhánh `fix/tai-progress-hardening`, chưa sửa gì |
| Lượt `sau` | commit `0021ecd` cộng các thay đổi chưa commit của ngày 14/12; 16 ký tự đầu SHA-256 của `git diff HEAD` cộng tệp mới dưới `backend/app` và `backend/labs`: `{{MA_NGUON}}` |
| Backend | khởi động không đặt biến môi trường: `ANALYZER_MODE=rule`, `FAMILY_REVIEW=none`, `RAG_RETRIEVER=bm25`. Không lượt nào gọi mô hình ngôn ngữ |
| Máy đo | máy của các đợt trước (WSL2 Kali, Python 3.12); bài thực hành chạy trên máy chủ của PortSwigger nên thời gian phản hồi gồm độ trễ mạng, khoảng 1 giây mỗi request |

Cả 36 bài đã được dùng để tìm và sửa lỗi trong chính đợt này, và Academy đã là tập trong mẫu từ vòng một. **Mọi số dưới đây là số trong mẫu**: chúng cho biết công cụ xử lý được những dạng bài nào, không chứng minh khả năng tổng quát hóa.

## 1. Độ phủ theo bài thực hành

Một bài đạt khi có ít nhất một ca dương của bài đó được báo đúng. Với hai họ injection, "báo đúng" nghĩa là giao diện ghi Confirmed cho đúng đầu vào mà mô tả bài nêu là có lỗi, xuất phát từ một request sạch và lựa chọn mặc định của dịch vụ. Với ba họ còn lại, "báo đúng" nghĩa là tên weakness mong đợi xuất hiện trên giao dịch hoặc cặp giao dịch có nhãn.

{{DO_PHU}}

Hai bài không đạt ở lượt sau là hai bài out-of-band của SQL Injection. Mô tả của chúng ghi truy vấn chạy bất đồng bộ và không ảnh hưởng tới response; dịch vụ phân tích không có máy chủ nhận tương tác DNS nên không có kênh nào để xác nhận. Điều này đã được ghi ở `ke_hoach.md` mục 5 trước khi đo.

## 2. Phép thử chủ động từ request sạch (SQL Injection, NoSQL Injection)

Mỗi bài cho hai request sạch: request của chức năng được mô tả có lỗi và request xem một trang sản phẩm. Đơn vị ca là cặp (request, đầu vào). Hệ thống báo dương khi và chỉ khi có Finding mang `probe.confirmation` trỏ đúng đầu vào của ca.

### 2.1. Lựa chọn mặc định của dịch vụ (số chính)

Không gửi `input_ids`, không gửi `request_budget`: như khi người kiểm thử bấm chạy mà không chọn gì. Ca dương mà dịch vụ không chọn để thử được tính là FN.

{{PROBE_MAC_DINH}}

Ca âm chéo họ (phép thử của họ còn lại trên cùng các request), lượt trước: {{CHEO_TRUOC}}. Lượt sau: {{CHEO_SAU}}.

### 2.2. Từng đầu vào một lời gọi riêng

Mọi đầu vào thay được, kể cả cookie phiên và header, mỗi đầu vào một lời gọi với ngân sách mặc định. Tập ca giống mục 2.1; khác ở chỗ mọi ca, kể cả ca âm ở cookie phiên và header, đều thực sự nhận phép thử, và kết quả không phụ thuộc vào việc dịch vụ chọn đầu vào nào.

{{PROBE_MOI_DAU_VAO}}

### 2.3. Từng bài, lựa chọn mặc định

{{PROBE_TUNG_BAI_TRUOC}}

{{PROBE_TUNG_BAI_SAU}}

### 2.4. Từng bài, từng đầu vào một lời gọi, lượt sau

{{PROBE_TUNG_BAI_MOI_DAU_VAO_SAU}}

## 3. Phân tích thụ động và chuỗi (MFA/2FA, Account Recovery/Password Reset, Vertical Access Control)

Các giao dịch được chụp một lần bằng `scripts/do_passive.py chup` (các request của lời giải chính thức, kèm vài request duyệt bình thường làm ca âm), rồi cùng bộ giao dịch đó được phân tích bằng cây mã trước và sau khi sửa.

{{PASSIVE}}

{{PASSIVE_TUNG_BAI_TRUOC}}

{{PASSIVE_TUNG_BAI_SAU}}

Ca dương còn sót ở lượt sau là trang quản trị của bài "Unprotected admin functionality with unpredictable URL" được gọi bằng một phiên vô danh: request có cookie `session` nhưng chưa đăng nhập, và một giao dịch không cho biết cookie đó thuộc vai trò nào. Bài này vẫn đạt nhờ ca lộ đường dẫn quản trị trong script.

Một nhãn do người đo gán sai đã được sửa trước khi chấm: trang đăng nhập của bài nói trên ban đầu được gán là ca âm, trong khi thân response đã chụp có đoạn script mang đường dẫn quản trị như mọi trang HTML khác của bài. Ghi chú nằm ngay trong `cases/passive_cases.json`.

## 4. Kho tri thức và truy xuất

Đo bằng `python -m app.rag.evaluate --backend <bm25|dense|hybrid> --json ...`; tệp kết quả ở `raw/truy_xuat_*.json`. Một đoạn được tính là trúng khi nó thuộc ghi chú mong đợi.

{{TRUY_XUAT}}

Theo họ, bộ truy xuất hybrid:

{{TRUY_XUAT_THEO_HO}}

Bộ câu hỏi và ngữ liệu do cùng một người viết trong cùng một đợt, nên đây cũng là số trong mẫu. Nhãn của "ca có nhãn" suy từ trường `weaknesses` ở front matter của ghi chú và từ `expected` của fixture, không suy từ thứ hạng trả về. Các ca trượt hẳn ở phép đo thứ hai là những fixture mà luật không sinh finding và bộ phân tích coi là không liên quan, nên không có lượt truy xuất nào.

## 5. Bộ kiểm thử phần mềm

| Bộ | Kết quả |
|---|---|
| pytest toàn bộ Backend (`raw/pytest.txt`) | {{PYTEST}} |
| Maven, tiện ích mở rộng (`raw/maven.txt`) | {{MAVEN}} |

Số bài đạt cho biết mã chạy đúng với bài kiểm thử; nó không đo khả năng phát hiện lỗ hổng.

## 6. Giới hạn của lượt đo

- Mọi số là số trong mẫu (xem đầu tệp). Số ngoài mẫu gần nhất của năm họ vẫn là ba vòng Juice Shop của các đợt trước; lượt này không chạy lại Juice Shop.
- Phép thử độ trễ chỉ được chạy trên đích PostgreSQL (hai bài time-delay) và đã thử tay dạng MySQL trên bài "querying the database type and version on MySQL and Microsoft". Dạng Oracle không chạy được trên các bài Oracle của Academy vì tài khoản ứng dụng không có quyền gọi `DBMS_PIPE`; dạng Microsoft SQL Server chưa có đích nào để thử.
- Ngân sách mặc định 12 request chia cho tối đa ba đầu vào. Ở bài đăng nhập, đầu vào thứ hai hết ngân sách trước khi phép chẵn lẻ lặp hai lần chạy xong, nên nó dừng ở mức cần kiểm chứng.
- Request do dịch vụ phân tích gửi không đi qua Burp Suite. Luồng trong Burp Suite thật (nạp JAR, tab Knowledge / RAG, hộp thoại chuỗi mới) chưa được ghi lại ở lượt này; phần đã kiểm là bộ kiểm thử Java và `BackendIntegrationTest` chạy với Backend và bài thực hành cục bộ cổng 9009.
- Ba họ phân tích bằng luật được đo trên giao dịch mà người kiểm thử đã gửi theo lời giải của bài; công cụ không tự tìm ra các request đó.
- Giao dịch đầy đủ của mục 3 mang cookie phiên của instance nên không nằm trong repo; `raw/passive_*` chỉ giữ dòng request, mã trạng thái và kết quả. Muốn phân tích lại phải chụp lại bằng `scripts/do_passive.py chup`.
- `raw/probe_sau1_mac_dinh` là một lượt chạy trung gian, trước bước dọn mã cuối; nó cho cùng kết quả với `raw/probe_sau_mac_dinh` và không được dùng trong bảng nào.
