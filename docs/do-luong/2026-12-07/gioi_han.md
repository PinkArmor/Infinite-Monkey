# Giới hạn của đợt đo 07/12/2026

Tệp này đi cùng `ket_qua.md`. Mỗi mục dưới đây là một điều người đọc số cần biết trước khi dùng số.

## 1. Những gì không đo được

| Hạng mục | Lý do | Cần gì để đo |
|---|---|---|
| SSTI trên Twig, Smarty, FreeMarker | Lab cần thư viện PHP (Twig, Smarty qua composer) và tệp JAR FreeMarker build từ Maven Central. Máy đo chưa có, và luật của đợt đo là hỏi trước khi cài thêm phần mềm. Bộ ca SSTI vì vậy chỉ có hai tuyến dương (Jinja2, ERB) | Cho phép tải composer và các gói |
| Authentication Logic trên runtime C# | Máy đo không có .NET SDK (Linux không có `dotnet`, bản Windows không có thư mục `sdk`). Sáu runtime còn lại đo được | Cài .NET SDK |
| Kịch bản XXE "chỉ một callback gọi về" (`C-XXE-one-callback`) | Lab 9006 không có tuyến nào chỉ phân giải một trong hai thực thể. Kịch bản được tính là chưa hoàn thành, nên XXE là 15 trên 16 | Thêm một tuyến lab; chưa làm vì thêm lab sau khi đã đo sẽ là ca in-sample |
| Vòng ba cho NoSQL Injection, MFA/2FA, Vertical Access Control | Juice Shop 20.4.0 không còn thử thách chưa dùng nào thuộc ba họ này mà sinh được ca có nhãn theo bảng weakness. Vòng ba chỉ có ca của SQL Injection và Account Recovery/Password Reset | Một ứng dụng thử nghiệm khác |
| Truy vấn âm cho kho năm họ | Bộ 34 truy vấn của kho mã không có truy vấn âm. Không tự thêm vì bộ truy vấn phải chốt trước khi đo | Soạn truy vấn âm, chốt, đo lại |
| Truy xuất cho SQL Injection và NoSQL Injection | Thư mục ghi chú của hai họ này trong kho năm họ rỗng, nên không có gì để truy xuất | Viết ghi chú |
| Một ca ZAP (`B-XSS-P01`) ở lượt quét chính | Lời gọi quét đầu tiên bị ZAP từ chối với mã 400 (`url_not_found`), lỗi của công cụ đo. Ca này được quét lại riêng và có kết quả ở lượt `lan3`; xem mục F của `ket_qua.md` | Đã xử lý |
| Ảnh chụp màn hình trên Burp | Cần người thao tác trên giao diện. Hướng dẫn ở `huong_dan_burp.md` | Người thực hiện |

## 2. Chỗ lệch so với luật đã chốt ở `cases/README.md`

1. **Đo lại sau lượt hỏng vì môi trường.** Luật ghi "mỗi họ chạy một lượt" và "ca gặp lỗi của mô hình tính là Failed, không chạy lại". Trong đêm và sáng 07/12, WSL chỉ có 3 GB RAM. Nhân Linux diệt tiến trình mô hình vì hết bộ nhớ, đếm được 5 lần trước khi WSL khởi động lại lúc 10:00; trước đó, lúc 02:15, cả WSL bị tắt một lần. Các lượt đó trả `MODEL_UNAVAILABLE` ở hầu hết ca. Chúng được coi là hỏng vì môi trường và được đo lại dưới tag mới: XSS (`lan1` → `lan2`), Context-Dependent Access Control (`lan1` → `lan2`), Authorization Logic (`lan1`, `lan2` → `lan3`), Authentication Logic (`lan1` → `lan2`). Mọi lượt hỏng được giữ trong `raw/` và liệt kê ở bảng B11. Nếu áp đúng chữ của luật thì số lần đo đầu của ba họ sau sẽ là 0 trên 5, 1 trên 5 và 0 trên 7 ca dương. Người đọc có quyền dùng cách đọc đó.
2. **Lượt `lan3` của Authorization Logic không hoàn toàn sạch lỗi mô hình ở lượt `lan2`.** Lượt `lan2` có 1 ca `MODEL_TRANSPORT_ERROR` và 1 ca `MODEL_UNAVAILABLE` trên 10 ca, ít hơn hẳn các lượt hỏng khác. Quyết định đo lại lượt này dựa trên việc nhân đã diệt tiến trình mô hình trong khoảng thời gian đó. Kết quả `lan2` là 1 trên 5, `lan3` là 2 trên 5.
3. **Phép kiểm của kịch bản hủy.** Điều kiện đã chốt đạt. Phép kiểm chặt hơn mà script tự thêm thì không đạt vì bộ đếm ngân sách của Backend lớn hơn số request thật một đơn vị. Chi tiết ở mục C của `ket_qua.md`.
4. **Ghi chú của bộ ca JWT/OAuth viết "POST /reset trước mỗi ca"**, nhưng bộ chạy chỉ gọi `/reset` ở những ca có bước `reset` trong cột `chuan_bi`. Tệp ca không bị sửa sau khi chốt, nên câu ghi chú đó vẫn nằm trong tệp.

## 3. Nguyên nhân của 19 ca bỏ sót ở lần đo đầu

Không có ca âm nào bị xác nhận nhầm. Cả 19 ca sai đều là ca dương mà lượt chạy dừng trước khi có bằng chứng.

| Họ | Ca | Nguyên nhân | Sau khi sửa |
|---|---|---|---|
| XSS | P01, P02, P04, P07 | Ở lượt quyết định đầu, mô hình chọn thử bypass khi chưa có bằng chứng về bộ lọc. Chính sách từ chối lựa chọn đó và lượt chạy kết thúc ở "có phản chiếu", không mở bước xác minh trên trình duyệt | P01, P02, P04 được xác nhận. P07 vẫn sót (dòng dưới) |
| XSS | P06 | Phản chiếu nằm trong chuỗi JavaScript có thoát dấu nháy. Payload của mô hình và mẫu dự phòng duy nhất chỉ thử đóng chuỗi, không thử đóng thẻ `script` | Được xác nhận |
| XSS | P07 (sau sửa) | Phản chiếu qua POST form. Bước xác minh trên trình duyệt chỉ hỗ trợ phản chiếu qua GET và luồng POST lưu trữ, nên trả `unsupported_browser_flow` | Chưa sửa |
| OS Command Injection | 6 tuyến có lỗi của lab Windows 9005 | Bước Triage không nêu hệ điều hành, bộ lập kế hoạch coi đích là POSIX và không gửi probe Windows nào. Ở ba lượt, mô hình còn chọn dừng trước bước đo thời gian | Cả 6 được xác nhận |
| JWT/OAuth 2.0 | weak-hmac, kid | Bước phân tích xếp đúng cơ chế đứng đầu, nhưng bộ lập kế hoạch chọn ứng viên `alg none`, và chỉ ứng viên đó được chạy | Cả 2 được xác nhận |
| Context-Dependent Access Control | cancel, override | Cùng dạng với JWT/OAuth: ứng viên được chạy khác với giả thuyết đứng đầu | Cả 2 được xác nhận |
| Authorization Logic | idor | Mô hình nêu một ứng viên không có trong kế hoạch, nên không request nào được gửi | Được xác nhận |
| Authorization Logic | hpp, override | Lượt phát lại đọc được đối tượng của người dùng khác (`confirmed_horizontal_idor`), nhưng bước Confirm không nhận được phán đoán dùng được của mô hình và trả `false` | Được xác nhận |
| Authentication Logic | core (`/login`) | Dịch vụ chủ động chỉ nhận diện đường dẫn của sáu runtime. Tuyến `/login` của phần lõi lab không sinh ứng viên (`AUTH_ACTIVE_NO_CANDIDATE`) | Chưa sửa |

**Lưu ý riêng cho 6 ca Windows ở lần đo đầu.** Lab 9005 gọi `cmd.exe` qua cơ chế interop của WSL. Trong lượt `lan1`, cả 6 ca dương đều có ít nhất hai response 504 từ lab ("Windows command lab failed" sau 5 giây), lúc WSL đang thiếu bộ nhớ. Nguyên nhân "không gửi probe Windows" được xác lập từ dữ liệu thô (mọi probe trong lượt đều là `posix_*`) và từ mã, không phụ thuộc các response 504. Nhưng lượt đo đầu của 6 ca này không sạch: không thể loại trừ rằng 504 đã ảnh hưởng tới quyết định dừng của mô hình ở ba lượt.

## 4. Giới hạn của bộ ca

- **Phần lớn là in-sample.** 105 trên 115 ca nằm trên lab do chính người viết dịch vụ dựng. Chỉ 10 ca nằm trên lab được viết sau lần sửa cuối của dịch vụ, và 9 trong 10 ca đó là ca âm. Số ngoài mẫu của tám họ vì vậy gần như chỉ nói về việc không báo nhầm: 1 ca dương (XSS) được xác nhận, 9 ca âm không bị xác nhận.
- **Dịch vụ biết trước lab.** Đường dẫn và chuỗi probe của lab SSTI nằm sẵn trong `app/services/ssti_lab_sheet.py`. Dịch vụ Authorization chỉ nhận đích `127.0.0.1:9020`. Dịch vụ Authentication nhận diện đúng các đường dẫn của sáu runtime trong lab. Trên các họ này, số đo cho biết luồng chạy đúng thiết kế trên lab của nhóm, không cho biết hệ thống tìm được lỗi trên một ứng dụng lạ.
- **Ca âm yếu ở ba họ.** Lab SSTI, Authentication và Authorization không có tuyến đã vá. Ca âm của ba họ này là tuyến lành tính cùng hình dạng request, phần lớn mượn từ lab khác. Với Authentication (6 ca âm) và Authorization (5 ca âm), Backend không tìm thấy điểm thử nào và trả `NO_CANDIDATE`: hệ thống âm vì không thử, không phải vì thử rồi loại. FPR 0,000 của hai họ này không chứng minh được khả năng phân biệt tuyến đã vá.
- **Mẫu nhỏ và ca không độc lập.** Mỗi họ có 2 tới 18 ca dương. SSTI chỉ có 2 ca dương. 5 ca dương của XXE là năm dạng thân XML gửi tới cùng một tuyến có lỗi, và 5 ca âm là năm dạng đó gửi tới cùng một tuyến đã vá. 18 ca dương của OS Command Injection là 3 lab nhân 2 kiểu tuyến nhân 3 vị trí input. Một ca thay đổi làm TPR của Authorization hay Context Access đổi 0,200.
- **Một lượt cho mỗi ca.** Đầu ra của mô hình không tất định. Lượt `xss lan1` (2 ca trước khi WSL tắt) xác nhận P01, còn lượt `lan2` thì không. Số lần đo đầu của XSS vì vậy có phương sai mà một lượt không đo được.
- **Nhãn lấy từ mã nguồn lab.** Chỉ bộ XSS được kiểm nhãn độc lập bằng trình duyệt (`cases/B_xss_kiem_nhan.txt`, 14 trên 14 khớp).

## 5. Giới hạn của số "sau khi sửa"

- Các bản sửa (`docs/adr/007-deterministic-continuations-for-model-choices.md`) được viết sau khi đọc kết quả của đúng 115 ca này. Số sau sửa là in-sample theo cách xây dựng. Nó xác nhận bản sửa chạy đúng, không đo khả năng tổng quát hóa.
- OS Command Injection qua hai vòng sửa trên cùng bộ ca (`sau1` 8 trên 18, `sau2` 18 trên 18).
- Lượt `jwt_oauth sau1` hỏng vì hết bộ nhớ, `sau2` là lượt dùng.
- Bản sửa đổi hành vi mà thuyết minh đã mô tả ở Chương 2: bước đo thời gian của OS Command Injection không còn do mô hình quyết định; ứng viên của JWT/OAuth và Context Access lấy theo giả thuyết đứng đầu của bước phân tích; Authorization ghi nhận theo lượt phát lại khi mô hình không trả phán đoán dùng được. Phần mô tả tương ứng trong thuyết minh phải sửa theo.
- Bản sửa chạm vào mô-đun của các thành viên khác trong nhóm (XSS, Authorization, JWT/OAuth, Context Access). ADR 006 và ADR 007 cần người viết mô-đun đọc lại trước khi gộp.
- Hai điểm yếu của bộ đánh giá được ghi ở ADR 007 và chưa sửa vì không ca nào trong bộ đo kích hoạt: bộ đánh giá Context Access coi `"status":"ok"` của một trang công khai là dấu hiệu bypass, và biến thể replay của JWT/OAuth gửi lại một request hợp lệ hai lần.

## 6. Giới hạn của vòng ba (mục E)

- Chỉ 2 trong 5 họ có ca. 23 ca đến từ 8 thử thách.
- Sáu ca dương của Account Recovery/Password Reset dùng chung một endpoint và cùng một luật. Luật đó đã được sửa sau vòng một. Sáu ca này gần như là sáu lần lặp của một phép thử.
- Ba ca dương của SQL Injection đều là dạng có chữ ký lỗi của SQLite trong response 500. Hai lượt khai thác thành công trả mã 200 (không có chữ ký lỗi) không sinh Finding và nằm ngoài bảng. Nếu tính hai lượt đó là ca dương thì SQL Injection là 3 trên 5.
- Youden 1,000 của vòng ba vì vậy không thay được Youden 0,418 của vòng hai như là ước lượng về khả năng tổng quát hóa.

## 7. Giới hạn của phép so sánh với ZAP (mục F)

- ZAP chạy chính sách quét mặc định, không đăng nhập, không có ngữ cảnh người dùng thứ hai. Bốn họ lỗi logic (Authentication, JWT/OAuth, Authorization, Context Access) nằm ngoài những gì chính sách này nhắm tới. Số 0 của ZAP ở các họ đó là điều biết trước, không phải kết quả so sánh.
- Một alert của ZAP không có bước xác nhận tương đương nút Confirm. Luật tính coi alert từ mức Low trở lên là phát hiện.
- ZAP gửi nhiều request hơn hẳn cho mỗi ca (cột `so_request_zap` trong `raw/F_zap.csv`), còn hệ thống chạy trong ngân sách tối đa 9 request mỗi ca. Hai công cụ không cùng ngân sách.
- Lab là của nhóm và hệ thống đã được chỉnh trên lab này, còn ZAP thì không.
- Hai lab được dựng theo đúng hành vi của hệ thống nên ZAP không thể phát hiện dù có luật tương ứng. Lab SSTI chỉ đánh giá đúng các chuỗi probe cố định mà dịch vụ SSTI gửi. Lab XXE chỉ phân giải thực thể trỏ về địa chỉ callback của Backend (`127.0.0.1:8000/api/v1/xxe/active/callback/...`). Số 0 của ZAP ở SSTI và XXE nói về lab, không nói về ZAP. Cũng vì vậy, số 2 trên 2 và 5 trên 5 của hệ thống ở hai họ này chỉ cho biết luồng chạy thông trên lab được dựng riêng cho nó.
- Phép so sánh chỉ có nghĩa ở XSS và OS Command Injection, nơi cả hai công cụ đều có cơ hội phát hiện.

- Bộ 115 ca không có năm họ phân tích bằng luật. Mục F2 đo thêm SQL Injection trên 4 tuyến của lab 9009; cả ZAP và hệ thống đúng cả 4 ca, nhưng 4 ca là quá ít và đều in-sample. NoSQL Injection, MFA/2FA, Account Recovery/Password Reset và Vertical Access Control không có lab cục bộ có cặp tuyến có lỗi và đã vá, nên không có dòng số nào trong bảng đối chứng.

## 8. Sự cố môi trường trong đợt đo

| Giờ | Sự cố | Ảnh hưởng | Xử lý |
|---|---|---|---|
| 02:15 | WSL (3 GB RAM) bị tắt giữa lượt XSS | `xss lan1` dừng sau 2 ca | Đo lại thành `lan2` |
| 08:56–09:17 | Nhân Linux diệt tiến trình mô hình vì hết bộ nhớ | Các lượt `context lan1`, `authorization lan1` và `lan2`, `authentication lan1` | Mỗi họ chạy trên một Backend mới (`scripts/do_mot_ho.sh`), bộ chạy gọi thử mô hình trước mỗi ca; đo lại dưới tag mới |
| 01:59–02:10 và 09:49–10:00 | Interop của WSL treo, lab Windows 9005 trả 504 | 6 ca dương Windows của `lan1` có response 504; toàn bộ ca Windows của `sau1` trả 504 | `sau2` đo sau khi WSL khởi động lại với 6 GB |
| 09:42 | Hết bộ nhớ | `jwt_oauth sau1` | Đo lại thành `sau2` với 6 GB |
| 10:00 | WSL được nâng lên 6 GB RAM | Các lượt từ 10:03 chạy trên cấu hình khác các lượt trước | Ghi RAM ở từng bảng |

## 9. Điểm lệch giữa thuyết minh và kho mã, chưa xử lý

- Dòng "Authorization Logic" của Bảng 3.7 trong `DATN_Release_1.docx` ghi Hit@1 0,583, Hit@3 1,000, MRR 0,764. Tệp kết quả lưu trong kho mã cho cùng kho đó ghi 0,667, 0,917 và 0,8125. Đợt đo này không đo lại kho đó nên không biết số nào đúng với mã hiện tại. Dòng đó được giữ nguyên trong bản thuyết minh mới và cần người viết mô-đun xác nhận.
