# Rà soát và tối ưu độ phản hồi của giao diện (2026-12-05)

Tài liệu ghi lại việc đo, các nút thắt tìm thấy, cách sửa, số liệu trước/sau và giới hạn còn lại của giao diện Burp Extension. Chỉ lớp giao diện (`burp-extension/src/main/java/ui`) được sửa; service, HTTP client, hợp đồng polling với backend, analyzer và ngân sách request giữ nguyên. Thiết kế giao diện ở [ui-design.md](ui-design.md).

## 1. Cách đo

Công cụ: `src/test/java/ui/UiBenchmark.java`. Nó thay hàng đợi sự kiện của AWT bằng một hàng đợi đo thời gian từng sự kiện, nên con số là thời gian luồng giao diện (EDT) thật sự bận: cập nhật model, bố cục, timer và vẽ.

- Chạy ngoài Burp, không màn hình, look and feel FlatLaf, dữ liệu là job mẫu; không có request mạng.
- "Trước" là mã nguồn ngay trước đợt này (đã có giao diện workbench); "Sau" là mã hiện tại. Hai bản chạy xen kẽ 5 lượt trên cùng máy lúc rảnh, lấy trung vị.
- Máy đo: WSL2, 2 nhân Intel Core i5-12500H, 2 GB RAM, JDK 21.
- Kịch bản polling gọi `updateJob` từ một luồng nền, cách nhau 5 ms, giống cách service đẩy snapshot.
- Các con số là mục tiêu để so sánh trước/sau trên máy này, không phải cam kết cho mọi máy. Bên trong Burp thật chưa đo (xem mục 6).

Để tìm nguyên nhân, hai công cụ phụ được dùng trong lúc làm việc (không nằm trong repo): đo riêng từng panel khi đổi dòng chọn, và lấy mẫu stack của EDT mỗi 0,5 ms.

## 2. Nút thắt tìm thấy và cách sửa

| # | Nút thắt | Bằng chứng | Sửa |
|---|---|---|---|
| P1 | Service đẩy snapshot ở mọi chu kỳ polling (250 ms với Command Injection, 1 giây với các active test khác) kể cả khi không có gì mới; mỗi snapshot làm mới toàn bộ 9 tab | 13,4 ms EDT cho mỗi lần poll không đổi | `AnalysisTableModel.update` trả `false` khi snapshot bằng snapshot đang giữ; tab bỏ qua hoàn toàn |
| P2 | Nhiều snapshot của cùng một job xếp hàng chờ EDT đều được áp dụng lần lượt | 200 snapshot → 200 lần làm mới | Cập nhật từ luồng nền được gom theo job: chỉ snapshot mới nhất được áp dụng |
| P3 | Văn bản của các tab đang ẩn vẫn được dựng và tính bố cục ở mỗi lần làm mới | Lấy mẫu stack: khoảng 50% thời gian đổi dòng chọn nằm trong bố cục văn bản của tab ẩn, khoảng 30% trong việc dựng document | `ThemedTextPane` chỉ ghi nhớ nội dung khi không hiển thị, dựng khi tab hiện ra hoặc khi văn bản được đọc; editor của Burp trong `HttpMessageView` cũng vậy |
| P4 | `FactGrid` gỡ và tạo lại toàn bộ `JTextField` mỗi lần hiển thị | Đo từng panel: Overview 10,8 ms trong tổng 24,4 ms mỗi lần đổi dòng chọn | Component được tạo một lần và dùng lại; chỉ đổi chữ và ràng buộc bố cục |
| P5 | `ColoredText` chèn từng dòng vào document đang gắn với khung nhìn | Mỗi dòng gây một lần cập nhật view | Dựng trong document rời, gộp các dòng cùng kiểu, gắn vào một lần; nội dung không đổi thì bỏ qua (giữ vị trí cuộn) |
| P6 | `JSplitPane` chưa có vị trí thanh chia nên mỗi lần bố cục lại đo kích thước mong muốn của mọi tab | Lấy mẫu stack: `resetToPreferredSizes` → `TabbedPaneLayout.calculateSize` | Đặt vị trí thanh chia tường minh cho các split |
| P7 | Security Test Planner phân tích lại HTML ở mỗi lần làm mới | `HTMLEditorKit.read` trong stack | Chỉ dựng lại khi trạng thái, kết quả triage hoặc lỗi thay đổi |
| P8 | Ô Target input bị xóa và nạp lại ở mỗi snapshot, đồng thời làm mất lựa chọn của người dùng | Đọc mã: `removeAllItems()` trước khi đọc lựa chọn hiện tại | Gom danh sách ứng viên rồi chỉ cập nhật combo khi danh sách đổi |
| P9 | Renderer của bảng đo bề rộng chữ ở mọi ô, mọi lần vẽ, để quyết định tooltip | `FontMetrics.stringWidth` trong đường vẽ | Tooltip được tính trong `getToolTipText` khi rê chuột |
| P10 | Bộ lọc tạo `RowFilter` mới và lọc lại cả bảng ở mỗi phím | 12,9 ms mỗi ký tự với 1.000 dòng | Lọc sau 150 ms ngừng gõ |
| P11 | Model của bảng dò tuyến tính theo id và đếm lại toàn bộ ở mỗi cập nhật | Đọc mã | Bảng tra theo id, bộ đếm cập nhật tăng dần |
| P12 | Bản xem trước báo cáo được dựng ở mỗi lần làm mới; ghi file trên EDT | Đọc mã | Dựng khi tab Report hiển thị; xuất file bằng `SwingWorker` |

Đã kiểm và không phải vấn đề:

- Gọi HTTP và phân tích JSON đã chạy trên luồng worker của service, không trên EDT.
- Polling là vòng lặp tuần tự trong worker nên không có hai lần poll chồng nhau, và dừng khi run kết thúc.
- Không có listener bị gắn trùng; editor của Burp được tạo một lần và dùng lại.
- Bộ nhớ ổn định: sau 3.000 lần poll liên tiếp, heap sau GC gần như không đổi ở cả hai bản.

## 3. Số liệu trước và sau

Thời gian EDT bận cho mỗi thao tác, trung vị 5 lượt.

| Kịch bản | Số thao tác | Trước (ms) | Sau (ms) | Sự kiện dài nhất, trước (ms) | Sự kiện dài nhất, sau (ms) |
|---|---:|---:|---:|---:|---:|
| Chọn transaction khác, tab Overview đang mở | 80 | 19,13 | 5,29 | 49,9 | 14,1 |
| Chọn transaction khác, tab Analysis đang mở | 80 | 15,05 | 6,10 | 48,5 | 17,7 |
| Chọn transaction khác, tab Active Test đang mở | 80 | 16,49 | 6,39 | 33,2 | 24,1 |
| Chọn transaction khác, tab Request đang mở | 80 | 15,97 | 3,65 | 27,6 | 10,5 |
| Poll, snapshot không đổi | 200 | 13,38 | 0,54 | 39,2 | 25,1 |
| Poll, snapshot có đổi | 200 | 11,09 | 2,53 | 25,8 | 14,6 |
| Gõ một ký tự vào ô lọc (1.000 dòng) | 7 | 12,92 | 1,35 | 13,3 | 5,5 |
| Thêm một transaction (thêm 1.000) | 1.000 | 0,21 | 0,05 | 11,7 | 3,3 |
| Cập nhật một dòng không được chọn (1.000 dòng) | 1.000 | 0,25 | 0,21 | 12,0 | 15,7 |
| Chuyển tab chi tiết | 90 | 0,31 | 1,54 | 16,1 | 98,8 |
| Cuộn và vẽ lại bảng (1.000 dòng) | 60 | 11,85 | 12,97 | 21,6 | 25,5 |
| Vẽ lại cả tab 1920×1080 (vẽ phần mềm) | 40 | 10,98 | 11,65 | 23,8 | 24,1 |
| Mở response 100 KB ở khung văn bản dự phòng | 1 | 167,01 | 143,08 | 160,3 | 137,4 |

Đọc bảng:

- Việc chuyển tab chậm đi là có chủ đích: nội dung bị hoãn ở P3 được dựng vào lúc tab hiện ra. Sự kiện dài nhất 98,8 ms là lần đầu mở tab Report (dựng bản xem trước, mã chưa được JIT); các lần sau đo riêng được 10–14 ms.
- Hai dòng vẽ lại không đổi trong phạm vi nhiễu: đợt này không sửa đường vẽ, và con số là vẽ phần mềm toàn bộ khung 1920×1080 vào ảnh, nặng hơn việc vẽ lại vùng thay đổi trong cửa sổ thật.
- Response 100 KB vẫn chậm vì `JTextPane` phải bố cục khoảng 2.500 đoạn văn. Trong Burp, tab Request/Response dùng editor của Burp nên đường này chỉ chạy khi editor bị từ chối.

## 4. Đối chiếu với mục tiêu

| Mục tiêu | Kết quả đo ngoài Burp |
|---|---|
| Thao tác thường phản hồi trong 100 ms | Đạt: chọn dòng 3,7–6,4 ms, sự kiện dài nhất 24 ms |
| Chuyển tab trong 150 ms với nội dung đã nạp | Đạt: 1,5 ms trung bình; dài nhất 98,8 ms ở lần đầu mở tab Report |
| Không đứng hình khi backend đang xử lý | Gọi mạng nằm ngoài EDT (kiểm bằng đọc mã và test của service); xuất file đã chuyển sang `SwingWorker` |
| Không nhấp nháy khi polling | Poll không đổi không gây cập nhật nào; poll có đổi chỉ cập nhật đúng một dòng bảng và những panel có dữ liệu đổi (có test) |
| Không mất dòng chọn khi cập nhật | Có test cho dòng chọn của bảng và của Target input; danh sách finding và ghi chú RAG giữ dòng chọn khi cùng một transaction được làm mới (chưa có test riêng) |
| Cuộn mượt với 1.000 dòng | 13 ms cho mỗi lần cuộn kèm vẽ lại toàn bộ khung bằng phần mềm |
| Bộ nhớ ổn định | Heap sau GC thay đổi 0,0 MB sau 3.000 lần poll |
| Mọi hành động phân tích còn hoạt động | 122 test Java qua; 5/6 test tích hợp với backend thật qua, 1 bỏ qua |
| Tương thích theme sáng/tối | Test đổi theme vẫn qua; ảnh dựng lại ở cả hai theme |

## 5. Thay đổi về thao tác

- Transaction đầu tiên gửi sang được chọn sẵn; transaction đến sau không chiếm dòng chọn.
- Khi transaction đang chọn xong một bước và tab đang mở là Overview hoặc Security Test Planner, tab chuyển sang nơi có bước tiếp theo: Active Test khi plan sẵn sàng hoặc run kết thúc, Analysis khi có finding. Ở các tab khác giao diện không tự chuyển.
- Phím Delete xóa transaction đang chọn; Enter mở hộp chọn test khi có test chạy được; Esc trong ô lọc xóa bộ lọc.
- Menu chuột phải của bảng có Run Security Test..., Copy URL, Delete selected.
- Thanh trạng thái có một thanh chạy nhỏ khi còn transaction đang xử lý; nó không biểu thị phần trăm.
- Tab Analysis ghi rõ đang chờ backend, đang chờ chọn test hay plan đang chờ ở tab Active Test, thay cho tên trạng thái thô.
- Các thanh chia kéo được và vẽ lại liên tục khi kéo.
- Tooltip của dữ liệu bắt được không còn bị dựng thành HTML khi chuỗi bắt đầu bằng `<html`.

## 6. Giới hạn còn lại

- **Chưa đo trong Burp thật.** Thời gian của editor gốc, của look and feel Burp và việc vẽ trên Windows không nằm trong các số trên.
- **Service chỉ có một luồng worker** (`infinite-monkey-analysis`). Trong lúc một active test đang chạy, kể cả những lúc nó chỉ ngủ giữa hai lần poll, triage của transaction khác phải chờ. Đây là thiết kế có chủ đích (chú thích của lớp và test `clearingRunningTriageCancelsItAndLetsNextQueuedJobProceed` ràng buộc hành vi này), nên không đổi trong đợt chỉ sửa giao diện. Muốn bỏ giới hạn này cần nhóm thống nhất, ví dụ tách việc polling khỏi worker hoặc cho phép hai luồng.
- **Chu kỳ polling** 250 ms và 1 giây của service giữ nguyên; giao diện chỉ thôi làm việc thừa khi nhận snapshot.
- **Khung văn bản dự phòng** vẫn chậm với message lớn (khoảng 140 ms cho 100 KB).
- **Security Test Planner** vẫn là HTML; lần đầu hiển thị một transaction vẫn phải phân tích HTML (khoảng 1,5 ms).
- Mỗi job giữ nguyên văn request và response; với giới hạn 1.000 job và 100 KB mỗi message, trường hợp xấu nhất tốn vài trăm MB. Đợt này không đổi cách lưu.

## 7. Kiểm thử hồi quy

Lệnh, chạy trong `burp-extension` với JDK 21:

```bash
rm -rf target && JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 ./mvnw -B -o package
./mvnw -B -o test -Dtest=BackendIntegrationTest -Dbackend.integration=true   # cần backend ở 127.0.0.1:8000
```

| Bộ test | Kết quả |
|---|---|
| Toàn bộ test Java | 122 test, 0 lỗi, 6 bỏ qua (test tích hợp, chỉ chạy khi bật cờ) |
| `WorkbenchResponsivenessTest` (mới) | 10 test: poll không đổi không chạm bảng và log; 201 snapshot dồn lại thành một cập nhật; tab ẩn chỉ dựng khi hiện; Target input giữ lựa chọn; chọn sẵn transaction đầu; tự chuyển tab chỉ từ hai tab khởi đầu; phím Delete và Enter; lọc sau khi ngừng gõ và Esc; tooltip tính khi rê chuột và giữ nguyên văn; `FactGrid` dùng lại component |
| `BackendIntegrationTest` với backend thật | 5 qua, 1 bỏ qua |
| Test của service | 12 test, không sửa |

Chạy lại phép đo: biên dịch `UiBenchmark` cùng `PreviewFixtures` và `MockReportFactory`, rồi `java -Djava.awt.headless=true -cp <classes>:<montoya-api>:<flatlaf> ui.UiBenchmark <nhãn>`.
