# Thiết kế giao diện Infinite Monkey (Security Analysis Workbench)

Áp dụng từ 2026-12-05. Tài liệu mô tả giao diện **sau** khi thiết kế lại: nguyên tắc, bố cục, từng thành phần, cách ánh xạ trạng thái và các ràng buộc an toàn. Hiện trạng cũ ở [ui-audit.md](ui-audit.md), danh sách thay đổi ở [ui-changelog.md](ui-changelog.md).

## 1. Nguyên tắc

1. **Giống Burp.** Dùng font, màu nền, màu chọn và viền của Burp; bảng dòng thấp, tiêu đề cột thường và căn trái; không gradient, bóng đổ, thẻ lớn hay hoạt ảnh trang trí.
2. **Chỉ hiển thị dữ liệu có thật.** Mọi giá trị lấy từ snapshot `AnalysisJob` hoặc từ thao tác của người dùng. Thiếu trường thì để trống hoặc ghi "Not reported"; không suy đoán, không dữ liệu mẫu.
3. **Không nâng trạng thái.** Finding thụ động và giả thuyết của mô hình không bao giờ được ghi là "Confirmed". Chỉ kết quả xác nhận tường minh từ backend mới được.
4. **Giao diện không tăng năng lực kiểm thử.** Không thêm request, không tự chạy, không bỏ hộp thoại xác nhận, không đổi ngân sách request.
5. **Dữ liệu HTTP là không tin cậy.** Hiển thị dạng văn bản, không bao giờ diễn giải thành HTML.

## 2. Bố cục

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ Infinite Monkey  ● Backend: connected · rule mode   [Run Security Test...]   │
│                                   [Cancel] │ [Clear] [Clear History] [Settings]
│ Filter [ host, endpoint, method, family or status ] [All families][All statuses]
├──────────────────────────────────────────────────────────────────────────────┤
│ # │ Method │ Host │ Endpoint │ Family │ Status │ Findings │ Severity │ Duration│  bảng transaction
├───────────────────────────── thanh kéo ──────────────────────────────────────┤
│ Overview │ Request │ Response │ Technology │ Security Test Planner │ Analysis  │
│ │ Knowledge / RAG │ Active Test │ Report                                       │  tab chi tiết
├──────────────────────────────────────────────────────────────────────────────┤
│ dòng trạng thái                       8 transactions · 1 running · 3 findings │
└──────────────────────────────────────────────────────────────────────────────┘
```

Vùng giữa là `JSplitPane` dọc (bảng chiếm khoảng một phần ba), kéo được. Bố cục đã kiểm ở 1280×720 và 1920×1080.

## 3. Thành phần

| Lớp | Vai trò |
|---|---|
| `InfiniteMonkeyTab` | Gốc của tab. Giữ job đang chọn, nối các panel, chuyển thao tác của người dùng cho service (`JobAction`), hỏi xác nhận XSS thủ công |
| `WorkbenchToolbar` | Hàng 1: tên, chỉ báo backend, các nút mức job. Hàng 2: ô lọc và hai bộ lọc |
| `AnalysisTableModel` + `EmptyStateTable` + `JobCells` | Bảng transaction: 9 cột, sắp xếp theo kiểu dữ liệu, tooltip khi bị cắt, empty state bằng chữ |
| `OverviewPanel` | Tóm tắt job: URL, ba huy hiệu, lưới thông tin, bước tiếp theo, lỗi |
| `HttpMessageView` | Request/Response: editor chỉ đọc của Burp khi có, nếu không thì văn bản tô màu |
| `TechnologyPanel` | Bảng fingerprint công nghệ + các dòng HTTP metadata |
| `BugBoundaryPanel` | Security Test Planner: kết quả triage, catalog họ, review hint, nút Retry |
| `FindingsPanel` + `FindingDetailPanel` + `FindingPresenter` | Analysis: danh sách finding bên trái, chi tiết có cấu trúc bên phải |
| `KnowledgePanel` | Ghi chú RAG đã truy hồi, điểm, ghi chú nào được mô hình trích dẫn |
| `ActiveTestPanel` | Active test: tóm tắt giai đoạn/plan/ngân sách/kết quả, ô chọn đầu vào, các nút, log |
| `ReportPanel` + các lớp `Report*` | Soạn, xem trước và xuất báo cáo lỗ hổng; mô tả ở [report-export.md](report-export.md) |
| `StatusBar` | Thông điệp trạng thái và bộ đếm |
| `JobSummary`, `Tones` | Hàm thuần: nhãn trạng thái, nhóm trạng thái, họ, mức nghiêm trọng cao nhất, trạng thái xác minh, màu ngữ nghĩa |
| `FactGrid`, `Chip` | Lưới nhãn–giá trị chọn/copy được; huy hiệu chữ nhỏ |
| `UiPalette`, `UiFonts` | Màu và font theo Burp |

Phần hiển thị không gọi mạng và không chứa logic phát hiện. `FindingPresenter` và `JobSummary` chỉ sắp xếp lại dữ liệu backend đã trả.

## 4. Thanh công cụ

- **Chỉ báo backend** có ba trạng thái: `not contacted`, `connected · <mode> mode`, `last request failed`. Nó phản ánh lần trao đổi gần nhất mà tab nhìn thấy; tab **không** gửi health check. Lỗi cục bộ (body quá lớn, hàng đợi đầy) không đổi trạng thái này.
- **Run Security Test...** bật khi job ở `Waiting Confirmation` hoặc `Triage Failed` và có ít nhất một test chạy được; mở hộp thoại chọn test như trước.
  - Sau một lần khảo sát sơ bộ, mỗi test trong hộp thoại mang mức đề xuất (Recommended, Low priority, Insufficient evidence, Context required, Unsupported) và các test Recommended được tick sẵn. Mức thấp không khóa test nào.
  - Ô **Active probing for SQL Injection and NoSQL Injection** quyết định hai test này chỉ đọc request/response đã chụp (bỏ tick) hay gửi phép thử chủ động (tick). Ô này tick sẵn khi job đã có khảo sát sơ bộ; khi chạy vẫn có hộp thoại xác nhận riêng.
  - Hộp thoại cho tick nhiều test (có **Select all** / **Clear**). Mỗi test chạy trên một dòng riêng: dòng đang chọn và các bản sao của nó. Dòng có kết quả Confirmed được in đậm trên nền đỏ nhạt, và request gốc được tô highlight đỏ trong Burp.
- **Cancel** phản chiếu nút Cancel Active của tab Active Test; khi khảo sát sơ bộ đang chạy thì nó hủy lần khảo sát đó.
- **Clear** xóa job đang chọn và hủy việc đang chờ; **Clear History** hỏi xác nhận rồi xóa tất cả.
- **Settings** mở hộp thoại chỉ đọc: Backend URL, timeout, giới hạn body, analyzer mode. Các giá trị đọc từ `AI_BACKEND_URL`, `AI_REQUEST_TIMEOUT_SECONDS`, `AI_MAX_BODY_BYTES` lúc nạp extension.
- **Bộ lọc**: chữ (khớp method, URL, họ, trạng thái), họ lỗ hổng (13 họ), nhóm trạng thái (In progress, Needs action, Completed, Failed, Cancelled).

## 5. Bảng transaction

| Cột | Nguồn |
|---|---|
| # | Số thứ tự do tab cấp khi job được thêm |
| Method, Host, Endpoint | Tách từ `job.method()` và `job.url()`. Tách bằng tay vì URL bắt được có thể chứa ký tự `java.net.URI` từ chối |
| Family | `selectionSource` của job; với năm họ thụ động là họ người dùng chọn trong hộp thoại (tab ghi lại); job sequence lấy từ tên job |
| Status | Nhãn của `AnalysisStatus`, chấm màu theo nhóm |
| Findings | Số finding hoặc số giả thuyết; trống khi chưa có kết quả |
| Severity | Mức cao nhất backend trả; giả thuyết xác thực dùng mức tham chiếu sẵn có |
| Duration | Thời gian của thao tác backend gần nhất **do tab đo** (từ lúc job vào trạng thái bận đến lúc ra). Job không mang timestamp nên đây không phải số liệu của backend |

Ô trống nghĩa là chưa có dữ liệu. Dòng đang chọn được giữ nguyên khi job cập nhật.

## 6. Ánh xạ trạng thái

### 6.1. Nhóm trạng thái job (`JobSummary.statusKind`)

| Nhóm | Màu | Trạng thái |
|---|---|---|
| In progress | xanh dương | Queued, Triage Running, Preliminary Testing, các trạng thái Analyzing, Planning, Running |
| Needs action | hổ phách | Waiting Confirmation, các trạng thái Active Ready |
| Completed | xanh lục | Completed, Active Completed, Confirmed, Verify/Bypass Completed |
| Failed | đỏ | mọi trạng thái Failed |
| Cancelled | xám | Active Cancelled |

### 6.2. Trạng thái xác minh (`JobSummary.verification`)

| Nhãn | Điều kiện |
|---|---|
| Confirmed | Browser verification trả `confirmed_xss`/`confirmed_ssti`; bypass run trả `confirmed_xss`; Confirm Execution của Authentication/Authorization trả `confirmed = true`; Command Injection có verdict `confirmed_*`; finding XXE ghi "confirmed"; phép thử chủ động SQLi/NoSQLi có bằng chứng `probe.confirmation` (phép đối chứng đạt) |
| Not confirmed | Có bước xác nhận nhưng kết quả âm; active run không có tín hiệu; phép thử chủ động SQLi/NoSQLi chạy xong mà không có finding |
| Needs verification | Giả thuyết của mô hình; active run báo bypass nhưng chưa Confirm Execution; XSS còn chờ kiểm tra trên trình duyệt; finding từ phép thử chủ động SQLi/NoSQLi khi phép đối chứng không đạt |
| Potential finding | Finding thụ động từ dữ liệu đã bắt |
| Informational | Finding mức info |
| Failed / Cancelled | Job lỗi hoặc bị hủy |

Màu luôn đi kèm nhãn chữ. Mức nghiêm trọng: Critical/High đỏ, Medium hổ phách, Low xanh dương, Info xám.

## 7. Các tab chi tiết

- **Overview**: `METHOD URL`, huy hiệu trạng thái, xác minh, mức nghiêm trọng; lưới Host, Method, họ, số finding, analyzer mode, gợi ý của triage, response đã bắt, thời gian thao tác gần nhất, độ phủ phân tích, lỗi, bước tiếp theo.
- **Request / Response**: trong Burp dùng `createHttpRequestEditor`/`createHttpResponseEditor` ở chế độ `READ_ONLY`. Nếu Burp không cấp editor, hoặc editor từ chối nội dung, hoặc job là sequence (nhiều message trong một khối), hiển thị văn bản tô màu như trước. Nội dung không đổi thì không dựng lại, nên vị trí cuộn được giữ khi job đang polling.
- **Technology**: bảng Technology, Category, Version, Confidence, Source, Version evidence; phía dưới là các dòng HTTP metadata.
- **Preliminary Test**: phần trên là "Input Surface & Test Configuration": bảng input (ô tick, Parameter, Location, Value, Type, Note) bên trái; bên phải là các nhóm khảo sát (Probe groups), ô Custom input (mỗi dòng một chuỗi, gửi đúng như đã gõ) kèm lựa chọn nối vào hay thay giá trị gốc, và ngân sách request cùng số request tối đa của lựa chọn hiện tại. Nút **Run Preliminary Test** và **Cancel** nằm ở tiêu đề của tab. Phần dưới là bảng mọi request đã gửi (#, Input, Probe, Sent value, Status, Length, Time, Observation) cùng dòng tóm tắt baseline. Lập danh sách input không gửi request nào; chỉ nút Run sau hộp thoại xác nhận mới gửi. Lựa chọn của từng job được giữ khi chuyển qua lại giữa các dòng.
- **Behavioral Analysis**: bảng Observations (ID, Input, Behavior, Strength, Points to, Summary) và khung chi tiết của quan sát đang chọn (request liên quan, trích bằng chứng, giới hạn); bên dưới là bảng Recommended Security Tests (Security test, Priority, Reason, Still needed) và nút **Run Recommended Tests...** mở hộp thoại chọn test với các test được đề xuất đã tick. Quan sát không phải finding; dòng chú thích dưới tiêu đề nói rõ điều đó.
- **Security Test Planner**: như cũ, bỏ nút chọn test (đã lên thanh công cụ); nút Retry chỉ hiện khi áp dụng được.
- **Analysis**: bảng Severity, Finding, CWE, Status. Chi tiết gồm tiêu đề, hai huy hiệu, lưới Severity, Verification, CWE, CVSS (nếu có), Assessment confidence, họ, Endpoint, Evidence location; phần thân là Evidence, Explanation, Recommendation hoặc, với giả thuyết, Reason, Evidence, Missing information, Recommended checks, bối cảnh và nguồn tri thức.
- **Knowledge / RAG**: mỗi ghi chú một dòng với Rank, Note ID, Category, Score, Stage, Cited by model, Source; chọn một dòng để xem mechanism. Ghi chú xuất hiện ở cả review và active plan được gộp. Khi có active plan, phía trên hiện giả thuyết, lý do của mô hình và danh sách ghi chú được trích dẫn. Họ không trả tri thức thì hiện empty state.
- **Active Test**: lưới Stage, Plan, Requests sent, LLM decisions used, Result (diễn giải bằng lời thay cho mã của backend), Verification và Next step (nêu nút cần bấm; nút đó được in đậm); hàng điều khiển gồm Target input và năm nút với nhãn như cũ; thanh tiến độ mảnh (theo ngân sách request, hoặc chạy vô định khi đang bận mà chưa có ngân sách); bên dưới là Execution log giữ nguyên nội dung cũ.
- **Report**: chọn finding và chế độ (Bug Bounty Report, Technical Report, Execution Log), sửa Title / Severity / CVSS / Impact / Remediation, xem trước Markdown, rồi Copy Markdown, Export Markdown hoặc Export PDF. Cả 13 họ dùng chung một cấu trúc báo cáo; chi tiết ở [report-export.md](report-export.md).

## 8. Empty, loading, lỗi, hủy

| Tình huống | Hiển thị |
|---|---|
| Chưa có transaction | Bảng: "No transactions yet" + hướng dẫn Send to Infinite Monkey. Mọi nút mức job tắt |
| Bộ lọc không khớp | "No transactions match the current filters" |
| Chưa chọn dòng | Mỗi tab một câu "Select a transaction to ..." |
| Đang chạy | Chấm xanh dương ở cột Status; Overview ghi bước đang chạy; Active Test có thanh tiến độ |
| Lỗi | Chấm đỏ; Overview hiện dòng Error màu đỏ; planner hiện lý do và nút Retry tương ứng; chỉ báo backend đổi nếu là lỗi truyền tải |
| Hủy | Trạng thái Active Cancelled, xác minh "Cancelled" |
| 0 finding | "No findings from the checks performed; this is not a guarantee of safety." |

## 9. Theme và font

`UiPalette.fromLookAndFeel` lấy màu trung tính từ `UIManager` của Burp (`Panel.background`, `Table.background`, `Table.selectionBackground`, `Component.borderColor`, `Label.foreground`...). Một màu chỉ được nhận khi độ sáng hợp với theme hiện tại; nếu không thì dùng bảng màu dự phòng. Màu ngữ nghĩa cố định theo theme sáng/tối. Font lấy đúng `currentDisplayFont()` và `currentEditorFont()`, không cộng cỡ. Theme được kiểm tra lại mỗi 400 ms khi tab đang hiển thị, như trước. Font và màu bên trong editor của Burp do Burp quản lý; tab không đụng vào.

## 10. Ràng buộc an toàn được giữ

- Mọi active run vẫn qua hộp thoại xác nhận trong `ActiveTestPanel`; từ chối thì không có gì được gửi.
- Target input chỉ liệt kê ứng viên trong plan của backend; backend vẫn kiểm tra `candidate_id`.
- Không có nút nào tự bật active test; khi chưa chọn job mọi nút hành động đều tắt.
- Nhãn, ô bảng và tiêu đề đều đặt `html.disable`; văn bản từ target không được dựng thành HTML.

## 11. Độ phản hồi

Giao diện chỉ làm việc khi có thay đổi và chỉ cho phần đang nhìn thấy: snapshot giống hệt bị bỏ qua, một loạt snapshot dồn lại chỉ áp dụng bản mới nhất, văn bản của tab ẩn được dựng khi tab hiện ra, component của lưới thông tin được dùng lại, bộ lọc chạy sau khi ngừng gõ. Số đo trước/sau và danh sách nút thắt ở [ui-performance.md](ui-performance.md).

Thao tác đi kèm: transaction đầu tiên được chọn sẵn; từ tab Overview hoặc Security Test Planner, giao diện tự chuyển sang Active Test hoặc Analysis khi bước tương ứng xong; Delete xóa transaction đang chọn, Enter mở hộp chọn test, Esc xóa ô lọc; menu chuột phải có Run Security Test..., Copy URL, Delete selected.

## 12. Xem thử ngoài Burp

`src/test/java/ui/WorkbenchPreview.java` dựng tab với job mẫu trong `PreviewFixtures` rồi ghi PNG. Đây là công cụ kiểm bố cục, không phải kiểm thử tích hợp Burp: không có editor của Burp, look and feel là FlatLaf, không gửi request, và cột Duration là thời gian ngủ giữa các bước của fixture.

```bash
cd burp-extension
JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 ./mvnw -o package
CP="target/classes:target/test-classes:$HOME/.m2/repository/net/portswigger/burp/extensions/montoya-api/2025.2/montoya-api-2025.2.jar:<flatlaf.jar>"
java -Djava.awt.headless=true -cp "$CP" ui.WorkbenchPreview target/ui-preview light 1920 1080
```

Tham số: thư mục ra, `light` hoặc `dark`, rộng, cao, và hệ số phóng tùy chọn (ví dụ `2` cho màn hình mật độ cao). Không có FlatLaf trên classpath thì dùng look and feel mặc định của JDK.
