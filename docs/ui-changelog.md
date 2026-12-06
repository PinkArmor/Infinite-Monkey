# Nhật ký thay đổi giao diện (2026-12-05)

Thiết kế lại giao diện Burp Extension thành một workbench theo phong cách gốc của Burp. Chỉ sửa lớp giao diện Java Swing; analyzer, logic xác minh, payload, hợp đồng API, service, HTTP client và backend giữ nguyên. Bối cảnh ở [ui-audit.md](ui-audit.md), thiết kế ở [ui-design.md](ui-design.md).

> **Bổ sung cùng ngày.** Sau bản thiết kế lại này có hai đợt nữa: tối ưu độ phản hồi ([ui-performance.md](ui-performance.md)) và viết lại phần xuất báo cáo ([report-export.md](report-export.md)). Sau cả ba đợt, bộ test Java có 122 test, 0 lỗi, 6 bỏ qua. Những chỗ trong tài liệu này đã bị hai đợt sau thay thế được ghi chú tại chỗ.

## 1. Thay đổi

### Bố cục và điều hướng

- Header hai dòng được thay bằng thanh công cụ một hàng: tên, chỉ báo backend, **Run Security Test...**, **Cancel**, **Clear**, **Clear History**, **Settings**. Hàng lọc nằm ngay trên bảng: ô tìm kiếm, lọc theo họ, lọc theo nhóm trạng thái.
- Bảng transaction có 9 cột (#, Method, Host, Endpoint, Family, Status, Findings, Severity, Duration), sắp xếp theo kiểu dữ liệu, tooltip cho ô bị cắt, giữ dòng đang chọn khi job cập nhật.
- Chín tab chi tiết: Overview, Request, Response, Technology, Security Test Planner, Analysis, Knowledge / RAG, Active Test, Report. Ba tab mới là Overview, Knowledge / RAG và Report.
- Thanh trạng thái có bộ đếm transaction, đang chạy, chờ thao tác, finding.

### Trình bày dữ liệu

- **Analysis**: danh sách finding dạng bảng và chi tiết có cấu trúc (huy hiệu mức nghiêm trọng và trạng thái xác minh, lưới thông tin, rồi Evidence / Explanation / Recommendation).
- **Trạng thái xác minh** hiển thị nhất quán ở bảng, Overview, Analysis và Active Test: Potential finding, Needs verification, Confirmed, Not confirmed, Informational, Failed, Cancelled.
- **Knowledge / RAG**: bảng ghi chú đã truy hồi với điểm và cột "Cited by model"; ghi chú trùng giữa review và active plan được gộp.
- **Technology**: bảng fingerprint thay cho các dòng ngăn bằng dấu `|`.
- **Active Test**: lưới Stage / Plan / Request budget / Model decisions / Result / Verification, thanh tiến độ theo ngân sách request, log giữ nguyên nội dung.
- **Request / Response**: dùng editor chỉ đọc của Burp khi chạy trong Burp; ngoài Burp hoặc khi editor từ chối thì dùng văn bản tô màu như cũ.

### Theme và phong cách

- Màu trung tính lấy từ look and feel của Burp; font đúng cỡ Burp cấu hình (bỏ cộng 1 pt); dòng bảng thấp; tiêu đề cột thường, căn trái.
- Bỏ thẻ "PREVIEW READY", nhãn "LIVE JOB / MOCKUP PREVIEW", thanh spinner tự vẽ và phụ đề.
- Hộp thoại chọn test cao theo nội dung, hiện đủ ba nhóm mà không cần cuộn.

### Sửa lỗi giao diện

| Lỗi | Sau khi sửa |
|---|---|
| Ô chọn đầu vào active test bị mất khỏi bố cục | Hiện lại với nhãn "Target input" |
| Job của năm họ thụ động hiện "XSS analysis" | Hiện đúng họ người dùng đã chọn |
| Export Report của năm họ thụ động sinh báo cáo "XSS not confirmed" | Báo cáo Markdown riêng (`FindingReport`), ghi rõ chưa xác minh |
| Dòng trạng thái ghi "Needs verification" sau khi đã Confirm Execution | Ghi theo trạng thái xác minh thật |
| Request/Response bị dựng lại, cuộn về đầu mỗi lần polling | Chỉ dựng lại khi nội dung đổi |
| Ghi file báo cáo trên EDT | Chạy trong `SwingWorker` |
| URL có ký tự như `'` hoặc `\|` | Host và Endpoint tách bằng tay, không phụ thuộc `java.net.URI` |

### Cấu trúc mã

- `InfiniteMonkeyTab.java` từ 3.007 dòng còn khoảng 600 dòng, chỉ điều phối.
- Lớp mới: `WorkbenchToolbar`, `OverviewPanel`, `FindingsPanel`, `FindingPresenter`, `KnowledgePanel`, `ActiveTestPanel`, `TechnologyPanel`, `ReportPanel`, `FindingReport`, `StatusBar`, `HttpMessageView`, `JobSummary`, `Tones`, `JobCells`, `FactGrid`, `Chip`.
- Đã xóa: `WorkspacePreview.java`, `ActivitySpinner.java`. `MockReportFactory.java` chuyển sang `src/test`.
- Thay đổi ngoài gói `ui`: một lời gọi `tab.setConnectionInfo(...)` trong `BurpExtension.java`.

## 2. Ba điểm nhóm cần biết

1. **Bỏ mockup khỏi sản phẩm.** Khi chưa chọn transaction, tab hiện empty state thay cho request/response/finding mẫu và luồng active test giả. Lý do: ảnh chụp có chữ "Confirmed" trên dữ liệu mẫu dễ bị hiểu là kết quả thật. Dữ liệu mẫu vẫn dùng được cho test và cho công cụ xem thử (`PreviewFixtures`, `WorkbenchPreview`).
2. **Target input chọn được trở lại.** Trước đây ô chọn không hiển thị nên run luôn dùng ứng viên mặc định. Nay người dùng thấy và có thể chọn ứng viên khác **trong plan backend trả về**, đúng như README và `docs/bug_boundary.md` mô tả. Hộp thoại xác nhận và ngân sách request không đổi. Nếu nhóm muốn giữ hành vi "luôn dùng ứng viên mặc định", chỉ cần tắt `activeCandidateChooser` trong `ActiveTestPanel.showJob`.
3. **Báo cáo của năm họ thụ động.** Ở bản này chúng chỉ xuất được Markdown. Đợt viết lại phần báo cáo đã thay thế điểm này: cả 13 họ dùng chung một cấu trúc và đều xuất được PDF lẫn Markdown (xem [report-export.md](report-export.md)).

## 3. Kiểm thử

Lệnh, chạy trong `burp-extension` với JDK 21:

```bash
JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 ./mvnw -B -o package
./mvnw -B -o test -Dtest=BackendIntegrationTest -Dbackend.integration=true   # cần backend ở 127.0.0.1:8000
```

| Bộ test | Kết quả |
|---|---|
| Toàn bộ test Java | 96 test, 0 lỗi, 6 bỏ qua (test tích hợp, chỉ chạy khi bật cờ) |
| `InfiniteMonkeyTabTest` | 28 test. Năm test về mockup được thay bằng hai test về empty state; các test còn lại chỉnh theo cột và tab mới |
| `WorkbenchUiTest` (mới) | 14 test |
| `BackendIntegrationTest` với backend thật | 5 qua, 1 bỏ qua (test dành cho mock mode) |
| Backend Python | Không sửa. Trước đợt này: 1396 passed, 1 failed (`test_openapi_matches_frozen_v00_contract`, đã ghi trong `PROJECT_HANDOFF.md`) |

`WorkbenchUiTest` kiểm tra: 13 họ đều chọn được và ánh xạ đúng action; cột bảng và giữ dòng chọn; lọc theo chữ, họ, trạng thái; finding có cấu trúc và không bị ghi "Confirmed"; quy tắc trạng thái xác minh; ghi chú RAG được gộp và giữ nguyên điểm; tóm tắt Active Test và ô Target input; run vẫn phải qua hộp thoại xác nhận; chỉ báo backend; văn bản bắt được không bị dựng thành HTML; tab Report; dùng editor của Burp khi có và lùi về văn bản khi không; hộp thoại Settings chỉ đọc.

## 4. Kiểm tra hiển thị

Thực hiện bằng `WorkbenchPreview` (ngoài Burp, FlatLaf, job mẫu), ảnh ở [ui-screenshots/](ui-screenshots/):

| Hạng mục | Kết quả |
|---|---|
| Theme sáng 1920×1080 | Dựng 15 màn hình, đã xem lại cả 15: không cắt chữ, không chồng lấn |
| Theme tối 1920×1080 | Dựng 15 màn hình, đã xem lại 10 |
| 1280×720 | Dựng 15 màn hình, đã xem lại 9: thanh công cụ và các tab vừa khung; cột Family của bảng bị rút gọn, có tooltip |
| Hệ số phóng 2× (3840×2160) | Dựng được, tỉ lệ giữ nguyên |
| Trạng thái rỗng, đang chạy, thành công, lỗi, chờ thao tác | Có trong bộ job mẫu |

Ảnh trước/sau: `before-02-sqli-analysis.png` ↔ `after-02-sqli-analysis.png`, `before-06-auth-active.png` ↔ `after-06-auth-active.png`, `before-09-planner.png` ↔ `after-09-planner.png`.

**Chưa kiểm trong Burp thật.** Các ảnh trên là bản dựng độc lập, không phải ảnh tích hợp Burp. Những điểm chỉ kiểm được khi nạp JAR vào Burp:

1. Tab Request và Response hiện editor của Burp (có Pretty/Raw/Hex). Nếu thấy văn bản tô màu thì editor đã bị từ chối và đang chạy đường dự phòng.
2. Màu nền, màu dòng chọn và viền khớp với Proxy → HTTP history ở cả theme sáng và tối.
3. Font trong bảng và các tab bằng cỡ font Burp đang dùng.
4. Đổi theme của Burp khi tab đang mở: tab đổi theo trong khoảng nửa giây.
5. Một vòng thật cho từng họ: Send to Infinite Monkey → Run Security Test... → kết quả hiện ở Analysis.

## 5. Giới hạn còn lại

- Security Test Planner vẫn là HTML trong `JTextPane`; Execution log của Active Test vẫn là văn bản dài. Nội dung được giữ nguyên để không lệch với test và báo cáo hiện có.
- `ActiveTestPanel` còn khoảng 2.000 dòng vì chứa nguyên các hàm dựng log của từng họ, chuyển từ tab sang.
- Chỉ báo backend là thụ động: nó chỉ biết kết quả lần trao đổi gần nhất.
- Settings chỉ đọc; đổi cấu hình vẫn qua biến môi trường và nạp lại extension.
- Cột Duration do tab đo, không cập nhật từng giây khi job đang chạy.
- Job của năm họ thụ động không lưu họ trên `AnalysisJob`; tab ghi nhớ lựa chọn trong phiên. Muốn bền vững hơn cần thêm trường ở `AnalysisJob`, tức sửa ngoài lớp giao diện.
- `SequenceAnalysisDialog` chưa được chỉnh.
- Các file cũ không chạy lại formatter; file mới và file viết lại đã định dạng bằng google-java-format 1.25.2.

## 6. Bổ sung ngày 2026-12-06

### Chạy nhiều test cho một request

- Hộp thoại **Run Security Test...** dùng ô tick thay cho nút chọn một, có thêm **Select all** và **Clear**. Nút chạy ghi rõ số test đã chọn ("Run 3 Selected Tests").
- Mỗi test được chọn chạy trên một dòng riêng của bảng: test đầu dùng dòng đang chọn, mỗi test còn lại dùng một bản sao của job (cùng request/response và kết quả triage, không gọi lại triage). Cột Family cho biết dòng nào thuộc test nào; báo cáo vẫn xuất theo từng dòng.
- Lý do tách dòng: `AnalysisJob` giữ trạng thái của đúng một test. Gộp nhiều họ vào một job đòi sửa máy trạng thái ở `AnalysisSubmissionService`, ngoài phạm vi giao diện.
- Các test vẫn xếp hàng trên một luồng worker của service nên chạy lần lượt, không song song. Hàng đợi chứa 20 việc; nếu đầy, dòng tương ứng báo lỗi như trước.
- Xác nhận cũ được giữ: chọn XSS khi triage không gợi ý vẫn hỏi lại một lần. Họ có bước chủ động (Command Injection, XXE, XSS active, Authentication, Authorization) vẫn chỉ tạo kế hoạch; mỗi lần gửi request tới mục tiêu vẫn cần bấm xác nhận riêng trên dòng đó.
- Mã thêm ngoài lớp giao diện: `AnalysisJob.duplicate()` và `AnalysisSubmissionService.duplicate(id)` (chỉ sao chép job đang ở `Waiting Confirmation` hoặc `Triage Failed`).

### Làm nổi kết quả đã xác nhận

- Dòng có kết quả **Confirmed** được in đậm trên nền đỏ nhạt, cột Status ghi "Confirmed · <trạng thái>". Dòng đang chọn vẫn dùng màu chọn của Burp.
- Khi một job chuyển sang Confirmed, request gốc trong Burp (Proxy history hoặc Repeater) được tô highlight đỏ; nếu mục đó chưa có ghi chú thì thêm ghi chú "Infinite Monkey: confirmed". Mỗi job chỉ tô một lần; lỗi khi tô không ảnh hưởng tới job.
- Sửa kèm: `EmptyStateTable` đặt lại nền cho dòng thường ở mỗi lần vẽ, vì renderer mặc định của Swing giữ lại màu nền của ô vừa vẽ trước đó.

### Kiểm thử

- `mvnw package` trên JDK 21: 127 test, 0 lỗi, 6 bỏ qua (test tích hợp cần backend). Năm test mới: chọn nhiều test và Select all, mỗi test một dòng, dòng Confirmed được làm nổi, bản sao job chạy test riêng, highlight trong Burp chỉ khi Confirmed.
- `BackendIntegrationTest` với backend thật: 5 đạt, 1 bỏ qua.
- Đã xem bản dựng độc lập của hộp thoại và bảng ở theme sáng và tối (1440×820).
- **Chưa kiểm trong Burp thật:** highlight ở Proxy history dựa trên `annotations()` của mục được gửi từ menu chuột phải; test chỉ xác nhận extension gọi đúng API, chưa xác nhận Burp hiển thị màu.

## 7. Luồng làm việc theo hành vi (2026-12-06)

Thiết kế: `docs/workflow-redesign.md`, quyết định: `docs/adr/005-behavior-driven-workflow.md`.

### Thay đổi nhìn thấy được

- **Hai tab mới** giữa Technology và Security Test Planner: **Preliminary Test** (chọn input, nhóm khảo sát, chuỗi tuỳ chỉnh, ngân sách; bảng mọi request đã gửi) và **Behavioral Analysis** (quan sát và bảng xếp hạng 13 phép thử kèm lý do).
- **Sau khi triage xong**, job có sẵn danh sách input. Lập danh sách không gửi request nào.
- **Trạng thái mới** "Preliminary Testing". Nút Cancel trên thanh công cụ hủy được lần khảo sát đang chạy. Khi lần khảo sát kết thúc lúc người dùng đang xem tab Preliminary Test, giao diện chuyển sang Behavioral Analysis.
- **Hộp thoại chọn test** ghi mức đề xuất cạnh từng test và tick sẵn các test Recommended; thêm ô bật phép thử chủ động cho SQL Injection và NoSQL Injection.
- **Hai hộp thoại xác nhận mới:** trước khảo sát sơ bộ và trước phép thử chủ động SQLi/NoSQLi. Khi khảo sát đã đề xuất XSS thì câu hỏi "triage không gợi ý XSS, vẫn chạy?" không còn hiện.
- **Overview** có dòng Preliminary test, dòng Workflow step (bước mấy trên 6) và Next step cho mọi trạng thái sau active test.
- **Analysis:** bằng chứng do công cụ gửi mang tiêu đề "Request sent by the tool", "Control check: passed" / "not passed".
- **Active Test:** Stage và Result viết bằng lời; có dòng Next step và nút cần bấm được in đậm; ô Target input hiện nhãn đúng dưới mọi renderer (trong Burp nó từng hiện chuỗi `XssActiveCandidate[...]`).
- **Trình duyệt kiểm chứng không khởi động được** hiện là "Verification failed" thay cho "Not confirmed".
- **Báo cáo:**
  - Kết quả chưa xác nhận mang dòng "Draft".
  - Finding từ phép thử chủ động có các bước "Send the probe request" / "Run the control check" và khối "Probe requests sent by the tool".
  - Chế độ Technical và phần Technical diagnostics có mục "Preliminary test" (lịch sử quan sát).
  - Kết quả active của XSS/SSTI là một mục báo cáo riêng, không còn mượn Severity và Remediation của finding thụ động đang chọn.

### Mã

- Backend, toàn bộ là file mới trừ 35 dòng nối dây trong `app/main.py`: `domain/models/preliminary.py`, `services/input_surface.py`, `probe_transport.py`, `preliminary_test_service.py`, `behavior_analysis.py`, `recommendation_engine.py`, `family_probe_service.py`, `api/preliminary.py`, `labs/sql_injection.py`. Analyzer, triage, các service active và RAG hiện có không bị sửa.
- Extension: `ui/PreliminaryPanel.java`, `ui/BehaviorPanel.java`, mười hai record trong `model/`; `AnalysisJob` thêm thành phần `preliminary`, `AnalysisStatus` thêm `PRELIMINARY_RUNNING`, `AnalysisResponse` thêm `probe`; `AiHttpClient` thêm năm lời gọi; `AnalysisSubmissionService` thêm vòng chạy khảo sát và phép thử chủ động.

### Kiểm thử

- Backend: `pytest` 1.494 đạt, 19 bỏ qua, 1 lỗi. Lỗi đó là `test_openapi_matches_frozen_v00_contract`, đã lỗi từ trước vì schema `BugBoundary`; trong 95 schema đóng băng chỉ schema đó khác. 98 test mới nằm trong năm file `test_input_surface.py`, `test_preliminary_run.py`, `test_behavior_analysis.py`, `test_family_probe.py`, `test_sql_injection_lab.py`.
- Extension: `mvnw package` trên JDK 21: 139 test, 0 lỗi, 7 bỏ qua (test tích hợp). Mười hai test mới: chín trong `WorkflowUiTest`, hai trong `AnalysisSubmissionServiceTest`, một trong `BackendIntegrationTest`.
- `BackendIntegrationTest` với backend và lab thật: 6 đạt, 1 bỏ qua. Test mới đi từ request sạch qua lập bản đồ input, khảo sát, đề xuất, phép thử chủ động trên route lỗi và route đã vá.
- Chạy cả lớp giao diện, service và client thật tới backend và lab (không qua Burp), ngày 2026-12-06:

| Request sạch | Khảo sát | Đề xuất | Phép thử chủ động | Kết quả |
|---|---|---|---|---|
| lab SQLite `/vulnerable/product?productId=1` | 9 request, 6 quan sát | SQL Injection: Recommended | 5 request | Confirmed (cặp boolean số) |
| lab SQLite `/vulnerable/search?category=Gifts` | 7 request, 6 quan sát | SQL Injection: Recommended; XSS: Low priority | 3 request | Confirmed (tính chẵn lẻ của dấu nháy) |
| lab SQLite `/patched/product?productId=1` | 9 request, 1 quan sát | không có test nào Recommended | 6 request (gọi qua API) | 0 finding |
| lab SQLite `/vulnerable/echo?msg=hi` | 7 request, 3 quan sát | XSS: Recommended | không áp dụng | phân tích XSS thụ động chạy; kiểm chứng trên trình duyệt chưa chạy trong lần này |
| trang giả lập `:9000/product?productId=1` | 9 request, 3 quan sát | SQL Injection: Recommended | 7 request | Needs verification (ba phép đối chứng đều không đạt) |

Ảnh của các lần chạy này: `docs/ui-screenshots/workflow/live-*.png`. Hai báo cáo mẫu sinh từ dữ liệu thật: `docs/report-samples/sql-injection-active-probe-confirmed.*` và `...-needs-verification.*`.

### Chưa kiểm và giới hạn

- **Chưa kiểm trong Burp thật:** hai tab mới, hai hộp thoại xác nhận mới và luồng đầy đủ khi nạp JAR.
- **Request do backend gửi** không đi qua Burp nên không hiện trong Proxy history hay Logger; chúng chỉ có trong bảng của tab Preliminary Test và trong báo cáo.
- **Một luồng worker:** khảo sát đang chạy thì triage của request khác phải chờ.
- **NoSQL:** phép thử chủ động mới kiểm trên endpoint mô phỏng trong test, chưa chạy trên MongoDB thật.
- **Vị trí input:** lần chạy thật mới dùng input ở query. Form, JSON, path, cookie và header mới qua unit test và transport giả.
- **Mục tiêu HTTPS, response nén brotli/zstd, body trên 256 KB:** chưa chạy với máy chủ thật.
- **LLM và RAG** không tham gia khảo sát, phân tích hành vi và xếp hạng. Quan sát chưa được đưa vào truy vấn RAG của các họ Authentication và Access Control.
- **Authentication và Access Control** chỉ nhận mức "Context required" từ bước khảo sát.
- **Điểm kẹt của XSS active** (mô hình chọn sai bước khiến run kết thúc mà không kiểm chứng được) vẫn còn trong module của Giáp; giao diện chỉ báo rõ và chỉ nút cần bấm.

### Sửa sau lần chạy đầu trong Burp (2026-12-06, bản `ui6`)

Lần chạy đầu của người dùng trong Burp không đi qua khảo sát sơ bộ: log backend cho thấy job đó chạy SQL Injection thụ động (0 finding) rồi hai lần XSS active từ tab Active Test, không có lời gọi `preliminary/runs` nào. Ba thay đổi để luồng tự dẫn đường:

- Khi triage xong mà người dùng đang ở Overview, giao diện chuyển sang tab **Preliminary Test**.
- Ô **Active probing** trong hộp thoại chọn test tick sẵn kể cả khi chưa khảo sát; phép thử vẫn chỉ gửi sau hộp thoại xác nhận.
- Dòng thuộc năm họ chỉ đọc lưu lượng (SQL Injection, NoSQL Injection, MFA, Password Reset, Vertical Access Control) không còn bật **Create Active Plan**: nút đó trước đây tạo kế hoạch XSS trên một dòng ghi SQL Injection. Overview của một lần chạy SQLi/NoSQLi thụ động không có finding giờ nói rõ request không mang payload và chỉ cách cho công cụ tự thử.

Bộ test Java: 141 test, 0 lỗi, 7 bỏ qua.

