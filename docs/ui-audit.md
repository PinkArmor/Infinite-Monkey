# Rà soát giao diện Burp Extension (trước khi thiết kế lại)

Ngày rà soát: 2026-12-05, trên commit `e3c6328` (nhánh `fix/tai-progress-hardening` sau khi gộp mã ba thành viên). Tài liệu này ghi hiện trạng **trước** khi sửa, các vấn đề tìm thấy, hướng sửa và file bị ảnh hưởng. Thiết kế mới nằm ở [ui-design.md](ui-design.md), danh sách thay đổi và kết quả kiểm thử ở [ui-changelog.md](ui-changelog.md).

Phạm vi: chỉ lớp giao diện Java Swing trong `burp-extension/src/main/java/ui`. Analyzer, logic xác minh, sinh payload, hợp đồng API và backend không thuộc phạm vi và không bị sửa.

## 1. Kiến trúc giao diện trước khi sửa

| Thành phần | Vị trí | Ghi chú |
|---|---|---|
| Khởi tạo extension, đăng ký tab | `extension/BurpExtension.java` | Tạo `InfiniteMonkeyTab` trên EDT, gọi `followBurpTheme`, `registerSuiteTab("Infinite Monkey")`, đăng ký context menu và unloading handler |
| Tab chính | `ui/InfiniteMonkeyTab.java` | **3.007 dòng**, một lớp chứa bố cục, điều khiển, mọi hàm dựng văn bản cho 13 họ, hộp thoại xác nhận, xuất báo cáo và luồng mockup |
| Bảng job | `ui/AnalysisTableModel.java`, `ui/EmptyStateTable.java` | 4 cột: Method, URL, Status, Findings |
| Danh sách finding | `JList<String>` trong tab | Mỗi dòng là chuỗi `severity \| weakness` |
| Chi tiết finding | `ui/FindingDetailPanel.java` | Một `JTextPane`, tô màu theo tiền tố dòng (`ColoredText`) |
| Request / Response / Technology / Active Test | `ui/ThemedTextPane.java` ×4 | Văn bản thuần, tự tô màu |
| Security Test Planner | `ui/BugBoundaryPanel.java` | HTML dựng tay trong `JTextPane`, có escape |
| Hộp thoại chọn test | `ui/SecurityTestDialog.java` | Radio theo `family_catalog` của backend |
| Trạng thái job | `model/AnalysisStatus.java` (39 giá trị), `model/AnalysisJob.java` | Snapshot bất biến, service đẩy lên tab qua `updateJob` |
| Giao tiếp backend, polling | `service/AnalysisSubmissionService.java`, `http/AiHttpClient.java` | Chạy trên executor riêng; giao diện không gọi mạng |
| Xuất báo cáo | `ui/XssReport.java` (2.201 dòng) | Markdown và PDF tự dựng |
| Theme | `ui/UiPalette.java`, `ui/UiFonts.java` | Hai bảng màu cố định, kiểm tra theme bằng `Timer` 400 ms khi tab hiển thị |

Bố cục cũ: `BorderLayout` gồm header (tên + phụ đề + nhãn chế độ + Clear + Clear History), `JSplitPane` dọc (bảng job / 6 tab chi tiết), footer (dòng trạng thái + Export Report).

## 2. Vấn đề tìm thấy

### 2.1. Lỗi chức năng của giao diện

| # | Vấn đề | Bằng chứng | Hướng sửa |
|---|---|---|---|
| F1 | Ô chọn đầu vào của active test (`activeCandidateChooser`) không nằm trong bố cục nào. Người dùng không thấy và không đổi được đầu vào, dù README và `docs/bug_boundary.md` ghi "người dùng chọn vị trí trước khi run" | `git log -S"candidateRow.add(activeCandidateChooser"`: thêm ở `979b18b`, mất ở `2a7831c`; từ đó `candidateRow` chỉ còn spinner | Đưa ô chọn trở lại, gắn nhãn "Target input" |
| F2 | Năm họ thụ động (SQLi, NoSQLi, MFA, Password Reset, Vertical AC) không ghi họ lên job (`selectionSource` rỗng). Thanh trạng thái ghi "XSS analysis" và **Export Report sinh báo cáo "XSS not confirmed"** cho job SQL Injection | `submitFamily` chỉ gọi `job.analyzing()`; `XssReport.markdown` rơi vào nhánh XSS | Tab tự ghi họ người dùng đã chọn; thêm báo cáo riêng cho năm họ này |
| F3 | Dòng trạng thái luôn ghi "Needs verification" kể cả khi đã có kết quả Confirm Execution | `showAuthenticationAnalysis` nối chuỗi cố định | Lấy theo trạng thái xác minh thật của job |
| F4 | Mỗi lần job đang chọn được cập nhật (polling khi active test chạy), khung Request/Response bị dựng lại và cuộn về đầu | `refreshSelection` gọi `ColoredText.showHttp` vô điều kiện | Bỏ qua khi nội dung không đổi |
| F5 | Ghi file báo cáo, kể cả dựng PDF, chạy trên EDT | `exportReport` gọi `Files.write(..., XssReport.pdf(...))` trực tiếp | Chuyển sang `SwingWorker` |
| F6 | Nút chính **Run Security Test...** nằm ở cuối tab thứ tư; người dùng mới không tìm thấy bước tiếp theo sau triage | Phản hồi thực tế khi chạy thử ngày 2026-12-05 | Đưa lên thanh công cụ |

Không tìm thấy vi phạm EDT nào khác: mọi cập nhật component đi qua `onEdt`, các model có `requireEdt()`.

### 2.2. Giao diện mockup lẫn trong sản phẩm

Khi chưa chọn job, tab hiển thị request, response, finding và một luồng active test **mẫu** có hoạt ảnh, kết thúc bằng chữ "Confirmed" (`WorkspacePreview.java` 382 dòng, enum `MockStage`, `MockReportFactory` đóng gói trong JAR). Tuy có nhãn "MOCKUP PREVIEW", ảnh chụp màn hình vẫn dễ bị đọc nhầm là kết quả thật. Năm test dành riêng cho nội dung mẫu này và bốn test khác có khẳng định dựa trên nó. Hướng sửa: thay bằng empty state trung tính, chuyển dữ liệu mẫu sang mã test.

### 2.3. Lệch so với giao diện gốc của Burp

- Font bị cộng thêm 1 pt so với cấu hình của Burp (`UiFonts.enlarged`), tiêu đề cộng 5 pt.
- Dòng bảng cao tối thiểu 30 px; tiêu đề cột in đậm, căn giữa. Bảng của Burp dùng dòng thấp, tiêu đề thường, căn trái.
- Màu nền, màu chọn, màu viền là hằng số riêng (2 × 15 màu) thay vì lấy từ look and feel của Burp.
- Header cao hai dòng cho tên và phụ đề; thẻ bo góc "PREVIEW READY" vẽ tay trong bảng rỗng; thanh `ActivitySpinner` tự vẽ.
- Request/Response là `JTextPane` tự tô màu, không có Pretty/Raw/Hex, tìm kiếm hay Inspector như editor của Burp.
- Kích thước cố định rải rác: 379 px cho ô chọn, 519 × 309 cho hộp thoại, các khoảng đệm 7/9/11/13/15/17 px.

### 2.4. Trình bày dữ liệu

- Năm trong sáu tab là một khối văn bản. Active Test có thể dài hàng trăm dòng; giai đoạn, kế hoạch, ngân sách request và kết quả nằm lẫn trong log.
- Finding không có cấu trúc: mức nghiêm trọng, CWE, độ tin cậy, trạng thái xác minh đều là dòng chữ.
- Ghi chú RAG (id, loại, điểm, nguồn, ghi chú nào được mô hình dùng) nằm rải trong văn bản của hai tab.
- Bảng job thiếu host, họ lỗ hổng, mức nghiêm trọng, thời gian; không lọc, không tìm kiếm.
- Không có chỉ báo trạng thái backend, không có nơi xem cấu hình kết nối.

### 2.5. Cấu trúc mã

- Chuỗi `if`/toán tử ba ngôi theo `selectionSource` lặp ở hơn sáu chỗ (tạo plan, confirm, export, bật nút).
- Bảng tham chiếu CWE/CVSS của giả thuyết xác thực và các hàm rút gọn URL, body bị lặp giữa tab và `XssReport`.
- Lớp tab trộn bố cục, trạng thái, hộp thoại và 1.800 dòng dựng chuỗi.

### 2.6. Điểm tốt cần giữ

- Renderer bảng và danh sách đã đặt `html.disable`; HTML của planner có escape. Dữ liệu HTTP không bị diễn giải thành HTML.
- Mọi active test đều qua hộp thoại xác nhận, có ngân sách request, có nút hủy.
- Job là snapshot bất biến; xóa job thì hủy task tương ứng.

## 3. Thay đổi đề xuất và file bị ảnh hưởng

| Thay đổi | File |
|---|---|
| Tách tab thành các panel theo vai trò, tab chỉ còn điều phối | `InfiniteMonkeyTab.java` (viết lại), mới: `WorkbenchToolbar`, `OverviewPanel`, `FindingsPanel`, `KnowledgePanel`, `ActiveTestPanel`, `TechnologyPanel`, `ReportPanel`, `StatusBar`, `HttpMessageView` |
| Suy diễn hiển thị từ job ở một chỗ | mới: `JobSummary`, `FindingPresenter`, `Tones` |
| Bảng job nhiều cột, sắp xếp, lọc | `AnalysisTableModel.java`, `EmptyStateTable.java`, mới: `JobCells` |
| Finding dạng master-detail có cấu trúc | `FindingDetailPanel.java`, mới: `FactGrid`, `Chip` |
| Màu và font theo Burp | `UiPalette.java`, `UiFonts.java` |
| Bỏ mockup khỏi sản phẩm | xóa `WorkspacePreview.java`, `ActivitySpinner.java`; chuyển `MockReportFactory.java` sang `src/test` |
| Planner: bỏ nút trùng, bỏ mockup | `BugBoundaryPanel.java` |
| Hộp thoại chọn test vừa nội dung | `SecurityTestDialog.java` |
| Báo cáo cho năm họ thụ động | mới: `FindingReport.java` |
| Truyền cấu hình kết nối cho tab | `extension/BurpExtension.java` |
| Test | `InfiniteMonkeyTabTest.java`, mới: `WorkbenchUiTest`, `UiTestSupport`, `PreviewFixtures`, `WorkbenchPreview` |

Không sửa: `service/`, `http/`, `model/`, `contextmenu/`, `config/`, `XssReport.java`, `ColoredText.java`, `EvidenceText.java`, `SequenceAnalysisDialog.java`, toàn bộ backend.
