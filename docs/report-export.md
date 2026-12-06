# Xuất báo cáo lỗ hổng (Report export)

Áp dụng từ 2026-12-05. Tài liệu mô tả mô-đun báo cáo mới của Burp Extension: cấu trúc báo cáo, ba chế độ xuất, cách ánh xạ dữ liệu của từng họ lỗ hổng, quy tắc toàn vẹn bằng chứng và che dữ liệu nhạy cảm, cách dựng PDF, kết quả kiểm thử và giới hạn. Chỉ lớp trình bày thay đổi; analyzer, logic xác minh, ngân sách request và hợp đồng API giữ nguyên.

## 1. Vì sao viết lại

- Mỗi họ có một mẫu Markdown và một mẫu PDF riêng trong `XssReport.java` (2.201 dòng), cấu trúc không thống nhất và giống nhật ký chạy hơn là báo cáo lỗ hổng.
- Năm họ thụ động (SQL Injection, NoSQL Injection, MFA, Password Reset, Vertical Access Control) không có mẫu, nên bị xuất bằng mẫu XSS.
- PDF cũ chỉ dùng Helvetica/WinAnsi: ký tự ngoài Latin-1 bị thay bằng dấu hỏi, dòng HTTP dài bị cắt.

## 2. Kiến trúc

```
AnalysisJob ──ReportAssembler──▶ ReportModel.Report ──layout──▶ ReportDocument ──┬─▶ ReportMarkdown ─▶ .md
   (snapshot)        (13 họ)         (mô hình chung)        (khối trung tính)     └─▶ ReportPdf ──────▶ .pdf
                                              ▲
                              ReportModel.Overrides (sửa tay)        ReportRedactor (che dữ liệu)
```

| Lớp (gói `ui`) | Vai trò |
|---|---|
| `ReportModel` | Mô hình chung: `Report`, `Evidence`, `Technical`, `Knowledge`, `Mode`, `Options`, `Overrides` |
| `ReportAssembler` | Ánh xạ job của cả 13 họ vào `Report`, bố trí theo chế độ, áp dụng che dữ liệu |
| `ReportGuidance` | Tên họ, CWE của lớp lỗi, tác động và khắc phục tổng quát, tài liệu tham khảo |
| `ReportDocument` | Danh sách khối văn bản thuần (tiêu đề, bảng, bước, khối mã…); cũng đọc được Markdown của mẫu cũ |
| `ReportMarkdown`, `ReportPdf` | Hai trình dựng, cùng nhận một `ReportDocument` nên Markdown và PDF không thể lệch nhau |
| `ReportPdfFonts` | Chọn font, đo chữ, nhúng tập con TrueType |
| `ReportRedactor` | Che cookie, token, mật khẩu, e-mail trong bản xuất |
| `ReportPanel` | Tab Report |

`XssReport.java` được giữ nguyên (chỉ mở quyền truy cập hai hàm văn bản) và chỉ còn dùng làm nguồn cho chế độ Execution Log; các test cũ của nó vẫn chạy.

## 3. Cấu trúc báo cáo thống nhất

1. Tiêu đề: `<tên lỗi> in <tham số> on <METHOD đường dẫn>`. Kết quả chưa xác nhận mang chữ "Potential", kết quả bị bác mang chữ "not confirmed".
2. Severity
3. CVSS 3.1 (điểm và vector)
4. CWE
5. Status kèm một câu giải thích
6. Affected asset và Endpoint
7. Vulnerable parameter
8. Summary
9. Steps to reproduce
10. Request/response evidence
11. Impact
12. Remediation
13. References

Trường không có dữ liệu thì bỏ, không điền thay. Severity và CVSS chỉ hiện khi backend trả cho chính kết quả đó; nếu không, ghi **Pending Assessment** để người rà soát tự đánh giá.

## 4. Ba chế độ

| Chế độ | Nội dung |
|---|---|
| **Bug Bounty Report** (mặc định) | Các mục ở trên, gọn. Response dài hơn 6.000 ký tự được cắt và ghi rõ là trích đoạn |
| **Technical Report** | Thêm Analysis methodology, Verification method, Confidence and evidence strength, AI/RAG contribution, Knowledge references (ghi chú RAG, điểm truy hồi, có được mô hình trích dẫn không), Limitations. Giới hạn bản chụp 40.000 ký tự |
| **Execution Log** | Chỉ nhật ký chẩn đoán: Run summary (trạng thái job, ngân sách request, số quyết định của mô hình, độ phủ, lỗi) và Recorded details. Không có Impact hay Remediation |

Tùy chọn **Include technical diagnostics** nối nhật ký vào cuối báo cáo dưới mục "Technical diagnostics", tách khỏi phần báo cáo chính.

## 5. Ánh xạ dữ liệu theo họ

| Họ | Nguồn dữ liệu | Status "Confirmed" khi |
|---|---|---|
| SQL Injection, NoSQL Injection, MFA, Password Reset, Vertical Access Control | `Finding` của backend; job sequence dùng cùng đường | Không bao giờ: đây là finding thụ động, ghi "Potential finding" |
| XSS | `Finding` + active run + browser verification + bypass run | Browser verification trả `confirmed_xss` |
| SSTI | `Finding` + active run + Confirm Execution | Trả `confirmed_ssti` |
| OS Command Injection | plan + run + các exchange đã ghi | Verdict `confirmed_*` |
| XXE | `Finding` của lần chạy + plan | Finding ghi "confirmed" (đủ hai callback) |
| Authentication Logic, JWT / OAuth, Context-Dependent Access Control | giả thuyết + plan + run + confirmation | Confirm Execution trả `confirmed = true` |
| Horizontal IDOR | giả thuyết + plan + run + confirmation | Confirm Execution trả `confirmed = true` |

Trạng thái lấy từ `JobSummary.verification` và `JobSummary.findingVerification`, cùng quy tắc với phần còn lại của giao diện. Giả thuyết của mô hình ghi "Needs verification"; run không tìm thấy bypass ghi "Not confirmed".

**Steps to reproduce** chỉ nhắc lại thứ đã bắt được hoặc đã thật sự được gửi trong run đã ghi. Với giả thuyết chưa chạy, các kiểm tra gợi ý được ghi là "Recommended check (not performed)". Với XSS đã được trình duyệt xác nhận trên tham số query của request GET, báo cáo dựng một PoC URL từ payload đã ghi và ghi chú rõ nguồn gốc; payload bị rút gọn hoặc còn `__TOKEN__` thì không dựng.

**Impact / Remediation**: dùng `recommendation` của backend khi có. Khi backend không trả, báo cáo dùng văn bản tổng quát của lớp lỗi và gắn nhãn "General guidance"; người dùng thay được trong tab Report.

## 6. Toàn vẹn bằng chứng

- Mỗi khối bằng chứng mang một nhãn nguồn: **full capture from Burp** (nguyên văn `requestText`/`responseText`), **excerpt of the Burp capture** (kèm "first N of M characters"), hoặc **recorded by the backend during the test, not a raw capture** (exchange do backend ghi, có thể chỉ gồm header liên quan).
- Không có bản chụp thì ghi "No request or response was captured", không dựng lại request hay response.
- Dữ liệu do backend ghi được in dạng `Request: ...`, `Response status: ...`; không thêm dòng trạng thái HTTP không được ghi.
- Nội dung bắt được là dữ liệu không tin cậy: trong Markdown, văn bản thường được escape (`<`, `>`, `*`, backtick, `#` đầu dòng, `]` trước `(`), khối mã dùng hàng rào dài hơn mọi chuỗi backtick bên trong; PDF chỉ vẽ chữ.

## 7. Che dữ liệu nhạy cảm

Bật mặc định (ô **Redact sensitive data**). Che trong bản xuất:

- Giá trị `Cookie` và `Set-Cookie` (giữ tên cookie và thuộc tính)
- `Authorization`, `Proxy-Authorization` (giữ scheme), `X-Api-Key`, `X-Auth-Token`, `X-CSRF-Token` và tương tự
- Chuỗi dạng JWT và `Bearer <token>`
- Trường `password`, `secret`, `token`, `access_token`, `api_key`, `session`, `otp`, `csrf`… trong query, form và JSON
- Phần tên của địa chỉ e-mail

Một giá trị đã bị che ở một chỗ (ví dụ giá trị cookie) cũng bị che ở mọi chỗ khác nó xuất hiện mà không kèm tên trường. Việc che chỉ tác động lên bản xuất; job, bản chụp và kết quả xác minh không đổi. Cuối bản xuất có một dòng ghi chú rằng dữ liệu đã được che.

## 8. PDF

- A4, lề 50 pt, header "Infinite Monkey" + mã báo cáo, footer chế độ + "Page x of y" trên mọi trang; không có trang bìa.
- Huy hiệu mức nghiêm trọng có màu theo ngữ nghĩa và luôn kèm chữ; huy hiệu trạng thái dạng viền.
- Khối bằng chứng dùng font đơn cách trên nền xám nhạt. Dòng dài bị bẻ giữa ký tự, không cắt và không tràn lề. Khối ngắn (đến 14 dòng) được chuyển nguyên sang trang sau; khối dài được chia qua các trang. Tiêu đề mục không bị bỏ lại một mình ở cuối trang.
- Không thêm thư viện: PDF được ghi trực tiếp (PDF 1.7, stream nén Flate).

**Font.** Khi toàn bộ văn bản nằm trong Windows-1252, PDF dùng ba font chuẩn Helvetica, Helvetica-Bold, Courier, không nhúng gì (báo cáo thường nặng 4–6 KB). Khi có ký tự ngoài bảng mã đó (tiếng Việt, CJK, mũi tên…), mô-đun tìm font TrueType trên máy (`arial.ttf`, `arialbd.ttf`, `consola.ttf` trên Windows; DejaVu, Liberation trên Linux; thư mục font của macOS), nhúng **tập con** chỉ gồm các glyph đã dùng dưới dạng Type0/CIDFontType2 Identity-H kèm ToUnicode CMap, nên chữ vẫn chọn và tìm kiếm được. Ký tự font chính không có được lấy từ font dự phòng (`msyh.ttc`, `msgothic.ttc`, `malgun.ttf`…). Không tìm được font nào thì quay về font chuẩn, thay ký tự không biểu diễn được bằng `?` và ghi một dòng chú thích trong PDF; bản Markdown luôn giữ nguyên ký tự. Thuộc tính hệ thống `infiniteMonkey.fontDirs` cho phép chỉ thêm thư mục font.

## 9. Tab Report

- Cột trái: **Finding** (chọn finding hoặc giả thuyết của job), **Mode**, **Redact sensitive data** (bật sẵn), **Include technical diagnostics**, rồi các trường sửa được: **Title**, **Severity** (có Pending Assessment), **CVSS 3.1**, **Impact**, **Remediation**, và **Reset Edits**.
- Cột phải: **Copy Markdown**, **Export Markdown**, **Export PDF** và khung xem trước Markdown.
- Chỉnh sửa tay được lưu cạnh job theo từng finding, không ghi vào bằng chứng hay trạng thái xác minh. Status không sửa được.
- Bản xem trước chỉ dựng khi tab đang hiển thị, sau 250 ms kể từ lần sửa cuối; `showJob` chỉ ghi nhận snapshot nên không tốn thời gian khi job đang polling.
- Dựng và ghi file chạy trên `SwingWorker`; các nút xuất bị tắt trong lúc lưu; kết quả báo qua thanh trạng thái.
- Ở chế độ Execution Log, các trường sửa tay bị tắt vì nhật ký không có chúng.

## 10. Kiểm thử

Lệnh, chạy trong `burp-extension` với JDK 21: `rm -rf target && ./mvnw -B -o package`.

| Bộ test | Kết quả |
|---|---|
| Toàn bộ test Java (sau khi gộp với đợt tối ưu hiệu năng) | 122 test, 0 lỗi, 6 bỏ qua (test tích hợp cần backend) |
| `ReportExportTest` (mới) | 16 test |
| `WorkbenchUiTest`, `InfiniteMonkeyTabTest` | 14 và 28 test; sửa một test về tab Report và danh sách tên nút |
| Test cũ của `XssReport` | Giữ nguyên, vẫn qua |

`ReportExportTest` kiểm tra: 13 họ cùng cấu trúc và mỗi họ một tiền tố mã báo cáo; cách ghi Potential / Confirmed / Not confirmed / Needs verification; Pending Assessment khi backend không trả CVSS; che dữ liệu bật mặc định, tắt được, không sửa job; sửa tay không đổi bằng chứng và trạng thái; Markdown và PDF có cùng các mục ở cả ba chế độ; dòng 2.600 ký tự được bẻ và không mất ký tự; đường Unicode nhúng font tập con; Execution Log tách khỏi báo cáo; Technical Report có phần phương pháp và tri thức; PoC URL chỉ có khi trình duyệt đã xác nhận; văn bản bắt được không thành markup; nhãn nguồn của bằng chứng; job sequence và job chưa có kết quả; đọc Markdown của mẫu cũ; tab Report (chế độ, sửa tay, che dữ liệu, xuất PDF và Markdown ngoài EDT).

Báo cáo mẫu nằm ở [report-samples/](report-samples/): 21 PDF và 21 Markdown dựng từ job mẫu của lab loopback bằng `ui.ReportSamples`, cho Injection (SQL Injection thụ động, Command Injection đã xác nhận, XSS đã xác nhận), Authentication (Authentication Logic đã xác nhận) và Broken Access Control (IDOR dạng giả thuyết, IDOR đã xác nhận, Vertical Access Control), cùng một mẫu tiếng Việt + CJK và một mẫu dòng dài. Các PDF đã được dựng thành ảnh bằng `pdftoppm`; trong 46 trang đã xem lại 16 trang lúc phát triển và 3 trang sau khi gộp; `pdffonts` xác nhận font được nhúng dạng tập con kèm ToUnicode và `pdftotext` trích được chữ. Đây là dữ liệu mẫu, không phải kết quả trên mục tiêu thật.

## 11. Giới hạn

- Chưa kiểm trong Burp thật: hộp thoại lưu file, clipboard và việc tìm font trên Windows gốc mới được kiểm trên WSL (đọc font qua `/mnt/c/Windows/Fonts`).
- Font nhúng phải có đường nét TrueType (`glyf`). Font OpenType/CFF bị bỏ qua. Chữ cần shaping (Ả Rập, Thái, Devanagari) và chữ viết phải-sang-trái không được xử lý.
- Lần xuất PDF đầu tiên có ký tự ngoài Windows-1252 phải đọc file font nên chậm hơn (khoảng 3 giây trên WSL); việc này chạy ngoài EDT.
- Độ rộng chữ của font chuẩn có bảng chính xác cho ASCII; chữ Latin có dấu được ước lượng theo chữ gốc.
- Che dữ liệu dựa trên tên trường và mẫu chuỗi. Bí mật nằm trong trường có tên lạ có thể lọt; giá trị thông thường trùng với một bí mật đã che cũng bị che. Luôn đọc lại trước khi gửi.
- PoC URL chỉ dựng cho XSS trên tham số query của request GET.
- Execution Log của tám họ có mẫu cũ vẫn lấy nội dung từ `XssReport.markdown`; hai lớp cùng tồn tại cho đến khi mẫu cũ được gỡ.
- Thời lượng chạy chỉ có ở những chỗ backend ghi (ví dụ `elapsed ms` của từng exchange Command Injection); job không mang thời điểm bắt đầu và kết thúc.
- Chỉnh sửa tay chỉ tồn tại trong phiên; bỏ chọn transaction hoặc nạp lại extension là mất.
