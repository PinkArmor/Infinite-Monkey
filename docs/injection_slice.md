# Injection slice — Infinite Monkey v0.0

## Pipeline hiện tại

```text
HTTP History → Send to Infinite Monkey → background job
→ HttpTransactionExtractor → POST /api/v1/analyze
→ RuleAnalyzer → HttpNormalizer → InjectionFeatureExtractor
                                 → ReflectionContextClassifier
→ Finding[] → existing finding list/detail panel
```

Không cần cài thêm dependency. Chạy backend với `ANALYZER_MODE=rule` (mặc định).
Mock vẫn dùng để kiểm tra transport; mock không chạy pipeline injection.

## Điểm vào code và quy ước

- `services/http_normalizer.py`: pure transformation, không network/model/database.
- `domain/models/normalized_http_transaction.py`: model nội bộ; tách khỏi wire DTO.
- `features/injection_feature_extractor.py`: features dùng lại cho rule/LLM sau này (RAG không thuộc luồng XSS).
- `features/reflection_context_classifier.py`: phân loại vị trí chuỗi trong HTML.
- `infrastructure/analyzers/rule_analyzer.py`: chuyển evidence thành `Finding`.

Normalizer giữ từng input với `name`, `value`, `location`, `occurrence` (bắt đầu 1,
theo location + name), và `path` cho JSON/path segment. JSON path dùng bracket notation
như `$["user"]["id"]`, an toàn với key chứa dấu chấm. Duplicate JSON key vẫn tồn tại;
path + occurrence phân biệt các input. Header name so sánh không phân biệt hoa/thường.

Query/form decode percent encoding một lần và `+` thành dấu cách, giữ blank/duplicate.
Path tách segment trước khi percent decode; `+` trong path giữ nguyên. JSON decode
escape theo JSON, giữ biểu diễn số gốc. Cookie tách `;` và dấu `=` đầu tiên, giữ nguyên
value, không tự URL-decode hoặc bỏ quote. Raw transaction không bị sửa.

`header_entries` là field tùy chọn duy nhất được bổ sung vào request/response.
Chi tiết tương thích: [ADR 001](adr/001-injection-normalization.md).
Client cũ chỉ có `parameters` map vẫn chạy; input không khôi phục được vị trí ghi
`unknown`, không giả định là query. Dữ liệu duplicate đã mất ở client cũ không thể phục hồi.

Extractor liệt kê mọi input, kể cả không reflect và giá trị rỗng. Reflection dùng
literal match phân biệt hoa/thường, gồm các match chồng lấn. Giá trị rỗng không match.
Không decode HTML response để tìm chuỗi: `&lt;monkey&gt;` không phải literal `<monkey>`.
`response` metadata có content_type, status_code và độ dài body.

Context gồm `HTML_TEXT`, `HTML_ATTRIBUTE`, `JAVASCRIPT`, `URL`, `UNKNOWN`.
Mỗi match có offset/length tính bằng **Unicode code point trong response body gốc**,
không phải byte offset của Burp hay index UTF-16 Java, kèm excerpt có giới hạn độ dài.
Classifier parse HTML một lần, không serialize lại HTML để tính offset.

`JAVASCRIPT` là vị trí script hoặc event attribute, chưa tách JS string/comment/code.
Comments HTML, CSS/srcdoc, entities, vùng không hỗ trợ và match cắt qua ranh giới
context trả UNKNOWN. Chỉ phân loại HTML `text/html`; XHTML/XML/non-HTML trả UNKNOWN.
Đây là lexical parser best-effort, không mô phỏng HTML5 browser error recovery,
không xác nhận context khi browser xử lý markup bất thường.

Rule hiện xuất reflection finding cho HTML/XHTML, mỗi input một finding, chứa các match.
Finding giữ `severity=info`, `cwe=null`, tên `Reflected input (unverified)`.
Confidence 1.0 chỉ nói literal match chắc chắn, không nói chắc chắn có XSS.
Header/path value trùng ngẫu nhiên, chuỗi ngắn hoặc trang ví dụ cũng có thể xuất hiện:
cần xem evidence, không coi đây là detector exploit hoàn chỉnh.

## Giới hạn và tín hiệu coverage

Normalizer giới hạn 2048 input, request body 1 triệu ký tự, JSON depth 64.
Extractor tối đa 20 match/input và response body 1 triệu ký tự; response quá lớn
được bỏ qua phân tích reflection, không cắt HTML rồi phân loại như tài liệu đầy đủ.
Các giới hạn có constructor injection để kiểm thử. Burp hiện giới hạn body thấp hơn
(mặc định 100000 byte), nên transaction quá lớn bị Failed trước khi gửi backend.

Malformed JSON, quá giới hạn hoặc body type chưa hỗ trợ có warning nội bộ và
finding `Injection analysis coverage limited` để UI không thể hiện như đã kiểm tra đủ.
Legacy-origin warning nằm trong normalized/features; evidence ghi rõ `unknown`.
Chưa hỗ trợ XML, multipart, GraphQL, browser DOM, resource collection, transformed
reflection, active probes hoặc retrieval. Local LLM đã có ở mode `llm` riêng;
mode mặc định vẫn là `rule`. Không tự fetch URL trong transaction. Họ Injection, gồm XSS, không dùng RAG. Authentication và Broken Access Control dùng RAG với LLM. Phân công nằm ở [team rules](../INFINITE_MONKEY_RULES.md).

## Kiểm tra API và Burp

Chạy backend theo README. Từ root:

```powershell
curl.exe --fail-with-body http://127.0.0.1:8000/api/v1/analyze -H "Content-Type: application/json" --data-binary "@backend/tests/fixtures/injection_transaction.json"
```

Kỳ vọng: 3 finding info/unverified cho query q và hai cookie q, context HTML_ATTRIBUTE.
Fixture có CSP/nosniff để không trộn thêm hardening finding.

Để test capture thật, load JAR vừa build rồi chạy lab tĩnh:

```powershell
.\.venv\Scripts\python.exe -m http.server 9000 --bind 127.0.0.1 --directory backend/tests/fixtures
```

Trong browser của Burp mở `http://127.0.0.1:9000/reflection.html?q=monkey`.
Right-click dòng này trong HTTP History → Send to Infinite Monkey → chọn finding
Reflected input. Evidence phải có HTML_TEXT, HTML_ATTRIBUTE, URL, JAVASCRIPT.
Server tĩnh này cố ý trả marker cố định; đây là benign reflection fixture, **không phải
lab có lỗ hổng XSS đã xác nhận**. Có thể có thêm các hardening finding của HTTP server.

Tiếp tục checklist [handoff](team_handoff.md) cho chặn multi-select, offline, timeout,
zero findings, sort, unload. Automated tests không thay thế nghiệm thu GUI Burp thật.

## Tiếp theo

Checklist thao tác Burp GUI thật vẫn cần nghiệm thu theo tài liệu handoff.
Kết quả từng lần chạy test được ghi ở plan/; trạng thái AI hiện tại được chốt trong
[AI integration](ai_integration.md).

Giữ UI/shared core ổn định. LLM baseline, candidate selection và evidence
selection hiện đã tồn tại ở
mode `llm`; bước đánh giá chất lượng cần dataset positive/negative có nhãn và
provenance độc lập. Các fixture hiện tại là test kỹ thuật, chưa phải dataset đánh
giá XSS. DOM context vẫn là hướng phát triển sau. RAG không thuộc họ Injection. Authentication và Broken Access Control mới dùng RAG với LLM. Phân công nằm ở [team rules](../INFINITE_MONKEY_RULES.md).
