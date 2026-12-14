# Family analyzers — I/O, evidence và tiêu chí xác nhận

Tài liệu chuẩn cho các analyzer theo họ lỗ hổng (`ANALYZER_MODE=family`). Mỗi weakness
dưới đây là tên duy nhất mà analyzer, prompt LLM, testcase và evaluator cùng dùng;
`tests/test_family_docs.py` kiểm tra tài liệu không lệch khỏi code.

## 1. Input

Một `HttpTransaction` theo contract đã đóng băng (`docs/api_contract_v0.0.md`): request
(method, url, headers, parameters, body) và response (status_code, headers, body). Không
analyzer nào gửi thêm request. `TransactionContext` trích input một lần cho mọi họ:

| Location | Nguồn | Ví dụ |
|---|---|---|
| `query.<name>` | query string của URL | `query.otp` |
| `body.<name>` | form body, hoặc đường dẫn JSON đã làm phẳng | `body.password.$ne`, `body.roleid` |
| `cookie.<name>` | header Cookie | `cookie.verify`, `cookie.Admin` |
| `parameter.<name>` | tham số Montoya không có ở trên | `parameter.username[$ne]` |

Khi trùng tên + giá trị, location cụ thể (query/body/cookie) được giữ thay cho `parameter.*`.

## 2. Output: Finding

Giữ đúng 7 trường public: `weakness`, `cwe`, `severity`, `confidence`, `evidence`,
`explanation`, `recommendation`.

- `weakness`: chép đúng một tên trong bảng mục 4; LLM bị từ chối nếu dùng tên khác.
- `cwe`: thuộc tập CWE của họ (cột CWE).
- `confidence` là mức hỗ trợ của bằng chứng, **không** phải xác suất khai thác:

| Mức | Ý nghĩa | Hệ quả |
|---|---|---|
| ≥ 0.7 | Bằng chứng xác định trong chính transaction (code lộ, lỗi DB sau payload, trang admin trả cho giá trị role đặc quyền) | Tính là phát hiện |
| 0.5 – 0.69 | Dấu hiệu mạnh, cần đúng một bước kiểm chứng nêu ở cột "Xác nhận" | Báo cáo kèm bước kiểm chứng |
| ≤ 0.4 | Giả thuyết/ứng viên: điều kiện cần nhưng chưa đủ | Chỉ là gợi ý kiểm thử |

- **Tầng LLM không được xóa finding của luật, ở mọi mức confidence** (`KEEP_RULE_CONFIDENCE = 0.0`). Trước 28/11/2026 ngưỡng là 0.7, tức mô hình được phép bỏ im lặng mọi finding dưới mức đó. Đo trên bộ lab độc lập ngày 28/11: chỉ 5 trong 24 finding luật nằm ở mức ≥ 0.7, và với `qwen3.5:2b` tầng review đã xóa cả true positive (`sql_injection` F1 0,29 → 0,00) mà không bỏ được một false positive nào. Mô hình chỉ được thêm finding hoặc viết lại diễn giải; muốn trả lại quyền xóa thì phải chứng minh precision tăng trên bộ lab đó.
- `severity`: tác động nếu được xác nhận (info/low/medium/high/critical).
- Finding chẩn đoán (`cwe=null`, không phải lỗ hổng): `Analysis incomplete (<analyzer>)`
  khi analyzer lỗi, `LLM review rejected (<analyzer>)` khi output LLM không qua kiểm tra.
  Evaluator đếm chúng ở cột `diag`, không tính FP.

## 3. Evidence

- `location` là input ở mục 1, hoặc `request.headers.<name>`, `request.body`,
  `response.status_code`, `response.headers[.<name>]`, `response.body`.
- `description` có dạng `<loại>: <dữ liệu quan sát>`; excerpt response tối đa 160 ký tự.
- Evidence do rule tạo có thể chứa giá trị gốc từ transaction người dùng gửi (vd. code
  bị lộ). Prompt gửi LLM thì đã che: mật khẩu `[redacted]`, code/token chỉ giữ hình dạng
  `[redacted:6 digits]`.
- LLM chỉ được trích location có thật trong transaction; sai thì cả câu trả lời bị bỏ.

## 4. Weakness theo họ

### `sql_injection` — CWE-89, CWE-209

| Weakness | CWE | Severity | Conf. | Kích hoạt | Xác nhận |
|---|---|---|---|---|---|
| `SQL Injection (error-based indicator)` | CWE-89 | high | 0.8–0.9 | payload SQL trong input + chữ ký lỗi DBMS trong response | Lỗi biến mất với giá trị hợp lệ; payload sửa cú pháp (`''`) cho response bình thường |
| `Possible SQL Injection (server error after SQL payload)` | CWE-89 | medium | 0.4 | payload SQL + status 5xx, không có chữ ký DBMS | So sánh với request không có payload |
| `Database error message disclosure` | CWE-209 | low | 0.6 | chữ ký lỗi DBMS, không có payload | Lỗi chứa chi tiết truy vấn/DBMS |

### `nosql_injection` — CWE-943, CWE-209

| Weakness | CWE | Severity | Conf. | Kích hoạt | Xác nhận |
|---|---|---|---|---|---|
| `NoSQL Injection (error-based indicator)` | CWE-943 | high | 0.7–0.8 | operator/JS/ký tự phá cú pháp + lỗi MongoDB/`JSInterpreterFailure` | Lỗi chỉ xuất hiện khi có payload |
| `Possible NoSQL Injection (server error after operator payload)` | CWE-943 | medium | 0.4 | operator/JS + status 5xx, không có chữ ký driver | So sánh với request mang giá trị chuỗi thường |
| `NoSQL Injection (possible authentication bypass)` | CWE-943 | high | 0.6 | operator trên endpoint đăng nhập + dấu hiệu đăng nhập thành công | Cùng request với mật khẩu sai dạng chuỗi thì thất bại |
| `NoSQL operator accepted (unverified)` | CWE-943 | low | 0.3 | operator trên tham số không phải query-builder, response 2xx | Response khác nhau giữa `$ne` và giá trị thường |
| `NoSQL JavaScript injection payload accepted (unverified)` | CWE-943 | low | 0.3 | payload `'\|\|1\|\|'`, `this.x==`... được chấp nhận | Biến thể luôn-sai (`'&&0&&'`) cho response khác |
| `NoSQL database error disclosure` | CWE-209 | low | 0.6 | lỗi MongoDB/Mongoose, không có input chèn | Lỗi lộ cấu trúc truy vấn |

### `mfa` — CWE-200, CWE-287, CWE-307, CWE-598, CWE-602

| Weakness | CWE | Severity | Conf. | Kích hoạt | Xác nhận |
|---|---|---|---|---|---|
| `MFA code disclosed in response` | CWE-200 | high | 0.7 | trường otp/mfa-code trong response (JSON, hidden input) khác giá trị client gửi | Giá trị lộ được chấp nhận ở bước nhập code |
| `MFA state controlled by client` | CWE-602 | high | 0.6 | cờ `mfa_verified`/`2fa_passed`... dạng boolean trong input | Đổi cờ thì vào được trang bảo vệ không cần code |
| `MFA step trusts client-supplied account identifier` | CWE-287 | medium | 0.5–0.6 | account trong cookie/field ở bước code, hoặc cookie account do bước mật khẩu set | Đổi account sang nạn nhân thì code được sinh/kiểm cho nạn nhân |
| `Session issued before second factor (verify enforcement)` | CWE-287 | low | 0.3 | bước mật khẩu set cookie session rồi chuyển tới trang code | Cookie đó truy cập được trang tài khoản khi chưa nhập code |
| `Low-entropy MFA code (brute-force risk)` | CWE-307 | low | 0.4 | code ≤ 4 chữ số | Không có giới hạn số lần thử |
| `MFA code sent in URL` | CWE-598 | low | 0.6 | code nằm trong query string | — (quan sát trực tiếp) |

### `password_reset` — CWE-200, CWE-204, CWE-598, CWE-620, CWE-640

| Weakness | CWE | Severity | Conf. | Kích hoạt | Xác nhận |
|---|---|---|---|---|---|
| `Password reset link built from attacker-controlled host` | CWE-640 | high | 0.8 | host khác target trong Host/X-Forwarded-*/Forwarded và host đó xuất hiện trong response | — (link phản chiếu là bằng chứng) |
| `Password reset poisoning via host header (unverified)` | CWE-640 | medium | 0.5 | host khác target, request được chấp nhận | Link trong e-mail của tài khoản test dùng host đó |
| `Password reset accepted without a token` | CWE-640 | high | 0.7 | bước submit có token rỗng, response không báo lỗi | Đăng nhập được bằng mật khẩu mới |
| `Password reset trusts client-supplied account identifier` | CWE-640 | medium | 0.4 / 0.5 | bước submit có username/email cạnh token (0.5); form đổi mật khẩu gửi username cạnh mật khẩu mới (0.4, vì trình quản lý mật khẩu cũng cần trường này) | Token của mình + username nạn nhân đổi được mật khẩu nạn nhân; với form đổi mật khẩu: thông báo khác nhau theo mật khẩu hiện tại của username khác |
| `Password reset token disclosed in response` | CWE-640 | high | 0.7 | response của bước forgot chứa token/link reset | Token lộ dùng được |
| `Low-entropy password reset token` | CWE-640 | low | 0.4 | token số ≤ 8 ký tự hoặc ngắn hơn 16 ký tự | Đoán/brute-force được trong giới hạn thử |
| `Password reset token may leak via Referer` | CWE-598 | low | 0.3–0.6 | token trên URL + tài nguyên bên thứ ba + Referrer-Policy không chặt | Request tới bên thứ ba mang URL có token |
| `Account enumeration via password reset response` | CWE-204 | low | 0.6 | thông báo "không tồn tại/invalid username" ở bước forgot | Response khác nhau giữa tài khoản có và không có |
| `Password change without current password` | CWE-620 | medium | 0.5 | đổi mật khẩu không có trường mật khẩu hiện tại | Session bị đánh cắp đổi được mật khẩu |

### `vertical_access_control` — CWE-200, CWE-269, CWE-284, CWE-285, CWE-565, CWE-915

| Weakness | CWE | Severity | Conf. | Kích hoạt | Xác nhận |
|---|---|---|---|---|---|
| `Privilege level controlled by client-supplied value` | CWE-565 (cookie) / CWE-269 | high / medium | 0.8 / 0.5 | input dạng role (`Admin`, `role`, `isAdmin`...); 0.8 khi giá trị đặc quyền nhận được trang admin | Đổi giá trị sang `true`/`admin` thì vào được chức năng admin |
| `Role attribute accepted in account update (mass assignment)` | CWE-915 | high / medium | 0.6 / 0.4 | request cập nhật tài khoản gửi trường role | Role của tài khoản thay đổi sau request |
| `Role attribute returned by account update (mass assignment candidate)` | CWE-915 | low | 0.4 | response cập nhật tài khoản trả trường role | Gửi lại kèm trường role đã sửa |
| `Administrative interface path disclosed` | CWE-200 | low | 0.5 | path admin trong robots.txt hoặc script | Path đó truy cập được với session thường |
| `Access control bypass via URL override header (unverified)` | CWE-284 | medium | 0.6 | `X-Original-URL`/`X-Rewrite-URL` trỏ path admin và trang được trả | Cùng path gọi trực tiếp bị chặn |
| `Administrative function reachable without admin credentials` | CWE-285 | high | 0.6 | trang admin 2xx (không phải form login/từ chối) cho request không credential, token role thường, hoặc role thường | Thực hiện được hành động admin |

## 5. Kho tri thức, RAG và sequence của Tài

Cả năm họ có ghi chú tri thức trong `app/rag/corpus/<họ>/` và đều được truy xuất
(ADR 008, thay điểm 1 và 4 của ADR 002 cho hai họ injection này). Mỗi tệp Markdown là một
điểm yếu hoặc một nhóm biến thể, gồm bốn phần: ba mục `## Mechanism`, `## Trigger conditions`,
`## Confirmation` và danh sách `sources` (nguồn công khai: PortSwigger, OWASP, MITRE CWE,
tài liệu MongoDB) ở front matter. Front matter có thêm `weaknesses`: các tên weakness mà ghi
chú giải thích; truy xuất không đọc trường này, nó chỉ là nhãn cho bộ đo và cho bài kiểm thử
"mọi weakness mà một họ có thể báo đều có ghi chú".

| Họ | Số ghi chú | Nội dung |
|---|---:|---|
| `sql_injection` | 12 | UNION, error-based, lộ thông báo lỗi, boolean-blind, time-based, out-of-band, second-order, vượt đăng nhập, ORDER BY/LIMIT và định danh, nối chuỗi truy vấn và cách phát hiện, metadata của cơ sở dữ liệu, filter và mã hóa |
| `nosql_injection` | 5 | tiêm toán tử, `$where` và JavaScript, vượt đăng nhập qua thân JSON, trích xuất mù và tên trường, lỗi cơ sở dữ liệu |
| `mfa` | 7 | bỏ qua bước mã, định danh tài khoản do client gửi, dò mã ngắn, lộ mã, trạng thái do client giữ, mã trên URL, dùng lại và thời hạn của mã |
| `password_reset` | 9 | poisoning qua Host, token không được kiểm, định danh tài khoản do client gửi, lộ token, token yếu, lộ qua Referer, dò tài khoản, đổi mật khẩu không cần mật khẩu cũ, cơ chế khôi phục yếu |
| `vertical_access_control` | 8 | chức năng quản trị không được bảo vệ, lộ đường dẫn, vai trò do client giữ, mass assignment, header ghi đè URL, kiểm soát theo method/Referer/bước, so sánh hai vai trò, sai lệch khi khớp URL |

Mỗi mục là một đoạn (chunk), tổng cộng 123 đoạn. Ba bộ truy xuất nằm trong `app/rag/`: BM25,
embedding BGE + FAISS, và hybrid; `RAG_RETRIEVER` chọn bộ dùng (mặc định `bm25`). Dense dùng
`BAAI/bge-small-en-v1.5` qua FastEmbed CPU và FAISS `IndexFlatIP` riêng từng họ. Vector tài
liệu và truy vấn đều chuẩn hóa L2 để tính cosine; hybrid kết hợp thứ hạng BM25/dense bằng
reciprocal-rank fusion. Đây là index trong bộ nhớ, không phải vector database. Model được tải
ở bước prepare riêng; runtime chỉ dùng cache cục bộ.
Tham khảo: [FastEmbed](https://qdrant.tech/documentation/fastembed/fastembed-quickstart/),
[FAISS cosine search](https://github.com/facebookresearch/faiss/wiki/MetricType-and-distances).

Truy vấn được dựng từ quan sát của giao dịch: tên weakness của các finding do luật sinh, và
ở hai họ injection thêm loại payload (`union-select`, `time-delay`...) và tên DBMS trong
thông báo lỗi; khi không có finding thì dùng chủ đề chung của họ. Năm đoạn đứng đầu được dùng
ở hai nơi:

- đưa vào prompt của bước duyệt lại khi `FAMILY_REVIEW=rag`;
- trả về trong trường `knowledge` của response ở các route family, sequence và probe
  (`docs/workflow-redesign.md` mục 8.1), không cần mô hình. Extension hiển thị chúng ở tab
  Knowledge / RAG và ở mục "Knowledge references" của báo cáo kỹ thuật.

Đo ngày 14/12/2026 bằng `python -m app.rag.evaluate` (ba phép đo, mẫu số ghi trong bảng):

| Phép đo | Số ca | Bộ truy xuất | Hit@1 | Hit@3 | Hit@5 | MRR |
|---|---:|---|---:|---:|---:|---:|
| Truy vấn có nhãn: 38 tên weakness và 69 câu hỏi của người kiểm thử (`tests/fixtures/rag_queries.json`) | 107 | BM25 | 0,916 | 0,963 | 0,981 | 0,940 |
| | | hybrid | 0,888 | 0,963 | 0,981 | 0,926 |
| Ca có nhãn: mọi fixture `vulnerable` của năm họ, truy vấn do analyzer dựng lúc chạy | 94 | BM25 | 0,872 | 0,979 | 0,979 | 0,926 |
| | | hybrid | 0,904 | 0,979 | 0,979 | 0,936 |
| Ca ngoài phạm vi (tệp tĩnh, health check, trang chủ...): đạt khi không truy xuất | 50 | – | 50/50 đạt | | | |

Một đoạn được tính là trúng khi nó thuộc ghi chú mong đợi. Tệp kết quả: `docs/do-luong/2026-12-14-academy/raw/truy_xuat_*.json`. Hai ca trượt ở phép đo thứ hai là
hai fixture mà luật không sinh finding và analyzer coi là không liên quan, nên không có lượt
truy xuất nào. Bộ câu hỏi và ngữ liệu do cùng một người viết trong cùng một đợt, nên đây là
số trong mẫu. Số đo truy xuất không nói gì về TP/FP/FN của bước phát hiện, và score BM25,
cosine hay RRF không phải confidence của lỗ hổng.

`SequenceAnalysisService` hỗ trợ năm quan hệ: session cấp sau bước mật khẩu truy cập trang
bảo vệ trước MFA; so sánh response cùng admin endpoint giữa role `low`/`high`; cùng một phiên
bị từ chối rồi được nhận sau khi đổi method, thêm Referer hoặc thêm tham số của bước sau;
hai biến thể tiêm của cùng request cho response khác nhau; payload trễ làm cùng endpoint
chậm hẳn. Route là `/api/v1/sequence/analyze`; extension chọn quan hệ trong hộp thoại
"Analyze selected sequence".

MFA sequence chỉ ghép các transaction cùng origin (scheme/host/port), cookie không
rỗng và khớp cả tên lẫn giá trị. Nếu có POST tới bước MFA nằm giữa hai item thì service
không kết luận bypass. Trang login có password input không được xem là trang account
đã đăng nhập. Tester vẫn phải xác nhận các capture liên tiếp và không bỏ sót bước MFA
ngoài chuỗi đã chọn.

Vertical sequence (so sánh hai vai trò) yêu cầu cùng origin, method/path, query và body; hai
request phải có credential Cookie/Authorization khác nhau. Cả hai response phải có marker
admin và không chứa trang login/denial. Nhãn low/high do tester cung cấp; service không tự
xác minh role ở server. Các trường hợp body có CSRF token khác nhau hiện có thể bị bỏ qua
để tránh so sánh nhầm thao tác. Evidence không chứa raw credential hay query token.

Rate limit, dùng lại/hết hạn code và token, và nội dung e-mail vẫn chưa đánh giá được: chúng
cần nhiều request hoặc một kênh ngoài HTTP. Tiêu chí gán nhãn testcase:
[`backend/tests/fixtures/cases/README.md`](../backend/tests/fixtures/cases/README.md).
