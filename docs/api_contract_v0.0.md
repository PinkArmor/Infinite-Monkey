# Infinite Monkey v0.0 — Frozen contract

Trạng thái: contract bàn giao v0.0. Không thay field, tên JSON, kiểu, required/default,
enum, envelope hoặc endpoint nếu chưa thảo luận với nhóm. Snapshot chuẩn:
[`contracts/analyze-v0.0.openapi.json`](contracts/analyze-v0.0.openapi.json).
`backend/tests/test_frozen_contract.py` phát hiện drift; không tự cập nhật snapshot
chỉ để làm test pass.
Snapshot này khóa operation `/api/v1/analyze` và các schema mà nó dùng. Endpoint
`/api/v1/triage` được bổ sung riêng; xem [Bug Boundary](bug_boundary.md).

## Request

Bổ sung có chủ đích cho injection slice ngày 2026-09-08:
[ADR 001](adr/001-injection-normalization.md). Request/response nhận thêm optional
`header_entries: list[{name: string, value: string}] | null`, mặc định null. List có mặt
là nguồn header chính (kể cả rỗng); thiếu/null dùng map `headers`. Tên và thứ tự header
được giữ, không gộp duplicate. Snapshot đã cập nhật đồng bộ với Java/Python; các field
required và schema Finding/Evidence không thay đổi.

`POST /api/v1/analyze`, `Content-Type: application/json`, một transaction mỗi POST.

Family analyzers dùng endpoint bổ sung
`POST /api/v1/family/{family}/analyze` với cùng request/response schema. Endpoint này
chạy đúng một family trong `sql_injection`, `nosql_injection`, `mfa`,
`password_reset`, `vertical_access_control`; `/api/v1/analyze` giữ nguyên semantics.

Phân tích chuỗi dùng `POST /api/v1/sequence/analyze` với `family` là `mfa` hoặc
`vertical_access_control` và `items` gồm 2–10 phần tử. Mỗi phần tử chứa một
`transaction` cùng `step` hoặc role `anonymous`/`low`/`high`.

| Object | Field | Contract |
|---|---|---|
| root | request, response | Bắt buộc, không null |
| request | method, url | String bắt buộc, dài ít nhất 1; chưa validate URL chuyên sâu |
| request | headers, parameters | Map string → string, mặc định `{}` |
| request, response | header_entries | Ordered list `{name, value}` hoặc null; mặc định null, ưu tiên hơn map |
| request | body | String hoặc null, mặc định null |
| response | status_code | Integer 100–599, bắt buộc |
| response | headers | Map string → string, mặc định `{}` |
| response | body | String hoặc null, mặc định null |

Giữ `status_code` dạng snake_case trên wire. Field ngoài schema hiện bị Pydantic bỏ
qua theo cấu hình mặc định; không dựa vào field thêm để trao đổi dữ liệu. Map không
bảo toàn duplicate header/parameter. Job status là model nội bộ Java. Header tùy chọn
`X-Infinite-Monkey-Job-Id` mang UUID của job; backend kiểm tra và dùng để correlate
log. Thiếu hoặc sai UUID thì backend tự sinh UUID, không từ chối transaction.

Fixture request: `backend/tests/fixtures/transaction.json`, được cả Java và Python dùng.

## Success

HTTP 200: `{"status":"success","findings":[...]}`. Danh sách rỗng là hợp lệ.

Mode thử nghiệm `ANALYZER_MODE=llm_context` bổ sung field optional
`analysis_scope` vào response thành công. Các mode `rule`, `mock`, `llm` cũ
tiếp tục không trả field này. Scope gồm `eligible_candidates`,
`analyzed_candidates`, `omitted_candidates` (số nguyên không âm), `truncated`
(boolean) và `reason` (`MODEL_CALL_BUDGET` hoặc null). Luôn có
`eligible = analyzed + omitted`; `truncated` đúng khi `omitted > 0`. Đây là
partial success, không phải lỗi model. Snapshot OpenAPI ở trên được cập nhật có
chủ đích theo quyết định LLM-01.

Từ 2026-09-28, response thành công có thêm field optional `technologies` khi
fingerprint từ HTTP transaction có kết quả. Mỗi phần tử gồm `technology`,
`category`, `confidence`, `version` (string hoặc null), `version_state`
(`OBSERVED`, `UNKNOWN`, `CONFLICT`), `source` (`DIRECT`, `DERIVED`),
`evidence_rule_ids` và `version_evidence_rule_ids`. Tối đa 32 phần tử, chỉ
chứa tên/rule ID có giới hạn; không gửi raw header, cookie hoặc body excerpt.
Không có fingerprint thì field vắng mặt, nên response cũ vẫn đọc được.
Version là banner/metadata quan sát được, không xác nhận phần mềm hay lỗ hổng.
Burp hiển thị dữ liệu này trong tab Technology ngay cả khi `findings` rỗng.
Snapshot OpenAPI được cập nhật cùng backend và Java parser theo yêu cầu này.

| Finding field | Kiểu |
|---|---|
| weakness | String, bắt buộc |
| cwe | String hoặc null, mặc định null |
| severity | `info`, `low`, `medium`, `high`, `critical` |
| confidence | Number trong [0, 1] |
| evidence | List Evidence, mặc định [] |
| explanation | String, bắt buộc |
| recommendation | String, bắt buộc |

Evidence có `location` và `description`, đều string bắt buộc. API serialization giữ
đủ các field Finding kể cả `cwe: null` và `evidence: []`. Confidence của rule hiện
chỉ biểu thị điều kiện quan sát khớp, không phải xác suất exploit thành công.

Khi thêm LLM trên `/api/v1/analyze`, parse/validate output thành `Finding` trước khi return. RAG của Authentication và Broken Access Control không đi qua endpoint này. Không gửi
raw model text hoặc chain-of-thought về Burp, không trả `[]` để che lỗi model.

## Error

Trong `llm_context`, backend đặt confidence cố định từ assessment đã qua
grounding: 0.70 cho `reflected_xss_candidate`, 0.65 cho `harmless_reflection`,
0.25 cho `insufficient_evidence`. Evidence sampling hoặc body scan một phần
chặn giá trị trên 0.55. Con số thể hiện mức hỗ trợ của evidence thụ động cho
assessment, không phải xác suất exploit. Giải thích và bước test tiếp theo từ
model đi qua schema/grounding/giới hạn độ dài rồi hiển thị như text; evidence
do backend resolve từ ID, không lấy excerpt do model tự viết.

Envelope: `{"status":"error","error":{"code":"...","message":"..."}}`.

| HTTP | Code | Trường hợp |
|---|---|---|
| 422 | INVALID_HTTP_TRANSACTION | Input/JSON không hợp lệ |
| 500 | ANALYSIS_FAILED | Lỗi dự kiến chưa phân loại cụ thể |
| 500 | INTERNAL_ERROR | Lỗi ngoài dự kiến |
| 500 | MODEL_UNAVAILABLE / MODEL_TIMEOUT / MODEL_TRANSPORT_ERROR / MODEL_HTTP_ERROR | Lỗi kết nối, timeout, transport khác hoặc HTTP không thành công từ Ollama |
| 500 | MODEL_OUTPUT_LIMIT / MODEL_RESPONSE_INVALID | Provider báo rõ giới hạn sinh output hoặc envelope Ollama không hợp lệ |
| 500 | OUTPUT_JSON_INVALID / OUTPUT_SIZE_LIMIT / OUTPUT_SCHEMA_INVALID / OUTPUT_GROUNDING_FAILED | Lỗi parse JSON, giới hạn ký tự parser, schema hoặc đối chiếu nguồn |
| 500 | ANALYSIS_LIMIT_EXCEEDED | Vượt giới hạn số lần gọi model trong một analysis |

Burp chỉ dùng `error.code` để chọn thông báo cố định; không hiển thị `error.message`.
Mã lạ hoặc body lỗi malformed hiển thị thông báo generic an toàn. Log stage gồm
`job_id`, `stage`, `status`, `duration_ms` và các số đếm/mã lỗi cần thiết; không log
traffic, HTML, prompt, output model hoặc secret. Client cũng phải xử lý response
không phải JSON và lỗi transport. Timeout Java là
cấu hình client, không phải job API phía backend. RAG placeholder `NotImplementedError`
không được enable ở runtime; nếu inject nó để gọi API sẽ đi qua generic error handler.
Lỗi LLM dự kiến chỉ log loại exception, không trả prompt, raw model output, provider
detail hoặc transaction data.

## Python extension boundary

```python
Analyzer.analyze(transaction: HttpTransaction) -> list[Finding]
LLMClient.generate(prompt: str) -> str
Retriever.retrieve(query: str, top_k: int = 5) -> list[str]
```

Adapter nào hỗ trợ output constraint theo từng request có thể implement thêm
`ConstrainedLLMClient.generate_with_schema(prompt, schema) -> str`; đây là capability
tùy chọn, không đổi interface `LLMClient.generate`. Với reflection coverage đã
`truncated`, Ollama adapter dùng schema ràng buộc output vào inconclusive và
`evidence=[]`, sau đó parser vẫn validate/grounding như thường. Adapter khác
không có capability này vẫn dùng `generate(prompt)` và phải vượt qua cùng parser.

`top_k` dương; retriever trả tối đa top_k đoạn text theo độ liên quan. Contract tối
thiểu này chưa có citation metadata. Thêm `RetrievedDocument` hoặc thay `AnalysisContext`
phải có trao đổi nhóm riêng, không tự thay trong PR implementation. Họ Injection không dùng retrieval. Đường RAG đang chạy cho password-based và session là `/api/v1/authentication/retrieve` và `/api/v1/authentication/analyze`, không phải `Retriever` hay `RAGAnalyzer` trên `/api/v1/analyze`. Xem
[ADR 002](adr/002-rag-scope-and-next-injection-family.md).

Thay implementation qua constructor DI ở composition root. Không sửa router, service
hay DTO Java để thích nghi với response riêng của từng model.
