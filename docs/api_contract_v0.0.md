# Infinite Monkey v0.0 — Frozen contract

Trạng thái: contract bàn giao v0.0. Không thay field, tên JSON, kiểu, required/default,
enum, envelope hoặc endpoint nếu chưa thảo luận với nhóm. Snapshot chuẩn:
[`contracts/analyze-v0.0.openapi.json`](contracts/analyze-v0.0.openapi.json).
`backend/tests/test_frozen_contract.py` phát hiện drift; không tự cập nhật snapshot
chỉ để làm test pass.

## Request

Bổ sung có chủ đích cho injection slice ngày 2026-09-08:
[ADR 001](adr/001-injection-normalization.md). Request/response nhận thêm optional
`header_entries: list[{name: string, value: string}] | null`, mặc định null. List có mặt
là nguồn header chính (kể cả rỗng); thiếu/null dùng map `headers`. Tên và thứ tự header
được giữ, không gộp duplicate. Snapshot đã cập nhật đồng bộ với Java/Python; các field
required và schema Finding/Evidence không thay đổi.

`POST /api/v1/analyze`, `Content-Type: application/json`, một transaction mỗi POST.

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

Khi thêm LLM/RAG, parse/validate output thành `Finding` trước khi return. Không gửi
raw model text hoặc chain-of-thought về Burp, không trả `[]` để che lỗi model.

## Error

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
phải có trao đổi nhóm riêng, không tự thay trong PR implementation.

Thay implementation qua constructor DI ở composition root. Không sửa router, service
hay DTO Java để thích nghi với response riêng của từng model.
