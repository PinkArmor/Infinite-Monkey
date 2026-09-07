# Infinite Monkey v0.0 — Frozen contract

Trạng thái: contract bàn giao v0.0. Không thay field, tên JSON, kiểu, required/default,
enum, envelope hoặc endpoint nếu chưa thảo luận với nhóm. Snapshot chuẩn:
[`contracts/analyze-v0.0.openapi.json`](contracts/analyze-v0.0.openapi.json).
`backend/tests/test_frozen_contract.py` phát hiện drift; không tự cập nhật snapshot
chỉ để làm test pass.

## Request

`POST /api/v1/analyze`, `Content-Type: application/json`, một transaction mỗi POST.

| Object | Field | Contract |
|---|---|---|
| root | request, response | Bắt buộc, không null |
| request | method, url | String bắt buộc, dài ít nhất 1; chưa validate URL chuyên sâu |
| request | headers, parameters | Map string → string, mặc định `{}` |
| request | body | String hoặc null, mặc định null |
| response | status_code | Integer 100–599, bắt buộc |
| response | headers | Map string → string, mặc định `{}` |
| response | body | String hoặc null, mặc định null |

Giữ `status_code` dạng snake_case trên wire. Field ngoài schema hiện bị Pydantic bỏ
qua theo cấu hình mặc định; không dựa vào field thêm để trao đổi dữ liệu. Map không
bảo toàn duplicate header/parameter. Job ID/status là model nội bộ Java, không thêm
vào API này trong v0.0.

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
| 500 | ANALYSIS_FAILED | AnalysisError |
| 500 | INTERNAL_ERROR | Lỗi ngoài dự kiến |

Client cũng phải xử lý response không phải JSON và lỗi transport. Timeout Java là
cấu hình client, không phải job API phía backend. Placeholder `NotImplementedError`
không được enable ở runtime; nếu inject nó để gọi API sẽ đi qua generic error handler.

## Python extension boundary

```python
Analyzer.analyze(transaction: HttpTransaction) -> list[Finding]
LLMClient.generate(prompt: str) -> str
Retriever.retrieve(query: str, top_k: int = 5) -> list[str]
```

`top_k` dương; retriever trả tối đa top_k đoạn text theo độ liên quan. Contract tối
thiểu này chưa có citation metadata. Thêm `RetrievedDocument` hoặc thay `AnalysisContext`
phải có trao đổi nhóm riêng, không tự thay trong PR implementation.

Thay implementation qua constructor DI ở composition root. Không sửa router, service
hay DTO Java để thích nghi với response riêng của từng model.
