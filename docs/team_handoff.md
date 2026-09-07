# Infinite Monkey v0.0 — Team handoff

## Mục tiêu và trạng thái

Prototype hiện có manual Burp submission, queue/job UI, FastAPI backend,
RuleAnalyzer/MockAnalyzer và test Java/Python. Chưa tích hợp AI/RAG.
Version giữ **v0.0** cho sửa nhỏ; chỉ đổi version ở milestone lớn được nhóm thống nhất.

Luồng chạy:

```text
HTTP History → Send to Infinite Monkey → AnalysisSubmissionService
→ job Queued/Analyzing → extractor → AiHttpClient → /api/v1/analyze
→ AnalysisService → Analyzer → Finding[] → job Completed/Failed → UI detail
```

## Chia trách nhiệm

| Người | Phần sở hữu | Điểm vào code |
|---|---|---|
| Maintainer (bro) | Integration, kiến trúc, review/merge, baseline rule | extension/, service/, shared contracts, main.py |
| Member 2 — AI/LLM | Client model, prompt và structured-output parsing | LLMClient + LLMAnalyzer; infrastructure/llm/, prompts/ |
| Member 3 — RAG/data | Corpus, ingestion, chunking, retrieval, vector DB | Retriever; infrastructure/vectorstore/, rag/ |

`RAGAnalyzer` dùng cả hai interface: Member 3 ghép retrieval với client của Member 2,
maintainer review wiring chung. Không ai tạo endpoint hoặc backend riêng cho module.

## File bắt đầu

**Member 2**:

1. Đọc `backend/app/domain/interfaces/llm_client.py`.
2. Implement adapter trong `backend/app/infrastructure/llm/`.
3. Hoàn thiện `backend/app/infrastructure/analyzers/llm_analyzer.py`: chọn context,
   build prompt, gọi client, parse/validate về `list[Finding]`.
4. Thêm test với fake client cho valid JSON, malformed output, timeout/failure.

**Member 3**:

1. Đọc `backend/app/domain/interfaces/retriever.py`.
2. Implement retriever trong `infrastructure/vectorstore/`, ingestion trong `rag/`.
3. Hoàn thiện `rag_analyzer.py` dùng dependency được inject, không import SDK vào domain.
4. Test top_k, empty retrieval và lỗi backend dữ liệu; không giả empty result khi service chết.

Skeleton hiện **cố ý raise NotImplementedError**. Không có Ollama/OpenAI/Chroma dependency,
không có model call hay ingestion ngầm. `ANALYZER_MODE` chỉ chấp nhận `rule|mock` ở v0.0.
Thêm mode LLM/RAG chỉ sau implementation + tests, tại `main.py:create_app()`.

## Không thay nếu chưa trao đổi

- `POST /api/v1/analyze`, success/error envelopes.
- `HttpTransaction`, `Finding`, `Evidence`, severity và naming JSON.
- `Analyzer.analyze()` signature và return type.
- Không thêm transaction_id/context/metadata mới vào wire contract để giải quyết việc riêng.

Đọc [frozen contract](api_contract_v0.0.md). Khi thật sự cần đổi: tạo issue/ADR nêu
nhu cầu và ảnh hưởng Java/Python/test, thống nhất nhóm, rồi cập nhật schema + consumer
trong cùng thay đổi. Test snapshot fail là tín hiệu cần review, không phải lý do xóa test.

## Setup và kiểm thử

Từ checkout sạch, làm theo [README](../README.md): Python 3.12, JDK 21+, Maven wrapper.
Không copy `.venv/`, `.tools/`, `target/` từ máy người khác.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
.\.venv\Scripts\python.exe -m pytest backend/tests -q
.\.venv\Scripts\python.exe -m ruff check backend
.\.venv\Scripts\python.exe -m ruff format --check backend
cd burp-extension
.\mvnw.cmd spotless:check package
```

Test Java ↔ FastAPI thật cần chạy backend trước và thêm `-Dbackend.integration=true`.
Mock mode thêm `-Dbackend.mode=mock`. Unit tests không cần model/API key/vector DB.

## Nghiệm thu Burp bản cuối trước commit/tag

- [ ] Unload JAR cũ; load `target/infinite-monkey-0.0.jar` vừa build.
- [ ] Tên Infinite Monkey v0.0; bảng Method/URL/Status/Findings.
- [ ] Duyệt web không tự tạo job; right-click Send mới tạo row.
- [ ] Multi-select tạo từng job, backend nhận từng POST.
- [ ] Chọn job/finding xem đủ weakness, CWE, severity, confidence, evidence, explanation, recommendation.
- [ ] Zero findings hiện Completed/0 và “No findings”.
- [ ] Backend tắt → Failed với lỗi dễ đọc; UI/Burp tiếp tục phản hồi.
- [ ] Bật lại backend, gửi lại thành công; sort bảng chọn đúng kết quả.
- [ ] Nhiều request liên tiếp không freeze; queue full báo Failed; unload không còn nhận việc.

Ghi kết quả kèm bản Burp/JDK, thời điểm và JAR đã dùng trong plan handoff. Checklist
chưa được tích chỉ vì test Swing pass. Repo hiện chưa khởi tạo Git; chưa có commit/tag
v0.0. Chỉ tạo commit/tag sau khi checklist thủ công bản cuối pass theo quyết định nhóm.

Trước staging, kiểm tra diff/secret và `.gitignore`, không `git add .` mù. Nếu cần repo
mới, init/branch theo workflow nhóm rồi commit `feat: stabilize Infinite Monkey v0.0 skeleton`
và tag `v0.0` sau nghiệm thu. Không tự push nếu chưa có remote và chủ đích publish rõ ràng.

## Giới hạn đã biết

Chưa có ContextCollector/normalizer chuyên sâu, duplicate-preserving model, AI/RAG thật,
dataset benchmark, persistence/export/cancel/retry UI. Job ID là local Java; data trong
tab chỉ ở bộ nhớ. Scope guard/redaction đầy đủ chưa có; request do user chọn được gửi
tới backend cấu hình. Các rule chỉ là baseline observation/hardening, không xác nhận
injection exploit. Không mở rộng các phần này trong scope ổn định skeleton hôm nay.
