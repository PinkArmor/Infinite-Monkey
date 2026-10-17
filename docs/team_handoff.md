# Infinite Monkey v0.0 — Team handoff

## Mục tiêu và trạng thái

Prototype hiện có manual Burp submission, queue/job UI, FastAPI backend,
RuleAnalyzer/MockAnalyzer và test Java/Python. AI runtime đã nối; RAG chưa triển khai.
Đã có OllamaClient độc lập, input/output schema, prompt builder, strict parser có
source grounding, Finding mapper và LLMAnalyzer orchestration cho XSS. Runtime đã hỗ trợ
`ANALYZER_MODE=llm`; mode thử nghiệm `llm_context` dùng XSS candidate packet và
giới hạn số lượt gọi model. Fake-client integration và một Burp/Qwen Academy transaction
thật đã pass kiểm tra kỹ thuật. Độ chính xác XSS chưa được benchmark.
Đọc [AI integration](ai_integration.md) để biết contract và điểm tiếp tục. `docs/` giữ
trạng thái chung đã chốt; kế hoạch và báo cáo hoàn thành từng bước nằm ở `plan/` local.
Injection slice đã có normalizer giữ duplicate/location, feature extractor và context
classifier nối vào RuleAnalyzer. Đọc [injection_slice.md](injection_slice.md) để phát triển
tiếp. Authentication/Authorization chưa triển khai và là bug của hai thành viên còn lại;
RAG thuộc hai module đó, không thuộc luồng XSS chính. Bug kế tiếp sau XSS là SQLi.
Version giữ **v0.0** cho sửa nhỏ; chỉ đổi version ở milestone lớn được nhóm thống nhất.

Luồng chạy:

```text
HTTP History → Send to Infinite Monkey → AnalysisSubmissionService
→ job Queued/Triage Running → extractor → AiHttpClient → /api/v1/triage
→ Technology + Bug Boundary review hints/actions → Waiting Confirmation
→ user bấm Run Security Test..., chọn XSS (xác nhận nếu không được gợi ý mạnh) → /api/v1/analyze
→ AnalysisService → Analyzer → Finding[] → Completed/XSS Failed → UI detail
```

## Chia trách nhiệm

| Người | Phần sở hữu | Điểm vào code |
|---|---|---|
| Maintainer (bro) | Integration, kiến trúc, review/merge, Injection/XSS | extension/, service/, shared contracts, main.py |
| Member 2 | Authorization/BFLA (method/tham số, Maker-Checker; dùng RAG) | plan/plan1.md Module 2; infrastructure/vectorstore/, rag/ |
| Member 3 | Authentication (JWT/OTP/MFA, nhảy bước đăng nhập; dùng RAG) | plan/plan1.md Module 3; infrastructure/vectorstore/, rag/ |

Module XSS do maintainer làm dùng **system prompt + đánh giá của LLM, không retrieval**.
RAG được hai thành viên còn lại áp dụng vào module **Authentication** và **Authorization**.
Bug kế tiếp sau XSS là **SQLi**. Quyết định: [ADR 002](adr/002-rag-scope-and-next-injection-family.md).
Không ai tạo endpoint hoặc backend riêng cho module.

## File bắt đầu

**AI/LLM components (module Injection/XSS — maintainer, không retrieval)**:

1. Đọc `backend/app/domain/interfaces/llm_client.py`.
2. Đọc OllamaClient, XssAnalysisInput, XssAnalysisResult, XssPromptBuilder,
   XssStructuredOutputParser và XssFindingMapper. Không map raw model text.
   Với `llm_context`, `reasoning_summary` và `next_test_hypothesis` chỉ dùng
   để eval/debug; Finding và mọi stage AI sau này chỉ nhận packet deterministic,
   assessment, evidence IDs đã qua parser và limitations.
3. Review `backend/app/features/candidate_selector.py` và `llm_analyzer.py`:
   literal reflection qua policy điểm trước model, giữ duplicate/index gốc, xếp
   theo score rồi nhóm source, giới hạn 20 candidate đã lọc/transaction.
   `evidence_selector.py` chọn tối đa 5 occurrence/candidate; không dùng
   occurrence gốc ngoài tập đã chọn để grounding hoặc dựng Finding.
4. Giữ runtime/fake-client integration làm regression test offline; dùng dataset
   có nhãn độc lập khi đánh giá chất lượng Qwen, không lấy một Academy case làm benchmark.

**RAG (module Authentication/Authorization — Member 2 & Member 3)**:

1. Đọc `backend/app/domain/interfaces/retriever.py`.
2. Tạo `infrastructure/vectorstore/` để implement retriever và `rag/` cho ingestion khi bắt đầu phần RAG trong module Authentication/Authorization.
3. Hoàn thiện `rag_analyzer.py` dùng dependency được inject, không import SDK vào domain.
4. Test top_k, empty retrieval và lỗi backend dữ liệu; không giả empty result khi service chết.

`RAGAnalyzer` hiện **cố ý raise NotImplementedError**. LLMAnalyzer đã được composition root
chọn khi `ANALYZER_MODE=llm`; startup không gọi model ngầm. Runtime chấp nhận
`rule|mock|llm|llm_context`; chưa có mode RAG.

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
Push-Location backend
..\.venv\Scripts\python.exe -m pytest tests -q
..\.venv\Scripts\python.exe -m ruff check .
..\.venv\Scripts\python.exe -m ruff format --check .
Pop-Location
cd burp-extension
.\mvnw.cmd spotless:check package
```

Test Java ↔ FastAPI thật cần chạy backend trước và thêm `-Dbackend.integration=true`.
Mock mode thêm `-Dbackend.mode=mock`. Unit tests không cần model/API key/vector DB.

## Nghiệm thu Burp bản cuối trước commit/tag

- [ ] Unload JAR cũ; load `target/infinite-monkey-0.0.jar` vừa build.
- [ ] Tên Infinite Monkey v0.0; bảng Method/URL/Status/Findings.
- [ ] Duyệt web không tự tạo job; right-click Send trong Proxy HTTP History hoặc Request/Response viewer mới tạo một row với nguyên cặp request/response.
- [ ] Multi-select không hiện action và không gửi hàng loạt.
- [ ] Clear hoặc right-click → Delete selected xóa job đang chọn khỏi bảng và hủy task Java tương ứng; các job khác vẫn tiếp tục.
- [ ] Clear History → Cancel giữ nguyên; Delete xóa mọi row và reset viewers.
- [ ] Request chưa có response vẫn hiện trong history và Failed rõ lý do, không crash.
- [ ] Chọn job/finding xem đủ weakness, CWE, severity, confidence, evidence, explanation, recommendation.
- [ ] Zero findings hiện Completed/0 và “No findings”.
- [ ] Backend tắt → Failed với lỗi dễ đọc; UI/Burp tiếp tục phản hồi.
- [ ] Bật lại backend, gửi lại thành công; sort bảng chọn đúng kết quả.
- [ ] Nhiều request liên tiếp không freeze; queue full báo Failed; unload không còn nhận việc.

Ghi kết quả kèm bản Burp/JDK, thời điểm và JAR đã dùng. Checklist chưa được tích chỉ vì
test Swing pass. Git đã khởi tạo; skeleton đã có commit và đã push lên
`PinkArmor/Infinite-Monkey`, branch `main`. Chưa ghi nhận tag v0.0 hoặc nghiệm thu GUI
đầy đủ của bản injection mới. Chỉ tag sau khi checklist thủ công pass theo quyết định nhóm.
Thêm ca backend timeout → Failed vào nghiệm thu; không chỉ test backend offline.

Trước staging, kiểm tra diff/secret và `.gitignore`, không `git add .` mù.
`plan/` là ghi chú local, không phải tài liệu bắt buộc để người clone repo làm việc.

## Giới hạn đã biết

Đã có normalizer và model nội bộ giữ duplicate; header list là bổ sung tương thích
theo [ADR 001](adr/001-injection-normalization.md). Chưa có ContextCollector, RAG,
dataset benchmark, persistence/export/cancel/retry UI. Job ID là local Java; data trong
tab chỉ ở bộ nhớ. Scope guard/redaction đầy đủ chưa có; request do user chọn được gửi
tới backend cấu hình. Các rule chỉ là baseline observation/hardening, không xác nhận
injection exploit. Giới hạn parsing và reflection được ghi trong hướng dẫn injection.
