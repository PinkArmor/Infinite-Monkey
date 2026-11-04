# Infinite Monkey v0.0 — Team handoff

## Mục tiêu và trạng thái

Prototype hiện có manual Burp submission, queue/job UI, FastAPI backend,
RuleAnalyzer/MockAnalyzer và test Java/Python. AI runtime đã nối. Phân công và hai cách làm nằm ở mục Chia trách nhiệm. Password-based và session đã có RAG trong `backend/app/rag`. `RAGAnalyzer` trên `POST /api/v1/analyze` vẫn là placeholder, không phải đường Authentication.
Đã có OllamaClient độc lập, input/output schema, prompt builder, strict parser có
source grounding, Finding mapper và LLMAnalyzer orchestration cho XSS. Runtime đã hỗ trợ
`ANALYZER_MODE=llm`; mode thử nghiệm `llm_context` dùng XSS candidate packet và
giới hạn số lượt gọi model. Fake-client integration và một Burp/Qwen Academy transaction
thật đã pass kiểm tra kỹ thuật. Độ chính xác XSS chưa được benchmark.
Đọc [AI integration](ai_integration.md) để biết contract và điểm tiếp tục. `docs/` giữ
trạng thái chung đã chốt; kế hoạch và báo cáo hoàn thành từng bước nằm ở `plan/` local.
Injection slice đã có normalizer giữ duplicate/location, feature extractor và context
classifier nối vào RuleAnalyzer. Đọc [injection_slice.md](injection_slice.md) để phát triển
tiếp. Cách làm gắn vào họ lỗ hổng. Injection dùng rule và prompt. Authentication và Broken Access Control dùng RAG với LLM để tăng true positive.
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
Cách làm đi theo họ lỗ hổng. Thời gian trong `Kế hoạch thực hiện đồ án.docx` chỉ là mốc tương đối. Agent đọc đúng hàng của người mình, rồi làm họ đó bằng đúng cách của họ đó.

| Người | Injection: rule và prompt | Authentication: RAG và LLM, tăng true positive | Broken Access Control: RAG và LLM, tăng true positive |
|---|---|---|---|
| Nguyễn Hồng Giáp (B22DCAT103) | XSS, SSTI | Password-based, session và persistent session | Horizontal, IDOR |
| Đặng Đức Tài (B22DCAT251) | SQL injection, NoSQL injection | MFA/2FA, account recovery và password reset | Vertical |
| Nguyễn Thanh Sơn (B22DCAT247) | OS command injection, XXE | JWT, OAuth | Context-dependent |

Nguyễn Hồng Giáp không nhận JWT, MFA hay OAuth. Đặng Đức Tài và Nguyễn Thanh Sơn không nhận XSS, SSTI, password-based, session, horizontal hay IDOR.

UI job của Burp, `POST /api/v1/analyze` và schema Finding giữ nguyên. Họ mới không tách một process backend riêng và không sửa các DTO đó. `RAGAnalyzer` giữ placeholder, không bật trên `/api/v1/analyze`. Bug Boundary có thể vẫn ghi Authentication là `future`: nghĩa là nút test trên Burp chưa chạy họ đó, không có nghĩa họ đó bị rút khỏi người được giao. Quyết định: [ADR 002](adr/002-rag-scope-and-next-injection-family.md).

`main` đã publish (`9726057`) có `ANALYZER_MODE=family` với năm họ của Đặng Đức Tài: `sql_injection`, `nosql_injection`, `mfa`, `password_reset`, `vertical_access_control`. `FAMILY_REVIEW=llm` thêm một lần gọi Ollama. Retriever chưa được nối. SQL và NoSQL giữ retriever trống. MFA, password reset và vertical mới là chỗ gắn RAG. Dialog Burp vẫn chỉ chọn được XSS. Đề xuất `?family=` và endpoint nhiều request nằm ở [ADR 004](adr/004-family-dispatch-and-multi-request-analysis.md) và chưa được làm.

Mẫu RAG để chép là password-based và session của Nguyễn Hồng Giáp: `backend/app/rag/`, `backend/app/api/authentication.py`, `POST /api/v1/authentication/retrieve`, `POST /api/v1/authentication/analyze`. Mỗi file note là một đoạn. Index là FAISS `IndexFlatIP` với `BAAI/bge-small-en-v1.5`. Không tạo `backend/app/infrastructure/vectorstore/`. Không gọi index đó là vector database. Không thêm note MFA, JWT, OAuth hay authorization vào các file đó. Mẫu này chưa có trong commit `main` đã publish. Họ mới không tách một process backend riêng.

## File bắt đầu

**Injection (rule và prompt, không retrieval)**:

XSS và SSTI là mẫu đang chạy. SQL injection, NoSQL injection, OS command injection và XXE dùng cùng cách này, không thêm retrieval.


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
**Authentication và Broken Access Control (RAG và LLM, tăng true positive)**:

1. Đọc `backend/app/rag/` và `backend/app/api/authentication.py`. Đó là mẫu password-based và session của Nguyễn Hồng Giáp.
2. Họ của mình có note và index riêng. Không ghi thêm vào `backend/data/knowledge/authentication/`.
3. Không hoàn thiện `RAGAnalyzer` để gắn retrieval vào `/api/v1/analyze`.
4. Test retrieval, observation không đủ dấu hiệu, và hypothesis nằm trong note vừa retrieve. Không giả kết quả rỗng khi service retrieval chết.

`RAGAnalyzer` hiện **cố ý raise NotImplementedError** và không phải đường Authentication. LLMAnalyzer đã được composition root
chọn khi `ANALYZER_MODE=llm`; startup không gọi model ngầm. Runtime chấp nhận
`rule|mock|llm|llm_context|family`. Công tắc này không có mode RAG. `family` là suite rule và prompt của năm họ trên `main`.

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
theo [ADR 001](adr/001-injection-normalization.md). Chưa có ContextCollector,
dataset benchmark, persistence/export/cancel/retry UI. `RAGAnalyzer` không được bật.
RAG của password-based và session nằm ở `backend/app/rag`. Năm họ `family` trên `main`
chưa nối retriever, và dialog Burp chưa chạy chúng. Job ID là local Java; data trong
tab chỉ ở bộ nhớ. Scope guard/redaction đầy đủ chưa có; request do user chọn được gửi
tới backend cấu hình. Các rule chỉ là baseline observation/hardening, không xác nhận
injection exploit. Giới hạn parsing và reflection được ghi trong hướng dẫn injection.
