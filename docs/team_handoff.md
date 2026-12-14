# Infinite Monkey v0.0 — Team handoff

## Current implementation addendum (2026-11-30)

Burp now exposes six supported test families: XSS, Command Injection, XXE, SSTI,
Authentication Logic and Horizontal IDOR. Command Injection checks query,
form and JSON inputs with a fresh baseline and two independent benign output
probes. If output is not confirmed, three interleaved one-second timing/control
pairs are available under a nine-request maximum per input. Qwen selects output
probes and whether to continue with the bounded timing step; a deterministic
fallback handles planner failure. Backend-owned payloads remain fixed to the
catalog. One HTTP client is reused throughout a run for persistent connections
and its cookie jar. POSIX and Windows `cmd.exe` output/blind labs cover query,
form and JSON positions. XXE checks XML requests with one baseline, one internal
entity control and two independent loopback callbacks; they never read local
files or run commands and currently require a loopback target. XXE first creates
a plan that lists XML text/tail and attribute locations; the user selects one
text location before confirming a run. Qwen recommends a location from the
backend candidate set, with deterministic fallback. The **Cancel
Active** action reaches the backend and stops before the next exchange; an
in-flight target request remains bounded by its five-second timeout.
Authentication and Authorization have separate FAISS
corpora under `backend/data/knowledge`, bounded active plans/runs, explicit
confirmation replay, and Markdown/PDF report export. `POST /api/v1/analyze`
remains the injection/passive route with optional `analysis_scope` and
`technologies`. Historical limitations below remain only where not superseded.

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
→ user bấm Run Security Test... và chọn XSS, Command Injection, XXE, SSTI, Authentication Logic hoặc Horizontal IDOR
→ injection analyzer, command/XXE active route hoặc RAG/active route → evidence/plan/run/confirm → UI detail/report
```

## Chia trách nhiệm
Cách làm đi theo họ lỗ hổng. Thời gian trong `Kế hoạch thực hiện đồ án.docx` chỉ là mốc tương đối. Agent đọc đúng hàng của người mình, rồi làm họ đó bằng đúng cách của họ đó.

| Người | Injection: rule và prompt | Authentication: RAG và LLM, tăng true positive | Broken Access Control: RAG và LLM, tăng true positive |
|---|---|---|---|
| Nguyễn Hồng Giáp (B22DCAT103) | XSS, SSTI | Password-based, session và persistent session | Horizontal, IDOR |
| Đặng Đức Tài (B22DCAT251) | SQL injection, NoSQL injection | MFA/2FA, account recovery và password reset | Vertical |
| Nguyễn Thanh Sơn (B22DCAT247) | OS command injection, XXE | JWT, OAuth | Context-dependent |

Nguyễn Hồng Giáp không nhận JWT, MFA hay OAuth. Đặng Đức Tài và Nguyễn Thanh Sơn không nhận XSS, SSTI, password-based, session, horizontal hay IDOR.

UI job dùng chung một process backend. `POST /api/v1/analyze` giữ vai trò injection/passive và schema Finding vẫn ổn định; Command Injection và XXE active, SSTI, Authentication và Authorization dùng router riêng. `RAGAnalyzer` vẫn không bật trên `/api/v1/analyze`. Quyết định: [ADR 002](adr/002-rag-scope-and-next-injection-family.md).

`main` đã publish (`9726057`) có `ANALYZER_MODE=family` với năm họ passive của Đặng Đức Tài. `FAMILY_REVIEW=llm` thêm một lần gọi Ollama. SQL và NoSQL giữ retriever trống; MFA, password reset và vertical là chỗ gắn RAG. Nhánh feature hiện chọn được XSS, Command Injection, XXE, SSTI, Authentication Logic và Horizontal IDOR. Đề xuất `?family=` và endpoint nhiều request vẫn chưa được làm.

Authentication và Authorization có corpus, index và route riêng: `backend/app/rag/`, `backend/app/api/authentication*.py`, `backend/app/api/authorization*.py`. Mỗi note là một passage; FAISS dùng `IndexFlatIP` với `BAAI/bge-small-en-v1.5`. Raw/extracted/source metadata, audit, index và evaluation thuộc `backend/data/`.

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
- [ ] Duyệt web không tự tạo job; right-click Send trong Proxy HTTP History hoặc Proxy/Repeater Request/Response editor mới tạo một row với nguyên cặp request/response.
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
