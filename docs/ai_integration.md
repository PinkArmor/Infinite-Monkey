# AI integration — hiện trạng v0.0

Từ 2026-11-18, Burp hỗ trợ XSS, SSTI, Authentication Logic và Horizontal IDOR.
Authentication/Authorization dùng RAG top-5 trên corpus riêng, sau đó Qwen chỉ
chọn hypothesis/ứng viên/biến thể trong allowlist. Backend gửi request bounded,
confirmation replay và xuất evidence/report. `/api/v1/analyze` vẫn là đường
injection/passive và có thể trả optional `analysis_scope`, `technologies`.

Tài liệu này mô tả code đang chạy để thành viên và AI agent tiếp quản. Kế hoạch, lần chạy thử và quyết định từng bước nằm trong plan/ trên máy local. Xem [API contract](api_contract_v0.0.md) và [TargetObservation](target_observation.md) để biết schema và phần tiền xử lý.

## Luồng đang có

Burp chỉ gửi transaction khi người dùng chọn request/response trong HTTP History và bấm Send to Infinite Monkey. FastAPI chạy triage trước; sau lựa chọn của người dùng, XSS đi injection analyzer, SSTI đi active route, Authentication/Authorization đi RAG + active route. Mode mặc định là rule, không cần Ollama. Các mode được hỗ trợ:

| Mode | Vai trò |
|---|---|
| rule | RuleAnalyzer thụ động, baseline mặc định |
| mock | Finding cố định để thử kết nối Java ↔ Python |
| llm | Pipeline XSS cũ; vẫn được eval/harness và eval/pilot dùng |
| llm_context | Pipeline XSS candidate-scoped thử nghiệm hiện tại |
| family | RuleAnalyzer cộng năm họ của Đặng Đức Tài trên `main` đã publish. `FAMILY_REVIEW=llm` là một lần gọi prompt. Retriever chưa được nối. SQL và NoSQL không gắn retriever. MFA, password reset và vertical là chỗ RAG với LLM |

Không xóa mode llm hoặc các model/parser liên quan khi eval còn phụ thuộc chúng. Chỉ composition root ở backend/app/main.py chọn mode; router, Finding và Java DTO không biết model nào tạo kết quả. Mọi họ Injection dùng rule và prompt, không retrieval. Authentication và Broken Access Control dùng RAG với LLM để tăng true positive. Mẫu password-based và session là `backend/app/rag` và `/api/v1/authentication/*`, chưa nằm trong `main` đã publish. Năm họ `family` của Đặng Đức Tài đã có trên `main`: SQL và NoSQL giữ retriever trống; MFA, password reset và vertical mới gắn RAG. Dialog Burp chưa chọn các họ đó. `RAGAnalyzer` không được bật trên `/api/v1/analyze`. Phân công nằm ở [team rules](../INFINITE_MONKEY_RULES.md). Xem [ADR 002](adr/002-rag-scope-and-next-injection-family.md) và [ADR 004](adr/004-family-dispatch-and-multi-request-analysis.md).

## Pipeline llm_context

    HttpTransaction
      → TargetObservationBuilder
      → InputSemanticClassifier + InputResponseCorrelator
      → VulnerabilityCandidateEngine
      → XSS candidate có observed reflection
      → XssContextInputBuilder (một input/call)
      → XssContextPromptBuilder
      → OllamaClient / Qwen
      → XssContextOutputParser
      → XssContextFindingMapper
      → Finding[] + analysis_scope + technology summary

Candidate XSS có reflection quan sát được và ít nhất một occurrence MEANINGFUL được xét gọi Qwen. Ngoại lệ hẹp cho input ngắn: giá trị ba chữ cái ASCII có đúng một match EXACT, không ambiguous, body scan đầy đủ, không sampling, ở HTML_TEXT/HTML_ATTRIBUTE/JAVASCRIPT cũng được review; nhiều match như `search=a` vẫn bị chặn. Với QUERY/FORM/JSON, một reflection chỉ ở dạng HTML_ENCODED cũng có thể tạo candidate review mức LOW khi match có ý nghĩa, context xác định và không sampling. Hai nhánh review này bị buộc `insufficient_evidence`; không tự gán XSS hoặc khẳng định bypass. Generic PATH segment chỉ lặp trong menu/navigation không tự tạo XSS candidate. Candidate có exact evidence được chọn trước hai nhánh review-only; trong cùng nhóm, thứ tự là priority, QUERY → FORM → JSON → PATH rồi identity ổn định. Mặc định phân tích tối đa ba candidate/job qua LLM_CONTEXT_MAX_CALLS_PER_JOB; phần bị bỏ được khai báo trong analysis_scope. Correlator giữ tối đa 32 occurrence/input và packet cho Qwen giữ tối đa 8 occurrence. Packet chỉ chứa input được chọn, candidate, metadata response, context và excerpt đã giới hạn; không serialize toàn bộ HTTP body hoặc candidate bug khác. Nay packet còn có tối đa 8 technology hints từ direct fingerprint, gồm version nếu quan sát được, nhưng không có raw banner/header/body excerpt. Prompt yêu cầu Qwen không suy XSS, bypass hay CVE từ hint này.

Qwen được yêu cầu trả một JSON object có assessment, evidence_ids, reasoning_summary, next_test_hypothesis và limitations. Adapter gọi Ollama local bằng POST /api/generate, stream=false, think=false, temperature=0, context 4096 và output tối đa 512 token. Parser reject JSON/schema sai, ID không nằm trong packet, limitation bịa/thiếu và một số kết luận vượt bằng chứng. Backend không tự sửa raw output sai thành kết luận inconclusive.

Model chọn assessment và evidence_ids; parser kiểm tra các trường grounded trước khi mapper tạo Finding. `reasoning_summary` và `next_test_hypothesis` vẫn nằm trong kết quả nội bộ để eval/debug, nhưng không được đưa vào Finding hoặc dùng làm dữ liệu authoritative cho LLM-02. Mapper dựng Evidence, Explanation và Recommendation từ input identity, các occurrence đã chọn, assessment và limitations; nếu model không cite ID cho assessment inconclusive, mapper chọn một occurrence từ packet để hiển thị bằng chứng. Recommendation là bước kiểm tra cơ bản cố định theo loại reflection/context, không phải payload planner. Prompt chọn ví dụ theo case và vẫn yêu cầu model bám bằng chứng; parser không thể xác minh toàn bộ prose. Confidence là nhãn hỗ trợ bằng chứng, không phải xác suất khai thác. llm_context không thực hiện active probe, browser execution hoặc xác nhận exploit. Code hiện chỉ kiểm tra trùng chuỗi trong response; một match không chứng minh response được tạo từ input. Cần marker độc nhất và đối chiếu hai capture trước khi đánh giá chất lượng phát hiện.

## LLM-02 planner nội bộ

`XssTestPlanner` hiện chỉ chạy khi backend test/eval gọi rõ. Nó nhận packet LLM-01 và assessment/evidence IDs đã qua parser, rồi trả `PLAN_READY` hoặc `NO_PLAN`; model output sai là lỗi parser riêng. Policy chặn harmless và generic insufficient; weak-short hoặc encoded một context có thể lập plan deterministic. Với nhiều hướng thật sự hợp lệ và evidence LLM-01 đã cite, Qwen chỉ chọn `hypothesis_type` cùng tập con evidence IDs; backend kiểm tra context tương thích rồi suy ra dimension/expected observation/reason bằng bảng cố định. `CONTEXT_DIFFERENTIAL` đòi ít nhất hai context khác nhau trong evidence đã cite. Plan ghi `plan_source` và `evidence_source` để tách đóng góp của Qwen khỏi policy. Planner không sinh payload, không gửi request, không thay `/api/v1/analyze` hay Burp UI trong V1. EVAL-02A dùng fixture synthetic cố định và tách riêng bài chạy LLM-01 → LLM-02; báo cáo chi tiết nằm trong `plan/llm_02/` local.

Các file chính:

| File dưới backend/app/ | Vai trò |
|---|---|
| main.py | Chọn rule, mock, llm hoặc llm_context |
| observation/builder.py | Request/response observation và body scan |
| classification/ | Input semantics và candidate rules |
| correlation/ | Literal reflection và context |
| infrastructure/analyzers/llm_context_analyzer.py | Điều phối candidate, Qwen và scope |
| domain/models/xss_context_input.py | Packet nội bộ gửi model |
| prompts/xss_context_prompt_builder.py | Prompt một candidate |
| infrastructure/llm/ollama_client.py | HTTP transport tới Ollama |
| parsers/xss_context_output_parser.py | JSON/schema/evidence-ID policy |
| services/xss_context_finding_mapper.py | Mapping sang public Finding |

Legacy llm dùng backend/app/features/, XssAnalysisInput, XssAnalysisResult, XssStructuredOutputParser và LLMAnalyzer. Bộ eval hiện phụ thuộc pipeline này. Đừng trộn hai packet/output schema hoặc thay public Finding để phù hợp một model.

## Chạy và kiểm tra

Từ root, bật Ollama local:

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File backend/scripts/start_ollama.ps1

Sau đó mở terminal khác tại root:

    $env:ANALYZER_MODE = "llm_context"
    $env:LLM_BASE_URL = "http://127.0.0.1:11434"
    $env:LLM_MODEL = "qwen3.5:2b"
    $env:LLM_TIMEOUT_SECONDS = "120"
    $env:LLM_CONTEXT_MAX_CALLS_PER_JOB = "3"
    .\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000

Bật lab local từ backend/ nếu cần capture để kiểm tra Burp:

    ..\.venv\Scripts\python.exe -m uvicorn scripts.ai10_lab:app --host 127.0.0.1 --port 9000

Mở Burp sau khi đặt AI_BACKEND_URL=http://127.0.0.1:8000/api/v1/analyze và AI_REQUEST_TIMEOUT_SECONDS=180. Nạp JAR mới, truy cập /search?q=monkey qua Burp Browser, rồi right-click request có response trong HTTP History. Job Completed chỉ chứng minh pipeline chạy. Đối chiếu response gốc, evidence r1..rn và assessment trước khi nhận một Finding là đúng.
Tab Technology hiển thị summary từ backend cho mỗi job, kể cả job hoàn thành không có Finding. Version ở đây là giá trị quan sát từ response, không phải xác thực sản phẩm/công bố lỗ hổng. Burp không tự fingerprint traffic; backend chỉ xử lý transaction user chủ động gửi.

Backend log stage theo job_id: request_received, llm_context_selection, llm_call, grounding, analysis_complete. Log cố ý không ghi prompt/raw model text hoặc transaction vì có thể chứa secret. Để chứng minh Qwen được gọi, tắt Ollama và gửi job mới: job phải Failed, không fallback; bật lại và thử lại. Muốn xem nguyên văn Qwen trả lời cho một fixture, dùng một công cụ inspect chỉ với fixture local đã rà dữ liệu nhạy cảm, không bật raw logging cho traffic thật.

Chạy test từ backend/:

    ..\.venv\Scripts\python.exe -m pytest tests -q
    ..\.venv\Scripts\python.exe -m ruff check .

Chạy eval tests từ root khi cần kiểm tra mode llm cũ:

    $env:PYTHONPATH = (Resolve-Path .\backend).Path
    .\.venv\Scripts\python.exe -m pytest eval/tests -q

Test offline dùng fake model ở nhiều chỗ; chúng chứng minh contract và failure path, không đo precision/recall. Test live Ollama là opt-in. Kết quả đánh giá XSS cần dataset có nhãn độc lập và kiểm chứng nguồn reflection. Dữ liệu eval/pilot đã có nhưng chưa thể coi một Finding trên web thật là xác nhận XSS.
