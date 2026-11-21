# Bản nháp đồ án

**Đề tài:** Xây dựng Burp Suite Extension ứng dụng AI hỗ trợ tự động kiểm thử xâm nhập ứng dụng web.

Bản này theo bố cục năm chương trong `do_it.md`. Nội dung bám mã đang chạy. Sơ đồ dùng Mermaid. Đường dẫn tính từ gốc repository.

Ba điểm cần thầy thấy rõ:

1. Injection dùng prompt engineering và luật. Authentication và Authorization dùng RAG.
2. Qwen `qwen3.5:2b` đề xuất hướng kiểm tra. Lỗ hổng chỉ được ghi nhận sau bước gửi request thật hoặc mở trình duyệt.
3. Người kiểm thử chọn transaction trong Burp. Extension gửi transaction đó sang backend.

Mô hình chạy cục bộ qua Ollama tại `http://127.0.0.1:11434`. Tên model mặc định là `qwen3.5:2b`, trong `backend/app/infrastructure/llm/ollama_config.py`. Mỗi lần sinh đặt `temperature = 0`, `num_ctx = 4096`, `num_predict = 512`, trong `backend/app/infrastructure/llm/ollama_client.py`. Biến `ANALYZER_MODE` mặc định là `rule`. Bản demo đặt `llm`.

---

## Chương 1. Tổng quan đề tài

### 1.1. Lý do chọn đề tài

Kiểm thử xâm nhập ứng dụng web bắt đầu từ HTTP request và response. Burp Suite giữ các transaction đó, nhưng việc đọc từng transaction, đoán loại lỗ hổng và chọn payload vẫn do người kiểm thử làm tay. Mô hình ngôn ngữ lớn đọc được ngữ cảnh HTTP và đề xuất hướng thử. Nếu để mô hình tự kết luận, báo cáo sẽ lẫn giữa giả thuyết và lỗ hổng đã chứng minh.

Đề tài xây một extension ngay trong Burp để nối transaction đang chọn với một backend cục bộ. Backend phân loại, phân tích, chạy kiểm thử có giới hạn, rồi trả bằng chứng về cùng giao diện.

### 1.2. Mục tiêu

Extension nhận một HTTP transaction, gợi ý nhóm lỗ hổng, phân tích bằng luật hoặc Qwen, lập kế hoạch kiểm thử, gửi request thử, xác minh kết quả, và xuất báo cáo. Người kiểm thử vẫn là người bấm từng bước. Hệ thống không tự gửi đợt fuzz ra ngoài phạm vi lab đã cho phép.

### 1.3. Đối tượng và phạm vi

| Nhóm | Nội dung đã làm | Cách dùng AI |
| --- | --- | --- |
| Injection | XSS reflected, DOM, stored và SSTI | Prompt engineering và luật. Không dùng RAG |
| Authentication | Parser body, content-type, field boolean, session trên lab cục bộ | RAG rồi Qwen |
| Authorization | Phân quyền ngang, IDOR, trên lab cục bộ cổng 9020 và ba lab PortSwigger IDOR | RAG rồi Qwen |

Ngoài phạm vi của người thực hiện phần này: JWT, MFA, OAuth, SQL injection, NoSQL injection, OS command injection, XXE và vertical access control.

Ba lab PortSwigger thuộc authorization là User ID controlled by request parameter, User ID controlled by request parameter with unpredictable user IDs, và Insecure direct object references trên file transcript.

### 1.4. Phương pháp

Đọc tài liệu kiểm thử của PortSwigger và OWASP. Dựng lab có lỗ hổng cố ý. Viết extension bằng Java và backend bằng Python. Chạy lại từng nút trên UI với lab, đối chiếu response với điều kiện xác minh đã ghi trong mã.

### 1.5. Kết quả dự kiến

Một file JAR nạp vào Burp, một backend FastAPI ở `127.0.0.1:8000`, Ollama chạy Qwen, và hai chỉ mục FAISS tách riêng cho authentication và authorization. Người kiểm thử đi được hết các bước từ phân tích công nghệ đến xuất báo cáo trên một transaction đã chọn.

---

## Chương 2. Cơ sở lý thuyết và công nghệ sử dụng

### 2.1. Kiểm thử xâm nhập và Burp Suite

Một ca kiểm thử nhìn thấy request, response, cookie và mã trạng thái. Burp Suite lưu các bản ghi đó trong HTTP history. Extension dùng Montoya API để đọc đúng bản ghi người dùng đang chọn, rồi gửi bản ghi sang backend. Người kiểm thử không copy request sang một cửa sổ chat riêng.

### 2.2. Các nhóm lỗ hổng

**XSS.** Dữ liệu người dùng xuất hiện lại trong HTML, thuộc tính, hoặc JavaScript. Reflected XSS thấy dữ liệu ngay trong response của request vừa gửi. Stored XSS lưu dữ liệu, rồi một request đọc sau mới phản ánh. DOM XSS nằm ở script trình duyệt, có khi chuỗi độc không có trong body HTML. Xác minh là hộp thoại `alert`, `confirm` hoặc `prompt` trên trang tấn công, trong khi trang baseline không có hộp thoại.

**SSTI.** Ứng dụng ghép input vào template phía server. Dấu hiệu là tên engine trong lỗi hoặc trong response. Xác minh là server tính một biểu thức và trả kết quả. Baseline với input lành không có kết quả đó.

**Authentication.** Lỗi nằm ở cách parser đọc body, content-type, field boolean, hoặc cách session được giữ. Hai request cùng ý định đăng nhập có thể được hai parser hiểu khác nhau. Xác minh là response sau mutation khác baseline theo tín hiệu của lab, ví dụ vào được trang tài khoản khi lẽ ra bị từ chối.

**Authorization ngang.** Request mang định danh một đối tượng: query `id`, path số, tên file, collection, parameter lặp, hoặc method khác. Máy chủ trả đối tượng cho người gọi dù người gọi không sở hữu đối tượng đó. Mã 200 chưa chứng minh điều này. Bằng chứng là nội dung của người dùng khác, ví dụ owner và marker của Bob trên lab cục bộ, hoặc dòng username đổi sang tài khoản khác trên lab Academy.

### 2.3. Mô hình ngôn ngữ lớn

Qwen `qwen3.5:2b` chạy trên Ollama, không gọi API đám mây. Dạng JSON do schema gắn với lời gọi `generate_structured` khóa. Backend chỉ nhận đúng các trường trong schema. `temperature = 0` chỉ tắt lấy mẫu ngẫu nhiên, nên cùng một prompt hay ra cùng một chuỗi token. Context 4096 token đủ cho một observation và vài note. Giới hạn sinh 512 token buộc câu trả lời ngắn.

Qwen làm bốn việc trong đồ án: chọn một họ lỗi khi luật mở nhiều họ, viết giả thuyết XSS hoặc giả thuyết logic, chọn mutation trong danh sách backend đã dựng, và với authorization thì phán response replay có đúng ngữ cảnh note hay không. Qwen không tự gửi HTTP và không tự mở trình duyệt.

### 2.4. Prompt engineering

Prompt nằm trong mã Python, không phải ô chat trên UI. Prompt injection mô tả transaction, ngữ cảnh reflection hoặc template, và schema JSON. Prompt RAG đưa observation cùng các đoạn note. Schema cấm trường thừa. Backend bỏ câu trả lời nếu bằng chứng không nằm trong observation.

File prompt chính, kèm dòng câu lệnh minh họa:

- XSS, analysis: `backend/app/infrastructure/analyzers/llm_analyzer.py` dòng 167 gọi builder. Câu lệnh nằm ở `backend/app/prompts/xss_prompt_builder.py` dòng 52: `You analyze supplied HTTP evidence for possible reflected XSS only.`
- XSS, active: `backend/app/services/xss_active_service.py` dòng 2328: `Act as a bounded XSS active-test decision controller.`
- SSTI: `backend/app/services/ssti_active_service.py` dòng 1106: `You decide which allowed id is sent.`
- Authentication: `backend/app/rag/auth_prompt.py` dòng 15: `You are an authentication security analyst.`
- Authorization: `backend/app/rag/authorization_prompt.py` dòng 23: `You are an authorization analyst for horizontal object access.`

### 2.5. RAG

RAG trong đồ án gồm bốn bước cố định.

1. Query builder viết một câu tiếng Anh từ transaction. Secret thành `[redacted]`.
2. `BAAI/bge-small-en-v1.5` nhúng câu đó. Câu query được thêm tiền tố `Represent this sentence for searching relevant passages:`.
3. FAISS `IndexFlatIP` tìm năm note gần nhất. Vector đã chuẩn hóa nên tích vô hướng tương đương cosine. Không có ngưỡng điểm. Note thứ năm vẫn được giữ.
4. Qwen đọc observation và năm note đó, rồi viết JSON. Qwen không gọi lại FAISS.

Mỗi note là một file Markdown, một ý một file, có `logic_id`, `category` và `source_url`. Index authentication và index authorization là hai thư mục khác nhau.

### 2.6. Công nghệ

| Việc | Công nghệ | File |
| --- | --- | --- |
| Giao diện trong Burp | Java, Montoya API | `burp-extension/src/main/java/ui/` |
| API | Python, FastAPI | `backend/app/main.py`, `backend/app/api/` |
| LLM | Ollama, Qwen `qwen3.5:2b` | `backend/app/infrastructure/llm/ollama_client.py` |
| Embedding | SentenceTransformers, `bge-small-en-v1.5` | `backend/app/rag/logic_index.py` |
| Vector search | FAISS `IndexFlatIP` | `backend/data/indexes/authentication/`, `backend/data/indexes/authorization/` |
| Xác minh XSS | Playwright, Chromium | endpoint `POST /api/v1/xss/browser-verifications` |
| Xác minh SSTI | HTTP replay, so kết quả biểu thức | `backend/app/services/ssti_active_service.py` |

---

## Chương 3. Phân tích yêu cầu và thiết kế hệ thống

### 3.1. Yêu cầu

**Chức năng.** Chọn transaction. Xem công nghệ và họ lỗi gợi ý. Chạy analysis. Tạo active plan. Chạy active agent. Với XSS và SSTI, thử bypass nếu bước phân tích mở bypass. Confirm execution. Xuất báo cáo.

**Gửi request và quyết định của Qwen.** Extension chỉ gửi id transaction đã lưu và các lựa chọn trên form. Backend dựng request, giữ ngân sách, gửi tới đích và tự quyết định bước kế tiếp. Qwen không tự do viết payload: mỗi lần chỉ chọn trong danh sách đã dựng, hoặc điền vào mẫu của catalog.

| Họ | Ai gửi, gửi bao nhiêu | Qwen quyết gì | Confirm |
| --- | --- | --- | --- |
| XSS | `xss_active_service.py`, tối đa 5 request | 3 lần: chọn probe, xác nhận stored, xác nhận DOM sink | Chromium, dialog |
| SSTI | `ssti_active_service.py`, mặc định 3 request; bypass đặt lại ngân sách bằng số probe còn lại | 2 lần: chọn probe id, sắp thứ tự probe còn lại | HTTP replay, kết quả biểu thức |
| Authentication | `authentication_active_service.py`, mỗi variant một request, reset lab trước mỗi lần | 1 lần viết giả thuyết ở analysis, 1 lần chọn variant khi plan, 1 lần replan nếu chưa variant nào thắng | Gửi lại variant thắng, so baseline |
| Authorization | `authorization_active_service.py`, tối đa 10 request | 1 lần viết giả thuyết, 1 lần chọn variant, 1 lần phán `real_bug` khi confirm | Replay, rồi Qwen phán ngữ cảnh |

- **XSS.** Probe đầu là marker theo luật. Stored và DOM script ngoài gọi Qwen một lần để xác nhận loại sink, rồi gửi payload của lab. Ba lần quyết định chia cho ba việc đó. Nếu run mở bypass, `xss_bypass_service.py` và `xss_payload_prompt.py` sinh payload theo catalog, vẫn trong ngân sách request.
- **SSTI.** `SstiActiveService(request_budget_total=3, model_decisions_total=2)`. `_ask_model` chỉ được trả một id trong `allowed`; `_ask_order` chỉ được sắp lại danh sách probe còn lại, không được thêm id. `_send` từ chối khi hết ngân sách. Bypass gọi `POST /api/v1/ssti/active/runs/{run_id}/bypass`, đặt `request_budget_used = 0` và `request_budget_total` bằng số probe chưa gửi. Trong run chính, `_reserve_request` nới ngân sách thêm một request cho probe phụ của `brace_multiply`.
- **Authentication.** Plan gửi top 5 note và các candidate dựng sẵn; Qwen chọn `candidate_id`, tối đa ba `variant_id`, và `used_logic_ids` phải thuộc note vừa retrieve lẫn candidate đã chọn. Run gọi `/lab/reset` trước mỗi variant, gửi mutation, dừng ở variant đầu tiên có tín hiệu đúng. Nếu hết variant đã chọn mà chưa thắng, `_decide` được gọi lần hai trên danh sách variant chưa test. Confirm gửi lại variant thắng và so với baseline, không gọi Qwen.
- **Authorization.** `_MAX_VARIANTS = 5`, `_MAX_DECISIONS = 2`, `_MAX_REQUESTS = 10`. Qwen chọn biến thể và phải dẫn note của đúng request đó; dẫn sai thì backend vẫn gửi các request đã dựng từ note. Confirm replay request thắng, rồi Qwen nhận body gốc, body replay và note để trả `real_bug`; backend chỉ ghi confirmed khi body còn đối tượng người khác và Qwen trả đúng.

**Phi chức năng.** Chạy trên một máy. Log chỉ có mã job, giai đoạn và loại lỗi, không có cookie, mật khẩu hay query đầy đủ. Active authentication chỉ tới loopback và trả `AUTH_ACTIVE_LOCAL_ONLY` với host khác. Active authorization chỉ tới `127.0.0.1:9020`, `localhost`, hoặc `https://*.web-security-academy.net`. XSS giữ tối đa 5 request và 3 lần quyết định của Qwen. SSTI giữ 3 request và 2 lần quyết định; bypass chỉ chạy trên probe chưa gửi. Authorization giữ 10 request, 5 biến thể và 2 lần quyết định. Chạy active phải có `user_confirmed` từ lần bấm trên giao diện; confirm không tự chạy lại plan.

### 3.2. Kiến trúc

Hệ chạy thành ba tiến trình trên cùng một máy: Burp Suite (JVM, chứa extension), backend FastAPI (uvicorn, cổng 8000) và Ollama (cổng 11434). Hai tiến trình đầu nói chuyện với nhau bằng JSON qua loopback; tiến trình thứ ba chỉ được backend gọi. Sơ đồ dưới là hình tổng quan của cả hệ; phần extension được tách thêm một hình nhỏ ngay sau đó, còn các khối còn lại dẫn sang mục tương ứng ở chương 3 và chương 4.

```mermaid
flowchart TD
    subgraph burp["Burp Suite (JVM, extension)"]
        direction TB
        ctxmenu["contextmenu/InfiniteMonkeyContextMenu.java<br/>chuột phải → gửi transaction"]
        extractor["http/HttpTransactionExtractor.java<br/>HTTP message → HttpTransaction"]
        tab["ui/InfiniteMonkeyTab.java<br/>tab, bảng job, nút bấm"]
        jobaction["ui/JobAction.java<br/>enum hành động"]
        submission["service/AnalysisSubmissionService.java<br/>dispatch, poll job, map JSON"]
        aiclient["http/AiHttpClient.java<br/>HTTP client + bảng mã lỗi"]
        panels["ui/FindingDetailPanel.java<br/>ui/XssReport.java<br/>hiện bằng chứng, xuất báo cáo"]
    end

    subgraph api["FastAPI routers — backend/app/api"]
        direction TB
        triage_api["triage.py<br/>POST /api/v1/triage"]
        analyze_api["analyze.py<br/>POST /api/v1/analyze"]
        ssti_api["ssti_active.py<br/>/ssti/analyze → ssti_analysis.py<br/>/ssti/active/*"]
        auth_api["authentication.py<br/>authentication_active.py"]
        authz_api["authorization.py<br/>authorization_active.py"]
        xss_api["xss_active.py<br/>xss_bypass.py"]
        errors["main.py exception handler<br/>services/error_codes.py"]
    end

    subgraph passive["Analysis (thụ động)"]
        direction TB
        boundary["services/bug_boundary_service.py<br/>bug_boundary_rule_catalog.json"]
        ssti_an["services/ssti_analysis.py"]
        analysis["services/analysis_service.py"]
        mode{"ANALYZER_MODE"}
        rule["analyzers/rule_analyzer.py"]
        llm_an["analyzers/llm_analyzer.py"]
        ctx_an["analyzers/llm_context_analyzer.py"]
        mock["analyzers/mock_analyzer.py"]
        stages["http_normalizer, observation,<br/>classification, correlation"]
        prompt["xss_prompt_builder.py<br/>xss_context_prompt_builder.py"]
        parser["xss_structured_output_parser.py<br/>xss_context_output_parser.py"]
        mapper["xss_finding_mapper.py<br/>xss_context_finding_mapper.py"]
    end

    subgraph active["Active agent (bounded)"]
        direction TB
        xssa["xss_active_service.py<br/>5 request / 3 quyết định"]
        byp["xss_bypass_service.py<br/>xss_payload_prompt.py"]
        sstia["ssti_active_service.py<br/>ssti_engines.py, ssti_signals.py"]
        autha["authentication_active_service.py<br/>1 variant = 1 request"]
        authza["authorization_active_service.py<br/>10 request / 5 variant / 2 quyết định"]
        sheet["xss_lab_sheet.py<br/>ssti_lab_sheet.py"]
        catalog["xss_payload_catalog.json<br/>ssti_payload_catalog.json"]
    end

    subgraph ragllm["RAG và LLM (chạy cục bộ)"]
        direction TB
        retr["rag/auth_retrieval.py<br/>authorization_retrieval.py"]
        idx["rag/logic_index.py<br/>FAISS IndexFlatIP"]
        embed["sentence-transformers<br/>BAAI/bge-small-en-v1.5"]            notes["rag/logic_notes.py<br/>data/knowledge"]
        prompts["rag/auth_prompt.py<br/>authorization_prompt.py"]
        validate["rag/output_validation.py<br/>rag/auth_active_output.py"]
        ollama["infrastructure/llm/ollama_client.py<br/>generate_structured"]
        qwen["Ollama qwen3.5:2b<br/>127.0.0.1:11434"]
    end

    subgraph confirm["Xác minh"]
        browser["xss_browser_verification_service.py<br/>Playwright, chromium headless"]
    end

    subgraph target["Đích"]
        lab["PortSwigger Web Security Academy"]
        loopback["127.0.0.1:9020, localhost"]
    end

    ctxmenu --> extractor --> tab --> jobaction --> submission --> aiclient
    tab --> panels
    submission --> panels
    aiclient -->|"JSON 127.0.0.1:8000"| triage_api
    aiclient --> analyze_api
    aiclient --> xss_api
    aiclient --> ssti_api
    aiclient --> auth_api
    aiclient --> authz_api

    triage_api --> boundary
    ssti_api --> ssti_an
    analyze_api --> analysis
    analysis --> mode
    mode --> rule
    mode --> llm_an
    mode --> ctx_an
    mode --> mock
    rule --> stages
    llm_an --> stages
    ctx_an --> stages
    llm_an --> prompt
    ctx_an --> prompt
    prompt --> ollama
    llm_an --> parser
    ctx_an --> parser
    parser --> mapper
    mapper -.->|"finding XSS"| analyze_api

    xss_api --> xssa
    xss_api --> byp
    ssti_api --> sstia
    auth_api --> autha
    authz_api --> authza
    xssa --> sheet
    xssa --> catalog
    byp --> catalog
    sstia --> catalog
    sstia --> sheet

    autha --> retr
    authza --> retr
    retr --> idx --> embed
    retr --> notes
    retr --> prompts --> ollama
    autha --> validate
    authza --> validate
    validate -.->|"loại output sai"| autha
    xssa --> ollama
    sstia --> ollama
    byp --> ollama
    autha --> ollama
    authza --> ollama
    ollama --> qwen

    xss_api --> browser
    browser --> lab
    browser --> loopback
    xssa --> lab
    byp --> lab
    sstia --> lab
    autha --> loopback
    authza --> loopback
    authza --> lab

    triage_api -.-> errors
    analyze_api -.-> errors
    ssti_api -.-> errors
    auth_api -.-> errors
    authz_api -.-> errors
    xss_api -.-> errors
    errors -.->|"mã lỗi công khai"| aiclient
```

Sơ đồ trên chia làm năm tầng xử lý, cộng hai khối ngoài là xác minh và đích. Mục 3.2 chỉ giữ hình tổng quan và phần extension, vì phần extension không được trình bày lại ở đâu khác. Năm khối còn lại đã có mục riêng ở chương 3 và chương 4, nên bảng dưới đây chỉ ghi nơi đọc chi tiết thay vì nhắc lại nội dung.

| Khối trong hình tổng quan | Nội dung | Đọc chi tiết ở |
| --- | --- | --- |
| Extension (JVM) | Menu chuột phải, extractor, tab, submit, client, config | 
| FastAPI routers | Sáu file router, `Depends` lấy service từ `app.state`, một đường lỗi | 
| Analysis thụ động | Ba đường vào, bốn giá trị `ANALYZER_MODE`, parser | 
| Active agent | Ngân sách request và số lần hỏi Qwen của từng họ | 
| RAG và LLM | Query, FAISS `top_k=5`, prompt, `generate_structured`, parser | 
| Xác minh và đích | Baseline so với attack, danh sách đích | 

**Extension phía Burp.**

```mermaid
flowchart LR
    subgraph jvm["Burp Suite (JVM)"]
        direction TB
        menu["contextmenu/<br/>InfiniteMonkeyContextMenu"]
        extract["http/<br/>HttpTransactionExtractor"]
        tab["ui/InfiniteMonkeyTab"]
        act["ui/JobAction"]
        submit["service/<br/>AnalysisSubmissionService"]
        client["http/AiHttpClient"]
        view["ui/FindingDetailPanel<br/>ui/XssReport"]
        cfg["config/ExtensionConfig"]
    end
    backend["Backend<br/>127.0.0.1:8000"]
    menu -->|"chọn transaction"| extract --> tab
    tab -->|"bấm nút"| act --> submit
    submit --> client
    client -->|"JSON"| backend
    backend -->|"JSON"| client
    client --> submit --> tab --> view
    cfg -->|"URL, timeout 150 s, 100 KB"| client
```

Khối này chỉ làm bốn việc. **Lấy dữ liệu**: `InfiniteMonkeyContextMenu` nhận thao tác chuột phải trong Burp, `HttpTransactionExtractor` đọc request và response của message đang chọn, chuẩn hoá thành `HttpTransaction` rồi đưa vào tab. **Nhận lệnh**: `InfiniteMonkeyTab` giữ bảng job và các nút; mỗi nút ánh xạ một giá trị trong `JobAction`. **Gọi backend**: `AnalysisSubmissionService` dispatch theo `JobAction`, chạy trên hai `ThreadPoolExecutor` riêng cho analysis và authentication, gọi `AiHttpClient`, rồi poll trạng thái job mỗi giây; bốn lần poll hỏng liên tiếp thì dừng và báo lỗi. **Vẽ kết quả**: `FindingDetailPanel` hiện bằng chứng, `XssReport` xuất Markdown hoặc PDF.

`ExtensionConfig` đọc ba biến môi trường: `AI_BACKEND_URL` (mặc định `http://127.0.0.1:8000/api/v1/analyze`), `AI_REQUEST_TIMEOUT_SECONDS` (150) và `AI_MAX_BODY_BYTES` (100 000). `AiHttpClient` cắt base URL đó thành từng endpoint con như `triage`, `xss/active/plan`, `ssti/active/runs`, nên extension không cần biết cấu trúc router. Extension không giữ model, không giữ index, không tự dựng request tấn công: toàn bộ phần đó nằm sau đường loopback.

### 3.3. Giao diện

Tab chính là `burp-extension/src/main/java/ui/InfiniteMonkeyTab.java`. Các vùng:

| Vùng | Việc | File |
| --- | --- | --- |
| Security Test Planner | Công nghệ, họ lỗi, mức hỗ trợ | `ui/BugBoundaryPanel.java` |
| Hộp chọn họ | Suggested và các họ luật đã mở | `ui/SecurityTestDialog.java` |
| Analysis | Finding XSS, giả thuyết SSTI, authentication, authorization | `ui/FindingDetailPanel.java`, `ui/EvidenceText.java` |
| Active | Plan, run, bypass, confirm | `InfiniteMonkeyTab.java` |
| Thanh đang chạy | Bar chạy khi plan, run, bypass hoặc confirm đang bận | `ui/ActivitySpinner.java` |
| Báo cáo | Markdown và PDF | `ui/XssReport.java` |

Nút và ý nghĩa:

| Nút | Khi nào hiện | File xử lý click |
| --- | --- | --- |
| Create Active Plan | Sau analysis | `JobAction.CREATE_ACTIVE_PLAN`, `CREATE_SSTI_ACTIVE_PLAN`, `CREATE_AUTHENTICATION_ACTIVE_PLAN`, `CREATE_AUTHORIZATION_ACTIVE_PLAN` |
| Run Active Agent | Khi đã có plan | nhánh trong `AnalysisSubmissionService.java` |
| Try Bypass Payloads | Chỉ XSS và SSTI, khi run mở bypass | `JobAction.RUN_BYPASS_LOOP` |
| Confirm Execution | Khi điều kiện xác minh của họ đó đủ | XSS và SSTI dùng `VERIFY_IN_BROWSER`. Authentication và authorization dùng confirm riêng |
| Export Report | Khi đã có kết quả trên job | `XssReport.java` file nay xư ly report cho tat ca cac bug|

### 3.4. Backend

`backend/app/main.py` tạo ứng dụng, chọn analyzer theo `ANALYZER_MODE`, và gắn các router. Extension gọi các đường dẫn sau.

| Việc | Đường dẫn |
| --- | --- |
| Phân tích công nghệ | `POST /api/v1/triage` |
| Analysis XSS | `POST /api/v1/analyze` |
| Analysis SSTI | `POST /api/v1/ssti/analyze` |
| Analysis authentication | `POST /api/v1/authentication/analyze` |
| Analysis authorization | `POST /api/v1/authorization/analyze` |
| Plan, run, confirm XSS | `/api/v1/xss/active/plan`, `/api/v1/xss/active/runs`, `/api/v1/xss/browser-verifications` |
| Bypass XSS | `POST /api/v1/xss/bypass-runs` |
| Plan, run, bypass, confirm SSTI | `/api/v1/ssti/active/...` |
| Plan, run, confirm authentication | `/api/v1/authentication/active/...` |
| Plan, run, confirm authorization | `/api/v1/authorization/active/plan`, `/runs`, `/runs/{id}/confirm` |

File router nằm trong `backend/app/api/`. Mỗi file ứng với một nhóm việc và không giữ luật nghiệp vụ: nó khai báo `response_model`, kiểm schema đầu vào, lấy service đã tạo trong `application.state` qua `Depends` (`get_analysis_service`, `get_triage_service`), rồi gọi đúng một phương thức. Mọi ngân sách request, mọi lần gọi Qwen và mọi trạng thái run nằm trong service, nên router chỉ là lớp chuyển đổi.

`main.py` khởi tạo service một lần, truyền retrieval và LLM factory vào, rồi gắn router. Analyzer chọn theo biến môi trường:

| `ANALYZER_MODE` | Analyzer | Dùng gì | Gọi Qwen |
| --- | --- | --- | --- |
| `rule`, mặc định | `rule_analyzer.py` | `http_normalizer`, `injection_feature_extractor`, `correlation.reflection` | Không |
| `mock` | `mock_analyzer.py` | Finding cố định cho test | Không |
| `llm` | `llm_analyzer.py` | `xss_analysis_input_builder`, `xss_prompt_builder`, `xss_structured_output_parser` | Có, một lần cho mỗi finding |
| `llm_context` | `llm_context_analyzer.py` | `observation/builder`, `fingerprint`, `classification`, `correlation`, prompt theo ngữ cảnh | Có, giới hạn bởi `max_calls_from_env()` |

Ba đường analysis không gộp làm một. `/api/v1/triage` chỉ chạy `bug_boundary_service`, đọc technology hint rồi đối chiếu `bug_boundary_rule_catalog.json` để trả `BugBoundary`. `/api/v1/ssti/analyze` gọi thẳng `build_ssti_analysis`, không qua `AnalysisService`. Chỉ `/api/v1/analyze` đi qua `AnalysisService`, và chỉ ở đó `ANALYZER_MODE` mới có tác dụng. `xss_test_planner.py` cùng `xss_test_policy.py` đã có nhưng hiện chỉ được gọi từ `scripts/llm02_eval.py` và test, chưa nối vào endpoint nào.

Lỗi đi qua một đường duy nhất. `main.py` gắn handler cho `RequestValidationError` và các exception của service, đổi chúng thành `ErrorResponse` với mã lấy từ `services/error_codes.py`. `AiHttpClient` giữ bảng mã tương ứng; mã nào không có trong bảng thì UI hiện "unexpected backend response". Thêm một mã lỗi mới phải sửa cả hai phía.

### 3.5. Tích hợp LLM

Qwen được gọi ở năm nhóm chỗ, cùng qua `OllamaClient`: triage chọn họ khi luật mở nhiều họ (`api/triage.py`), analysis XSS khi chế độ là `llm` hoặc `llm_context`, analysis authentication (`rag/auth_analysis_service.py`), analysis authorization (`rag/authorization_analysis_service.py`), và bước chọn plan của ba module active. Model là `qwen3.5:2b` phục vụ ở `127.0.0.1:11434`. Triage và analyzer gọi qua `generate` hoặc `generate_with_schema`; ba module RAG và active gọi qua `generate_structured`.

`generate_structured` gửi một request không stream, kèm JSON schema. Nó không tự thử lại và không ghi prompt vào log. Service phía trên parse JSON và đối chiếu với dữ liệu đã dựng; output sai bị loại chứ không được sửa tay.

Đường truy hồi chỉ dùng cho authentication và authorization, gồm năm bước: `auth_query.py` hoặc `authorization_query.py` viết câu từ transaction; `BAAI/bge-small-en-v1.5` mã hoá; `logic_index.py` tìm trên `faiss.IndexFlatIP`; `auth_retrieval` hoặc `authorization_retrieval` trả `top_k=5` note kèm `logic_id`; prompt builder ghép note với observation. Note nằm ở `backend/data/knowledge/<họ>/LOGIC-*.md`, index ở `backend/data/indexes/<họ>/`.

Parser là chỗ chặn cuối. `auth_output` và `authorization_output` lo phần analysis; `auth_active_output` lo phần chọn variant của authentication; authorization kiểm ngay trong `_validate_decision` của service. Cả ba đối chiếu `candidate_id` và `variant_ids` với danh sách đã dựng, đối chiếu `used_logic_ids` với đúng tập note vừa retrieve, và từ chối output thiếu trường hoặc sai enum. Dẫn một `logic_id` ngoài tập đó làm mất quyết định.

Chỗ Qwen được gọi và chỗ chỉ dùng luật. Tóm tắt: luật quyết định request có đủ dấu hiệu để mở một họ hay không. Qwen viết giả thuyết và chọn mutation khi chế độ là `llm`. Trình duyệt và so sánh response nằm ngoài Qwen.

### 3.6. Ba module

```mermaid
flowchart TD
    tx["Transaction"] --> planner["Security Test Planner"]
    planner --> inj["Injection: XSS và SSTI"]
    planner --> auth["Authentication RAG"]
    planner --> authz["Authorization RAG"]
    inj --> bypass["Try Bypass Payloads"]
    bypass --> chrome["Chromium (XSS)"]
    auth --> qa["Qwen viết giả thuyết và chọn variant trong note đã truy hồi"]
    authz --> qz["Qwen viết giả thuyết và chọn variant trong note đã truy hồi"]
    qa --> replayA["HTTP replay"]
    qz --> replayZ["HTTP replay rồi Qwen phán ngữ cảnh"]
```

Injection và hai module logic không dùng chung kho note. Authentication và authorization cũng không dùng chung file `.faiss`.

Bước Security Test Planner ở đầu sơ đồ cũng có Qwen, nhưng chỉ khi luật mở nhiều họ và `ANALYZER_MODE` là `llm` hoặc `llm_context`. Khi đó Qwen chọn một họ trong đúng danh sách luật đã mở, không sinh họ mới.

Authentication cũng gọi Qwen, không phải nhánh chỉ dùng luật. Qwen xuất hiện ở ba chỗ: analysis viết giả thuyết (`rag/auth_analysis_service.py`, qua `auth_output`), plan chọn variant, và replan khi chưa variant nào thắng (`authentication_active_service.py`). Authorization có cùng ba chỗ đó cộng lần thứ tư là phán `real_bug` khi confirm. Khác biệt so với injection nằm ở chỗ Qwen ở đây chỉ chọn trong note và mutation đã dựng, không tự viết payload.

### 3.7. Luồng nút trên extension

```mermaid
flowchart TD
    a["Chọn transaction"] --> b["Security Test Planner"]
    b --> c["Chọn họ lỗi"]
    c --> d["Analysis"]
    d --> e["Create Active Plan"]
    e --> f["Run Active Agent"]
    f --> g{"XSS hoặc SSTI và bypass đã mở"}
    g -->|"Có"| h["Try Bypass Payloads"]
    g -->|"Không"| i["Confirm Execution"]
    h --> i
    i --> j["Export Report"]
```

Authentication và authorization luôn đi nhánh không có Try Bypass Payloads.

---

## Chương 4. Xây dựng và triển khai các module kiểm thử

Chương này là phần đã cài. Mỗi bước ghi việc xử lý, công nghệ, và Qwen có được gọi hay không.

### 4.1. Extension và backend

Người kiểm thử chọn một dòng HTTP history. `InfiniteMonkeyTab.java` lấy request và response. `AnalysisSubmissionService.java` chuyển thành JSON. `AiHttpClient.java` gọi FastAPI.

Bước đầu, `POST /api/v1/triage`, do `backend/app/api/triage.py` và `backend/app/services/bug_boundary_service.py`. Luật nằm ở `backend/app/services/bug_boundary_rule_catalog.json`. Luật nhìn path, tên input và reflection. Kết quả là các họ được mở và một họ gợi ý.

Nếu chỉ một họ mở, gợi ý là họ đó, theo thứ tự authorization, authentication, SSTI, XSS trong `suggest_opened_family` của `backend/app/services/ssti_signals.py`. Nếu nhiều họ mở, `ANALYZER_MODE` là `llm` hoặc `llm_context`, và có LLM client, `triage.py` mới hỏi Qwen: prompt liệt kê các họ luật đã mở, Qwen chọn một họ trong đúng danh sách đó qua `choose_family_with_model`. Ở chế độ `rule` (mặc định) và `mock`, triage không gọi Qwen. Khi chạy pytest, hàm này trả `None` để giữ gợi ý cố định.

Sau đó người dùng bấm analysis đúng họ, và đây là chỗ Qwen xuất hiện khác nhau giữa các họ. XSS: chỉ khi `ANALYZER_MODE=llm` hoặc `llm_context`; chế độ `rule` chạy bằng luật. SSTI: `build_ssti_analysis` chỉ dùng luật, không gọi Qwen. Authentication: `rag/auth_analysis_service.py` luôn hỏi Qwen để viết giả thuyết. Authorization: `rag/authorization_analysis_service.py` cũng luôn hỏi Qwen. Với hai họ logic, `ANALYZER_MODE` không quyết định có gọi Qwen hay không.

UI viet finding hoặc giả thuyết lên tab Analysis. Các nút active đọc trạng thái job để biết có được bấm tiếp hay không.

### 4.2. Module Injection

Module này không retrieve, không embed, không mở FAISS.

```mermaid
flowchart TD
    tx["Transaction"] --> an["Analyzer theo họ<br/>XSS: rule hoặc Qwen, SSTI: luật"]
    an --> view["Finding<br/>bug_boundary_service.py mở họ"]
    view -->|"họ XSS"| runX["/xss/active/plan → /runs<br/>5 request, 3 quyết định"]
    view -->|"họ SSTI"| runS["/ssti/active/plan → /runs<br/>3 request mềm, 2 quyết định"]
    runX -.->|"REQUEST_BYPASS, policy chấp nhận"| byX["/xss/bypass-runs<br/>3 vòng × 2 payload"]
    runX -.->|"REQUEST_VERIFICATION"| verX["/xss/browser-verifications<br/>Chromium, dialog"]
    byX -.->|"bypass_run_id"| verX
    runS -.->|"cổng mở: không engine, không số, còn probe"| byS["/ssti/active/runs/id/bypass"]
    runS -.->|"TEMPLATE_EVALUATED"| confS["/ssti/active/runs/id/confirm<br/>HTTP replay"]
    byS -.->|"có số"| confS
    verX --> repX["XssReport.java"]
    confS --> repS["Kết quả SSTI trên UI"]
```

#### 4.2.1. Quy trình chung

| Bước | Việc làm | Công nghệ | Ai quyết định |
| --- | --- | --- | --- |
| Phân tích công nghệ | Path, tên tham số, reflection, hint engine | Luật JSON | Luật. Qwen chọn họ chỉ khi nhiều họ cùng mở và chế độ là `llm` hoặc `llm_context` |
| Analysis | Tìm input phản chiếu hoặc dấu hiệu template | Bộ tương quan reflection, candidate selector | `rule`: luật. `llm`: Qwen trên các input thật sự có trong dữ liệu |
| Create Active Plan | Dựng candidate, input và payload thăm dò | Luật, lab sheet, payload catalog | Luật. Không gọi Qwen ở bước plan |
| Run Active Agent | Gửi payload tới target | HTTP | Qwen nếu còn lượt quyết định |
| Try Bypass Payloads | Đổi payload khi reflection còn mở hoặc bị lọc đặc trưng | Endpoint bypass riêng của từng họ | Luật quyết định cổng bypass có mở. Qwen xếp thứ tự payload trong cổng đó |
| Confirm Execution | So lần chạy tấn công với baseline | Chromium cho XSS, HTTP replay cho SSTI | Luật trên dialog hoặc kết quả biểu thức. Không hỏi Qwen ở bước này |
| Export Report | Ghép finding, payload, kết luận | Java | Không gọi model |

File chính của XSS: `backend/app/services/xss_active_service.py`, `backend/app/correlation/reflection.py`, `backend/app/features/candidate_selector.py`, `backend/app/infrastructure/analyzers/llm_analyzer.py`, `backend/app/infrastructure/analyzers/rule_analyzer.py`.

File chính của SSTI: `backend/app/services/ssti_active_service.py`, `backend/app/services/ssti_signals.py`, `backend/app/api/ssti_active.py`.

#### 4.2.2. XSS

Sơ đồ con của họ XSS, bám theo `_execute_run` và `_continue_stored` trong `xss_active_service.py`:

```mermaid
flowchart TD
    plan["/xss/active/plan<br/>luật: chọn input, marker payload"] --> hid{"body khai báo tham số ẩn?<br/>storeId, returnPath"}
    hid -.->|"có"| hsend["Gửi payload lab trên tham số ẩn<br/>kết thúc run"]
    hid -.->|"không"| r1["Request 1: marker_probe<br/>hoặc field của form trong response"]
    r1 --> mark{"marker có trong body?"}
    mark -.->|"không, script đọc URL rồi ghi DOM"| dom["POSSIBLE_XSS_NEEDS_BROWSER_VERIFY"]
    mark -.->|"không, comment do script tải / field form"| ask["Qwen xác nhận stored, 1 lần"]
    mark -.->|"không, không có script"| none["NO_ACTIVE_REFLECTION_SIGNAL"]
    ask -.->|"đồng ý"| dom
    ask -.->|"từ chối"| inc["INCONCLUSIVE"]
    mark -.->|"có"| urlchk{"field URL_LIKE trong trang comment?"}
    urlchk -.->|"website của form comment"| ask
    urlchk -.->|"URL_LIKE khác"| ev["COMPLETED theo bằng chứng"]
    urlchk -.->|"không"| r2["Request 2: html_text_inert_structure_probe"]
    r2 --> d1{"decision_1, Qwen"}
    d1 -.->|"STOP"| ev
    d1 -.->|"REQUEST_VERIFICATION"| ver["/xss/browser-verifications"]
    d1 -.->|"payload_id, policy chấp nhận"| r3["Request 3: payload Qwen"]
    d1 -.->|"REQUEST_BYPASS, policy chấp nhận"| byp["/xss/bypass-runs<br/>lab payload trước, 3 vòng × 2"]
    r3 --> d2{"decision_2, Qwen"}
    d2 -.->|"STOP"| ev
    d2 -.->|"SEND_DIFFERENTIAL_PROBE"| r4["Request 4: payload phân biệt"]
    r4 --> ver
    d2 -.->|"còn lại"| ver
    d2 -.->|"REQUEST_BYPASS, policy chấp nhận"| byp
    byp -.->|"bypass_run_id"| ver
    ver --> vr["Chromium: attack có DIALOG_MARKER, baseline không"] --> ok["XssReport.java"]
```

Analysis ở chế độ `llm` chỉ đưa vào Qwen những input xuất hiện trong body. Chữ lặp trên path như `post`, hoặc `postId` chỉ dài một hai chữ số, bị loại trước khi gọi model, trong `candidate_selector.py`. Trang stored comment vì vậy ra finding form comment, không ra reflected XSS giả.

DOM sink được ghi thành finding riêng. Script ngoài như `searchResults.js` được lấy nếu cùng origin và không phải thư viện phổ biến. File `backend/app/services/dom_script_evidence.py` và `burp-extension/src/main/java/ui/DomScriptText.java`. Không có tab DOM riêng.

Active giữ 5 request và 3 lần Qwen (`request_budget_total=5`, `model_decisions_total=3`). Nhánh tham số ẩn chạy trước cả marker: khi response khai báo một tham số chỉ có trong script như `storeId` hoặc `returnPath`, service gửi payload của lab trên tham số đó và dừng run. Nhánh còn lại bắt đầu bằng marker do luật chọn, rồi request 2 là probe ngữ cảnh. Nhánh stored form hoặc DOM do script tải thì service hỏi Qwen đúng một lần để xác nhận stored, rồi dừng run ở `POSSIBLE_XSS_NEEDS_BROWSER_VERIFY`; Qwen từ chối thì run thành `INCONCLUSIVE`. Nhánh thường đi qua `decision_1` rồi `decision_2`: `STOP` kết thúc run, `SEND_DIFFERENTIAL_PROBE` gửi thêm payload, `REQUEST_VERIFICATION` chuyển sang verify, còn `REQUEST_BYPASS` chỉ mở cổng khi policy chấp nhận, tức là input không phải DOM sink và bằng chứng cho thấy bộ lọc đặc trưng.

Try Bypass không phải bước mặc định. `POST /api/v1/xss/bypass-runs` từ chối nếu active run chưa `COMPLETED`, chưa có kết quả, hoặc phân loại không nằm trong `ACTIVE03_ALLOWED_CLASSIFICATIONS` (`HARMLESS_ENCODED_REFLECTION`, `REFLECTED_BUT_NEEDS_BYPASS_ATTEMPT`, `POSSIBLE_XSS_NEEDS_BROWSER_VERIFY`, `POSSIBLE_FILTER_BYPASS_NEEDS_BROWSER_VERIFY`, `ACTIVE_REFLECTION_EVIDENCE`). Nó cũng từ chối flow không phải GET query reflection hay POST form đã theo redirect tới trang stored. Khi chạy, service thử payload của lab trước, rồi tới tối đa 3 vòng × 2 payload do Qwen chọn (`DEFAULT_MAX_ROUNDS=3`, `DEFAULT_MAX_PAYLOADS_PER_ROUND=2`), có luật dự phòng khi Qwen không trả được.

Confirm mở Chromium, nhưng không tự chạy sau bypass. UI gọi `POST /api/v1/xss/browser-verifications`; nếu có `bypass_run_id`, endpoint lấy payload mạnh nhất từ bypass qua `confirm_payload` rồi mới chạy baseline và attack. XSS chỉ được ghi khi attack có `DIALOG_MARKER` và baseline không có; payload bypass không tự động thành bug.

#### 4.2.3. SSTI

Sơ đồ con của họ SSTI, bám theo `_execute`, `_execute_bypass` và `confirm` trong `ssti_active_service.py`:

```mermaid
flowchart TD
    plan["/ssti/active/plan<br/>luật: chọn input theo engine"] --> run["/ssti/active/runs<br/>3 request mềm, 2 quyết định"]
    run --> p1["Qwen chọn probe 1<br/>trong họ engine hoặc FUZZ_IDS<br/>luật làm dự phòng"]
    p1 --> send1["Gửi probe, có thể tách Jinja2/Twig<br/>và xin thêm 1 request"]
    p1 -.->|"Qwen trả stop"| gate
    send1 --> num{"số đã tính có trong body?"}
    num -.->|"có"| done["COMPLETED, TEMPLATE_EVALUATED"]
    num -.->|"chưa, còn quyết định và còn probe"| p2["Qwen chọn probe 2<br/>chỉ trong probe chưa gửi"]
    p2 --> send2["Gửi probe 2"]
    send2 --> num2{"có số?"}
    num2 -.->|"có"| done
    num -.->|"chưa, hết quyết định"| gate{"cổng bypass mở?<br/>không engine, không số, còn probe"}
    num2 -.->|"chưa"| gate
    gate -.->|"mở"| byp["/ssti/active/runs/id/bypass<br/>reset bộ đếm bằng số probe còn lại<br/>Qwen xếp thứ tự một lần"]
    gate -.->|"đóng: đã nhận engine hoặc hết probe"| nores["COMPLETED, không confirm được"]
    byp --> bsend["Gửi lần lượt theo thứ tự"]
    bsend --> bnum{"có số?"}
    bnum -.->|"chưa, còn probe"| bsend
    bnum -.->|"có"| done
    bnum -.->|"chưa, hết probe"| nores
    done --> conf["/ssti/active/runs/id/confirm<br/>HTTP replay"]
    conf --> replay["Baseline không payload, attack có biểu thức<br/>so đúng số trong body, đọc lại trang comment"]
    replay --> res["Kết quả SSTI trên UI"]
```

Create Active Plan của SSTI đi `JobAction.CREATE_SSTI_ACTIVE_PLAN` và `POST /api/v1/ssti/active/plan`. Run giữ 3 request và 2 lần hỏi Qwen (`request_budget_total=3`, `model_decisions_total=2` trong `ssti_active_service.py`). Ba request là mức khởi đầu chứ không phải trần cứng: khi một payload buộc gửi thêm request, như tách Jinja2 khỏi Twig hoặc mở từng bài blog để tìm stored, `_reserve_request` tăng `request_budget_total` thêm một thay vì chặn. Panel không in bằng chứng XSS.

Try Bypass gọi `POST /api/v1/ssti/active/runs/{run_id}/bypass` và chỉ mở khi run đã `COMPLETED`, chưa ở `TEMPLATE_EVALUATED`, và trace có `REQUEST_BYPASS` được policy chấp nhận. Điều kiện đó là chưa nhận ra engine, chưa thấy số đã tính, và còn probe chưa gửi. `start_bypass` đặt lại `request_budget_used=0` và cho `request_budget_total` bằng đúng số probe còn lại, rồi hỏi Qwen sắp thứ tự toàn bộ số đó trong một lần (`_ask_order`). Bypass vì vậy không cộng dồn lượt của run trước, nhưng cũng không mở thêm ngân sách mới.

Confirm gọi `POST /api/v1/ssti/active/runs/{run_id}/confirm` và không dùng trình duyệt. Chỉ run `COMPLETED` với `TEMPLATE_EVALUATED` mới confirm được; run kết thúc mà chưa thấy số bị từ chối bằng `SSTI_NOT_EVALUATED`. Service gửi lại request gốc làm baseline, gửi payload biểu thức làm attack, rồi tìm đúng con số đã tính trong body. Chỉ ghi khi attack có con số đó và baseline không có. Với trang comment lưu nhiều bản ghi, service đọc lại các trang đã lưu thay vì chỉ trang vừa gửi.

### 4.3. Module Authentication

#### 4.3.1. Kho tri thức

Note nằm ở `backend/data/knowledge/authentication/LOGIC-*.md`. Mỗi file là một cơ chế: ranh giới parser, so sánh lỏng, session còn sống, session bị hủy, thứ tự bước đăng nhập. Index là `backend/data/indexes/authentication/authentication.faiss`, kèm `metadata.json` và `manifest.json`. Xây và nạp index ở `backend/app/rag/logic_index.py`. Service truy xuất là `backend/app/rag/auth_retrieval.py`.

Câu đưa vào FAISS do `backend/app/rag/auth_query.py` viết. Câu có method, path, content-type, tên field, kiểu giá trị, status, cờ cookie và field response. Path login thiếu password được viết thành câu `The password field is absent`. FAISS so câu này với thân note, không so với tên route.

#### 4.3.2. Luồng phân tích và kiểm thử

```mermaid
flowchart TD
    tx["Transaction"] --> obs["auth_query.py"]
    obs --> emb["bge-small-en-v1.5"]
    emb --> fx["FAISS authentication top 5"]
    fx --> qw["Qwen đọc observation và note"]
    obs --> qw
    qw --> chk["Kiểm tra JSON"]
    chk --> plan["authentication_active_service.py dựng candidate"]
    plan --> qw2["Qwen chọn candidate, dẫn note đã truy hồi"]
    qw2 --> http["Gửi mutation"]
    http --> conf["Gửi lại variant thắng"]
```

| Bước | Việc | FAISS | Qwen | Luật |
| --- | --- | --- | --- | --- |
| Analysis | Viết giả thuyết logic xác thực | Top 5 | Có, `auth_analysis_service.py` | Schema và dẫn chứng |
| Create Active Plan | Dựng mutation từ path và body, mỗi kiểu bug gắn `logic_id` sẵn | Cùng observation, lấy lại top 5 | Chọn một candidate | Danh sách mutation không do Qwen bịa |
| Run | Gửi mutation, reset lab, dừng khi tín hiệu đúng | Không tìm lại từng request | Không, trừ khi replan chọn variant còn lại | Điều kiện tín hiệu của lab |
| Confirm | Gửi lại variant thắng | Không | Không phán riêng như authorization | So response với baseline |

Plan chọn tối đa 3 variant cho mỗi candidate (`[:3]` khi dựng plan), mỗi variant là một request và được reset lab ngay trước khi gửi, nên run dừng ở variant thắng đầu tiên. Nếu không variant nào thắng mà còn variant chưa thử, service hỏi Qwen chọn trong đúng số variant còn lại rồi chạy tiếp. Confirm gửi lại variant thắng một lần nữa, không dựng request mới. Service chỉ nhận đích loopback (`_LOOPBACK_HOSTS`), nên lab phải chạy cùng máy.

Prompt active yêu cầu `used_logic_ids` nằm trong note vừa retrieve và thuộc candidate đã chọn. File `backend/app/services/authentication_active_service.py`, API `backend/app/api/authentication.py` và `backend/app/api/authentication_active.py`.

### 4.4. Module Authorization

#### 4.4.1. Kho tri thức

Note ở `backend/data/knowledge/authorization/LOGIC-*.md`. Category gồm `direct_object_reference`, `collection_parameter_bypass`, `http_parameter_pollution`, `method_authorization_mismatch`, `method_override`, và vài category biên như `object_state_mutation`. Index là `backend/data/indexes/authorization/authorization.faiss`. Service là `backend/app/rag/authorization_retrieval.py`.

Câu observation do `backend/app/rag/authorization_query.py` viết. Path chỉ được coi là object id khi segment trước là danh từ tài nguyên, ví dụ `orders` hoặc `files`, và segment sau là số hoặc UUID. Query ghi `id=wiener (string)` hoặc `document_id=2337 (numeric)`. Host và cookie không vào câu tìm.

#### 4.4.2. Luồng phân tích và kiểm thử

```mermaid
flowchart TD
    tx["Transaction"] --> obs["authorization_query.py"]
    obs --> emb["bge-small-en-v1.5"]
    emb --> fx["FAISS authorization top 5"]
    fx --> extra["Tìm thêm nếu có query object reference"]
    extra --> cat["Dựng request theo category"]
    obs --> qw["Qwen viết giả thuyết"]
    fx --> qw
    cat --> qw2["Qwen chọn variant và dẫn note"]
    qw2 --> http["Gửi request tới lab"]
    http --> conf["Replay request thắng"]
    conf --> judge["Qwen phán real_bug"]
```

Phân tích thụ động, `authorization_analysis_service.py`, chỉ dùng top 5. Qwen chỉ được viết category mà câu observation cho phép, hàm `supported_categories` trong `authorization_prompt.py`. Ví dụ `direct_object_reference` cần câu có path, query hoặc body object reference. Đầu ra luôn `needs_verification = true`.

Active plan, `authorization_active_service.py`, làm thêm một việc. Nếu observation có `Query object references:`, hệ thống tìm thêm ba câu: method cộng URL, câu duplicate parameter, và câu collection bracket. Mỗi câu thêm tối đa một category còn thiếu, và chỉ category có cách dựng request. Hàm `_with_related_notes`. Nhờ bước này, trang `document_id=2337` vẫn có request collection dù top 5 ban đầu toàn note IDOR thường.

Request dựng ra bị giới hạn năm biến thể và mười request, với hai lần hỏi Qwen (`_MAX_REQUESTS = 10`, `_MAX_VARIANTS = 5`, `_MAX_DECISIONS = 2`). Qwen chọn biến thể và phải dẫn note đã retrieve, đồng thời note đó phải gắn với đúng request. Nếu dẫn sai, agent vẫn gửi các request đã dựng từ note. Backend gửi HTTP. Lab cục bộ trả 403 với kiểu không phải bypass của lab đó.

Vòng đầu chạy các biến thể Qwen đã chọn. Nếu chưa có biến thể thắng và còn lượt phán, service dựng lại danh sách từ các biến thể chưa thử và hỏi Qwen một lần nữa; hết hai lượt thì dừng và ghi lý do. Đích bị chặn bởi `target_allowed`: chỉ `127.0.0.1:9020`, `localhost:9020` và host kết thúc bằng `.web-security-academy.net`.

Confirm gửi lại request đã đọc được đối tượng người khác. Với receipt, request gồm header `X-HTTP-Method-Override: GET`. Qwen nhận body gốc, body replay và note của request đó, trả `real_bug`. Backend chỉ ghi confirmed khi response vẫn có đối tượng người khác và Qwen trả đúng, dẫn đúng note của request.

**Lab cục bộ**, `backend/labs/authorization/service.py`.

Lab file transcript: extension nhận `GET /download-transcript/2.txt`. Agent đổi số file sang file còn lại. Confirm khi nội dung khác file gốc và không phải trang not found hay unauthorized.

### 4.5. Xác minh và ghi nhận

| Họ | Công nghệ xác minh | Điều kiện ghi bug | File |
| --- | --- | --- | --- |
| XSS | Chromium, dialog | Attack có dialog, baseline không có | `POST /api/v1/xss/browser-verifications` |
| SSTI | HTTP replay, so số | Attack in ra kết quả biểu thức, baseline không có | `ssti_active_service.py` |
| Authentication | HTTP replay | Tín hiệu bypass còn, khác baseline | `authentication_active_service.py` |
| Authorization | HTTP replay và Qwen | Đối tượng người khác còn trong body, và Qwen trả `real_bug` đúng note | `authorization_active_service.py` |

XSS là họ duy nhất chạy trình duyệt. `xss_browser_verification_service.py` mở Chromium headless (`launch(headless=True, timeout=30_000)`), chạy baseline không payload rồi attack có payload, và gắn handler cho dialog, console, request. Điều kiện confirmed chỉ dựa trên dialog: attack có `DIALOG_MARKER`, baseline không có. Các tín hiệu còn lại được ghi vào bằng chứng nhưng không dùng để kết luận, nên một lỗi console do trang tự gây ra không thể thành bug. Số lần thử bị chặn ở `MAX_PAYLOAD_CANDIDATES=3` payload của run cộng `MAX_FALLBACK_PAYLOADS=6` payload dự phòng, tổng `MAX_BROWSER_ATTEMPTS=9`; payload dài quá `MAX_PAYLOAD_CHARS=500` bị cắt trước khi chạy. Script ngoài chỉ được tải khi cùng origin với transaction.

SSTI đi đường khác: confirm gửi lại request gốc làm baseline và request chứa biểu thức làm attack, rồi tìm con số đã tính trong body, không mở trình duyệt. Authentication gửi lại variant thắng và so với baseline. Authorization gửi lại request đã đọc được đối tượng người khác, rồi để Qwen phán `real_bug` trên body gốc, body replay và note của request đó.

Giới hạn đích không giống nhau giữa các họ. Authorization chỉ cho `127.0.0.1:9020`, `localhost:9020` và host kết thúc bằng `.web-security-academy.net` (`authorization_target_policy.py`). Authentication chỉ cho host loopback. XSS và SSTI không có danh sách riêng: chúng biến đổi đúng URL của transaction đang xét và không tự đổi host, nên phạm vi thử nghiệm bằng phạm vi người dùng đã chọn trong Burp.

UI in header override trên attempt, request được chọn và replay, trong `InfiniteMonkeyTab.java`. Báo cáo ở `XssReport.java` ghi cùng header trong khối request. Thanh `ActivitySpinner.java` chạy khi plan, run hoặc confirm đang ở trạng thái bận.

Báo cáo không gọi lại Qwen. Export chỉ đọc trạng thái đã lưu trên job.

### 4.6. So sánh hai cách dùng AI

| | Injection | Authentication và Authorization |
| --- | --- | --- |
| Kho tri thức | Prompt và luật trong mã | `LOGIC-*.md`, FAISS |
| Ai tìm tài liệu | Không có bước tìm | FAISS. Qwen chỉ đọc |
| Ai chọn payload | Luật và Qwen trong ngân sách 5 request | Luật dựng danh sách. Qwen chọn trong danh sách |
| Bypass | Có với XSS và SSTI | Không có nút |
| Chứng minh | Trình duyệt | HTTP replay. Authorization thêm phán ngữ cảnh của Qwen |
| Sai thường gặp | Coi chữ path là input XSS | Coi mã 200 là IDOR, hoặc dẫn note không thuộc request |

Tách hai cách này vì XSS cần thử chuỗi và nhìn DOM. Lỗi logic cần một đoạn cơ chế đã viết sẵn, nếu không Qwen dễ gọi mọi query `id` là một kiểu bypass. FAISS chọn đoạn cơ chế. Backend giới hạn request được gửi. Confirm mới ghi lỗ hổng.

---

## Chương 5. Thực nghiệm, đánh giá và kết luận

### 5.1. Môi trường

- Burp Suite, JAR `burp-extension/target/infinite-monkey-0.0.jar`.
- Backend `uvicorn`, cổng 8000, `ANALYZER_MODE=llm`.
- Ollama, model `qwen3.5:2b`.
- Lab authorization: `python -m labs.authorization.service` từ thư mục backend, cổng 9020.
- Lab XSS, SSTI và ba lab IDOR: Web Security Academy.
- Embedding và FAISS nằm trên cùng máy backend.

Trên Windows, cổng 9020 có thể nằm trong dải cổng hệ điều hành đã trừ. Khi đó không có process nào nghe cổng mà vẫn không bind được. Cần nhả dải cổng rồi chạy lại lab.

### 5.2. Injection trên lab PortSwigger

Mẫu số chỉ tính lab Apprentice và Practitioner. Lab Expert không tính, vì các lab đó đòi sandbox escape, CSP bypass hoặc dangling markup, ngoài phạm vi xác minh dialog và biểu thức của extension.

**XSS.** Topic Cross-site scripting có 30 lab. Bỏ 6 lab Expert còn 24. Extension đã đi hết **13/24**.

Đã xong:

- Reflected XSS into HTML context with nothing encoded.
- Stored XSS into HTML context with nothing encoded, request đưa vào extension là `GET /post?postId=3`.
- DOM XSS in `document.write` sink using source `location.search`.
- DOM XSS in `innerHTML` sink using source `location.search`.
- Stored XSS into anchor `href` attribute with double quotes HTML-encoded.
- Reflected XSS into a JavaScript string with angle brackets HTML encoded. Lab này đi qua Try Bypass Payloads.
- DOM XSS in `document.write` sink using source `location.search` inside a select element. Tham số ẩn là `storeId`.
- DOM XSS in AngularJS expression with angle brackets and double quotes HTML-encoded. Lab này đi qua Try Bypass Payloads.
- Reflected DOM XSS.
- Stored DOM XSS.
- Reflected XSS into a JavaScript string with single quote and backslash escaped.
- Reflected XSS into a JavaScript string with angle brackets and double quotes HTML-encoded and single quotes escaped.
- Reflected XSS into a template literal with angle brackets, single quotes, double quotes, backslash and backticks Unicode-escaped.

Chưa xong, 11 lab:

| Lab | Lý do chưa đưa vào phạm vi xác minh tự động |
| --- | --- |
| DOM XSS in jQuery anchor `href` attribute sink using `location.search` | Payload là URL `javascript:` trong `href`. Confirm hiện chờ dialog từ `document.write` hoặc `innerHTML`, không chờ người dùng bấm link. |
| DOM XSS in jQuery selector sink using a `hashchange` event | Nguồn là `location.hash` và sự kiện `hashchange`. Request HTTP không mang hash, và lab cần nạn nhân bấm một đường dẫn. |
| Reflected XSS into attribute with angle brackets HTML-encoded | Dấu `<` `>` bị encode. Payload phải đóng dấu nháy của thuộc tính. Bộ payload reflected đang đi theo ngữ cảnh body. |
| Reflected XSS into HTML context with most tags and attributes blocked | Bộ lọc chặn gần hết thẻ và thuộc tính. Phải dò phần còn sống qua nhiều request, vượt ngân sách 5 request. |
| Reflected XSS into HTML context with all tags blocked except custom ones | Phải đọc script của trang để tìm thẻ tùy biến, rồi mới gắn sự kiện. Nhiều bước hơn một payload phản chiếu. |
| Reflected XSS with some SVG markup allowed | Chỉ một tập thẻ SVG sống. Payload HTML thông thường bị chặn. |
| Reflected XSS in canonical link tag | Sink nằm ở thẻ `link rel=canonical`. Khai thác không bật dialog `alert` mà luồng Confirm Execution đang kiểm. |
| Stored XSS into `onclick` event with angle brackets and double quotes HTML-encoded and single quotes and backslash escaped | Chuỗi escape dài và người dùng phải bấm phần tử. Confirm tự động không thực hiện cú click đó. |
| Exploiting cross-site scripting to steal cookies | Mục tiêu là gửi cookie tới một server cộng tác. Ngoài phạm vi xác minh dialog. |
| Exploiting cross-site scripting to capture passwords | Phải dựng form giả và chờ nạn nhân gõ mật khẩu. Chuỗi nhiều bước, ngoài một transaction XSS. |
| Exploiting XSS to bypass CSRF defenses | Phải nối XSS với token CSRF. Hai lớp lỗ hổng trên cùng một lab. |

**SSTI.** Topic Server-side template injection có 7 lab, không có lab Expert. Extension đã đi hết **4/7**.

Đã xong:

- Basic server-side template injection.
- Basic server-side template injection (code context).
- Server-side template injection using documentation.
- Server-side template injection with information disclosure via user-supplied objects.

Chưa xong, 3 lab:

| Lab | Lý do chưa đưa vào phạm vi |
| --- | --- |
| Server-side template injection in an unknown language with a documented exploit | Phải nhận diện engine không có trong bộ fingerprint, rồi áp một exploit công khai nhiều bước. Luồng hiện dừng ở đánh giá biểu thức và engine đã biết. |
| Server-side template injection in a sandboxed environment | Sandbox chặn payload thực thi trực tiếp. Lab cần chuỗi thoát sandbox, không phải một biểu thức `7*7`. |
| Server-side template injection with a custom exploit | Phải nối upload avatar, đọc file PHP của ứng dụng, rồi gọi method riêng để xóa file. Đây là chuỗi ứng dụng, không còn là một payload template. |

### 5.3. Authentication và Authorization trên lab

Authentication có test retrieve, analyze và active plan. Note được dẫn phải nằm trong top 5. Các lab authentication của PortSwigger sẽ được kê ở bản số liệu, vì chương này tập trung vào các lab đã chạy xong của injection và IDOR.

Authorization có `backend/tests/test_authorization_full_flow.py` cho năm lab cục bộ. Marker phải là `bob-order`, `bob-document`, `bob-message`, `bob-report` hoặc `bob-receipt`, đúng category của note thắng.

**IDOR trên PortSwigger.** Trong các lab Access control, nhóm IDOR ngang mức Apprentice có 5 lab. Không có lab Expert trong nhóm này. Extension đã đi hết **3/5**. Các lab nâng quyền dọc, như trang admin và sửa role, không tính vào mẫu số vì nằm ngoài phạm vi horizontal IDOR.

Đã xong:

- User ID controlled by request parameter. Request gửi vào extension là `GET /my-account?id=wiener`. Agent đổi thành `id=carlos`.
- User ID controlled by request parameter, with unpredictable user IDs. Request gửi vào là `GET /my-account?id=<guid của wiener>`. Agent mở `/post?postId=` để lấy `userId` và tên tác giả, rồi gán vào `id`.
- Insecure direct object references. Request là transcript tĩnh, ví dụ `GET /download-transcript/2.txt`. Agent đổi sang file số còn lại.

Chưa xong, 2 lab:

| Lab | Lý do chưa đưa vào phạm vi |
| --- | --- |
| User ID controlled by request parameter with data leakage in redirect | Dữ liệu nhạy cảm nằm trong body của response 302, trước khi trình duyệt theo `Location`. Confirm hiện so nội dung trang account sau redirect, nên không lấy body của bước 302. |
| User ID controlled by request parameter with password disclosure | Sau khi đổi `id` còn phải đọc mật khẩu trên trang và đăng nhập tài khoản kia. Hai bước, ngoài một lần đối chiếu username. |

### 5.4. Đánh giá

Tiêu chí sẽ chấm: phát hiện đúng lab, false positive khi chỉ có mã 200, note retrieve có đúng category, giả thuyết có câu cắt từ observation, thời gian một vòng từ triage tới confirm, và việc dùng được ngay trong Burp.

Chưa điền số vào bảng. Phần đã chốt là điều kiện pass của từng lab trong mã test, và việc status 200 không được dùng làm bug.

### 5.5. Kết luận và hướng phát triển

Đã có extension, backend, Qwen cục bộ, luồng injection không RAG, và luồng authentication cùng authorization có FAISS. Người kiểm thử đi được từ Security Test Planner tới Export Report. Trên PortSwigger, không tính lab Expert, XSS xong 13/24, SSTI xong 4/7, IDOR ngang xong 3/5. Authorization còn năm lab cục bộ.

Hạn chế: Qwen 2 tỷ tham số có thể dẫn nhầm note. Top 5 phụ thuộc câu observation. Các lab chưa làm ở mục 5.2 và 5.3 cần WAF, sandbox, CSRF, redirect 302 hoặc một chuỗi bước thứ hai. Chưa có bảng thời gian và false positive.

Hướng sau: điền số liệu, mở rộng họ lỗi của các thành viên khác mà không trộn index, và siết confirm của file tĩnh khi có marker ổn định hơn.

---

## Tài liệu tham khảo

Burp Suite Montoya API. PortSwigger Web Security Academy, các lab XSS, SSTI, authentication và access control đã dùng. OWASP cheat sheet về IDOR. Tài liệu FastAPI, Ollama, FAISS. Model card `BAAI/bge-small-en-v1.5` và Qwen.

## Phụ lục

- Cấu hình model: `backend/app/infrastructure/llm/ollama_config.py`.
- Prompt SSTI: `backend/app/services/ssti_active_service.py`.
- Prompt authentication: `backend/app/rag/auth_prompt.py`.
- Prompt authorization: `backend/app/rag/authorization_prompt.py`.
- Luật gợi ý họ lỗi: `backend/app/services/bug_boundary_rule_catalog.json`.
- Test năm lab authorization: `backend/tests/test_authorization_full_flow.py`.
- Ảnh màn hình Burp sẽ chụp sau khi thầy duyệt đề cương.
