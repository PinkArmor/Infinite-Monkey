# Infinite Monkey

Current version: **v0.0**. Chỉ bump version cho milestone lớn; thay đổi nhỏ giữ v0.0.

## Trạng thái triển khai hiện tại

Extension hiện hỗ trợ sáu luồng do người dùng chọn: XSS, Command Injection, XXE,
SSTI, Authentication Logic và Horizontal IDOR. Command Injection kiểm tra output trước;
nếu hai marker không xác nhận được, chạy ba cặp timing/control xen kẽ với delay cố định một giây.
Nó hỗ trợ query, form-urlencoded và JSON, với giới hạn tối đa chín request cho
mỗi input. XXE tạo plan liệt kê XML text/tail/attribute, cho chọn một vị trí text
rồi mới chạy tối đa bốn request trên target loopback; giữ cookie phiên và hỗ trợ
**Cancel Active** giữa các request.
Qwen xếp thứ tự input và chọn probe output từ các lựa chọn backend cho phép; bước timing
do luật quyết định khi output chưa xác nhận được ([ADR 007](docs/adr/007-deterministic-continuations-for-model-choices.md));
backend tự dựng payload, đo và kết luận. Khi triage không nêu nền tảng, backend thử
thêm probe của nền tảng còn lại trong cùng ngân sách chín request.
XSS/SSTI đi theo rule, prompt và active verification;
Authentication/Authorization có corpus FAISS riêng, Qwen chọn hypothesis hoặc
biến thể trong allowlist, backend gửi request bounded và confirmation replay.
Lab local dùng gateway `127.0.0.1:9010`, lab Authorization dùng
`127.0.0.1:9020`, lab Command Injection POSIX dùng `127.0.0.1:9003`, Windows
`cmd.exe` holdout dùng `127.0.0.1:9005`, backend dùng `127.0.0.1:8000`.

**Bàn giao team:** [team_handoff.md](docs/team_handoff.md). Contract v0.0 được freeze tại
[api_contract_v0.0.md](docs/api_contract_v0.0.md), có OpenAPI snapshot và test chống drift.

**Trạng thái AI:** runtime hỗ trợ `rule|mock|llm|llm_context|family`; mặc định vẫn là
`rule`. Mode `family` chạy các họ passive của Đặng Đức Tài. Dialog Burp chọn trực tiếp XSS, Command Injection, XXE, SSTI, Authentication Logic và Horizontal IDOR; các active family dùng route riêng thay vì ép provider-specific output vào `/api/v1/analyze`. Mode `llm_context` đã nối Burp → FastAPI → Qwen local → Finding,
nhưng literal reflection còn có false positive và chưa đo độ chính xác XSS.
LLM-02 planner V1 đã có trong backend/eval để chọn test hypothesis có cấu trúc từ
evidence LLM-01 đã ground; nó chưa chạy trong `/api/v1/analyze` hoặc Burp UI.
Fingerprint công nghệ/version quan sát được đã đi vào packet Qwen `llm_context`
dưới dạng hint giới hạn và hiển thị trong tab Technology của từng job Burp.
Mode `llm` cũ vẫn được bộ eval sử dụng. Xem [AI integration](docs/ai_integration.md)
để biết luồng hiện tại, điểm vào code và cách kiểm tra.

`docs/` lưu hướng dẫn chung và trạng thái đã chốt. `plan/` lưu kế hoạch, báo cáo hoàn
thành và kết quả recheck từng bước ở máy local; không publish lên GitHub.

Phân công nằm ở [team rules](INFINITE_MONKEY_RULES.md). Injection dùng rule và prompt để hướng LLM. Authentication và Broken Access Control dùng RAG với LLM để tăng true positive. `RAGAnalyzer` vẫn là skeleton `NotImplementedError` và không gắn vào `/api/v1/analyze`. Mode mặc định `rule` không cần model hay API key. Quyết định: [ADR 002](docs/adr/002-rag-scope-and-next-injection-family.md).

Chọn đúng một request trong Proxy → HTTP History, hoặc right-click request/response editor của Proxy hay Repeater → **Send to Infinite Monkey** → `/api/v1/triage` → xem Security Test Planner → bấm **Run Security Test...** và chọn XSS, Command Injection, XXE, SSTI, Authentication Logic, JWT & OAuth, Horizontal IDOR, Context-Dependent Access Control, SQL Injection, NoSQL Injection, MFA, Password Reset hoặc Vertical Access Control. XSS đi `/api/v1/analyze`; Command Injection, XXE, SSTI, Authentication Logic, JWT & OAuth, Horizontal IDOR và Context-Dependent Access Control dùng active route riêng; năm họ passive còn lại đi `/api/v1/family/{family}/analyze`. Chọn 2–10 item trong Proxy History để chạy **Analyze selected sequence with Infinite Monkey...** cho MFA hoặc Vertical Access Control qua `/api/v1/sequence/analyze`; extension chỉ gửi các capture đã chọn. Luồng một item không gửi hàng loạt khi multi-select và không tự phân tích hay replay traffic.

Backend mặc định dùng RuleAnalyzer (5 rule baseline); có thể chọn MockAnalyzer qua ANALYZER_MODE=mock. Menu chỉ enqueue; extraction/network chạy worker, UI cập nhật EDT. Bảng transaction hiển thị # / Method / Host / Endpoint / Family / Status / Findings / Severity / Duration và lọc được theo chữ, họ lỗ hổng, trạng thái; nút **Run Security Test...** nằm trên thanh công cụ. Mỗi lần gửi có ID riêng: Queued → Triage Running → Waiting Confirmation → XSS Analyzing → Completed, hoặc trạng thái lỗi riêng của triage/XSS để Retry. Sau triage, dialog cho chọn XSS hoặc một family analyzer đã hỗ trợ; backend chạy đúng một family. Chọn một dòng để xem các tab Overview, Request, Response, Technology, Security Test Planner, Analysis, Knowledge / RAG, Active Test và Report (thiết kế: [docs/ui-design.md](docs/ui-design.md)). `Clear` xóa job đang chọn khỏi bảng và hủy task Java của job đó; chuột phải vào dòng rồi chọn `Delete selected` cũng làm vậy. `Clear History` hỏi xác nhận rồi xóa mọi job trong bộ nhớ và hủy các task tương ứng. Request chưa có response vẫn được triage; Command Injection và XXE lấy baseline mới khi bắt đầu, còn các họ khác cần response đã capture. `/analyze` vẫn yêu cầu response. Completed với 0 finding vẫn hợp lệ. Chi tiết contract: [Bug Boundary](docs/bug_boundary.md).

**Injection slice:** đã có `HttpNormalizer` → `InjectionFeatureExtractor` →
`ReflectionContextClassifier`, giữ duplicate/location và hiển thị context reflection
trong finding detail. Kết quả vẫn unverified, chưa xác nhận XSS. Hướng dẫn, giới hạn và
fixture kiểm tra: [docs/injection_slice.md](docs/injection_slice.md).

## Cấu trúc

```text
backend/
  app/
    main.py                         # composition root + error handlers
    api/analyze.py                  # endpoint + response schemas
    domain/models/                 # HttpTransaction, Finding
    domain/interfaces/analyzer.py  # interface thay thế analyzer
    services/analysis_service.py
    services/http_normalizer.py    # query/form/JSON/cookie/header/path
    features/                      # literal reflection + lexical context
    infrastructure/analyzers/      # rule, mock, llm, llm_context, family
    infrastructure/llm/            # Ollama adapter hiện có
    rag/                           # RAG riêng cho Authentication và Authorization
    api/authentication.py          # retrieve/analyze + active Authentication
    api/authorization.py           # retrieve/analyze + active Horizontal IDOR
    observation/                    # request/response observation
    classification/                 # input semantics + bug candidates
    correlation/                    # response reflection + context
    prompts/                        # prompt cho hai mode LLM
    parsers/                        # strict JSON/schema/source grounding
  tests/
  requirements.txt
  data/
    knowledge/                     # LOGIC-* corpus của hai họ RAG
    indexes/                       # FAISS index sinh từ knowledge
    research/                      # raw/extracted/sources/audit
    evaluations/                   # Recall@K
  labs/                            # Authentication, Authorization, XSS, SSTI
burp-extension/
  src/main/java/
    extension/BurpExtension.java   # wiring + context menu + unload
    contextmenu/InfiniteMonkeyContextMenu.java
    service/AnalysisSubmissionService.java
    ui/InfiniteMonkeyTab.java       # finding table + detail
    config/ExtensionConfig.java
    http/                          # extractor và shared backend client
    model/                         # DTO khớp Python JSON
  src/test/java/
  pom.xml
  mvnw.cmd / mvnw                   # Maven wrapper
plan/
docs/
  team_handoff.md
  api_contract_v0.0.md
  contracts/analyze-v0.0.openapi.json
```

Injection không dùng retrieval: XSS và SSTI dùng system prompt với LLM, SQLi và NoSQLi dùng
rule và prompt. RAG nằm ở hai chỗ và không trộn index. Phần của Đặng Đức Tài ở
`backend/app/rag/` (BM25 và dense, corpus trong `app/rag/corpus/`) áp dụng cho MFA,
Password Reset và Vertical Access Control. Phần của Nguyễn Hồng Giáp cho password-based,
session và horizontal IDOR ở `backend/app/rag/auth_*` và `authorization_*`, corpus và index
FAISS trong `backend/data/`, gọi qua route riêng (`POST /api/v1/authentication/retrieve`,
`POST /api/v1/authentication/analyze`). Không tạo `backend/app/infrastructure/vectorstore/`
và không bật `RAGAnalyzer` trên `/api/v1/analyze`.

## 1. Chạy backend

Yêu cầu Python **3.12**, Java **JDK 21+** để build. Extension compile với Java release 21 hoặc 24, Montoya API **2025.2**. Cần Burp hỗ trợ API này và chạy trên Java 21+; việc load trên bản Burp cụ thể cần kiểm tra theo bước 5.

PowerShell, từ thư mục gốc `do_an`:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

Swagger UI: <http://127.0.0.1:8000/docs>. Backend dùng rule mặc định, không cần `.env` hay API key. Requirements gồm runtime và công cụ test/lint để setup slice đơn giản.

Để khởi động backend với local Qwen, bật Ollama trước rồi đặt biến trong cùng terminal
chạy Uvicorn. Project không tự đọc `.env`:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File backend/scripts/start_ollama.ps1
$env:ANALYZER_MODE = "llm"
$env:LLM_BASE_URL = "http://127.0.0.1:11434"
$env:LLM_MODEL = "qwen3.5:2b"
$env:LLM_TIMEOUT_SECONDS = "120"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

Startup chỉ assemble dependency và validate config, chưa gọi model/network. Model chỉ được
gọi khi `/api/v1/analyze` nhận transaction có literal reflection. Burp mặc định timeout 10
giây; live E2E có thể cần đặt `AI_REQUEST_TIMEOUT_SECONDS=120` trước khi mở Burp.

## 2. Kiểm tra API độc lập

Mở terminal khác ở thư mục gốc:

```powershell
curl.exe --fail-with-body http://127.0.0.1:8000/api/v1/analyze -H "Content-Type: application/json" --data-binary "@backend/tests/fixtures/transaction.json"
```

Kết quả: HTTP 200, `status: success`, hai finding thiếu CSP/nosniff với fixture HTML hiện tại. Confidence biểu thị rule quan sát khớp, không phải xác suất target có lỗ hổng.

Request JSON sai hoặc thiếu request/response trả HTTP 422:

```json
{
  "status": "error",
  "error": {
    "code": "INVALID_HTTP_TRANSACTION",
    "message": "Invalid HTTP transaction or JSON body."
  }
}
```

Lỗi analyzer đã phân loại trả HTTP 500 với `error.code` cụ thể (ví dụ `MODEL_UNAVAILABLE`, `MODEL_TIMEOUT`, `OUTPUT_SCHEMA_INVALID`); lỗi dự kiến chưa phân loại là `ANALYSIS_FAILED`, lỗi ngoài dự kiến là `INTERNAL_ERROR`. Burp hiển thị thông báo cố định theo code, không dùng raw backend message.

## 3. Build extension

```powershell
cd burp-extension
.\mvnw.cmd spotless:check test package
```

Lần đầu wrapper tải Maven và dependency; không cần cài Maven riêng. Nếu Java chưa nhận đúng, đặt `JAVA_HOME` tới thư mục JDK trước khi build. Linux/macOS dùng `sh ./mvnw spotless:check test package`.

JAR để load: **`burp-extension/target/infinite-monkey-0.0.jar`**. Gson đã được đóng gói và relocate; Montoya là dependency `provided`, do Burp cung cấp. Không load file `original-*.jar`.

## 4. Kiểm tra Java ↔ Python qua HTTP thật

Giữ backend bước 1 đang chạy, từ `burp-extension/`:

```powershell
.\mvnw.cmd "-Dbackend.integration=true" test
```

Nếu backend ở port khác:

```powershell
.\mvnw.cmd "-Dbackend.integration=true" "-Dbackend.url=http://127.0.0.1:8010/api/v1/analyze" test
```

Test này dùng Java `AiHttpClient` thật và cùng fixture với Python tests, xác nhận dữ liệu đi qua FastAPI/analyzer đã chọn và parse trở lại Java. Khi không bật property, test được skip. **Test này chưa thay thế thao tác Browser → Burp thật.**

## 5. Demo trong Burp

1. Chạy backend ở port 8000.
2. Từ thư mục gốc, mở terminal thứ hai chạy lab HTTP tĩnh:

   ```powershell
   .\.venv\Scripts\python.exe -m http.server 9000 --bind 127.0.0.1 --directory backend/tests/fixtures
   ```

3. Unload bản extension cũ để listener cũ ngừng hoạt động. Load `infinite-monkey-0.0.jar` tại **Extensions → Installed → Add → Java**.
4. Dùng browser của Burp, Intercept off, truy cập `http://127.0.0.1:9000/transaction.json`. Chỉ duyệt web phải **không** tạo finding hay gọi backend.
5. Vào **Proxy → HTTP History**, chọn dòng vừa có response, hoặc mở request trong **Repeater** → right-click request/response editor → **Send to Infinite Monkey** (có thể nằm trong submenu Extensions tùy Burp).
6. Mở tab **Infinite Monkey**: thấy job chuyển Queued → Triage Running → Waiting Confirmation. Chọn job, mở **Bug Boundary** để xem review hints và backend analyzer mode. Chưa có `/analyze` call ở bước này.
6a. (Tuỳ chọn, từ 2026-12-06) Mở tab **Preliminary Test**: tick input cần khảo sát, chọn nhóm khảo sát, đặt ngân sách rồi bấm **Run Preliminary Test** và xác nhận. Backend gửi baseline và các chuỗi khảo sát trơ, tab **Behavioral Analysis** hiện quan sát và bảng xếp hạng 13 phép thử. Lab để thử: `python -m uvicorn labs.sql_injection:app --host 127.0.0.1 --port 9009` (chạy trong `backend`), request `GET /vulnerable/product?productId=1`. Thiết kế: `docs/workflow-redesign.md`.
7. Bấm **Run Security Test...**, chọn XSS, Command Injection, XXE, SSTI, Authentication Logic, JWT & OAuth, Horizontal IDOR, Context-Dependent Access Control, SQL Injection, NoSQL Injection, MFA, Password Reset hoặc Vertical Access Control rồi bấm **Run Selected Test**. Có thể tick nhiều test cùng lúc; mỗi test chạy trên một dòng riêng của bảng. Tick ô **Active probing for SQL Injection and NoSQL Injection** để hai test này tự gửi phép thử (dấu nháy, cặp điều kiện đúng/sai) từ một request sạch; không tick thì chúng chỉ đọc request/response đã chụp. XXE dùng **Continue to Plan**; sau đó bấm **Create Active Plan**, chọn vị trí XML text và bấm **Run XXE Check** để xác nhận trước khi gửi request. Command Injection tạo plan từ request gốc; sau xác nhận, gửi baseline + hai probe output. Nếu chưa có hai marker xác nhận, backend gửi ba cặp timing/control xen kẽ (delay probe tối đa 1 giây), trong tổng ngân sách tối đa 9 request. XXE yêu cầu XML body và target loopback; sau xác nhận gửi tối đa bốn request để so baseline/control và hai callback độc lập. Xem [hướng dẫn XXE lab](docs/xxe_active_testing.md). XSS/SSTI dùng active flow injection; Authentication Logic, JWT & OAuth, Horizontal IDOR và Context-Dependent Access Control chuyển sang RAG + active plan/run/confirm; năm họ passive chạy thụ động trên transaction đã chọn và trả Finding theo cùng schema. Với job lỗi, dùng nút Retry tương ứng trên planner.
8. Chọn 2–10 dòng HTTP History rồi mở context menu → **Analyze selected sequence with Infinite Monkey...**: MFA dùng thứ tự hiển thị làm step; Vertical Access Control yêu cầu gắn ít nhất một role `low` và một role `high`. Với luồng một item thì phải chọn đúng một dòng, Infinite Monkey không gửi hàng loạt. Tắt backend rồi gửi một item: Triage Failed; bật lại backend và bấm Retry Triage. UI vẫn phản hồi.
9. Dòng chưa có response vẫn triage và có thể tạo Command Injection plan; baseline được gửi khi bắt đầu run. Các họ khác cần response theo luồng hiện tại. Body quá giới hạn chuyển Triage Failed. Queue đầy báo rejected. Unload đóng worker/client và ngăn UI update tiếp.

### Command Injection local lab và số đo ban đầu

Chỉ chạy lab cố ý có lỗi trên loopback:

```powershell
.\.venv\Scripts\python.exe -m uvicorn labs.command_injection:app --app-dir backend --host 127.0.0.1 --port 9003
```

Đo query, form và JSON trên endpoint `/vulnerable/*` và `/patched/*`:

```powershell
.\.venv\Scripts\python.exe backend/scripts/evaluate_command_injection_active.py
```

Lab có thêm `/vulnerable/blind/{query,form,json}` và `/patched/blind/{query,form,json}`;
các route này luôn trả `completed` để đo timing mà không đưa output của lệnh vào response. Mọi route cần
`Cookie: ci_lab=authorized`.

Để chạy endpoint holdout độc lập với lab phát triển:

```powershell
.\.venv\Scripts\python.exe -m uvicorn labs.command_injection_holdout:app --app-dir backend --host 127.0.0.1 --port 9004
.\.venv\Scripts\python.exe backend/scripts/evaluate_command_injection_active.py --lab http://127.0.0.1:9004 --cookie ci_holdout=authorized --query-name ref --form-name assetTag --json-name itemCode
```

Có thể đo thêm payload Windows từ WSL bằng lab gọi `cmd.exe` của Windows. Lab
vẫn chỉ bind loopback; bộ đo chỉ gửi các lệnh `echo`, `ping` và `ver` cố định:

```bash
cd backend
../.venv/bin/python -m uvicorn labs.command_injection_windows:app --host 127.0.0.1 --port 9005
../.venv/bin/python scripts/evaluate_command_injection_active.py --lab http://127.0.0.1:9005 --cookie ci_windows=authorized --query-name ref --form-name assetTag --json-name itemCode --technology-hint 'Windows cmd.exe local training lab'
```

Trong Burp trên Windows, gửi một request tới lab này với cookie
`ci_windows=authorized`; extension dùng cùng backend ở `127.0.0.1:8000`.
Kết quả lab WSL kiểm chứng payload qua `cmd.exe`, nhưng không thay thế việc mở JAR
trong Burp Windows để xác nhận thao tác UI và report.

Lượt đo với planner rule trên 12 ca (query/form/JSON có output và blind, mỗi ca trên
endpoint có lỗi/đã vá) ở lab phát triển phát hiện 6/6, báo nhầm 0/6, trung bình
7.5 request và 0.885 giây/ca. Trên lab holdout dùng tên field và shell sink khác,
kết quả là 6/6, 0/6, 7.5 request và 0.879 giây/ca. Hai lab vẫn là ứng dụng thử nghiệm
do nhóm quản lý, chưa phải benchmark ngoài hoặc đại diện tỷ lệ phát hiện thực tế.
Với Qwen trên 12 ca của lab phát triển, detection là 6/6, báo nhầm 0/6, trung bình
7.5 request và 13.237 giây/ca. Thời gian bao gồm lập plan, không gồm request chụp ban
đầu từ Burp. Qwen plan smoke và full run đều qua; lý do hiển thị được tạo từ lựa chọn
đã kiểm chứng để tránh suy diễn sai của model.
Trên 12 ca Windows `cmd.exe` sau khi dùng lại một HTTP client trong mỗi run,
Qwen đạt 6/6 phát hiện, 0/6 báo nhầm, trung bình 7.5 request và 16.167 giây/ca.

Không ghi URL đầy đủ, raw request/response hoặc evidence vào log, vì query string cũng có thể chứa token. URL vẫn được gửi trong DTO và trả về ở evidence theo contract của plan.

## Cấu hình extension

Đặt environment variable **trước khi khởi động Burp**. `.env.example` là danh sách tham khảo; chương trình không tự đọc `.env`. Nếu Burp đã chạy, cần khởi động lại từ môi trường đã đặt biến.

| Biến | Mặc định |
|---|---|
| `AI_BACKEND_URL` | `http://127.0.0.1:8000/api/v1/analyze` |
| `AI_REQUEST_TIMEOUT_SECONDS` | `10` |
| `AI_MAX_BODY_BYTES` | `100000` |

v0.0 không dùng host allowlist hoặc scope guard; thao tác gửi thủ công chọn transaction cần phân tích. `AI_ALLOWED_HOSTS` cũ không còn dùng. Backend client đi trực tiếp, không dùng system proxy. Một worker, tối đa 20 pair chờ; queue đầy thì báo rejected. Không retry khi timeout.

## Tests và formatting

Từ thư mục gốc:

```powershell
Push-Location backend
..\.venv\Scripts\python.exe -m pytest tests -q
..\.venv\Scripts\python.exe -m ruff check .
..\.venv\Scripts\python.exe -m ruff format --check .
Pop-Location
```

Từ `burp-extension/`:

```powershell
.\mvnw.cmd spotless:check test package
```

Tự format: `python -m ruff format backend` trong venv; Java dùng `mvnw.cmd spotless:apply`.

## Điểm thay analyzer sau này

Implement `Analyzer.analyze(HttpTransaction) -> list[Finding]` và inject implementation mới tại `backend/app/main.py:create_app()`. `AnalysisService`, router, Java DTO và backend client giữ nguyên khi contract không đổi. Không thêm logic phân tích vào router hoặc extractor.

## Giới hạn slice 1

- RuleAnalyzer là baseline thụ động, không tự gửi probe hay khai thác target.
- Map cũ vẫn giữ để tương thích; `header_entries` và model normalized bảo toàn duplicate/location. Client cũ không thể phục hồi header đã mất.
- Body dùng biểu diễn chuỗi của Montoya; chưa hỗ trợ phân tích binary hoặc xử lý encoding chuyên sâu. Body vượt giới hạn bị bỏ cả transaction, không cắt âm thầm.
- Chưa có preprocessing/redaction đầy đủ: HTTP data của các transaction đã chọn được chuyển sang backend. Dùng fixture/lab cho slice này; log không in raw traffic.
- Passive XSS reflection vẫn chưa xác nhận browser execution. Command Injection và XXE có active checks riêng; các flow này không phải persistence test.
- Kết quả kiểm thử và phần nghiệm thu Burp còn lại: [injection slice](docs/injection_slice.md), [handoff](docs/team_handoff.md).

API tham khảo khi implement: [Montoya HTTP handler](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/handler/HttpHandler.html), [response và initiating request](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/handler/HttpResponseReceived.html), [FastAPI error handling](https://fastapi.tiangolo.com/tutorial/handling-errors/).

## RuleAnalyzer v0.0

Mặc định `ANALYZER_MODE=rule`. Có thể chọn `mock` hoặc `llm` trước khi khởi động backend;
`llm` dùng cấu hình Ollama ở phần setup. `.env` không tự được load.

- Missing Content-Security-Policy: chỉ kiểm tra header enforcing không rỗng trên HTML.
- Missing/invalid X-Content-Type-Options: kiểm tra nosniff trên HTML.
- Server version disclosure: tìm tên/version trong Server header.
- Reflected input (unverified): input không rỗng xuất hiện nguyên văn trong HTML, có location/occurrence/context và offset; không xác nhận XSS.
- Verbose server error indicator: một số marker traceback/SQLSTATE; cần kiểm tra thủ công vì có thể là ví dụ tài liệu.
- Injection analysis coverage limited: báo input/body/format vượt khả năng phân tích để tránh hiểu kết quả là đã kiểm tra đủ.

JSON không bị gán lỗi thiếu CSP theo rule HTML này. CSP meta, tính hiệu quả của policy, encoding safety và script execution chưa được xác minh. Context chỉ là lexical hint; chi tiết: [injection slice](docs/injection_slice.md).

Job Failed hiển thị nguyên nhân trong detail. Kết quả rỗng vẫn Completed với Findings=0. Lịch sử ở bộ nhớ, giữ khoảng 1000 job và ưu tiên giữ job chưa kết thúc; `Clear History` xóa history của extension, unload cũng làm mất history. Các job đang chạy có thể hoàn tất ở worker sau khi xóa nhưng không được thêm lại vào bảng.

## Family analyzers và đánh giá

Các luồng làm việc chuẩn (môi trường, chạy Burp, capture lab, đánh giá, thêm weakness, cập nhật
knowledge base, commit, báo cáo tuần): [docs/workflows.md](docs/workflows.md).

Năm họ dưới đây thuộc Đặng Đức Tài. SQL injection và NoSQL injection dùng rule và prompt,
không gắn retriever. MFA, password reset và vertical access control dùng RAG với LLM để tăng
true positive, với note và index riêng, không ghi vào index password-based của Nguyễn Hồng
Giáp. `FAMILY_REVIEW=rag` truyền một retriever cho mỗi họ qua `knowledge_base_retrievers()`.
Dialog Burp chọn trực tiếp XSS, Command Injection, XXE, SSTI, Authentication Logic, JWT & OAuth,
Horizontal IDOR, Context-Dependent Access Control và cả năm họ passive: mỗi họ đi `POST /api/v1/family/{family}/analyze`, còn MFA và vertical access control
có thêm đường nhiều transaction `POST /api/v1/sequence/analyze` (2–10 capture, gắn nhãn
step hoặc role). `ANALYZER_MODE=family` và evaluator vẫn dùng được như trước.

`ANALYZER_MODE=family` chạy RuleAnalyzer cộng các analyzer theo họ lỗ hổng đăng ký trong
`backend/app/infrastructure/analyzers/registry.py`:

| Key | Domain | Phát hiện thụ động (một transaction) |
|---|---|---|
| `sql_injection` | Injection | payload SQL + lỗi DBMS, lỗi DB bị lộ |
| `nosql_injection` | Injection | operator `$ne/$regex/[$ne]`, JS/syntax injection `'\|\|1\|\|'`, lỗi MongoDB, auth bypass |
| `mfa` | Authentication | code lộ ở response, cờ MFA phía client, account trong cookie/field, session cấp trước bước code, code ngắn/ở URL |
| `password_reset` | Authentication | Host/X-Forwarded-Host poisoning, token rỗng vẫn được chấp nhận, username do client gửi, token lộ/yếu/Referer, user enumeration, đổi mật khẩu không cần mật khẩu cũ |
| `vertical_access_control` | Authorization | role trong cookie/param, mass assignment role, lộ path admin (robots.txt/JS), `X-Original-URL`, trang admin trả cho request không có quyền admin |

Giới hạn bằng `ANALYZER_FAMILIES=mfa,password_reset`. Mặc định chỉ chạy rule. Đặt thêm
`FAMILY_REVIEW=llm` (cùng `LLM_BASE_URL`, `LLM_MODEL`, `LLM_TIMEOUT_SECONDS`) để mỗi họ gọi
Ollama với schema `{"findings": [...]}` khi transaction liên quan, hoặc `FAMILY_REVIEW=rag`
để thêm ngữ cảnh cho MFA, Password Reset và Vertical Access Control. SQLi/NoSQLi
vẫn chỉ dùng rule/prompt khi bật `rag`. Nên đặt `AI_REQUEST_TIMEOUT_SECONDS=180` cho Burp.
Startup không gọi model.

RAG: knowledge base ở `backend/app/rag/corpus/<family>/*.md` (ghi chú từ OWASP, CWE,
PortSwigger, có nguồn), chunk theo mục `##` (`app/rag/knowledge.py`), truy xuất BM25 offline
theo từng họ (`app/rag/bm25.py`). Có thêm BGE embedding + FAISS và hybrid tại
`app/rag/dense.py`; cài dependency tùy chọn từ `backend/requirements-rag.txt`, chuẩn bị
model bằng `python -m app.rag.dense --prepare`, rồi chọn
`RAG_RETRIEVER=bm25|dense|hybrid` (mặc định `bm25`). Retrieval thông thường chỉ dùng
model cache local, không tự tải model. Query là tên weakness rule tìm
được. Đo chất lượng truy xuất: `python -m app.rag.evaluate -v` (hit@1/hit@3/MRR trên 34
query có nhãn). I/O, evidence và tiêu chí xác nhận từng weakness:
[family_analyzers.md](docs/family_analyzers.md).

Kiểm soát output LLM (`common/llm_review.py`): weakness phải nằm trong danh sách của họ,
CWE trong phạm vi, mọi evidence location phải tồn tại trong transaction (input, header,
vùng request/response). Output sai → giữ finding rule kèm finding info
`LLM review rejected (<họ>)`; lỗi Ollama giữ nguyên kiểu để map `MODEL_*`. Finding rule có
confidence ≥ 0.7 không bị model xóa. Prompt chỉ thấy dữ liệu đã che; code/token giữ hình
dạng (`[redacted:6 digits]`).

Kiến trúc: `CompositeAnalyzer([RuleAnalyzer, FamilySuite])`. `FamilySuite` tạo một
`TransactionContext` mỗi request; mọi `FamilyAnalyzer[F]` dùng chung input đã parse và
feature được memo. Analyzer lỗi trả finding `Analysis incomplete (<tên>)` thay vì làm hỏng
cả request (tất cả lỗi → lỗi gốc). `tests/test_architecture.py` chặn domain/infrastructure
import ngược lên services/api (ba analyzer XSS cũ đang được miễn trừ có ghi chú).

Testcase có nhãn: `backend/tests/fixtures/cases/<family>/` (định dạng trong README thư mục
đó; hiện 72 case, mô phỏng lab PortSwigger/OWASP). Từ `backend/`:

```powershell
..\.venv\Scripts\python.exe -m pytest tests/test_case_fixtures.py -q
..\.venv\Scripts\python.exe -m app.evaluation -v --json results.json
..\.venv\Scripts\python.exe -m app.evaluation --llm app.infrastructure.llm.family_review:ollama_findings_client
..\.venv\Scripts\python.exe -m app.evaluation --llm app.infrastructure.llm.family_review:ollama_findings_client --rag
..\.venv\Scripts\python.exe -m app.rag.evaluate -v
```

Bảng kết quả gồm TP/FP/FN/TN, `diag` (finding chẩn đoán, không tính FP), precision/recall/F1
và thời gian. Case hiện được viết cùng analyzer nên 100% ở rule mode chỉ là regression;
số liệu báo cáo cần case capture độc lập từ lab. Burp UI chọn trực tiếp XSS, SSTI,
Authentication Logic, Horizontal IDOR và năm họ passive, và có active checks cho
Command Injection và XXE; xem [XXE lab guide](docs/xxe_active_testing.md). Phân tích
nhiều request hiện có sequence core cho MFA và Vertical Access Control:
xem [ADR 004](docs/adr/004-family-dispatch-and-multi-request-analysis.md).

Test Java ↔ backend thật mặc định kỳ vọng rule mode. Nếu chạy mock, thêm `"-Dbackend.mode=mock"` bên cạnh `"-Dbackend.integration=true"`.
