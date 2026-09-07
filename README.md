# Infinite Monkey

Current version: **v0.0**. Chỉ bump version cho milestone lớn; thay đổi nhỏ giữ v0.0.

**Bàn giao team:** [team_handoff.md](docs/team_handoff.md). Contract v0.0 được freeze tại
[api_contract_v0.0.md](docs/api_contract_v0.0.md), có OpenAPI snapshot và test chống drift.

Extension points đã có: `LLMClient`, `Retriever`, `LLMAnalyzer`, `RAGAnalyzer`.
Hai analyzer AI/RAG hiện chỉ là skeleton `NotImplementedError`, chưa được bật trong
runtime; không cần model, vector DB hoặc API key để chạy v0.0. Member 2 implement AI/LLM,
Member 3 implement RAG/data; maintainer giữ integration và shared contract.

Chọn một/nhiều request trong HTTP History → right-click → **Send to Infinite Monkey** → backend → kết quả trong tab **Infinite Monkey**. Không tự phân tích traffic.

Backend mặc định dùng RuleAnalyzer (5 rule baseline); có thể chọn MockAnalyzer qua ANALYZER_MODE=mock. Menu chỉ enqueue; extraction/network chạy worker, UI cập nhật EDT. Bảng job hiển thị Method / URL / Status / Findings. Mỗi lần gửi có ID riêng: Queued → Analyzing → Completed hoặc Failed. Chọn job để xem danh sách finding và chi tiết; Completed với 0 finding là kết quả hợp lệ.

## Cấu trúc

```text
backend/
  app/
    main.py                         # composition root + error handlers
    api/analyze.py                  # endpoint + response schemas
    domain/models/                 # HttpTransaction, Finding
    domain/interfaces/analyzer.py  # interface thay thế analyzer
    services/analysis_service.py
    infrastructure/analyzers/      # mock, rule; llm/rag placeholders
    infrastructure/llm/            # member AI implements adapter here
    infrastructure/vectorstore/    # member RAG implements retriever here
    prompts/
    rag/                           # ingestion/data pipeline placeholder
  tests/
  requirements.txt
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

## 1. Chạy backend

Yêu cầu Python **3.12**, Java **JDK 21+** để build. Extension compile với Java release 21, Montoya API **2025.2**. Cần Burp hỗ trợ API này và chạy trên Java 21+; việc load trên bản Burp cụ thể cần kiểm tra theo bước 5.

PowerShell, từ thư mục gốc `do_an`:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

Swagger UI: <http://127.0.0.1:8000/docs>. Backend dùng rule mặc định, không cần `.env` hay API key. Requirements gồm runtime và công cụ test/lint để setup slice đơn giản.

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

Lỗi analyzer có kiểu trả HTTP 500 / `ANALYSIS_FAILED`; lỗi ngoài dự kiến trả HTTP 500 / `INTERNAL_ERROR`. Response không đưa exception detail hoặc input nhạy cảm ra ngoài.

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
5. Vào **Proxy → HTTP History**, chọn dòng vừa có response → right-click → **Send to Infinite Monkey** (có thể nằm trong submenu Extensions tùy Burp).
6. Mở tab **Infinite Monkey**: thấy job chuyển Queued → Analyzing → Completed; chọn job để xem kết quả. Click hàng để xem evidence và chi tiết. Output cũng ghi số finding.
7. Chọn ba dòng có response bằng Ctrl/Shift, gửi cùng lúc: nhận ba job riêng, mỗi job có số finding của nó. Backend vẫn nhận ba POST riêng.
8. Tắt backend và gửi lại một dòng: thấy status lỗi/Errors, UI vẫn thao tác được. Bật lại backend, chủ động gửi lại để có kết quả; refresh trang không tự chạy analysis.
9. Dòng chưa có response/body quá giới hạn chuyển Failed. Queue đầy báo số rejected, không tự retry. Unload đóng worker/client và ngăn UI update tiếp.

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
.\.venv\Scripts\python.exe -m pytest backend/tests -q
.\.venv\Scripts\python.exe -m ruff check backend
.\.venv\Scripts\python.exe -m ruff format --check backend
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
- Giữ schema map của plan: header/parameter trùng key giữ giá trị cuối; chưa bảo toàn duplicate/cross-location parameter.
- Body dùng biểu diễn chuỗi của Montoya; chưa hỗ trợ phân tích binary hoặc xử lý encoding chuyên sâu. Body vượt giới hạn bị bỏ cả transaction, không cắt âm thầm.
- Chưa có preprocessing/redaction đầy đủ: HTTP data của các transaction đã chọn được chuyển sang backend. Dùng fixture/lab cho slice này; log không in raw traffic.
- Chưa có persistence, benchmark hoặc logic injection/authentication/authorization.
- Kết quả kiểm thử và phần nghiệm thu Burp còn lại được ghi tại `plan/analysis_jobs_and_rules.md`.

API tham khảo khi implement: [Montoya HTTP handler](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/handler/HttpHandler.html), [response và initiating request](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/handler/HttpResponseReceived.html), [FastAPI error handling](https://fastapi.tiangolo.com/tutorial/handling-errors/).

## RuleAnalyzer v0.0

Mặc định `ANALYZER_MODE=rule`. Để chạy lại mock, đặt `$env:ANALYZER_MODE = "mock"` trước khi khởi động backend; đổi về `rule` để dùng baseline thật. `.env` không tự được load.

- Missing Content-Security-Policy: chỉ kiểm tra header enforcing không rỗng trên HTML.
- Missing/invalid X-Content-Type-Options: kiểm tra nosniff trên HTML.
- Server version disclosure: tìm tên/version trong Server header.
- Reflected input (unverified): parameter dài ít nhất 3 ký tự xuất hiện nguyên văn trong HTML; không xác nhận XSS.
- Verbose server error indicator: một số marker traceback/SQLSTATE; cần kiểm tra thủ công vì có thể là ví dụ tài liệu.

JSON không bị gán lỗi thiếu CSP theo rule HTML này. CSP meta, tính hiệu quả của policy, encoding/context và script execution chưa được xác minh. Chi tiết giả định: `plan/analysis_jobs_and_rules.md`.

Job Failed hiển thị nguyên nhân trong detail. Kết quả rỗng vẫn Completed với Findings=0. Lịch sử ở bộ nhớ, giữ khoảng 1000 job và ưu tiên giữ job chưa kết thúc; unload mất lịch sử.

Test Java ↔ backend thật mặc định kỳ vọng rule mode. Nếu chạy mock, thêm `"-Dbackend.mode=mock"` bên cạnh `"-Dbackend.integration=true"`.
