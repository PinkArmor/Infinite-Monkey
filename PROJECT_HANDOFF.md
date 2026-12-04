# Infinite Monkey — Tài liệu Bàn giao & Toàn cảnh Đồ án

Tài liệu này tổng hợp toàn bộ kiến trúc, phân công thành viên, các thành phần đã hoàn thành, những phần còn thiếu/chưa nối, hướng dẫn môi trường **WSL + Burp Suite Pro trên Windows**, và các bước cần làm tiếp để bất kỳ phiên **Gemini** hoặc thành viên nào sau này chỉ cần đọc file này là có thể nắm bắt và phát triển tiếp ngay.

---

## 1. Tổng quan đồ án & Kiến trúc cốt lõi

**Infinite Monkey** là hệ thống hỗ trợ kiểm thử bảo mật ứng dụng web bán tự động tích hợp **Burp Suite Pro (Montoya API 2025.2 / Java 21)** + **FastAPI Backend (Python 3.12)** + **Local LLM (`qwen3.5:2b` qua Ollama)** + **FAISS RAG (`IndexFlatIP` + `BAAI/bge-small-en-v1.5`)**.

### Quy tắc kiến trúc bắt buộc (`INFINITE_MONKEY_RULES.md`)
1. **Chia phương pháp theo nhóm lỗ hổng**:
   - **Injection** (XSS, SSTI, SQLi, NoSQLi, OS Command Injection, XXE): dùng **Rule + Prompt** hướng dẫn LLM. **Không dùng retrieval/FAISS**.
   - **Authentication & Broken Access Control**: dùng **RAG (`LogicIndex` trên FAISS `IndexFlatIP` + `BAAI/bge-small-en-v1.5`) + LLM** để tăng true positive.
2. **Đóng băng hợp đồng v0.0 (`/api/v1/analyze` và `Finding`)**:
   - Không sửa schema của `POST /api/v1/analyze` hay `Finding` DTO cho các family mới; các active/RAG family đi qua route riêng (`/api/v1/triage` để gợi ý trong Security Test Planner + route `/api/v1/<family>/*`).
   - Không tạo `backend/app/infrastructure/vectorstore/`.
   - Không bật `RAGAnalyzer` trên `/api/v1/analyze`.
3. **An toàn Active Testing & Logging**:
   - Chính sách target hiện tại:
     - `xxe_active_service.py` (cùng `authentication_active_service.py` / `authorization_active_service.py`) **chỉ chạy loopback** (`target_allowed` / `XXE_TARGET_NOT_LOOPBACK`) và **không** thêm probe đọc file cục bộ (`file:///etc/passwd`) theo quy định trong `INFINITE_MONKEY_RULES.md` & `docs/xxe_active_testing.md`.
     - `jwt_oauth_active_service.py` và `context_access_active_service.py` dùng `is_loopback_or_academy(url)` trong `authorization_target_policy.py`: chỉ chấp nhận loopback (`http`/`https`) và `https://*.web-security-academy.net` (từ chối mọi domain ngoài khác).
     - `command_injection_active_service.py` chấp nhận HTTP/HTTPS target.
   - Luôn yêu cầu xác nhận người dùng trước khi chạy probe, và tách riêng bước **Confirm Execution (replay)**.
   - Qwen chỉ được **chọn** từ allowlist (input/probe/candidate/variant/logic_id do backend dựng sẵn) và phải **ground** bằng chứng nguyên văn từ `observation`; LLM **không bao giờ** tự sinh payload hay URL tùy ý để gửi thẳng ra mạng.
   - Không log raw traffic, `Authorization`, `Cookie`, password, JWT thô, secret hoặc full query string.

---

## 2. Phân công thành viên & Trạng thái hiện tại

Nguồn quy ước chính thức: bảng Assignment trong `INFINITE_MONKEY_RULES.md` (và `docs/team_handoff.md`, `docs/adr/002-rag-scope-and-next-injection-family.md`).

| Thành viên | Injection (Rules & Prompts) | Authentication (RAG & LLM) | Broken Access Control (RAG & LLM) |
|---|---|---|---|
| **Nguyễn Hồng Giáp** (`B22DCAT103`) | XSS, SSTI | Password-based, session & persistent session | Horizontal, IDOR |
| **Đặng Đức Tài** (`B22DCAT251`) | SQL injection, NoSQL injection | MFA/2FA, account recovery & password reset | Vertical |
| **Nguyễn Thanh Sơn** (`B22DCAT247`) | OS command injection, XXE | JWT, OAuth 2.0 | Context-dependent |

### 2.1. Phần của Nguyễn Thanh Sơn (`B22DCAT247`) — ĐÃ HOÀN THIỆN & PUSH TRÊN NHÁNH `feature/son-injection-active-testing`

1. **Injection — OS Command Injection & XXE** (Active Testing):
   - **Backend**:
     - `backend/app/api/command_injection_active.py`, `backend/app/services/command_injection_active_service.py` (tự liệt kê query/form/JSON, baseline mới + 2 probe output; bổ sung `posix_ampersand_comment_printf` `&printf '%s' '{left}''{right}' #` trong `PROBES` cho injection giữa lệnh; nếu chưa xác nhận thì chạy tối đa 3 cặp timing/control delay 1s, ngân sách tối đa 9 request; Qwen chọn input/probe hoặc fallback rule qua `COMMAND_INJECTION_PLANNER=qwen|rule`).
     - `backend/app/api/xxe_active.py`, `backend/app/services/xxe_active_service.py` (tạo plan liệt kê XML text/tail/attribute, user chọn text location rồi chạy tối đa 4 request loopback: baseline + internal-entity control + 2 external-entity probe với random callback token; **giữ nguyên loopback-only & không đọc file cục bộ** theo `docs/xxe_active_testing.md`).
   - **Labs & Evaluation & Tests**:
     - `backend/labs/command_injection.py` (port `9003`), `backend/labs/command_injection_holdout.py`, `backend/labs/command_injection_windows.py` (port `9005`), `backend/labs/xxe.py`.
     - `backend/scripts/evaluate_command_injection_active.py`.
     - `backend/tests/test_command_injection_active.py`, `backend/tests/test_xxe_active.py`.
2. **Authentication — JWT & OAuth 2.0** (`jwt_oauth` — tách riêng, không đụng corpus `authentication/` của Giáp):
   - **Corpus & FAISS**: `backend/data/knowledge/jwt_oauth/` (**17 notes** `LOGIC-JWT-001`..`009`, `LOGIC-OAUTH-001`..`008`), build bởi `backend/scripts/build_jwt_oauth_index.py` -> `backend/data/indexes/jwt_oauth/`.
   - **RAG Pipeline & Eval**:
     - `backend/app/rag/jwt_oauth_query.py` (trích xuất JWT ở header/cookie/query/form/JSON + OAuth params, redact secret/chữ ký/token thô).
     - `backend/app/rag/jwt_oauth_retrieval.py` (lazy load `LogicIndex`), `jwt_oauth_prompt.py`, `jwt_oauth_analysis_service.py`, `jwt_oauth_active_prompt.py`.
     - `backend/app/rag/jwt_oauth_eval.py` & `backend/scripts/evaluate_jwt_oauth_rag.py` -> đã đo retrieval trên 9 positive + 2 negative cases: **Hit@1 = 0.3333, Hit@3 = 0.8889, Hit@5 = 1.0, MRR = 0.6204**.
   - **Active Service, Lab & API**:
     - `backend/app/domain/models/jwt_oauth_active.py`, `backend/app/services/jwt_oauth_active_service.py`, `backend/app/api/jwt_oauth.py` (6 route: `/api/v1/jwt-oauth/retrieve`, `/analyze`, `/active/plan`, `/active/runs`, `/active/runs/{run_id}`, `/active/runs/{run_id}/confirm`).
     - Tương thích PortSwigger Academy (commit `fa9c98b`): chấp nhận `https://*.web-security-academy.net` qua `is_loopback_or_academy`, nâng cấp claim `sub="administrator"` trong `_elevated_payload`, kiểm tra offline secret yếu (`_discover_weak_hmac_secret` với `secret1`, `secret`, `changeme`, v.v.), và nhận diện phản hồi HTML / redirect của Academy (`Admin panel`, `Your username is: administrator`, `/admin/delete`, tránh false positive với `"admin interface only available"`).
     - Hỗ trợ: `jwt_alg_none`, `jwt_unverified_signature`, `jwt_weak_hmac_or_alg_confusion`, `jwt_header_injection`, `jwt_claim_validation`, `oauth_redirect_uri_bypass`, `oauth_missing_state_csrf`, `oauth_code_pkce_replay`, `oauth_scope_client_trust`.
     - Loopback lab: `backend/labs/jwt_oauth.py` (port `9007`, có `/tokens/demo`, các cặp `/vulnerable/...` & `/patched/...`, kiểm tra one-time code & `POST /reset`).
     - Triage & Burp UI: `jwt_oauth` đã nối vào `bug_boundary_rule_catalog.json`, `bug_boundary_service.py`, `triage.py`, `ssti_signals.py`, `JobAction.java`, `AiHttpClient.java`, `AnalysisJob.java`, `AnalysisSubmissionService.java`, `SecurityTestDialog.java` (`JWT & OAuth Review`), `InfiniteMonkeyTab.java`, `XssReport.java` (`Report JWTOAUTH-...`).
   - **Tests**: `backend/tests/test_jwt_oauth_rag.py`, `backend/tests/test_jwt_oauth_active.py`, và test Java trong `AiHttpClientTest.java`, `AnalysisSubmissionServiceTest.java`, `InfiniteMonkeyTabTest.java`.
3. **Broken Access Control — Context-Dependent Access Control** (`context_access_control` — tách riêng khỏi Horizontal IDOR của Giáp và Vertical của Tài):
   - **Corpus & FAISS**: `backend/data/knowledge/context_access_control/` (**15 notes** `LOGIC-CTX-001`..`015`), build bởi `backend/scripts/build_context_access_control_index.py` -> `backend/data/indexes/context_access_control/`.
   - **RAG Pipeline & Eval**:
     - `backend/app/rag/context_access_query.py`, `context_access_retrieval.py`, `context_access_prompt.py`, `context_access_analysis_service.py`, `context_access_active_prompt.py`.
     - `backend/app/rag/context_access_eval.py` & `backend/scripts/evaluate_context_access_rag.py` -> đã đo retrieval trên 9 positive + 2 negative cases: **Hit@1 = 0.8889, Hit@3 = 1.0, Hit@5 = 1.0, MRR = 0.9444**.
   - **Active Service, Lab & API**:
     - `backend/app/domain/models/context_access_active.py`, `backend/app/services/context_access_active_service.py`, `backend/app/api/context_access.py` (6 route `/api/v1/context-access/*`).
     - Tương thích PortSwigger Academy (commit `fa9c98b`): mở `is_loopback_or_academy`, sinh candidate cho path `_ADMIN_PATH_MARKERS` (`admin`, `admin-roles`, `delete`, `upgrade`, `downgrade`), thêm biến thể `-v3` (`GET /` kèm `X-Original-URL`/`X-Rewrite-URL` giữ nguyên query string và `Referer: {origin}/admin-roles`), sửa `candidate.mutations` trả đủ toàn bộ variant để planner chọn được `-v2`/`-v3`, và nhận diện HTML/302 Academy.
     - 5 nhóm cơ chế: `context_workflow_step_skip`, `context_state_transition_bypass`, `context_referer_origin_trust`, `context_route_or_method_override`, `context_client_attribute_trust`.
     - Loopback lab: `backend/labs/context_access.py` (port `9008`).
     - Triage & Burp UI: `context_access_control` đã nối đầy đủ (`Context-Dependent Access Control`, `CTXAC-...`, `infinite-monkey-context-access-report.pdf`), không cướp route `/orders/...?account_id=...` (`authorization_logic`) hay `/login` (`authentication_logic`).
   - **Tests**: `backend/tests/test_context_access_rag.py`, `backend/tests/test_context_access_active.py`, và test Java tương ứng.

### 2.2. Phần của Nguyễn Hồng Giáp (`B22DCAT103`) — Đã có sẵn rất đầy đủ trên nhánh
- **XSS & SSTI**: `RuleAnalyzer`, `LLMAnalyzer` (`ANALYZER_MODE=llm`), `LLMContextAnalyzer` (`ANALYZER_MODE=llm_context`), `xss_active_service.py`, `xss_browser_verification_service.py`, `xss_bypass_service.py`, `ssti_active_service.py`, labs (`labs/xss/`, `labs/ssti/`).
- **Authentication Logic** (Password-based & Session): `backend/data/knowledge/authentication/` + `backend/data/indexes/authentication/`, `auth_*.py`, `authentication_active_service.py`, `/api/v1/authentication/*`, `labs/authentication/`.
- **Horizontal IDOR** (`authorization_logic`): `backend/data/knowledge/authorization/` + `backend/data/indexes/authorization/`, `authorization_*.py`, `authorization_active_service.py`, `/api/v1/authorization/*`, `labs/authorization/`.
- **Chú ý thiếu ở phần Giáp (tùy chọn)**: `README.md` có ghi chú `llm_context` cho XSS vẫn còn false positive với literal reflection và chưa đo chính xác cuối; `LLM-02` planner mới nằm ở `eval`/`scripts` (`scripts/llm02_*.py`) chứ chưa nối vào Burp UI; `tests/test_compare_runtimes.py` cần runtime Windows (`php.exe`, `ruby.exe`) nên lỗi khi chạy trong WSL.

### 2.3. Phần của Đặng Đức Tài (`B22DCAT251`) — NHỮNG GÌ ĐÃ CÓ & NHỮNG GÌ CÒN THIẾU

Đã có:
- 5 passive analyzer classes trong `backend/app/infrastructure/analyzers/` (`registry.py`):
  - `injection/sql_injection.py` (`SqlInjectionAnalyzer`)
  - `injection/nosql_injection.py` (`NoSqlInjectionAnalyzer`)
  - `authentication/mfa.py` (`MfaAnalyzer`)
  - `authentication/password_reset.py` (`PasswordResetAnalyzer`)
  - `access_control/vertical.py` (`VerticalAccessControlAnalyzer`)
- Chúng chạy qua `ANALYZER_MODE=family` (`CompositeAnalyzer([RuleAnalyzer(), suite])`) và prompt tĩnh trong `backend/app/prompts/` khi bật `FAMILY_REVIEW=llm`.
- Các remote branch của Tài vẫn còn trên origin: `remotes/origin/fix/tai-progress-hardening`, `remotes/origin/integration/demo-tai-families`.

**Còn thiếu / Cần hoàn thiện nếu tích hợp tiếp phần Tài:**
1. **RAG corpus + FAISS index riêng cho 3 họ cần RAG của Tài (`mfa`, `password_reset`, `vertical_access_control`)**:
   - Hiện `main.py` gọi `build_family_suite(..., llm_client=family_review_client())` mà **không truyền `retriever`**, đồng thời chưa có thư mục `backend/data/knowledge/` và `backend/data/indexes/` cho 3 họ này.
   - Theo `INFINITE_MONKEY_RULES.md`: cần tạo corpus/index riêng cho `mfa`, `password_reset`, `vertical_access_control` (tuyệt đối không ghi vào `backend/data/knowledge/authentication/`), rồi gắn qua tham số `retriever` của `FamilyAnalyzer` (hoặc tạo router RAG + active riêng nếu đưa lên Security Test Planner của Burp).
2. **Burp UI / Security Test Planner**:
   - Trong `backend/app/services/bug_boundary_rule_catalog.json`, `mfa`, `password_reset`, và `vertical_access_control` hiện vẫn có `support_status: "planned"` (chỉ hiện review hint, chưa bấm chạy được trong `SecurityTestDialog.java`).
   - `sql_injection` và `nosql_injection` chưa có rule/flow chọn riêng trong `SecurityTestDialog.java` / active plan.

---

## 3. Các vấn đề toàn cục / Khoảng trống còn lại trong repo

1. **Frozen OpenAPI Contract Drift (`tests/test_frozen_contract.py::test_openapi_matches_frozen_v00_contract`)**:
   - File `docs/contracts/analyze-v0.0.openapi.json` vẫn giữ enum `BugBoundary.suggested_family` cũ chỉ gồm `["xss", "ssti", "authentication_logic", "authorization_logic"]`.
   - Ngay từ commit `169964d` trên nhánh gốc (khi thêm `os_command_injection` và `xxe`), snapshot này chưa được cập nhật; nay có thêm `jwt_oauth` và `context_access_control`.
   - Phần `/api/v1/analyze` và `Finding` **không hề thay đổi** (`test_all_enabled_analyzers_obey_the_same_wire_contract` và `test_analyzer_extension_boundary` vẫn pass).
   - **Cần làm khi chuẩn bị merge/release**: Thống nhất cả nhóm xem có cập nhật lại `docs/contracts/analyze-v0.0.openapi.json` (chỉ phần schema `BugBoundary`) hay tách schema `BugBoundary` khỏi test đóng băng `/api/v1/analyze`.
2. **Đánh giá end-to-end với Qwen thật (`--with-llm`)**:
   - Đã chạy và verify FAISS retrieval cho cả `jwt_oauth` và `context_access_control`, cũng như test unit với mock LLM + lab thật (`TestClient(lab_app)`).
   - Chưa chạy script `--with-llm` đầy đủ để đo **end-to-end hypothesis precision/grounding rate** trên `qwen3.5:2b` thật (có thể chạy bất kỳ lúc nào khi Ollama đang bật bằng `/tmp/infinite-monkey-venv/bin/python -m scripts.evaluate_jwt_oauth_rag --with-llm` và `evaluate_context_access_rag --with-llm`).
3. **Lab / Test phụ thuộc file local & OS**:
   - `tests/test_xss_lab_sheet.py`: fail vì `plan/xss_portswigger.md` nằm trong `.gitignore`, không có trong bản clone mới.
   - `tests/test_compare_runtimes.py`: `labs/authentication/supervisor.py` tìm `ruby.exe` và `php.exe` (Windows tools) nên bị error setup khi chạy pytest trong WSL Linux.
   - `burp-extension` `BackendIntegrationTest`: có 4 test integration mặc định bị skip khi chạy `mvnw.cmd test` offline (cần backend sống + env flag tương ứng nếu muốn chạy live).
4. **Chưa merge lên `main`**:
   - Toàn bộ phần hoàn thiện Command Injection/XXE, JWT & OAuth 2.0, Context-Dependent Access Control (`d0fb1a2`) và nâng cấp tương thích PortSwigger Academy (`fa9c98b`) đã được commit và push lên `origin/feature/son-injection-active-testing`, hiện chỉ còn chờ test demo thực tế và review để merge vào `main`. (Hai file báo cáo cá nhân `Giáp.docx`, `Sơn.docx` đang giữ untracked ở local).
5. **Giới hạn hiện tại khi demo trên PortSwigger Web Security Academy**:
   - Đã chạy được tốt trên các bài Academy thuộc nhóm **OS Command Injection (in-band)**, **JWT** (`alg=none`, chữ ký không kiểm tra, weak HMAC secret như `secret1`, `kid` traversal), và **Access Control** (`X-Original-URL` trên `/` hoặc `/public/info`, `Referer` giả mạo `/admin` hoặc `/admin-roles`, HTTP method override).
   - **XXE trên Academy**: chủ động **không hỗ trợ** vì quy tắc repo khóa `xxe_active_service.py` ở loopback và cấm payload đọc file cục bộ (`file:///etc/passwd`); nên demo XXE trên lab loopback `labs/xxe.py`.
   - **JWT `jwk` header injection / `jku` SSRF / SQLi-over-`kid`**: chỉ mới dựng biến thể `kid=../../../../dev/null`; các kịch bản cần RSA self-signed `jwk` hoặc host remote JWKS chưa triển khai.
   - **Blind Command Injection time-based**: hiện dùng cố định `;sleep 1` (chưa thêm `#` comment trailing args và delay 1s có thể nhạy với jitter mạng Internet thật).

---

## 4. Bản đồ thư mục & Các endpoint chính

### 4.1. Backend (`backend/`)
- `app/main.py`: Composition root (`ANALYZER_MODE=rule|mock|llm|llm_context|family`, `COMMAND_INJECTION_PLANNER=qwen|rule`).
- Target policy (`app/services/authorization_target_policy.py`): `target_allowed` (loopback-only cho authorization/auth legacy) và `is_loopback_or_academy` (loopback + `https://*.web-security-academy.net` cho `jwt_oauth_active_service.py` và `context_access_active_service.py`).
- Routers trong `app/api/`:
  - `analyze.py`: `POST /api/v1/analyze` (frozen contract).
  - `triage.py`: `POST /api/v1/triage` (Bug Boundary + technology summary + Qwen disambiguation).
  - `xss_active.py`, `xss_bypass.py`, `ssti_active.py`, `command_injection_active.py`, `xxe_active.py`.
  - `authentication.py`, `authentication_active.py` (`/api/v1/authentication/*`).
  - `authorization.py`, `authorization_active.py` (`/api/v1/authorization/*`).
  - `jwt_oauth.py` (`/api/v1/jwt-oauth/{retrieve,analyze,active/plan,active/runs,active/runs/{run_id},active/runs/{run_id}/confirm}`).
  - `context_access.py` (`/api/v1/context-access/{retrieve,analyze,active/plan,active/runs,active/runs/{run_id},active/runs/{run_id}/confirm}`).
- Knowledge & Indexes (`backend/data/`):
  - `knowledge/authentication` & `indexes/authentication` (Giáp)
  - `knowledge/authorization` & `indexes/authorization` (Giáp — Horizontal IDOR)
  - `knowledge/jwt_oauth` & `indexes/jwt_oauth` (Sơn — 17 notes)
  - `knowledge/context_access_control` & `indexes/context_access_control` (Sơn — 15 notes)
- Labs (`backend/labs/`):
  - `command_injection.py` (`:9003`), `command_injection_windows.py` (`:9005`), `jwt_oauth.py` (`:9007`), `context_access.py` (`:9008`), `authentication/` (`:9010`), `authorization/` (`:9020`), `xxe.py`, `ssti/`, `xss/`.

### 4.2. Burp Extension (`burp-extension/`)
- Config (`ExtensionConfig.java`): đọc `AI_BACKEND_URL` (mặc định `http://127.0.0.1:8000/api/v1/analyze`), `AI_REQUEST_TIMEOUT_SECONDS` (mặc định `150`), `AI_MAX_BODY_BYTES` (mặc định `100000`).
- Luồng UI: `InfiniteMonkeyContextMenu.java` -> `AnalysisSubmissionService.java` (gửi `/api/v1/triage`) -> `BugBoundaryPanel.java` -> `SecurityTestDialog.java` (chọn 1 trong 8 family `supported_now`: XSS, OS Command Injection, XXE, SSTI, Authentication Logic, JWT & OAuth Review, Horizontal IDOR Review, Context-Dependent Access Control) -> `InfiniteMonkeyTab.java` -> `XssReport.java` (export Markdown & PDF).
- Shaded JAR đầu ra: `burp-extension/target/infinite-monkey-0.0.jar` (`maven-shade-plugin` relocate `com.google.gson` sang `vn.doan.internal.gson`).

---

## 5. Hướng dẫn Môi trường phát triển (WSL + Burp Pro Windows / Linux)

### 5.1. Hai Python venv trên máy WSL này
- **`/home/son/DATN/Infinite-Monkey/.venv`**: Venv nhẹ (FastAPI, httpx, uvicorn, pytest, ruff) — đủ để chạy các standalone lab (`labs/command_injection.py`, `labs/jwt_oauth.py`, `labs/context_access.py`). Không có `faiss`/`sentence-transformers`.
- **`/tmp/infinite-monkey-venv`**: Venv đầy đủ chứa cả `faiss` và `sentence-transformers` + `ruff` + `pytest`. **Dùng venv này để chạy backend `app.main:app`, build FAISS index, evaluate RAG, và chạy `pytest`**. (Lưu ý: nằm trong `/tmp/`, nếu reboot máy hoặc dọn `/tmp/` có thể cần tạo/cài lại từ `requirements.txt` + `faiss-cpu` + `sentence-transformers`).

### 5.2. Build & Test Burp Extension (Java 21)
- **Chạy Unit Test Java từ WSL bằng JDK 21 trên Windows**:
  ```bash
  cd /mnt/c && cmd.exe /c 'pushd \\wsl.localhost\kali-linux\home\son\DATN\Infinite-Monkey\burp-extension && set "JAVA_HOME=C:\Program Files\Java\jdk-21" && mvnw.cmd test' < /dev/null 2>&1
  ```
- **Lưu ý quan trọng khi đóng gói JAR (`maven-jar-plugin` trên WSL 9p)**:
  - Chạy `mvnw.cmd package` trực tiếp trên `\\wsl.localhost\...` sẽ gặp lỗi `Incorrect function` từ `maven-jar-plugin` trên filesystem 9p.
  - **Cách build chuẩn**: copy source `burp-extension` sang ổ NTFS Windows (vd `/mnt/c/Users/son/AppData/Local/Temp/im-build`), chạy `mvnw.cmd -DskipTests package`, rồi copy `target/infinite-monkey-0.0.jar` ngược về `burp-extension/target/infinite-monkey-0.0.jar`.
- **Chạy trên Linux (cho thành viên dùng Linux)**:
  - JAR chạy đa nền tảng trên cả Windows và Linux (chỉ cần JDK/JRE 17–21 gắn với Burp Suite Pro; UI Swing hoạt động bình thường trên Linux). Trên Linux có thể build trực tiếp bằng `./mvnw package` (nếu cần compile trên máy không phải 9p).

### 5.3. Lệnh chạy Backend, Ollama & Labs
1. **Ollama + `qwen3.5:2b`** (`http://127.0.0.1:11434`):
   ```bash
   OLLAMA_HOST=127.0.0.1:11434 OLLAMA_CONTEXT_LENGTH=4096 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 ~/.local/ollama/bin/ollama serve
   ```
2. **Backend FastAPI** (`http://127.0.0.1:8000`):
   ```bash
   cd /home/son/DATN/Infinite-Monkey/backend
   ANALYZER_MODE=llm_context COMMAND_INJECTION_PLANNER=qwen LLM_BASE_URL=http://127.0.0.1:11434 LLM_MODEL=qwen3.5:2b LLM_TIMEOUT_SECONDS=120 /tmp/infinite-monkey-venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
3. **Các Lab thử nghiệm**:
   - Command Injection lab (`:9003`): `uvicorn labs.command_injection:app --host 127.0.0.1 --port 9003`
   - JWT & OAuth lab (`:9007`): `uvicorn labs.jwt_oauth:app --host 127.0.0.1 --port 9007` (`GET /tokens/demo` để lấy sample token)
   - Context-Dependent Access Control lab (`:9008`): `uvicorn labs.context_access:app --host 127.0.0.1 --port 9008`

---

## 6. Kết quả kiểm thử đã quan sát gần nhất

- **Ruff (`backend/`)**: `ruff check .` & `ruff format --check .` pass (`276` files).
- **Bộ active testing trọng tâm** (`test_jwt_oauth_active.py`, `test_context_access_active.py`, `test_command_injection_active.py`, `test_xxe_active.py`): **37/37 passed** (gồm các test PortSwigger Academy mới).
- **Pytest toàn cục**: **1180 passed, 1 skipped**, kèm 3 mục ngoài scope/môi trường (`tests/test_compare_runtimes.py` 17 setup errors do thiếu binary Windows `php.exe`/`ruby.exe`; `tests/test_xss_lab_sheet.py` thiếu file gitignored `plan/xss_portswigger.md`; `tests/test_frozen_contract.py::test_openapi_matches_frozen_v00_contract` lệch `BugBoundary.suggested_family` enum).
- **Java Maven (`mvnw.cmd test`)**: `Tests run: 78, Failures: 0, Errors: 0, Skipped: 4` (`BackendIntegrationTest` skip 4 khi offline), shaded JAR build thành công tại `burp-extension/target/infinite-monkey-0.0.jar` (không sửa code Java ở đợt nâng cấp PortSwigger Academy `fa9c98b`).

---

## 7. Checklist khuyến nghị cho bước phát triển tiếp theo

1. Chạy `--with-llm` cho `evaluate_jwt_oauth_rag.py` và `evaluate_context_access_rag.py` để lưu kết quả eval end-to-end với `qwen3.5:2b` vào `backend/data/evaluations/`.
2. Thử nghiệm thực tế toàn bộ flow trên Burp Suite Pro với cả các lab loopback (`:9003`, `:9007`, `:9008`) lẫn các bài PortSwigger Academy tương thích (Proxy/Repeater -> Triage -> RAG Analyze -> Active Plan -> Run -> Confirm Execution -> Export PDF/Markdown).
3. Quyết định với cả nhóm về việc cập nhật `BugBoundary.suggested_family` trong `docs/contracts/analyze-v0.0.openapi.json` để pass `test_frozen_contract.py`.
4. Nếu team cần hoàn thiện phần của **Đặng Đức Tài**: bổ sung knowledge corpus + FAISS index cho `mfa`, `password_reset`, `vertical_access_control`, truyền retriever cho `FamilyAnalyzer` trong `main.py`, và/hoặc chuyển `support_status` từ `planned` sang `supported_now` kèm route + UI tương tự `jwt_oauth`/`context_access_control`.
5. Review trên nhánh `feature/son-injection-active-testing` trước khi merge vào `main`.
