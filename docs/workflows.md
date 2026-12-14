# Luồng làm việc chuẩn — family analyzers (phần của Tài)

Tài liệu này gom các luồng phải làm theo đúng thứ tự cho phần family analyzer, RAG và
đánh giá. Chi tiết weakness, evidence và tiêu chí xác nhận nằm ở
[family_analyzers.md](family_analyzers.md); quy tắc chung của repo ở
[INFINITE_MONKEY_RULES.md](../INFINITE_MONKEY_RULES.md).

| # | Luồng | Khi nào |
|---|---|---|
| 1 | Chuẩn bị môi trường | Máy mới / clone mới |
| 2 | Chạy backend + Burp | Demo, kiểm thử thủ công |
| 3 | Capture testcase từ lab | Mỗi khi cần số liệu độc lập |
| 4 | Đánh giá rule / LLM / RAG | Trước báo cáo tuần, sau mỗi thay đổi analyzer |
| 5 | Thêm hoặc sửa weakness / họ lỗ hổng | Phát triển analyzer |
| 6 | Cập nhật knowledge base | Bổ sung tri thức RAG |
| 7 | Kiểm tra trước commit và đẩy nhánh | Mỗi commit |
| 8 | Chuẩn bị báo cáo tuần | Cuối tuần |

---

## 1. Chuẩn bị môi trường

| Thành phần | Yêu cầu | Ghi chú |
|---|---|---|
| Python | **3.12** | Python 3.14 không build được `pydantic==2.11.7` |
| JDK | **21** | JDK 25 (Debian/WSL) lỗi Spotless và `--release 21` |
| Ollama | `qwen3.5:2b` | Chỉ cần cho chế độ `llm`/`rag` |
| Burp Suite | Hỗ trợ Montoya 2025.2 | Load `burp-extension/target/infinite-monkey-0.0.jar` |

Windows (PowerShell, từ thư mục gốc repo):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
cd burp-extension; .\mvnw.cmd spotless:check test package; cd ..
```

WSL/Linux:

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r backend/requirements.txt
cd burp-extension && JAVA_HOME=/path/to/jdk-21 sh ./mvnw spotless:check test package
```

Kiểm tra nhanh từ `backend/`: `python -m pytest tests -q` phải chỉ còn 7 lỗi đã biết của
`main` (snapshot contract cũ, file trong `plan/`, một test logging). Lỗi khác là lỗi thật.

## 2. Chạy backend + Burp

1. (Chỉ khi dùng LLM/RAG) bật Ollama:
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File backend/scripts/start_ollama.ps1`.
2. Chọn chế độ rồi chạy backend từ thư mục gốc:

   | Mục đích | Biến môi trường |
   |---|---|
   | Rule thuần (mặc định, không cần model) | `ANALYZER_MODE=family` |
   | Rule + review LLM | thêm `FAMILY_REVIEW=llm`, `LLM_BASE_URL`, `LLM_MODEL`, `LLM_TIMEOUT_SECONDS=120` |
   | Rule + LLM + RAG | `FAMILY_REVIEW=rag` (cùng các biến LLM) |
   | Chỉ vài họ | thêm `ANALYZER_FAMILIES=mfa,password_reset` |

   ```powershell
   $env:ANALYZER_MODE = "family"; $env:FAMILY_REVIEW = "rag"
   .\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
   ```

3. Trước khi mở Burp: `AI_BACKEND_URL=http://127.0.0.1:<port>/api/v1/analyze`,
   `AI_REQUEST_TIMEOUT_SECONDS=180` khi dùng LLM. Nếu cổng 8000 bận (WSL đang có service
   khác), đổi cổng và sửa `AI_BACKEND_URL` cho khớp.
4. Trong Burp: Proxy → HTTP history → chọn **một** request có response → right-click →
   **Send to Infinite Monkey** → xem Bug Boundary → **Run
   Security Test...**.

> Dialog cho chọn riêng XSS hoặc một trong năm family analyzer. Family được
> gửi tới `/api/v1/family/{family}/analyze`. Với MFA pre-auth bypass hoặc low/high
> role differential, chọn 2–10 item trong Proxy History → **Analyze selected sequence
> with Infinite Monkey...** → chọn family và gắn role nếu cần; request được gửi tới
> `/api/v1/sequence/analyze`. Xem [ADR 004](adr/004-family-dispatch-and-multi-request-analysis.md).

5. Đọc kết quả theo mức confidence ([family_analyzers.md](family_analyzers.md#2-output-finding)):
   ≥ 0.7 là bằng chứng xác định, 0.5–0.69 cần một bước kiểm chứng (cột "Xác nhận"),
   ≤ 0.4 là gợi ý. `Analysis incomplete` / `LLM review rejected` là lỗi phân tích, không
   phải lỗ hổng.

## 3. Capture testcase từ lab (số liệu độc lập)

Case hiện có được viết cùng analyzer nên chỉ là regression. Số liệu báo cáo phải đến từ
case chụp độc lập theo luồng sau.

1. Mở lab, bật Burp proxy, làm lab theo hướng dẫn **và** các thao tác bình thường.
2. Với mỗi bước liên quan trong HTTP history, tạo một file
   `backend/tests/fixtures/cases/<family>/<ID>.json` (định dạng ở README thư mục cases).
3. Gán nhãn **trước** khi chạy analyzer, theo bảng weakness và 6 quy tắc trong
   `backend/tests/fixtures/cases/README.md`. Không sửa nhãn cho khớp kết quả.
4. Thay cookie/token/mật khẩu thật bằng giá trị giả; chỉ giữ header analyzer đọc cùng
   `Host`, `Content-Type`.
5. Đặt id theo dải riêng để tách tập độc lập, ví dụ `MFA-L001` (L = lab capture).
6. Chạy `python -m pytest tests/test_case_fixtures.py -q`; case fail là FN/FP thật — ghi
   lại, không sửa analyzer trong cùng commit với case.

Lab gợi ý và nhãn mong đợi (cặp request/response chứa dấu hiệu):

| Họ | Lab PortSwigger | Request cần chụp | Weakness mong đợi |
|---|---|---|---|
| mfa | 2FA simple bypass | `POST /login` → 302 `/login2` + session | Session issued before second factor |
| mfa | 2FA broken logic | `POST /login` (Set-Cookie `verify=`), `POST /login2` với `verify=carlos` | MFA step trusts client-supplied account identifier; Low-entropy MFA code |
| mfa | 2FA bypass using a brute-force attack | `POST /login2` | Low-entropy MFA code (rate limit cần nhiều request) |
| password_reset | Password reset broken logic | `POST /forgot-password?temp-forgot-password-token=` có `username` | accepted without a token; trusts client-supplied account identifier |
| password_reset | Basic password reset poisoning | `POST /forgot-password` với Host bị đổi | Password reset poisoning via host header |
| password_reset | Password reset poisoning via middleware | `POST /forgot-password` với `X-Forwarded-Host` | Password reset poisoning via host header |
| password_reset | Password reset poisoning via dangling markup | `POST /forgot-password` với Host có port lạ | Password reset poisoning via host header |
| password_reset | Password brute-force via password change | `POST /my-account/change-password` | benign (có current-password) |
| nosql_injection | Detecting NoSQL injection | `GET /filter?category=Gifts'` và `Gifts'\|\|1\|\|'` | error-based indicator; JavaScript injection payload accepted |
| nosql_injection | Exploiting NoSQL operator injection to bypass authentication | `POST /login` JSON `$regex`/`$ne` | possible authentication bypass |
| nosql_injection | Exploiting NoSQL injection to extract data | `GET /user/lookup?user=...this.password...` | JavaScript injection payload accepted |
| nosql_injection | Exploiting NoSQL operator injection to extract unknown fields | `POST /login` với `$where`/operator lạ | error-based indicator / operator accepted |
| vertical_access_control | Unprotected admin functionality | `GET /robots.txt`, `GET /administrator-panel` | Administrative interface path disclosed; reachable without admin credentials (nếu không session) |
| vertical_access_control | Unprotected admin functionality with unpredictable URL | `GET /` (script lộ `/admin-...`) | Administrative interface path disclosed |
| vertical_access_control | User role controlled by request parameter | `GET /my-account` với `Admin=false`, `GET /admin` với `Admin=true` | Privilege level controlled by client-supplied value |
| vertical_access_control | User role can be modified in user profile | `POST /my-account/change-email` (trả `roleid`), bản có `"roleid":2` | Role attribute returned / accepted (mass assignment) |
| vertical_access_control | URL-based access control can be circumvented | `GET /` với `X-Original-URL: /admin` | Access control bypass via URL override header |

Mỗi lab cũng chụp ít nhất một cặp **benign** (đăng nhập bình thường, yêu cầu bị từ chối,
trang không liên quan) để đo FP.

## 4. Đánh giá rule / LLM / RAG

Chạy từ `backend/`, cùng một tập case cho cả ba chế độ:

Trong phần Tài, RAG chỉ áp dụng cho MFA, Password Reset và Vertical Access Control.
SQLi/NoSQLi giữ rule/prompt khi dùng `--rag`; không diễn giải kết quả của hai family
này là cải thiện nhờ retrieval. Bộ truy vấn retrieval hiện có 34 câu cho ba family RAG.

```powershell
..\.venv\Scripts\python.exe -m app.evaluation -v --json results-rule.json
..\.venv\Scripts\python.exe -m app.evaluation -v --json results-llm.json --llm app.infrastructure.llm.family_review:ollama_findings_client
..\.venv\Scripts\python.exe -m app.evaluation -v --json results-rag.json --llm app.infrastructure.llm.family_review:ollama_findings_client --rag
..\.venv\Scripts\python.exe -m app.rag.evaluate -v
```

- Chỉ đánh giá một họ: thêm `--family mfa`.
- Bảng in ra: TP, FP, FN, TN, `err` (case lỗi), `diag` (finding chẩn đoán), precision,
  recall, F1, thời gian trung bình/lớn nhất; dòng đầu ghi `mode` và số lần gọi LLM.
- `diag` cao ở chế độ LLM nghĩa là Qwen hay trả output sai schema/grounding → xem
  `-v`, sửa prompt, chạy lại.
- `app.rag.evaluate` đo truy xuất (hit@1, hit@3, MRR); test hồi quy yêu cầu hit@3 ≥ 0.95,
  MRR ≥ 0.85 trên toàn bộ query.
- Ghi rõ tập case đã dùng (regression hay lab độc lập) cạnh mọi con số.

### Thực nghiệm offline của Tài

Các file cũ mặc định là `dataset=regression`. Capture thật cần metadata nguồn như
hướng dẫn trong `backend/tests/fixtures/cases/README.md`. Dùng `--dataset` để lọc
riêng; tập lab rỗng sẽ báo lỗi, không tự lấy regression thay thế.

```bash
# Chạy ngay, không cần Ollama; output nằm trong plan/ đã được ignore.
../.venv/bin/python -m app.evaluation.compare \
  --dataset regression --modes rule \
  --out-dir ../plan/tai-evaluation/offline-rule

# Sau khi đã nhập capture độc lập, đánh giá riêng tập này.
../.venv/bin/python -m app.evaluation.compare \
  --cases-dir ../plan/tai-cases --dataset lab_capture --modes rule \
  --out-dir ../plan/tai-evaluation/lab-rule
```

Mỗi run ghi `results.json` và `summary.csv`, gồm hash dataset (ràng buộc cả nhãn
và HTTP transaction), nguồn dữ liệu, chế độ thực tế từng family, TP/FP/FN/TN,
diagnostics, exact-match cases và latency trung bình/median/p95/max. TP/FP/FN đếm
theo weakness; TN đếm theo case, không gộp để tính accuracy kiểu confusion matrix.
Diagnostic/error không phải kết quả kiểm thử benign thành công. F1 bằng 0 khi có
FP/FN nhưng không có TP; chỉ để null khi hoàn toàn không có mẫu số.

Khi có model, chạy cùng snapshot bằng `--modes rule llm rag --llm
app.infrastructure.llm.family_review:ollama_findings_client`. Mỗi mode nhận cùng
dataset đã đọc vào bộ nhớ; SQLi/NoSQLi được ghi `actual_mode=llm` ở lượt yêu cầu
RAG. Mặc định chỉ chạy rule; không có lời gọi model ẩn. Dùng thư mục output mới
cho mỗi lần chạy. Kết quả test bằng fake model chỉ kiểm tra wiring, không phải
thực nghiệm LLM. Lượt hiện tại tạm bỏ qua LLM theo yêu cầu của Tài.

### Embedding và retrieval hoàn chỉnh của Tài

BM25 mặc định vẫn chạy bằng dependency cơ bản. Để dùng embedding CPU, cài thêm
dependency tùy chọn và chuẩn bị model trước khi chạy. Model cache nằm ngoài repo tại
`~/.cache/infinite-monkey/embeddings`; có thể đổi bằng `RAG_EMBEDDING_CACHE`.

```bash
# Từ root repository:
uv pip install --python .venv/bin/python -r backend/requirements-rag.txt
cd backend
../.venv/bin/python -m app.rag.dense --prepare

# Đánh giá retrieval thật, không cần Ollama/LLM:
../.venv/bin/python -m app.rag.evaluate --backend dense
../.venv/bin/python -m app.rag.evaluate --backend hybrid

# Chọn bộ truy xuất cho năm family (mặc định bm25):
export RAG_RETRIEVER=hybrid
# Áp dụng cho trường `knowledge` của các route family/sequence/probe, cho
# FAMILY_REVIEW=rag và cho evaluator --rag.
```

`app.rag.evaluate --backend ... --json <file-moi.json>` xuất metric, ranking từng query,
hash corpus/query và phiên bản dependency embedding. Nó chạy ba phép đo: 107 truy vấn có
nhãn (`tests/fixtures/rag_queries.json`), truy vấn do analyzer dựng từ mọi fixture
`vulnerable` của năm họ, và các giao dịch ngoài phạm vi phải không được truy xuất
(`tests/fixtures/rag_out_of_scope.json`). So sánh BM25, dense và hybrid trên cùng bộ; không
đổi nhãn theo kết quả. FAISS chỉ tìm trong family yêu cầu. Retrieval dùng cache local; lỗi
model hoặc cấu hình sẽ báo lỗi, không lặng lẽ đổi sang BM25. Index được dựng một lần trong
mỗi process; thay corpus/model cần khởi động lại process.

Thêm hoặc sửa ghi chú: mỗi tệp `backend/app/rag/corpus/<family>/<ten>.md` có front matter
`family`, `title`, `sources` (ít nhất hai URL công khai), tùy chọn `weaknesses`, rồi đúng ba
mục `## Mechanism`, `## Trigger conditions`, `## Confirmation`. `tests/test_rag.py` kiểm
cấu trúc này và kiểm mọi weakness mà một họ có thể báo đều có ghi chú.

Test model thật (sau prepare):
`TAI_LIVE_EMBEDDING=1 HF_HUB_OFFLINE=1 ../.venv/bin/python -m pytest tests/test_dense_rag.py -q`.
Test này không gọi LLM. Nếu không cài dependency tùy chọn, test embedding được skip;
test rule và BM25 vẫn chạy bình thường.

## 5. Thêm hoặc sửa weakness / họ lỗ hổng

Checklist — một thay đổi chỉ xong khi đủ các mục:

1. **Analyzer**: `backend/app/infrastructure/analyzers/<domain>/<family>.py`, kế thừa
   `FamilyAnalyzer[F]`; khai báo `prompt_name`, `allowed_cwes`, `weaknesses`, `rag_topic`;
   cài `extract`, `is_relevant`, `rule_findings`. Tên weakness là hằng số đầu file.
2. **Đăng ký**: thêm key vào `FAMILY_ANALYZERS` trong `registry.py`.
3. **Prompt**: `backend/app/prompts/<family>.md` có đủ placeholder `{{weaknesses}}`,
   `{{context}}`, `{{transaction}}`, `{{features}}`, `{{candidates}}`; nói rõ điều đánh giá
   được và không đánh giá được từ một cặp request/response.
4. **Tài liệu**: thêm dòng vào bảng của họ trong [family_analyzers.md](family_analyzers.md)
   (CWE, severity, confidence, kích hoạt, xác nhận). `test_family_docs.py` sẽ fail nếu thiếu.
5. **Testcase**: ít nhất một case vulnerable cho mỗi weakness mới và một case benign cho
   FP dễ gặp nhất.
6. **Knowledge base**: mục `##` tương ứng trong corpus của họ và query có nhãn (luồng 6).
7. **Triage**: hint trong `backend/app/services/bug_boundary_rule_catalog.json`; chỉ đặt
   `supported_now` khi family có endpoint, Java dispatch và test tích hợp. Không sửa format
   các rule có sẵn.
8. **Không đổi** contract `/api/v1/analyze`, Finding, Java DTO; thay đổi kiểu đó cần ADR.

## 6. Cập nhật knowledge base

1. Sửa/thêm file `backend/app/rag/corpus/<family>/<name>.md`: front matter `family`,
   `title`, danh sách `sources` (URL gốc); nội dung chia mục `## `, không có chữ trước mục
   đầu, mỗi mục ≤ ~1200 ký tự (dài hơn sẽ bị tách theo đoạn).
2. Viết bằng lời của mình, mỗi mục nêu: cơ chế lỗi, bằng chứng nhìn thấy trong một
   capture, cách xác nhận, cách sửa. Không chép nguyên văn tài liệu nguồn.
3. Thêm query vào `backend/tests/fixtures/rag_queries.json`: một query `weakness` (đúng
   tên weakness) và một `question` (lời tester), `expected` là chunk id
   `<family>/<file>#<slug-heading>`.
4. Chạy `python -m app.rag.evaluate -v` và `pytest tests/test_rag.py -q`. Không chỉnh
   corpus chỉ để một query lên hạng — sửa nội dung cho đúng và đầy đủ hơn.

## 7. Kiểm tra trước commit và đẩy nhánh

Từ `backend/`:

```powershell
..\.venv\Scripts\python.exe -m pytest tests -q
..\.venv\Scripts\python.exe -m ruff check <file đã sửa>
..\.venv\Scripts\python.exe -m ruff format --check <file đã sửa>
..\.venv\Scripts\python.exe -m app.evaluation
```

- Chỉ lint/format file mình sửa; không format lại file của maintainer.
- Khi sửa `bug_boundary_rule_catalog.json`: chạy thêm test Java ↔ FastAPI
  (`mvnw "-Dbackend.integration=true" "-Dbackend.url=..." test`).
- Commit theo Conventional Commits (`feat(mfa): ...`, `fix(nosqli): ...`, `docs: ...`),
  mỗi commit một việc.
- Chỉ commit và push lên nhánh `jayce-br`; người dùng tự tạo/merge PR. Không force-push
  khi chưa thống nhất.
- Ghi kế hoạch/báo cáo từng bước vào `plan/` (local, không lên GitHub); `docs/` chỉ chứa
  trạng thái đã chốt.

## 8. Chuẩn bị báo cáo tuần

1. Chạy luồng 4, lưu `results-*.json` và bảng in ra.
2. Ghi số liệu theo mẫu:

   | Họ | Tập case | Chế độ | TP | FP | FN | Precision | Recall | Thời gian TB | Lần gọi LLM |
   |---|---|---|---|---|---|---|---|---|---|

3. Nêu ảnh hưởng của RAG: so sánh `llm` và `rag` trên cùng tập; kèm hit@3/MRR truy xuất.
4. Liệt kê case FN/FP tiêu biểu (`-v`) và nguyên nhân (rule thiếu, cần nhiều request,
   LLM hallucination bị chặn ở grounding...).
5. Nêu việc tuần sau theo [kế hoạch](../README.md#family-analyzers-và-đánh-giá-nhánh-jayce-br)
   và các quyết định đang chờ nhóm (ADR 004).

## Xử lý sự cố thường gặp

| Hiện tượng | Nguyên nhân / cách xử lý |
|---|---|
| `Failed building wheel for pydantic-core` | Đang dùng Python 3.14 → tạo venv 3.12 |
| Maven: `release version 21 not supported` / Spotless `NoSuchMethodError` | Dùng JDK 21 (`JAVA_HOME`) |
| `address already in use` cổng 8000 | Cổng bị service khác chiếm → đổi cổng + `AI_BACKEND_URL` |
| Burp báo `UNKNOWN_BACKEND_ERROR` | Burp đang gọi nhầm server khác hoặc backend sai cổng |
| Finding `Analysis incomplete (FamilySuite)` | Ollama tắt hoặc lỗi model ở chế độ `llm`/`rag`; rule vẫn chạy |
| Finding `LLM review rejected (...)` | Output Qwen sai tên weakness/CWE hoặc trích location không có thật; kết quả rule vẫn hiện |
| Burp timeout ở chế độ LLM | Tăng `AI_REQUEST_TIMEOUT_SECONDS` (180) và `LLM_TIMEOUT_SECONDS` |
