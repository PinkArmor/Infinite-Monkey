# Tiến độ đồ án đến 10/12/2026

Cập nhật 21/11/2026. Hai mốc đối chiếu: `59c7e21` trên `origin/main` (merge của Nguyễn
Hồng Giáp, 19/11/2026) và nhánh cục bộ của Đặng Đức Tài `ee2db54` (11/11/2026, **chưa
push**). Mọi dòng dưới đây đọc từ code, test và git log. Mục nào không tìm được bằng
chứng trong repo thì ghi "không có bằng chứng", không ghi là xong.

Quy ước: **Xong** = có code/dữ liệu trong repo. **Dở** = có một phần, còn điểm chặn ghi
rõ. **Không có bằng chứng** = không có analyzer, prompt, corpus, case, route hay commit
nào tương ứng.

## Bảng 10 nhiệm vụ

| TT | Nhiệm vụ | Hạn | Đặng Đức Tài | Nguyễn Hồng Giáp | Nguyễn Thanh Sơn |
|---:|---|---|---|---|---|
| 1 | Khảo sát, phân tích yêu cầu, chọn công nghệ | 30/09 | Xong | Xong | — |
| 2 | Thiết kế kiến trúc, chuẩn hóa testcase | 07/10 | Xong | Xong | — |
| 3 | Injection Analyzer | 18/10 | Xong (SQLi, NoSQLi) | Xong (XSS, SSTI) | **Không có bằng chứng** (OS Command, XXE) |
| 4 | Authentication Analyzer | 28/10 | Xong (MFA, password reset) | Xong (password-based, session) | **Không có bằng chứng** (JWT, OAuth) |
| 5 | Broken Access Control Analyzer | 07/11 | Xong (vertical) | Xong (horizontal IDOR) | **Không có bằng chứng** (context-dependent) |
| 6 | Knowledge Base và RAG | 16/11 | Xong, đã merge vào nhánh riêng, **chưa push** | Xong | **Không có bằng chứng** |
| 7 | Hoàn thiện Extension và Backend | 23/11 | **Dở** — xem mục "Điểm chặn 1" | Xong (Burp, Montoya, report export) | **Không có bằng chứng** (REST API, job, lỗi backend) |
| 8 | Tích hợp end-to-end | 27/11 | **Dở** — 5 họ chưa gọi được từ Burp | Xong cho 4 họ của mình | — |
| 9 | Kiểm thử và đánh giá | 30/11 | **Dở** — số liệu chưa dùng được | **Dở** — bản nháp ghi "chưa điền số" | — |
| 10 | Viết và hoàn thiện báo cáo | 10/12 | **Dở** — phần của Tài chưa có trong bản nháp | Xong bản nháp 5 chương cho phần của mình | — |

## Mốc 19/11: Giáp đã push gì

Merge `59c7e21` gồm 3 commit, 451 file, +92.322/-833 dòng. Burp dialog nay mở trực tiếp
bốn họ: XSS, SSTI, Authentication Logic (password-based và session) và Horizontal IDOR.
Authentication và Authorization có corpus riêng ở `backend/data/knowledge/*/LOGIC-*.md`,
index FAISS `IndexFlatIP` với `BAAI/bge-small-en-v1.5` ở `backend/data/indexes/`, service
truy xuất `backend/app/rag/auth_retrieval.py` và `authorization_retrieval.py`, active
plan/run có chặn số lượt, confirm bằng HTTP replay, và export báo cáo Markdown/PDF. ADR
002 và ADR 004 đều được thêm Amendment 2026-11-18; `docs/team_handoff.md` được cập nhật
theo. Số lab anh ấy tự kê trong bản nháp: XSS 13/24, SSTI 4/7, IDOR ngang 3/5, cộng năm
lab authorization cục bộ, tất cả không tính lab Expert.

Hai điều cần biết kèm theo. Thứ nhất, năm họ passive của Tài **không nằm trong luồng mới
đó**: `FAMILY_ANALYZERS` trên `origin/main` vẫn đúng năm họ cũ, và bốn họ của Giáp đi
bằng router riêng, không qua `POST /api/v1/analyze`. Thứ hai, `backend/requirements.txt`
thêm `sentence-transformers==6.2.0`, `faiss-cpu==1.15.1` và `jinja2==3.1.6`;
`backend/app/rag/logic_index.py` import `sentence_transformers` ở mức module, nên **25
trong 60 module test không collect được** nếu chưa cài — kể cả `test_frozen_contract.py`.
Câu "mode rule không cần model, vector DB hoặc API key" trong README không còn đúng.

### Xác minh bằng test, 21/11

Sau khi cài ba gói mới vào `.venv` (uv, Python 3.12), chạy `pytest -q` trong `backend/`:

| Nhánh | Kết quả |
|---|---|
| `origin/main` (`59c7e21`) | 1130 passed, 1 failed, 1 skipped, **17 error** |
| cục bộ (`ee2db54`) | 1076 passed, **7 failed**, 2 skipped |
| sau merge (`a32021a`) | 1225 passed, 1 failed, 2 skipped, 17 error |

Sáu test contract đỏ trên nhánh cục bộ — `test_openapi_matches_frozen_v00_contract`,
`test_all_enabled_analyzers_obey_the_same_wire_contract`, `test_analyzer_extension_boundary`,
`test_injected_analyzer_and_nullable_bodies`, `test_llm_fake_integration` và
`test_ai11_error_contract` — **đã xanh trên `origin/main`**: Giáp sinh lại snapshot
`docs/contracts/analyze-v0.0.openapi.json` cho khớp `technologies` và `request_sent_at`.
Merge sẽ tự xóa nhóm lỗi này, không phải sửa tay.

Còn đỏ sau merge là hai nhóm.
`test_xss_lab_sheet.py::test_sheet_covers_every_lab_in_the_plan_file` đỏ ở cả hai nhánh vì
nó đọc `plan/xss_portswigger.md`, mà `plan/` là thư mục local không commit — test này
không bao giờ xanh trên một bản clone sạch, cần đưa sheet vào repo hoặc cho test skip khi
thiếu file. 17 error trong `test_compare_runtimes.py` đến từ fixture `runtimes()` gọi
`RuntimeSupervisor().start()`: máy này thiếu `dotnet` (php, node, java, go, ruby đều có),
và fixture raise `StopIteration` thay vì skip nên cả module đổ lỗi thay vì bỏ qua.

## Nhánh của Tài: đã merge, chưa push

Nhánh cục bộ đã rời `origin/main` từ `9726057` (merge PR #2, 18/10). 11 commit chưa push
gồm toàn bộ phần RAG của Tài (`app/rag/bm25.py`, `dense.py`, `knowledge.py`, `scope.py`,
`evaluate.py`, corpus 5 họ), phân tích theo chuỗi request cho MFA và vertical, import lab
capture, export evaluation, cộng ba commit tài liệu workflow. Kết quả đo 11/11 ở
`plan/tai-evaluation/20261111-rule-offline/`: 5 họ, 72 case, 45 TP / 27 TN / 0 FP / 0 FN
ở mode `rule`; retrieval hybrid hit@1 0,971 và MRR 0,980 trên 34 query.

Merge đã thực hiện ngày 21/11 trong commit `a32021a`: ba xung đột `INFINITE_MONKEY_RULES.md`,
`README.md` và `backend/app/rag/__init__.py` được giải theo hướng hợp nhất, bỏ ba câu đã cũ
trên `origin/main` (rằng `FAMILY_REVIEW` không có mode RAG, rằng `main.py` chưa truyền
retriever, và lệnh tạo `infrastructure/vectorstore/`). `backend/app/main.py` tự merge được.
Nhánh vẫn **chưa push**. Merge cũng làm lộ một quyết định còn mở: trong cùng package
`backend/app/rag/` hiện có **hai stack RAG độc lập** làm cùng một việc với cùng model
`bge-small-en-v1.5` và cùng FAISS — của Tài (bm25 + dense + scope theo họ, corpus
markdown trong `app/rag/corpus/`) và của Giáp (`logic_index` + `logic_notes` +
`auth_*`/`authorization_*`, dữ liệu trong `backend/data/`). Phải chốt: hợp nhất, hay giữ
hai stack và giải thích trong chương 3.

Kèm một chi tiết nhỏ nhưng sẽ chặn commit: `user.name` và `user.email` trong repo đang
trống, `git commit` sẽ báo `empty ident name`.

## Việc còn lại, theo mốc

**Trước 23/11 (nhiệm vụ 7).** Merge đã xong (`a32021a`). Còn lại: chốt chuyện hai stack RAG
và push — vì chưa push thì phần RAG của Tài không tồn tại với nhóm và không vào được báo
cáo. Sau đó là **điểm chặn 1**: năm họ của Tài vẫn chỉ gọi
được qua `ANALYZER_MODE=family` và evaluator, không gọi được từ Burp. ADR 004 Amendment
18/11 xác nhận `?family=` và `/api/v1/analyze/sequence` vẫn chỉ là đề xuất. Hai hướng:
thêm tham số chọn họ vào `POST /api/v1/analyze` (đổi API surface, cần ADR 004 chuyển
Accepted và cần Giáp mở option trong `SecurityTestDialog`), hoặc bám đúng kiến trúc Giáp
vừa dựng và cho năm họ passive một router riêng như Authentication/Authorization. Hướng
thứ hai nhanh hơn và không phá contract.

**Trước 27/11 (nhiệm vụ 8).** Chạy thật một vòng Burp → triage → chọn họ → Finding cho ít
nhất một họ của Tài, giữ log và ảnh. Phụ thuộc hoàn toàn vào điểm chặn 1.

**Trước 30/11 (nhiệm vụ 9).** Bản nháp mục 5.4 đang ghi thẳng "Chưa điền số vào bảng",
nên đây là lỗ hổng chung của cả nhóm. Phần Tài cần: tập case gán nhãn **độc lập** (72
case hiện tại là regression tự viết, chính ghi chú báo cáo cấm dùng số 1,0 làm độ chính
xác), số đo ở mode `family`/`llm` (chưa có số nào vì máy chưa có Ollama), và một bảng nối
chất lượng retrieval với chất lượng finding. Thêm bảng thời gian một vòng và bảng false
positive như mục 5.4 đã hứa.

**Trước 10/12 (nhiệm vụ 10).** Bản nháp `docs/ban_nhap_do_an.md` chỉ viết về bốn họ của
Giáp: mục 4.2 "Module Injection" nói XSS và SSTI, **không có SQLi/NoSQLi**, và không có
mục nào cho MFA, password reset hay vertical access control. Tài phải viết phần của mình
vào 4.2, 4.3, 4.4 và 5.2, 5.3. Song song, bản báo cáo theo mẫu Khoa
(`docs/bao_cao_do_an_den_1_1_1.md`) mới tới mục 1.1.1 và **vẫn chưa commit**; cần commit
trước đã, rồi viết tiếp theo khung trong `docs/khung_bao_cao_chuong_1.md`. Phần hành
chính còn: tên giảng viên hướng dẫn, bảng nhóm tự đánh giá, chuẩn trích dẫn kèm ngày truy
cập, danh mục hình và bảng, và chuyển sang Word theo style mẫu.

## Cập nhật 28/11: nhiệm vụ 7 và 8 của Đặng Đức Tài

Điểm chặn 1 đã mở. Nhánh `fix/tai-progress-hardening` merge thêm
`integration/demo-tai-families` (commit `ff94d70`), nhánh viết 01–04/11 và chưa từng
được merge vào đâu. Năm họ passive nay có `POST /api/v1/family/{family}/analyze`, và MFA
cùng vertical access control có thêm `POST /api/v1/sequence/analyze` cho 2–10 capture gắn
nhãn step hoặc role. Không sửa contract `POST /api/v1/analyze`, nên ADR 004 chuyển sang
hiện trạng "đã làm theo hướng router riêng" chứ không phải đổi API surface.

Merge xung đột 15 file. Đáng kể nhất là `SecurityTestDialog`: bản trên `main` hardcode bốn
họ qua client property và trả `boolean`, bản integration data-driven, mỗi radio mang sẵn
`JobAction`. Bản hợp nhất giữ cơ chế data-driven nhưng giữ nguyên mọi điều kiện và thông
báo của bản trên `main`, thêm `isRunnable` gác từng họ theo precondition riêng, nên XSS,
SSTI, Authentication Logic và Horizontal IDOR hành xử y như trước, kể cả điều kiện
`WAITING_CONFIRMATION`.

Số đo sau merge, cùng máy, cùng `.venv`:

| Hạng mục | Trước merge | Sau merge |
|---|---|---|
| pytest backend | 1225 passed, 1 failed, 17 error | **1235 passed, 19 skipped, 0 failed, 0 error** |
| Build JAR | không build được (máy chỉ có javac 11) | BUILD SUCCESS, 74 test Java xanh |
| Route của Tài gọi được từ Java | không | 6 test `BackendIntegrationTest` xanh với backend thật |

Hai vết đỏ cũ đã hết. `test_xss_lab_sheet.py` không còn đọc `plan/` vì nhánh integration
thay test đó bằng `test_sheet_has_the_complete_runtime_catalog` tự chứa. Fixture
`runtimes()` trong `test_compare_runtimes.py` nay skip khi thiếu cây `.tools`: bộ lab so
sánh runtime đó gồm binary Windows (`php.exe`, `ruby.exe`, `dotnet.exe`, `taskkill`) nên
trong WSL không bao giờ chạy được, không phải chỉ thiếu `dotnet`.

Nhiệm vụ 8 đã chạy thật ở mức HTTP: script `backend/scripts/tai_family_e2e.py` tự bật demo
target và backend, replay một capture cho mỗi họ cộng hai sequence có nhãn, cả bảy route
trả HTTP 200 kèm đúng một Finding. Hai chi tiết phải xử lý mới ra finding, nên ghi vào
chương 4: `urlopen` tự đi theo 302 làm capture `POST /login` mất `Set-Cookie`, đúng thứ
luật MFA cần; và luật vertical access đòi hai request cùng endpoint nhưng credential khác
nhau. Demo target được thêm ca `/login2?debug=1` cài sẵn code one-time cho đường một
transaction của MFA. Phần còn thiếu của nhiệm vụ 8 chỉ là ảnh chụp giao diện Burp.

Nhiệm vụ 10: chốt viết theo khung bốn chương `docs/bao_cao_do_an_den_1_1_1.md`; khung này
cùng `phan_cong_nhiem_vu_nhom.md` đã được commit (`49cb431`), trước đó cả ba file còn nằm
ngoài repo.

## Phần của Nguyễn Thanh Sơn

Không có analyzer, prompt, corpus, case, route hay commit nào cho OS Command Injection,
XXE, JWT, OAuth hay context-dependent access control, và không commit nào trong repo do
Sơn tác giả. Ba mốc 18/10, 28/10 và 07/11 đã qua. Nhiệm vụ 7 cũng giao cho Sơn phần REST
API, xử lý job và lỗi backend — phần đó hiện do code của Giáp và Tài đảm nhiệm. Đây là
việc phải nêu trong buổi họp nhóm gần nhất, trước khi chốt số liệu chương 5 và bảng tự
đánh giá cuối báo cáo.
