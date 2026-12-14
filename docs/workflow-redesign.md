# Thiết kế lại luồng làm việc: quan sát hành vi trước, chọn phép thử sau

Ngày 2026-12-06. Tác giả: Đặng Đức Tài. Trạng thái từng phần ghi ở mục 12.

Tài liệu này mô tả thay đổi luồng làm việc của Infinite Monkey từ "nhận một cặp
request/response rồi chọn analyzer" sang "khảo sát hành vi của endpoint, nêu giả thuyết,
rồi mới kiểm thử chuyên sâu và kiểm chứng". Tên gọi kiến trúc trong đồ án: phân tích lỗ
hổng dựa trên hành vi (behavior-driven). Đây là tên do nhóm đặt, không phải một tiêu chuẩn.

## 1. Đánh giá kiến trúc hiện tại

Luồng trước ngày 2026-12-06:

```
Send to Infinite Monkey → Triage (thụ động) → người dùng chọn họ lỗi → Analyzer
```

Điểm yếu đo được trên lab ngày 2026-12-05 và 2026-12-06:

| Tình huống | Kết quả của bản cũ |
|---|---|
| `GET /product?productId=1` (request sạch) → chạy SQL Injection | 0 finding. Analyzer SQLi chỉ đọc payload mà người dùng đã tự gửi. |
| `GET /product?productId=1'` (người dùng tự thêm dấu nháy) | High, CWE-89. Người dùng phải biết trước chỗ cần chèn. |
| Lab PortSwigger, UNION khai thác thành công (HTTP 200) | 0 finding, triage không gợi ý SQL Injection. |
| Trang echo `msg_id` nguyên vẹn vào HTML | Triage không gợi ý gì; người dùng phải tự chọn XSS. |

Nguyên nhân chung: triage và năm analyzer của Tài (SQLi, NoSQLi, MFA, Password Reset,
Vertical Access Control) là thụ động. Chúng không tạo ra dấu hiệu, chỉ đọc dấu hiệu đã có.

Phân loại thành phần:

| Thành phần | Vị trí | Hướng xử lý |
|---|---|---|
| Chuẩn hoá transaction | `HttpTransactionExtractor` (Java), `http_normalizer.py` | Dùng lại |
| Trích input | `analyzers/common/http.py: extract_inputs` | Dùng lại ý tưởng; lớp mới cần thêm vị trí và cách thay giá trị |
| Nhận diện công nghệ | `TargetObservationBuilder`, `TechnologyFingerprintEngine` | Dùng lại |
| Triage thụ động (Security Test Planner) | `BugBoundaryService` | Dùng lại, làm nguồn gợi ý cho các họ không phải injection |
| Đăng ký analyzer | `analyzers/registry.py` (5 họ của Tài) và các service riêng của 8 họ còn lại | Dùng lại nguyên trạng |
| Chữ ký lỗi DBMS, mẫu payload | `analyzers/injection/features.py` | Dùng lại |
| HTTP client cho kiểm thử chủ động | `active_http_transport.py` | Dùng lại |
| Active Plan / Active Agent / Browser Verify | service của XSS, SSTI, Command Injection, XXE, Authentication, Authorization | Dùng lại nguyên trạng |
| RAG | `app/rag/*` | Dùng lại nguyên trạng |
| Mô hình Finding/Evidence | `domain/models/finding.py` | Dùng lại, không đổi schema |
| Xuất báo cáo | `ui/Report*.java` | Mở rộng: thêm lịch sử quan sát vào phần kỹ thuật |
| Trạng thái job, giao diện | `AnalysisJob`, `AnalysisSubmissionService`, `ui/*` | Mở rộng: thêm trạng thái khảo sát sơ bộ và hai tab |
| Lập bản đồ input (Input Surface Mapper) | chưa có | **Mới** |
| Khảo sát sơ bộ (Preliminary Test Engine) | chưa có | **Mới** |
| Phân tích hành vi (Behavior Analysis Engine) | chưa có | **Mới** |
| Đề xuất phép thử (Recommendation Engine) | triage chỉ có gợi ý thụ động | **Mới**, bọc quanh triage |
| Phép thử chuyên sâu chủ động cho SQLi/NoSQLi | chưa có | **Mới** (hai họ của Tài) |

## 2. Kiến trúc đề xuất

```mermaid
flowchart LR
  subgraph Burp["Burp extension (Java)"]
    CM[Context menu] --> SVC[AnalysisSubmissionService]
    SVC --> TAB[InfiniteMonkeyTab]
    TAB --> PT[Tab Preliminary Test]
    TAB --> BA[Tab Behavioral Analysis]
    TAB --> CH[Hộp thoại chọn phép thử]
    TAB --> RP[Tab Report]
  end
  subgraph Backend["Backend (FastAPI)"]
    ISM[InputSurfaceMapper]
    PTE[PreliminaryTestEngine]
    BAE[BehaviorAnalyzer]
    REC[RecommendationEngine]
    TRI[BugBoundaryService - triage thụ động]
    FPS[FamilyProbeService - SQLi/NoSQLi]
    REG[13 họ analyzer hiện có]
  end
  SVC -- "/preliminary/inputs" --> ISM
  SVC -- "/preliminary/runs" --> PTE
  PTE --> BAE --> REC
  REC --> TRI
  SVC -- "/family/{family}/probe" --> FPS
  FPS --> REG
  SVC -- "các route cũ" --> REG
  PTE -- "request trong ngân sách" --> T[(Mục tiêu)]
  FPS -- "request trong ngân sách" --> T
```

Luồng mục tiêu:

```
Tiếp nhận transaction → Lập bản đồ input → Baseline → Khảo sát sơ bộ → Phân tích hành vi
→ Giả thuyết và đề xuất phép thử → Phép thử chuyên sâu (có RAG nếu họ đó hỗ trợ)
→ Kiểm chứng → Finding → Báo cáo
```

Người kiểm thử vẫn quyết định ở ba chỗ: chọn input, xác nhận mỗi lần gửi request, chọn
phép thử chuyên sâu. Có thể bỏ qua khảo sát sơ bộ và đi thẳng tới analyzer đã biết.

## 3. Yêu cầu chức năng

1. Sau khi gửi transaction, hệ thống liệt kê các input có thể kiểm thử kèm vị trí, giá trị và kiểu dữ liệu, không gửi request nào.
2. Người dùng chọn input, chọn nhóm khảo sát, nhập chuỗi thử tuỳ chỉnh, đặt ngân sách request.
3. Khảo sát chỉ chạy sau một hộp thoại xác nhận ghi rõ mục tiêu và số request tối đa.
4. Trước khi gửi biến thể, hệ thống lấy baseline mới và đánh giá độ ổn định của response.
5. Mỗi request đã gửi được ghi lại: input, nhóm, giá trị đã gửi, dòng request, status, độ dài, thời gian.
6. Kết quả khảo sát là các **quan sát** (observation), mỗi quan sát dẫn chiếu tới request làm bằng chứng.
7. Từ quan sát, hệ thống xếp 13 họ lỗi vào năm mức: Recommended, Low priority, Insufficient evidence, Context required, Unsupported; mỗi mức có lý do.
8. Người dùng chạy phép thử chuyên sâu từ danh sách đề xuất hoặc tự chọn bất kỳ họ nào.
9. SQL Injection và NoSQL Injection có phép thử chủ động riêng, xuất phát từ request sạch.
10. Huỷ được khảo sát đang chạy; request đang dở được hoàn tất, không gửi request mới.
11. Báo cáo ghi lịch sử quan sát ở phần kỹ thuật, tách khỏi phần báo cáo chính.

## 4. Yêu cầu phi chức năng

- **An toàn:** không request chủ động nào được gửi khi chưa có `user_confirmed=true`; ngân sách là trần cứng; không theo redirect; mỗi request có timeout 10 giây; body đọc tối đa 256 KB.
- **Toàn vẹn bằng chứng:** transaction gốc không bị sửa; giá trị đã gửi và response quan sát được lưu nguyên; đặc trưng đã chuẩn hoá lưu riêng.
- **Không kết luận vội:** một status khác, một độ dài khác hoặc một thông báo lỗi đơn lẻ chỉ tạo ra quan sát, không tạo ra finding.
- **Xác định:** khảo sát, phân tích hành vi và đề xuất dùng luật; không gọi LLM. Hai lần chạy trên cùng một endpoint ổn định cho cùng kết quả (trừ chuỗi đánh dấu ngẫu nhiên).
- **Giao diện:** không chặn luồng giao diện, không mất dòng đang chọn khi polling, không gửi request khi chỉ chuyển tab.
- **Tương thích:** các route và test hiện có giữ nguyên.

## 5. Mô hình dữ liệu

```
InputSurface
  inputs[]: TestableInput { input_id, location, name, value_preview, data_type,
                            occurrence, testable, suggested, note }
  profiles[]: ProbeProfile { profile_id, label, purpose, max_requests_per_input, default }
  request_budget_default, request_budget_min, request_budget_max
  limitations[]

PreliminaryRun
  run_id, state, request_budget_total, request_budget_used
  baseline: Baseline { status_code, length, content_type, response_time_ms,
                       redirect_location, set_cookie_names[], stable, note }
  exchanges[]: ProbeExchange { number, input_id, profile_id, probe_id, payload,
                               sent_value, request_line, status_code, length,
                               response_time_ms, observation }
  observations[]: BehaviorObservation { observation_id, input_id, kind, summary, detail,
                                        exchange_numbers[], evidence_excerpt,
                                        possible_families[], strength, limitations[] }
  recommendations[]: TestRecommendation { family, domain, priority, reason,
                                          supporting_observations[], required_context[],
                                          analyzer_available, verification_requirement }
  limitations[], error
```

- `location`: `query`, `form`, `json`, `path`, `cookie`, `header`, `xml`.
- `data_type`: `integer`, `decimal`, `boolean`, `uuid`, `email`, `url`, `jwt`, `json`, `date`, `empty`, `string`.
- `kind`: `reflection`, `transformation`, `error_signature`, `status_differential`, `content_differential`, `timing_differential`, `state_differential`, `type_validation`, `boundary`, `expression_evaluated`, `no_reaction`.
- `strength`: `strong`, `moderate`, `weak`.
- `priority`: `recommended`, `low_priority`, `insufficient_evidence`, `context_required`, `unsupported`.
- `state`: `QUEUED`, `RUNNING`, `COMPLETED`, `FAILED`, `CANCELLED`, `STOPPED_BY_LIMIT`.

Từ vựng trạng thái kết quả, đối chiếu với nhãn đang dùng trên giao diện:

| Khái niệm | Ở đâu | Nhãn trên giao diện |
|---|---|---|
| Observation | tab Behavioral Analysis | Observation |
| Hypothesis | đề xuất phép thử; giả thuyết của các họ dùng RAG | Recommended / Hypothesis |
| Suspected | finding có dấu hiệu, chưa qua bước đối chứng | Potential finding, Needs verification |
| Confirmed | bước kiểm chứng của từng họ đạt | Confirmed |
| Not Confirmed | bước kiểm chứng chạy và không đạt | Not confirmed |
| Inconclusive | thiếu ngữ cảnh hoặc baseline không ổn định | ghi trong `limitations` |

Nhãn cũ được giữ để không làm lệch test và báo cáo đã có.

## 6. Thay đổi API

Toàn bộ là route mới. Hợp đồng v0.0 (`POST /api/v1/analyze`, `HttpTransaction`, `Finding`,
`Evidence`) không đổi. Ghi nhận ở `docs/adr/005-behavior-driven-workflow.md`.

### 6.1 `POST /api/v1/preliminary/inputs`

Không gửi request tới mục tiêu.

```json
// request
{"transaction": HttpTransaction}

// response 200
{"status": "success",
 "inputs": [{"input_id": "query:productId:1", "location": "query", "name": "productId",
             "value_preview": "1", "data_type": "integer", "occurrence": 1,
             "testable": true, "suggested": true, "note": null}],
 "profiles": [{"profile_id": "reflection", "label": "Unique marker",
               "purpose": "Checks whether the value comes back in the response.",
               "max_requests_per_input": 1, "default": true}],
 "request_budget_default": 12, "request_budget_min": 3, "request_budget_max": 40,
 "limitations": []}
```

`input_id` có dạng `<location>:<name>:<occurrence>`. Với JSON, `name` là JSON pointer
(`json:/user/name:1`); với path, `name` là chỉ số đoạn (`path:2:1`).

Vị trí thay được giá trị trong bản này: `query`, `form`, `json` (lá kiểu chuỗi hoặc số),
`xml` (phần tử lá), `path` (đoạn có dạng giá trị), `cookie`, `header` (User-Agent, Referer,
Origin, X-Forwarded-For, X-Forwarded-Host).

`suggested=true` cho input ở query, form, JSON, XML có tên không giống token chống CSRF.
Giao diện tick sẵn các input này; cookie, header và path phải do người dùng tự tick.

Nhóm khảo sát (`profile_id`):

| `profile_id` | Nhãn | Gửi gì | Request tối đa mỗi input | Mặc định |
|---|---|---|---|---|
| `reflection` | Unique marker | giá trị gốc + chuỗi đánh dấu ngẫu nhiên | 1 | có |
| `special_characters` | Character handling | một chuỗi tổng hợp; nếu có phản ứng thì tách thành nhóm nháy, nhóm thẻ, nhóm biểu thức | 4 | có |
| `type_validation` | Type validation | giá trị sai kiểu so với kiểu nhận diện được | 2 | có |
| `encoding` | Encoding handling | chuỗi đánh dấu mã hoá URL hai lần | 1 | không |
| `boundary` | Input boundary | giá trị rỗng và giá trị dài 2.000 ký tự | 2 | không |

Chuỗi tổng hợp chỉ là phép sàng: phản ứng với nó không tạo ra giả thuyết nào. Giả thuyết
chỉ đến từ các nhóm đã tách, vì chỉ khi đó mới biết thành phần nào gây ra phản ứng.

### 6.2 `POST /api/v1/preliminary/runs`

```json
{"transaction": HttpTransaction,
 "input_ids": ["query:productId:1"],
 "profiles": ["reflection", "special_characters", "type_validation"],
 "custom_payloads": ["'%{}<>"],
 "custom_mode": "append",
 "request_budget": 12,
 "user_confirmed": true}
```

- `custom_mode`: `append` (nối vào giá trị gốc) hoặc `replace`. Tối đa 5 chuỗi, mỗi chuỗi tối đa 200 ký tự.
- `user_confirmed` khác `true` → HTTP 422, mã `PRELIMINARY_NOT_CONFIRMED`.
- `input_ids` rỗng, không tồn tại hoặc `testable=false` → 422, mã `PRELIMINARY_INPUT_INVALID`.
- Không có nhóm nào và không có chuỗi tuỳ chỉnh → 422, mã `PRELIMINARY_NOTHING_TO_RUN`.
- URL không phải http/https hoặc có thông tin đăng nhập nhúng → 422, mã `PRELIMINARY_TARGET_NOT_ALLOWED`.

Trả về `PreliminaryRun` ở trạng thái `QUEUED` hoặc `RUNNING`. Thứ tự gửi: 2 request
baseline, rồi lần lượt từng input theo thứ tự `input_ids`, trong mỗi input theo thứ tự
nhóm ở bảng trên, cuối cùng là chuỗi tuỳ chỉnh. Hết ngân sách thì dừng với
`STOPPED_BY_LIMIT` và ghi phần chưa chạy vào `limitations`.

### 6.3 `GET /api/v1/preliminary/runs/{run_id}` và `POST .../cancel`

`GET` trả `PreliminaryRun` hiện tại (danh sách `exchanges` tăng dần khi đang chạy;
`observations` và `recommendations` có khi run kết thúc). `cancel` đặt cờ huỷ và trả
`{"status": "success", "run_id": "...", "state": "..."}`. Run không tồn tại → 404, mã
`PRELIMINARY_RUN_NOT_FOUND`.

### 6.4 `POST /api/v1/family/{family}/probe`

`family` là `sql_injection` hoặc `nosql_injection`. Đồng bộ.

```json
// request
{"transaction": HttpTransaction, "input_ids": ["query:productId:1"],
 "request_budget": 12, "time_based": true, "user_confirmed": true}

// response 200
{"status": "success",
 "findings": [Finding],
 "probe": {"family": "sql_injection", "request_budget": 12, "requests_used": 5,
           "inputs": [{"input_id": "query:productId:1", "tested": true,
                       "reaction": "Confirmed: the error follows quote parity"}],
           "exchanges": [ProbeExchange],
           "limitations": []},
 "knowledge": [KnowledgeNote], "knowledge_retriever": "bm25"}
```

`input_ids` bỏ trống thì dịch vụ tự chọn tối đa 3 input: các input `suggested` trước, rồi
tới cookie có tên không giống phiên, token hay mật khẩu (cookie theo dõi như `TrackingId` là
vị trí tiêm quen thuộc). `time_based` (mặc định `true`, chỉ có tác dụng với SQL) cho phép
gửi payload gây trễ. `knowledge` là các ghi chú tri thức truy xuất được cho tên weakness
của các finding (mục 8.1). Lỗi dùng cùng dạng mã với 6.2, tiền tố `FAMILY_PROBE_`.

Quy ước bằng chứng trong `Finding.evidence[].location` (schema `Evidence` không đổi):

| `location` | Ý nghĩa |
|---|---|
| `probe.request` | request do công cụ gửi và response nhận được |
| `probe.control` | phép đối chứng đã chạy nhưng không đủ để xác nhận |
| `probe.confirmation` | phép đối chứng đạt điều kiện xác nhận |

Mỗi finding còn mang một mục bằng chứng có `location` là input đã thử theo kiểu của
analyzer (`query.productId`, `body.username`, `cookie.session`...); báo cáo lấy "Vulnerable
parameter" từ mục này.

Giao diện gán trạng thái: có `probe.confirmation` → **Confirmed**; có `probe.*` khác mà
không có `probe.confirmation` → **Needs verification**.

## 7. Phân tích hành vi và đề xuất

Luật phân tích (bản này):

| Quan sát | Điều kiện | Họ liên quan | Độ mạnh |
|---|---|---|---|
| `reflection` | chuỗi đánh dấu xuất hiện trong response; ghi ngữ cảnh HTML text / thuộc tính / script / JSON | — | weak |
| `transformation` | nhóm thẻ: thẻ đánh dấu trả về nguyên vẹn trong response HTML | `xss` | strong |
| `transformation` | nhóm thẻ: thẻ bị mã hoá thành thực thể HTML hoặc bị cắt | `xss` | weak |
| `error_signature` | nhóm nháy: có chữ ký lỗi DBMS mà baseline không có | `sql_injection` | strong |
| `error_signature` | nhóm nháy: có chữ ký lỗi MongoDB/JavaScript mà baseline không có | `nosql_injection` | strong |
| `status_differential` | nhóm nháy: status ≥ 500, baseline < 500, không có chữ ký | `sql_injection` moderate, `nosql_injection` weak | — |
| `expression_evaluated` | nhóm biểu thức: `1337` (191×7) xuất hiện, baseline không có | `ssti` | strong |
| `error_signature` | nhóm biểu thức: có chữ ký lỗi template engine | `ssti` | moderate |
| `type_validation` | giá trị sai kiểu → status ≥ 500 | — | weak |
| `boundary` | giá trị dài hoặc rỗng → status ≥ 500 | — | weak |
| `timing_differential` | thời gian phản hồi > 5 lần baseline và > 2 giây | — | weak |
| `state_differential` | xuất hiện cookie mới so với baseline | — | weak |
| `status_differential` / `content_differential` | khác baseline nhưng không rơi vào dòng nào ở trên | — | weak |
| `no_reaction` | mọi biến thể cho response giống baseline | — | weak |

So sánh nội dung: bỏ giá trị đã gửi khỏi response trước khi so (trang echo lại input
không bị tính là khác), và bỏ qua các dòng khác nhau giữa hai lần lấy baseline. Baseline
không ổn định (`stable=false`) thì không tạo quan sát `content_differential`.

Từ quan sát sang mức đề xuất:

| Mức | Khi nào |
|---|---|
| Recommended | có quan sát strong hoặc moderate cho họ đó; hoặc triage thụ động gợi ý họ đó ở mức high/medium |
| Low priority | chỉ có quan sát weak cho họ đó; hoặc triage gợi ý ở mức low |
| Insufficient evidence | họ injection đã được khảo sát mà không có dấu hiệu; hoặc họ injection chưa có input nào được khảo sát |
| Context required | họ Authentication và Access Control khi triage không có gợi ý: cần luồng đăng nhập, phiên, vai trò hoặc quyền sở hữu, không suy ra được từ fuzzing một request |
| Unsupported | backend không có analyzer cho họ đó, hoặc request không thuộc dạng họ đó cần (ví dụ XXE khi body không phải XML) |

Khảo sát bằng ký tự chỉ có ý nghĩa với nhóm Injection. Command Injection không có dấu
hiệu chung an toàn để suy ra từ fuzzing ký tự, nên chỉ được nâng mức khi triage gợi ý.
Authentication và Access Control đi theo ngữ cảnh, không đi qua fuzzing ký tự.

## 8. Phép thử chuyên sâu cho SQL Injection và NoSQL Injection

Mỗi lượt gồm hai pha. Pha một chạy lần lượt từng input và dừng sớm ở input đó khi đã xác
nhận. Pha hai (chỉ SQL) gửi payload gây trễ cho những input mà pha một chưa xác nhận.

Pha một, với giá trị gốc `v`:

| Bước | Giá trị gửi | Mục đích |
|---|---|---|
| baseline | `v` | mốc so sánh (1 request cho cả lượt; thêm 1 khi response đã chụp không còn khớp) |
| nháy lẻ | `v'` | có lỗi DBMS hoặc 5xx không |
| nháy đôi (SQL, khi nháy lẻ gây lỗi) | `v''` | lỗi có biến mất khi cú pháp được sửa lại không |
| điều kiện đúng / sai, chuỗi | `v' AND '1'='1` / `v' AND '1'='2` | điều kiện có điều khiển được kết quả không |
| điều kiện đúng / sai, số (khi `v` là số) | `v AND 1=1` / `v AND 1=2` | như trên, ngữ cảnh số |
| lặp cặp điều kiện (khi hai trang chỉ khác nhau rất ít) | `v' AND '2'='2` / `v' AND '2'='3` | khác biệt nhỏ có lặp lại không |
| ba và bốn dấu nháy (SQL, khi lỗi là 5xx không kèm chữ ký DBMS) | `v'''`, `v''''` | lỗi có đi theo tính chẵn lẻ lần thứ hai không |

NoSQL: nháy lẻ `v'`; cặp JavaScript `v' && 1 && 'x` / `v' && 0 && 'x`; cặp toán tử
`{"$ne": n}` / `{"$eq": n}` với `n` là một giá trị ngẫu nhiên không thể trùng dữ liệu
(lá JSON bị thay bằng đối tượng; tham số query hoặc form được đổi tên thành `ten[$ne]`,
`ten[$eq]`). Với lá JSON cặp toán tử chạy trước, với query và form cặp JavaScript chạy trước.

Pha hai, payload gây trễ 3 giây, mỗi hệ quản trị một dạng, theo thứ tự PostgreSQL, MySQL,
Microsoft SQL Server, Oracle. Hàm trễ được đặt trong truy vấn con hoặc câu lệnh riêng để chỉ
chạy một lần cho mỗi câu lệnh, không chạy cho từng dòng của bảng:

| Hệ quản trị | Sau giá trị chuỗi | Sau giá trị số |
|---|---|---|
| PostgreSQL | `'\|\|(SELECT '' FROM pg_sleep(3))\|\|'` | `-(SELECT 0 FROM pg_sleep(3))` |
| MySQL | `'\|\|(SELECT '' FROM (SELECT SLEEP(3))a)\|\|'` | `-(SELECT 0 FROM (SELECT SLEEP(3))a)` |
| Microsoft SQL Server | `'; WAITFOR DELAY '0:0:3'--` | `; WAITFOR DELAY '0:0:3'--` |
| Oracle | `'\|\|(SELECT CASE WHEN dbms_pipe.receive_message('a',3)>=0 THEN '' END FROM dual)\|\|'` | `-(SELECT 0*dbms_pipe.receive_message('a',3) FROM dual)` |

Mỗi dạng được gửi lần lượt cho các input còn lại, để ngân sách nhỏ vẫn tới được từng input.
Input mà mọi phép thử của pha một đều nhận cùng một mã 4xx (giá trị bị từ chối ở bước kiểm
tra đầu vào) không nhận payload gây trễ.

Điều kiện xác nhận, đạt một trong năm:

- **Tính chẵn lẻ của dấu nháy, có chữ ký lỗi:** `v'` cho chữ ký lỗi DBMS mà baseline không có, và `v''` không còn lỗi DBMS, status < 500.
- **Tính chẵn lẻ của dấu nháy, lặp hai lần:** `v'` và `v'''` cùng trả 5xx, `v''` và `v''''` cùng không lỗi. Dùng khi trang lỗi không nêu tên DBMS; một lần 5xx và một lần thành công có thể là trùng hợp, hai lần luân phiên thì không.
- **Cặp điều kiện:** biến thể đúng giống baseline (cùng status, độ giống ≥ 0,95), biến thể sai khác rõ (khác status, hoặc độ giống < 0,90 và thấp hơn biến thể đúng ít nhất 0,08), và trang ổn định. Khi biến thể sai chỉ khác rất ít (một dòng của trang dài), cặp được gửi lại với hằng số khác và cả hai trang phải lặp lại đúng như lần đầu.
- **Cặp toán tử (NoSQL):** `$ne` và `$eq` của cùng một giá trị cho hai trang khác nhau, một trong hai giống baseline. Nếu `$ne` là bên khác baseline thì nó không được là một mã lỗi 4xx/5xx. Khác biệt nhỏ cũng phải lặp lại.
- **Độ trễ (SQL):** payload trễ làm response chậm hơn trung vị các request khác ít nhất 2,4 giây (80% của 3 giây), cùng payload với trễ 0 trả về trong thời gian thường (dưới trung vị + 1,5 giây), và payload trễ gửi lại vẫn chậm.

Khi một filter trả 403 hoặc 406 cho payload ở dạng thường trên một input XML hoặc JSON, giá
trị được gửi lại ở dạng mà chỉ bộ phân tích thân request giải mã: tham chiếu ký tự
(`&#x31;&#x20;...`) cho XML, chuỗi thoát `\uXXXX` cho JSON. Các phép thử sau đó trên cùng
loại thân request dùng luôn dạng này, và lượt chạy ghi điều đó vào `limitations`.

Không đạt điều kiện nào thì finding (nếu có) ở mức Needs verification kèm bằng chứng
`probe.control` nói rõ phép đối chứng nào không đạt. Việc phát hiện payload và chữ ký lỗi
trên từng response vẫn do analyzer thụ động hiện có thực hiện; lớp này chỉ sinh request
và áp phép đối chứng.

Weakness do lớp này tạo thêm: `SQL Injection (boolean-based differential)` và
`NoSQL Injection (boolean-based differential)` (cặp điều kiện hoặc cặp toán tử, khi không có
lỗi nào), `Injection confirmed by a time delay` (độ trễ, cùng tên với quan hệ độ trễ của
luồng chuỗi); CWE-89 và CWE-943.

Giá trị `probe_id` trong `ProbeExchange`: `baseline`, `quote`, `quote_repair`,
`quote_triple`, `quote_quadruple`, `boolean_true`, `boolean_false`, `numeric_true`,
`numeric_false`, `js_true`, `js_false` (mỗi cặp có thêm `_repeat`), `operator_ne`,
`operator_eq` (thêm `_repeat`), `time_delay`, `time_control`, `time_repeat`.

### 8.1 Ghi chú tri thức đi kèm kết quả

Response của `POST /api/v1/family/{family}/analyze`, `POST /api/v1/sequence/analyze` và
`POST /api/v1/family/{family}/probe` có thêm `knowledge`: tối đa năm đoạn ghi chú của kho
tri thức năm họ, truy xuất bằng chính truy vấn mà bước duyệt lại của mô hình dùng (tên
weakness của finding, kèm loại payload và tên DBMS quan sát được ở hai họ injection).
Không có mô hình nào tham gia. Mỗi đoạn mang `logic_id` (`<họ>/<tệp>#<mục>`), `category`
(tiêu đề ghi chú và tên mục: Mechanism, Trigger conditions, Confirmation), `source_url`,
`score` và `mechanism` (nguyên văn đoạn). `knowledge_retriever` ghi cách xếp hạng (`bm25`,
`dense` hoặc `hybrid`, theo `RAG_RETRIEVER`). Giao dịch nằm ngoài phạm vi của họ không được
tra cứu và response không có hai trường này. `POST /api/v1/analyze` giữ nguyên hợp đồng v0.0.

## 9. Máy trạng thái của job

```mermaid
stateDiagram-v2
  [*] --> Queued
  Queued --> TriageRunning
  TriageRunning --> WaitingConfirmation: triage + bản đồ input
  TriageRunning --> TriageFailed
  WaitingConfirmation --> PreliminaryRunning: Run Preliminary Test (đã xác nhận)
  PreliminaryRunning --> WaitingConfirmation: xong / huỷ / lỗi (kết quả lưu trong job)
  WaitingConfirmation --> Analyzing: chọn phép thử
  Analyzing --> Completed
  WaitingConfirmation --> ActivePlanning: họ có bước chủ động riêng
  ActivePlanning --> ActiveReady --> ActiveRunning --> ActiveCompleted
  ActiveCompleted --> BrowserVerify --> [*]
  Completed --> [*]
```

Đối chiếu với vòng đời mục tiêu: Imported = Queued/TriageRunning; Input Selected và
Preliminary Testing = WaitingConfirmation + PreliminaryRunning; Observed và Hypothesis
Generated = WaitingConfirmation có kết quả khảo sát; Plan Ready, Authorized, Running,
Verification = các trạng thái Active và Analyzing hiện có; Completed giữ nguyên. Tab
Overview hiện "Workflow step" theo cách đối chiếu này.

## 10. Luồng đầu-cuối

```mermaid
sequenceDiagram
  actor P as Pentester
  participant B as Burp extension
  participant K as Backend
  participant T as Mục tiêu
  P->>B: Send to Infinite Monkey
  B->>K: POST /triage
  B->>K: POST /preliminary/inputs
  K-->>B: danh sách input, nhóm khảo sát
  P->>B: chọn input, nhóm, chuỗi tuỳ chỉnh, ngân sách
  P->>B: Run Preliminary Test + xác nhận
  B->>K: POST /preliminary/runs (user_confirmed)
  K->>T: 2 baseline + các biến thể (≤ ngân sách)
  B->>K: GET /preliminary/runs/{id} (polling)
  K-->>B: exchanges, observations, recommendations
  P->>B: chọn phép thử từ đề xuất + xác nhận
  B->>K: POST /family/sql_injection/probe (hoặc route của họ khác)
  K->>T: phép thử chuyên sâu (≤ ngân sách)
  K-->>B: findings + bằng chứng probe.*
  P->>B: Report → Export
```

## 11. An toàn và toàn vẹn bằng chứng

- Hai hộp thoại xác nhận riêng: một cho khảo sát sơ bộ, một cho phép thử chuyên sâu. Mỗi hộp ghi mục tiêu, phương thức, số request tối đa và cảnh báo rằng request có thể làm thay đổi dữ liệu (ví dụ form POST).
- Chuỗi khảo sát là chuỗi trơ: ký tự đặc biệt, thẻ tự đặt tên không có hành vi, biểu thức số học. Không có payload thực thi, không có lệnh hệ điều hành, không có truy vấn trích dữ liệu.
- Phép thử SQLi/NoSQLi dùng dấu nháy, điều kiện đúng/sai, toán tử `$ne`/`$eq` và payload trễ 3 giây chạy một lần cho mỗi câu lệnh; không dùng `UNION`, không dùng `OR 1=1`, không đọc và không ghi dữ liệu. Payload trễ tắt được bằng `time_based: false`.
- Backend gửi request trực tiếp bằng header và cookie của request đã chụp; chúng không đi qua Burp nên không hiện trong Proxy history. Mọi request đều có trong bảng Exchange log và trong báo cáo.
- Không dùng trên hệ thống chưa được cấp phép; công cụ không tự kiểm tra phạm vi.

## 12. Lộ trình và trạng thái

| Giai đoạn | Nội dung | Trạng thái 2026-12-06 |
|---|---|---|
| 1 | Đánh giá kiến trúc, tài liệu này, ADR 005 | xong |
| 2 | Backend: lập bản đồ input, khảo sát sơ bộ, phân tích hành vi, đề xuất | xong, 98 test mới |
| 3 | Backend: phép thử chuyên sâu SQLi/NoSQLi, lab SQLite | xong; NoSQL mới kiểm trên endpoint mô phỏng |
| 4 | Extension: mô hình, client, trạng thái job | xong |
| 5 | Extension: tab Preliminary Test, tab Behavioral Analysis, hộp thoại chọn phép thử theo đề xuất | xong; chưa kiểm trong Burp thật |
| 6 | Báo cáo: lịch sử quan sát, bằng chứng `probe.*` | xong |
| 7 | Kiểm thử trên lab, ảnh | xong trên lab SQLite; ảnh ở `docs/ui-screenshots/workflow/` |

Kết quả kiểm thử và các lần chạy trên lab: `docs/ui-changelog.md` mục 7.

Chưa làm trong đợt này, để ở lộ trình sau:

- LLM diễn giải quan sát và xếp hạng giả thuyết. Bản này chỉ dùng luật.
- Đưa quan sát vào truy vấn RAG của các họ Authentication, JWT/OAuth, IDOR, Context Access. Các service đó thuộc Giáp và Sơn và không bị sửa.
- Thay giá trị trong mọi header (XML đã thay được từ 14/12/2026).
- Phân tích trạng thái cho Authentication và phân tích ngữ cảnh cho Access Control ở bước khảo sát: hiện chỉ báo "Context required" và dẫn người dùng tới luồng sequence hoặc analyzer sẵn có.
- Phát hiện bằng `UNION` và bằng kênh ngoài băng (cần máy chủ nhận tương tác như Burp Collaborator). Injection mù theo thời gian đã có từ 14/12/2026 (ADR 008); dạng payload của Oracle và Microsoft SQL Server chưa được chạy trên đích thật.
- Gửi request qua Burp thay vì từ backend, để chúng hiện trong Logger và dùng session handling của Burp.

## 13. Khác biệt giữa bản hiện thực và các mục trên

Ghi lại để tài liệu khớp với mã:

- **Thứ tự chuỗi tuỳ chỉnh (6.2):** chuỗi tuỳ chỉnh chạy cho từng input, ngay sau các nhóm của input đó, không phải sau tất cả input.
- **`type_validation` (6.1):** không gửi gì cho input kiểu `string` hoặc `empty`. Kiểu số nguyên nhận `abc` rồi `-1`; các kiểu khác nhận một giá trị sai kiểu.
- **`encoding` (6.1):** gửi thẻ đánh dấu đã mã hoá URL; nếu thẻ trở về nguyên dạng trong HTML thì tạo quan sát `transformation` mức weak cho `xss`. Luật này không có trong bảng mục 7.
- **Gộp quan sát (7):** các khác biệt giống nhau trên cùng một input được gộp thành một quan sát với nhiều request, ví dụ "7 probes on productId returned HTTP 404".
- **Ưu tiên quan sát hơn triage (7):** khi một input đã qua nhóm `special_characters`, mức của `xss`, `sql_injection`, `nosql_injection`, `ssti` lấy theo quan sát; gợi ý của triage chỉ được ghi thêm vào lý do. Nếu không, trang đã vá vẫn bị xếp "Recommended" chỉ vì triage.
- **`stable` của baseline (5):** hai baseline cùng status và độ giống ≥ 0,90; phần khác nhau giữa hai lần được che khi so sánh.
- **Thứ tự phép thử chuyên sâu (8):** `v''` chỉ gửi khi `v'` gây lỗi, và chỉ với SQL. Với giá trị số mà `v''` vẫn lỗi thì cặp boolean số chạy trước cặp chuỗi. Cặp điều kiện chạy trước phép chẵn lẻ lặp hai lần. Nếu response đã chụp khác baseline mới thì gửi thêm một baseline (tính vào ngân sách). Response đã chụp, khi còn khớp, đóng vai baseline thứ hai: phần khác nhau giữa nó và baseline mới được che khi so sánh.
- **Cookie (6.1):** giá trị cookie chỉ mã hoá phần trăm các ký tự làm hỏng cú pháp header (`;`, `,`, ký tự điều khiển). Dấu cách đi nguyên dạng để tới được cả ứng dụng không giải mã cookie.
- **Tên weakness (8):** khi dấu nháy gây lỗi và một phép đối chứng xác nhận sau đó, kết quả là một finding mang tên của analyzer (`SQL Injection (error-based indicator)` hoặc `Possible SQL Injection (server error after SQL payload)`) kèm `probe.confirmation`. Tên `(boolean-based differential)` và `Injection confirmed by a time delay` chỉ dùng khi không có lỗi nào.
- **Mã lỗi thêm (6.2, 6.4):** `PRELIMINARY_PROFILE_INVALID`, `PRELIMINARY_CUSTOM_PAYLOAD_INVALID`, `PRELIMINARY_BUDGET_INVALID`, `FAMILY_PROBE_BUDGET_INVALID`, `FAMILY_PROBE_NOTHING_TO_RUN`, `FAMILY_PROBE_BASELINE_FAILED`. Body sai dạng hoặc họ không tồn tại vẫn trả `INVALID_HTTP_TRANSACTION` như các route cũ.
- **Giá trị nhạy cảm (5):** input có tên giống session, token, password hiện `value_preview` là `••••••` và `sent_value` là `[original value]<payload>`.
- **Request gửi đi (11):** bỏ header `Accept-Encoding` đã chụp; cookie không được mang từ phép thử này sang phép thử sau.
- **`request_line` (5):** dạng `METHOD path?query`, không có phiên bản HTTP; giá trị dài hơn 240 ký tự được rút gọn.
