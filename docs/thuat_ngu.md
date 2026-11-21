# Thuật ngữ trong mã nguồn

File này giải thích các thuật ngữ xuất hiện trong mã nguồn Infinite Monkey: backend Python (`backend/app/`) và extension Java (`burp-extension/src/main/java/`). Tên thuật ngữ giữ nguyên như trong code để tra ngược lại được. Mỗi mục ghi giá trị thật của enum hoặc giới hạn thật của hằng số, kèm file chứa nó.

Quy ước: **in đậm** là thuật ngữ trong code; `monospace` là giá trị, tên field hoặc đường dẫn.

---

## 0. Bảng tra nhanh các cặp dễ nhầm

| Cặp | Khác nhau ở đâu |
| --- | --- |
| candidate / variant / mutation | Candidate là giả thuyết; variant là một request cụ thể; mutation là từng thay đổi trong request đó |
| plan / run / confirm | Plan chỉ dựng và chọn, chưa gửi; run là lúc gửi request; confirm gửi lại để chứng minh |
| probe / attempt / step | Probe là payload gửi thử; attempt là một lần gửi trong trình duyệt; step là một dòng trong nhật ký run |
| evidence / signal | Evidence là bằng chứng đã gom; signal là một dấu hiệu đơn lẻ bắt được từ trang |
| finding / hypothesis | Finding là kết luận đã qua kiểm chứng; hypothesis là giả thuyết chưa chứng minh |
| note / hit | Note là đoạn tri thức trong file `.md`; hit là một note FAISS trả về cho truy vấn hiện tại |
| family / context | Family là họ payload; context là chỗ input rơi vào trong response |
| payload_id / payload_template | payload_id là tên mục trong catalog; payload_template là chuỗi còn `__TOKEN__` |
| job / run | Job là một dòng trên bảng của extension; run là một lần chạy active ở backend |

---

## 1. Transaction và observation

| Thuật ngữ | Nghĩa |
| --- | --- |
| **HttpTransaction** | Cặp request và response gửi từ Burp sang backend. Model ở `domain/models/http_transaction.py` |
| **HttpRequestData** | Method, url, headers, `header_entries`, body, `parameters` của request |
| **HttpResponseData** | `status_code`, headers, body, `response_time_ms`, `time_to_first_byte_ms`, `request_sent_at`, `response_time_source` |
| **HeaderEntry** | Một cặp tên và giá trị header, giữ cả header trùng tên mà `dict` làm mất |
| **response_time_source** | Nguồn của số đo thời gian, để không so sánh số đo từ hai nguồn khác nhau |
| **NormalizedHttpTransaction** | Bản đã tách input khỏi request: method, url, `inputs`, status, headers, body, `content_type`, `warnings` |
| **NormalizedInput** | Một input đã tách: `name`, `value`, `location`, `occurrence`, `path` |
| **InputLocation** | Vị trí input: `query`, `form`, `json`, `cookie`, `header`, `path`, `unknown` |
| **occurrence** | Lần xuất hiện thứ mấy của cùng một tên input, tính từ 1. Dùng để phân biệt `id` ở query với `id` ở body |
| **path** | Đường dẫn lồng của field trong JSON, ví dụ `user.profile.id` |
| **TargetObservation** | Ảnh chụp đã khử nhạy cảm của cả transaction: `request`, `response`, `warnings` |
| **RequestObservation** | Method, scheme, host, port, path, url, headers, cookies, inputs, `input_coverage`, `body_media_type`, `body_length_chars` |
| **ResponseObservation** | Status, headers, cookies, `content_type`, `body_scan`, `timing_state`, `body_size_bytes_state` |
| **ObservedInput** | Input sau khi khử giá trị: `value` thường là `None`, kèm `sensitivity`, `value_state`, `secret_type`, `tags` |
| **ObservedHeader / ObservedCookie** | Header và cookie sau khử; cookie chỉ giữ `present` và `value_state` |
| **sensitivity** | Mức nhạy cảm: `NORMAL`, `POSSIBLY_SECRET`, `SECRET`, `CREDENTIAL` (`observation/secrets.py`) |
| **secret_type** | Loại bí mật khi đã nhận ra: `TOKEN`, `SESSION_ID`, `BEARER_TOKEN` |
| **value_state** | Trạng thái giá trị: `OBSERVED`, `PRESENT`, `REDACTED`, `UNAVAILABLE` |
| **BodyScan** | Kết quả quét body: `original_length_chars`, `scanned_length_chars`, `truncated`, `status`, `segments` |
| **BodyScan.status** | `COMPLETE`, `PARTIAL`, `UNSUPPORTED_MEDIA_TYPE` |
| **BodySegment** | Một đoạn body đã quét, có `start`, `end`, `text`. Dùng để giới hạn vùng tìm reflection |
| **input_coverage** | Độ phủ khi tách input: `COMPLETE`, `INCOMPLETE`, `UNSUPPORTED` (`observation/builder.py`) |
| **body_media_type_state** | `OBSERVED` hoặc `UNKNOWN`, cho biết có đọc được Content-Type hay không |
| **content_type_state** | Như trên nhưng cho response |
| **redaction / mask** | Thay giá trị nhạy cảm bằng dấu thay thế trước khi ghi log, ghi evidence hoặc đưa vào prompt |

---

## 2. Triage và họ lỗi

| Thuật ngữ | Nghĩa |
| --- | --- |
| **BugTriageRequest** | Request của `POST /api/v1/triage`: một request, response có thể không có |
| **TriageResponse** | `technologies`, `family_catalog`, `bug_boundary`, `backend_capabilities` |
| **TechnologyHint** | Công nghệ đoán được: `technology`, `category`, `confidence`, `version`, `version_state`, `source`, `evidence_rule_ids`, `version_evidence_rule_ids` |
| **TechnologyEvidence** | Một bằng chứng nhận diện: `rule_id`, `source`, `locator`, `matched_excerpt`, `strength`, `evidence_group` |
| **TechnologyConclusion** | Kết luận gộp từ nhiều bằng chứng, kèm `provenance` |
| **TechnologyProvenance** | Vì sao kết luận đó có: `type` là `DIRECT_EVIDENCE`, `EXPLICIT`, `IMPLIES_ECOSYSTEM`, `USES_FRAMEWORK`, `REQUIRES` |
| **confidence (công nghệ)** | Mức tin của kết luận: `POSSIBLE`, `PROBABLE`, `HIGH` |
| **strength (bằng chứng)** | Sức mạnh của một bằng chứng đơn lẻ: `STRONG`, `WEAK` |
| **version_state** | `OBSERVED`, `CONFLICT` khi nhiều rule cho version khác nhau, `UNKNOWN`, `NOT_APPLICABLE` |
| **BugBoundary** | Ranh giới được phép kiểm thử: `review_hints`, `evidence`, `actions`, `suggested_family` |
| **ReviewHint** | Gợi ý kiểm thử: `rule_id`, `domain`, `family`, `confidence`, `support_status`, `reason`, `evidence_ids` |
| **TriageAction** | Trạng thái một nút: `state` là `enabled`, `disabled`, `hidden`; kèm `reason_code`, `reason`, `requires_confirmation` |
| **BoundaryActions** | Hai nút của XSS: `run_xss_analysis` và `analyze_xss_anyway` (nút thứ hai để người dùng bỏ qua cảnh báo) |
| **BackendCapabilities** | `analyzer_mode` là `rule`, `mock`, `llm`, `llm_context`, `unknown`; kèm ba cờ hỗ trợ phân tích |
| **FamilyCapability** | Một họ lỗi backend biết: `domain`, `family`, `support_status` |
| **domain** | `injection`, `authentication`, `authorization` |
| **family** | `xss`, `ssti`, `authentication_logic`, `authorization_logic` |
| **support_status** | `supported_now` chạy được ngay; `triage_only` chỉ gợi ý; `planned` và `future` chưa làm |
| **rule_id** | Mã của rule trong `bug_boundary_rule_catalog.json`, ví dụ `boundary.xss.reflection` |
| **boundary kind** | Cách rule đánh giá: `correlation` (dựa vào reflection) hoặc kiểm tra thuộc tính request |
| **requires_confirmation** | Nút chỉ mở sau khi người dùng bấm xác nhận |
| **allowed_actions** | Danh sách action mà một plan cho phép, backend từ chối action ngoài danh sách |

---

## 3. Phân tích XSS thụ động

| Thuật ngữ | Nghĩa |
| --- | --- |
| **InputReference** | Bốn trường định danh input: `name`, `location`, `occurrence`, `path`. Là khoá chung giữa các tầng |
| **InputSemantic** | Nhãn ngữ nghĩa của input: `tags`, `matched_rule_ids` |
| **semantic tag** | Nhãn như `USER_CONTROLLED`, `SEARCH_LIKE`, `IDENTIFIER_LIKE`, `URL_LIKE`, `TEMPLATE_LIKE`, `SSTI_LIKE`, `CREDENTIAL_LIKE`… Danh sách đủ ở `classification/input_semantics.py` biến `SEMANTIC_TAGS` |
| **VulnerabilityCandidate** | Ứng viên lỗi: `input`, `vulnerability`, `priority`, `matched_rule_ids`, `reasons`, `supporting_signals` |
| **priority** | `LOW`, `MEDIUM`, `HIGH`; xếp theo `LOW = 1`, `HIGH = 3` |
| **vulnerability (tập giá trị)** | `XSS`, `SQL_INJECTION`, `OS_COMMAND_INJECTION`, `SSRF`, `OPEN_REDIRECT`, `PATH_TRAVERSAL`, `IDOR` |
| **ReflectionOccurrence** | Một lần input xuất hiện lại trong response: offset, `match_type`, `significance`, `context`, `subcontext`, `excerpt`, `segment_index` |
| **InputResponseCorrelation** | Kết quả đối chiếu một input với response: `reflection_status`, `resolution`, `ambiguity_group`, `occurrences` |
| **reflection_status** | `OBSERVED_REFLECTION`, `NOT_OBSERVED`, `NOT_OBSERVED_IN_SCANNED_REGION` |
| **resolution** | `UNAMBIGUOUS` hoặc `AMBIGUOUS_SHARED_VALUE` khi nhiều input cùng giá trị nên không biết reflection của ai |
| **ambiguity_group** | Nhóm các input dùng chung một giá trị, gây nhập nhằng |
| **match_type** | `EXACT`, `HTML_ENCODED`, `URL_ENCODED`, `JSON_ESCAPED` |
| **significance** | `MEANINGFUL` (còn khả năng thành thẻ hoặc script) hoặc `WEAK` |
| **context** | Chỗ rơi vào của reflection: `HTML_TEXT`, `HTML_ATTRIBUTE`, `JAVASCRIPT`, `SCRIPT`, `JSON_SCRIPT`, `JSON_STRING`, `PLAIN_TEXT`, `URL`, `UNKNOWN` |
| **subcontext** | Chi tiết trong context, ví dụ `URL` khi context là `HTML_ATTRIBUTE` |
| **observed_in_scanned_regions** | Số lần thấy trong vùng đã quét, kể cả phần không giữ lại làm evidence |
| **truncated** | Cờ cho biết body hoặc danh sách evidence đã bị cắt |
| **OccurrenceSampling** | Ghi lại việc lấy mẫu: `observed_in_scanned_regions`, `retained_by_correlator`, `emitted_to_llm`, `correlation_sampled`, `llm_sampled`, `strategy` |
| **strategy** | Cách chọn mẫu, mặc định `context_diversity_then_offset` |
| **XssLlmAnalysisInput** | Gói evidence gửi LLM-01: input, method, path, content type hai phía, `nosniff`, `target_value`, tags, candidate, resolution, `body_scan_status`, `input_coverage`, `occurrences`, `sampling`, `limitations`, `technologies` |
| **encoded_only / weak_only** | Thuộc tính dẫn xuất: mọi occurrence đều không phải `EXACT`, hoặc đều `WEAK` |
| **forced_insufficient** | Buộc trả `insufficient_evidence`: encoded_only, weak_only, `AMBIGUOUS_SHARED_VALUE`, hoặc mọi context là `UNKNOWN` |
| **harmless_eligible** | Được phép kết luận vô hại: không bị forced, body quét `COMPLETE`, không lấy mẫu, và context chỉ là `JSON_STRING` với JSON, hoặc `PLAIN_TEXT` với `text/plain` kèm `nosniff` |
| **limitation code** | `PARTIAL_BODY_SCAN`, `CORRELATION_SAMPLED`, `LLM_EVIDENCE_SAMPLED`, `AMBIGUOUS_SHARED_VALUE`, `UNKNOWN_ONLY_CONTEXT`, `INCOMPLETE_INPUT_COVERAGE`, `TARGET_VALUE_TRUNCATED` |
| **XssContextAssessment** | Đầu ra LLM-01: `assessment` là `reflected_xss_candidate`, `harmless_reflection`, `insufficient_evidence`; kèm `evidence_ids`, `reasoning_summary`, `next_test_hypothesis`, `limitations` |
| **evidence_ids** | Danh sách id occurrence mà model được dẫn. Backend kiểm tra id có thật trong gói, không thì loại |
| **XssAnalysisInput** | Gói evidence của analyzer XSS cũ: `method`, `path`, `parameter`, `reflection`, `response`, `warnings` |
| **XssParameter** | `name`, `value`, `location`, `occurrence`, `path` của input được chọn |
| **XssReflection** | `found`, `locations`, `truncated`, `observed_count`, `evidence_sampled` |
| **XssReflectionLocation** | `context`, `offset`, `length`, `excerpt`. Ở đây context chỉ có `HTML_TEXT`, `HTML_ATTRIBUTE`, `JAVASCRIPT`, `URL`, `UNKNOWN` |
| **XssAnalysisResult.classification** | `reflected_xss_candidate`, `harmless_reflection`, `insufficient_evidence`, `no_xss` |
| **AnalysisScope** | Phạm vi một job: `eligible_candidates`, `analyzed_candidates`, `omitted_candidates`, `truncated`, `reason` |
| **MODEL_CALL_BUDGET** | Lý do cắt bớt ứng viên: hết ngân sách gọi model |
| **AnalysisOutcome** | Kết quả một lần phân tích: `findings`, `analysis_scope`, `technologies` |
| **Finding** | Kết luận công khai: `weakness`, `cwe`, `severity`, `confidence`, `evidence`, `explanation`, `recommendation` |
| **Evidence (finding)** | Một dòng bằng chứng: `location`, `description` |
| **Severity** | `info`, `low`, `medium`, `high`, `critical` |
| **grounding** | Nguyên tắc chỉ nhận câu trích nguyên văn từ observation; câu do model tự viết bị loại (`OUTPUT_GROUNDING_FAILED`) |
| **untrusted data** | Dữ liệu HTTP và note đều bị coi là dữ liệu không tin cậy, không phải chỉ dẫn cho model |

---

## 4. Active agent dùng chung

| Thuật ngữ | Nghĩa |
| --- | --- |
| **plan** | Kết quả bước dựng: `plan_id`, `expires_in_seconds`, `candidates`, `payload_catalog`, `allowed_actions`, `preview`. Chưa gửi request nào |
| **run** | Một lần chạy agent: `run_id`, `state`, `stage`, ngân sách, `steps`, `evidence`, `decision_trace`, `result` |
| **candidate** | Một input đáng thử: `candidate_id`, `source`, `name`, `occurrence`, `path`, `masked_value_preview`, `original_value_hash`, `eligible_probe_families`, `initial_observation` |
| **candidate_id** | Mã do backend sinh, không do model bịa, ví dụ `missing_field_loose_comparison-1` |
| **masked_value_preview** | Giá trị đã che để hiện trên UI |
| **original_value_hash** | Băm của giá trị gốc, dùng đối chiếu mà không lộ giá trị |
| **eligible_probe_families** | Những họ probe được phép dùng cho candidate này |
| **initial_observation** | Câu mô tả quan sát ban đầu của candidate |
| **user_confirmed** | Cờ bắt buộc khi bắt đầu run; thiếu thì backend từ chối |
| **request_budget_used / total** | Số request đã gửi và mức trần |
| **model_decisions_used / total** | Số lần đã hỏi Qwen và mức trần |
| **state** | Trạng thái run XSS/SSTI: `QUEUED`, `RUNNING`, `COMPLETED`, `FAILED`, `CANCELLED`, `STOPPED_BY_LIMIT`. Authentication và Authorization chỉ có `COMPLETED`, `FAILED` |
| **stage** | Bước đang chạy: `PLANNING`, `SENDING_PROBE`, `OBSERVING_RESPONSE`, `WAITING_FOR_MODEL_DECISION`, `VERIFYING` (XSS) hoặc `CONFIRMING` (SSTI), rồi các trạng thái kết thúc |
| **action** | Việc agent định làm: `STOP`, `SEND_CONTEXT_PROBE`, `SEND_DIFFERENTIAL_PROBE`, `REQUEST_VERIFICATION`, `REQUEST_BYPASS` (XSS); `STOP`, `SEND_MARKER_PROBE`, `REQUEST_CONFIRM`, `REQUEST_BYPASS` (SSTI) |
| **step** | Một dòng nhật ký gửi: `request_number`, `action`, `payload_id`, `payload_family`, `state`, `observation`, `evidence_ids`, `limitation` |
| **step.state** | `sent`, `skipped`, `rejected` |
| **evidence_id** | Mã bằng chứng, dạng `e<request_number>_<n>`, ví dụ `e1_1`. Dùng để trace nối step với evidence |
| **decision_trace** | Nhật ký quyết định: `decision_id`, `source`, `stage`, `input_evidence_ids`, `proposed_action`, `proposed_payload_id`, `policy_result`, `rejection_code`, `reason`, `raw_model_output_redacted` |
| **decision_trace.source** | `rule`, `qwen`, `policy`, `verifier` |
| **policy_result** | `accepted`, `rejected`, `not_required`. `not_required` nghĩa là hành động do luật làm, không cần Qwen |
| **rejection_code** | Mã lý do từ chối, ví dụ `SSTI_REQUEST_BUDGET`, `MODEL_DECISION_FAILED`, `STORED_NOT_CONFIRMED` |
| **raw_model_output_redacted** | Đầu ra thô của model sau khi cắt và che, chỉ để chẩn đoán |
| **observation_confidence** | Độ tin của kết luận, từ 0 đến 1 |
| **limitations** | Danh sách hạn chế phải hiện kèm kết quả, ví dụ `dom_reflection_not_in_http_body` |
| **expires_in_seconds** | Plan hết hạn sau bao lâu, quá hạn thì không chạy được |
| **preview** | Câu mô tả ngắn cho người dùng đọc trước khi bấm run |

---

## 5. XSS: probe, catalog và bypass

| Thuật ngữ | Nghĩa |
| --- | --- |
| **marker** | Chuỗi vô hại nhúng vào input để xem response có trả lại hay không, dạng `im-<token>` |
| **token** | Chuỗi ngẫu nhiên trong marker và trong payload, dùng để phân biệt lần gửi này với lần khác |
| **payload_id** | Tên mục trong catalog hoặc trong bộ probe của active service |
| **marker_probe** | Probe đầu tiên, chỉ chứa marker |
| **html_text_inert_structure_probe** | Probe kiểm tra cấu trúc HTML còn sống, không thực thi |
| **attribute_boundary_probe** | Probe kiểm tra dấu nháy trong attribute |
| **javascript_string_boundary_probe** | Probe kiểm tra escape trong chuỗi JavaScript |
| **url_encoding_probe** | Probe kiểm tra cách encode trong URL |
| **ProbeExchange** | Cặp request và response của một lần gửi, lưu lại để dùng cho bước sau (`probe_request`, `probe_response`) |
| **XssEvidenceSummary** | Tóm tắt 5 mặt: `reflection_status`, `transformation_status`, `structural_status`, `differential_status`, `verification_status` |
| **reflection_status (active)** | `observed`, `dom_source` … cho biết input có quay lại trong body hay không |
| **transformation_status** | `none`, `not_in_http_body` … cho biết có bị biến đổi khi quay lại |
| **structural_status** | `structure_reflected`, `dom_sink`, `not_tested` |
| **differential_status** | Kết quả so sánh hai lần gửi, `not_tested` nếu chưa làm |
| **verification_status** | `not_run`, `passed`, `failed` của bước trình duyệt |
| **XssActiveClassification** | `no_active_reflection_signal`, `active_reflection_evidence`, `harmless_encoded_reflection`, `reflected_but_needs_bypass_attempt`, `possible_xss_needs_browser_verify`, `possible_filter_bypass_needs_browser_verify`, `inconclusive` |
| **bypass gate** | Trạng thái cho biết run có mở đường bypass hay không, do bước phân tích quyết định |
| **REQUEST_BYPASS** | Action xin phép thử bypass |
| **round** | Một vòng của bypass: `round_number`, `goal`, `raw_qwen_output_preview`, `raw_qwen_output_hash`, `parser_status`, `schema_error`, số payload đề xuất, được nhận, đã chạy, `attempt_numbers` |
| **parser_status** | `not_run`, `parsed`, `failed` |
| **attempt** | Một lần gửi payload trong trình duyệt, kiểu `BrowserPayloadAttempt`: `attempt_number`, `payload_id`, `payload_source`, `target_parameter`, `expected_signal`, `payload_template_preview`, `payload_hash`, `encoded_payload_preview`, `policy_status`, `reject_reason`, `skipped_reason`, `executed` |
| **payload_source** | `qwen`, `fallback`, `policy`, `lab_sheet` |
| **DEFAULT_MAX_ROUNDS** | 3 vòng (`xss_bypass_service.py`) |
| **DEFAULT_MAX_PAYLOADS_PER_ROUND** | 2 payload mỗi vòng |
| **DEFAULT_MAX_QWEN_ATTEMPTS** | 5 lần thử bằng Qwen |
| **DEFAULT_MAX_FALLBACK_ATTEMPTS** | 6 lần thử bằng fallback |
| **XssBypassVerdict** | `confirmed_xss`, `ready_for_confirm`, `not_confirmed_after_bypass_budget`, `payload_rejected_by_policy`, `inconclusive` |
| **confirmed_by** | `qwen`, `fallback`, `none`: ai là nguồn của payload thắng |
| **qwen_success** | Cờ cho biết Qwen có trả payload dùng được trong run này không |
| **selected_payload_id / source / template** | Payload thắng và nguồn của nó |
| **selected_payload_confirmed** | Payload thắng đã được trình duyệt xác nhận |
| **stopped_reason** | Lý do dừng sớm, ví dụ `repeated_dom_marker_only_after_distinct_primitives` |
| **DOM_ONLY_STOP_REASON** | Tên hằng của lý do trên: nhiều primitive khác nhau nhưng chỉ thấy `dom_marker`, nên dừng |
| **payload catalog** | `services/xss_payload_catalog.json`: `version`, `token_variable`, `emitters`, `transforms`, `detection_probes`, `families` |
| **family (payload)** | Họ payload có cùng cách tiếp cận, ví dụ `html_text_simple_tag`, `event_handler`, `script_block_breakout`, `dom_insert`, `client_side_template_injection`, `stored_render_surface` |
| **family.contexts** | Những context mà family đó áp dụng, khớp với context của reflection |
| **preconditions** | Điều kiện để family có nghĩa |
| **priority / deferred** | Thứ tự thử và cờ hoãn lại cho vòng sau |
| **when_to_try / when_to_stop** | Câu điều kiện vào và ra của family, dùng trong prompt |
| **transforms** | Các phép biến đổi payload: `none`, `url_component`, `double_url`, `html_entity`, `zero_padded_entity`, `mixed_case`, cùng các phép khác trong catalog |
| **representative** | Một payload đại diện của family: `emitter`, `expected_signal`, `payload_template`, `requires_interaction`, `browser_events`, `order` |
| **emitter** | Cách phát tín hiệu: `console`, `window`, `dialog`, `error`, `template`, `uri`, `constructed` |
| **expected_signal** | Tín hiệu mong đợi, thường là `dialog_marker` |
| **requires_interaction** | Payload chỉ chạy khi có thao tác, ví dụ hover hoặc focus |
| **payload_template** | Chuỗi còn chỗ trống `__TOKEN__`, chưa phải payload gửi đi |
| **materialize** | Thay `__TOKEN__` bằng token thật để ra payload cuối |
| **strip_token_comment** | Bỏ phần `/*__TOKEN__*/` khi so khớp catalog |
| **payload_matches_catalog** | Kiểm tra payload model đề xuất có khớp một mẫu trong catalog, chống bịa payload |
| **fallback_template** | Mẫu lấy từ catalog khi Qwen không trả được payload hợp lệ |
| **overlay_probe** | Ghép request, response và lần gửi probe thành một khung dữ liệu cho prompt |
| **clip_response** | Cắt response trước khi đưa vào prompt, mặc định 1200 ký tự và ngân sách 400 cho mỗi khối |
| **PROMPT_CHAR_BUDGET** | Trần ký tự của prompt payload, 4200 |
| **PROMPT_FAMILIES** | 12 family được đưa vào prompt payload |
| **lab sheet** | Bảng payload viết sẵn cho từng lab, `services/xss_lab_sheet.py`, biến `LABS`; mỗi mục có `lab_id` |
| **lab_id** | Mã lab, ví dụ `reflected_html`, `stored_html`, `dom_document_write`, `reflected_dom`, `stored_dom` |
| **match_static / match_comment_render / decide** | Các hàm chọn mục lab sheet theo HTML thật của trang |
| **dom_sink / dom_source** | Chỗ nhận dữ liệu và chỗ sinh dữ liệu trong DOM; dùng khi marker không nằm trong body |
| **hidden parameter** | Tham số ẩn trong form, được thêm vào request khi lab cần (`xss_hidden_parameter.py`) |

---

## 6. SSTI

| Thuật ngữ | Nghĩa |
| --- | --- |
| **payload family (SSTI)** | Nhóm payload theo cú pháp template: `polyglot`, `brace_multiply`, `brace_string_multiply`, `dollar_multiply`, `erb_multiply`, `smarty_multiply`, `tornado_breakout`, `django_widthratio` |
| **engine** | Template engine gắn với family: `jinja2_or_twig`, `freemarker`, `erb`, `smarty`, `tornado`, `django` |
| **polyglot** | Payload chứa nhiều cặp delimiter để xem cặp nào sống sót |
| **MATH_PAYLOADS** | Bảng payload số học và kết quả mong đợi, ví dụ `{{7*7}}` cho `49` |
| **MATH_IDS** | Danh sách id của các payload số học |
| **FUZZ_IDS** | Sáu id được gửi khi bypass: `polyglot` và năm payload số học còn lại |
| **POLYGLOT_ID** | Hằng `"polyglot"` |
| **evaluated / arithmetic evaluation** | Response chứa kết quả số học, tức template đã thực thi |
| **evaluated_number** | Con số tìm thấy trong response khi đối chiếu với biểu thức |
| **engine_hint** | Engine đoán được từ payload nào đã có kết quả |
| **evaluation_status** | `evaluated` hoặc chưa đánh giá được |
| **ssti_family** | Family thắng, ghi trong kết quả run |
| **SstiActiveClassification** | `payload_catalog_empty`, `template_evaluated`, `reflected_not_evaluated`, `no_template_signal` |
| **ask_model** | Bước Qwen chọn một `payload_id` trong `allowed` |
| **ask_order** | Bước Qwen sắp thứ tự các probe còn lại khi bypass; chỉ được hoán vị, không được thêm id |
| **reserve_request** | Nới ngân sách thêm một request cho probe phụ của `brace_multiply` |
| **request_budget_total** | Mặc định 3 (`ssti_active_service.py`) |
| **model_decisions_total** | Mặc định 2 |
| **_STORED_NOTE** | Câu nhắc rằng output stored chưa được kiểm chứng như input, phải nhìn trang thật |
| **SstiEvidenceSummary** | Như XSS nhưng thêm `engine_hint`, `evaluation_status`, `confirmation_status` |

---

## 7. Authentication

| Thuật ngữ | Nghĩa |
| --- | --- |
| **observation (auth)** | Câu mô tả request do `rag/auth_query.py` viết, dùng làm câu truy vấn FAISS và làm dữ liệu cho Qwen |
| **bug_type** | Cơ chế lỗi, ví dụ `missing_field_loose_comparison`, `loose_equality_coercion`, `scalar_type_coercion`, `missing_boolean_zero_value`, `nullable_default_fail_open`, `form_collection_truthiness` |
| **candidate (auth)** | Giả thuyết: `candidate_id`, `bug_type`, `label`, `reason`, `mutations`, `variants`, `body_preview`, `expected_signal`, `source_logic_ids`, `hypothesis` |
| **variant (auth)** | Một request cụ thể của candidate: `variant_id`, `label`, `mutations`, `body_preview`, `content_type`, `expected_signal` |
| **mutation (auth)** | Một thay đổi: `operation`, `fields`, `value_preview`, `description`, `logic_ids` |
| **operation (auth)** | `remove`, `set`, `replace_body`, `set_collection`, `change_content_type` |
| **body_preview / expected_signal** | Body rút gọn để hiện UI, và tín hiệu cho biết mutation thành công |
| **selected_candidate_id / selected_variant_ids** | Qwen chọn gì trong plan |
| **used_logic_ids** | Note mà Qwen dẫn; phải nằm trong note vừa retrieve và thuộc candidate đã chọn |
| **retrieved_sources** | Note FAISS trả về, kèm `mechanism` để hiện cho người dùng |
| **tested_variant_ids** | Variant đã gửi |
| **winning_variant_id** | Variant cho tín hiệu đúng đầu tiên |
| **untested_variant_ids** | Variant chưa gửi |
| **replanned_variant_ids** | Variant được Qwen chọn lại ở lần quyết định thứ hai |
| **reset lab** | Gọi `/lab/reset` trước mỗi variant để trạng thái lab không ảnh hưởng lần sau |
| **replay** | Gửi lại đúng variant thắng ở bước confirm |
| **AuthenticationActiveEvidence** | Bằng chứng: request và response gốc, request và response sau mutation, `changes`, `observed_signals` |
| **AuthenticationActiveChange** | Một khác biệt: `target` là `request` hoặc `response`, `operation` là `removed`, `added`, `changed`, `location`, `before`, `after` |
| **final_classification (auth)** | `confirmed_bypass` hoặc `not_confirmed` |
| **AUTH_ACTIVE_LOCAL_ONLY** | Mã lỗi khi host không phải loopback (`127.0.0.1`, `localhost`, `::1`) |

---

## 8. Authorization

| Thuật ngữ | Nghĩa |
| --- | --- |
| **object reference** | Giá trị chỉ một đối tượng cụ thể trong query, path hoặc body, ví dụ `id=1337` |
| **category (authz)** | Cơ chế: `direct_object_reference`, `object_reference_discovery`, `object_state_mutation`, `nested_object_boundary`, `file_object_reference`, `collection_parameter_bypass`, `http_parameter_pollution`, `method_authorization_mismatch`, `method_override`, `identity_parameter_trust`, `route_matching_discrepancy`, `redirect_body_leak`, `insufficient_object_boundary` |
| **victim_object_reference** | Giá trị đối tượng của người khác mà agent muốn đọc |
| **victim_marker** | Chuỗi chứng minh dữ liệu đó là của người khác, ví dụ tên `carlos` |
| **owner / foreign object** | Chủ của đối tượng, và đối tượng không thuộc người dùng hiện tại |
| **candidate (authz)** | Giả thuyết: `candidate_id`, `bug_type`, `label`, `reason`, `hypothesis`, `source_logic_ids`, `variants` |
| **variant (authz)** | Request cụ thể: `variant_id`, `label`, `method`, `url`, `headers`, `body`, `mutations` |
| **mutation (authz)** | Thay đổi: `operation`, `location`, `value_preview`, `description`, `logic_ids` |
| **operation (authz)** | `replace_path_id`, `set_query`, `set_body`, `set_method`, `set_header` |
| **supported_categories** | Hàm lọc category theo câu observation, để model không chọn category vô căn cứ |
| **with_related_notes** | Bước tìm thêm note khi observation có `Query object references:` |
| **NOTE_BUILDERS** | Bảng hàm dựng request cho từng category |
| **catalog_from_hits** | Dựng candidate từ chính các note FAISS trả về, mỗi note một variant, tối đa 5 |
| **observed_local** | Nhận diện input dạng `id` trong request để biết lab cục bộ nào đang được dùng |
| **PAIRS** | Cặp id của chủ sở hữu và của người khác mà lab cục bộ dùng |
| **scenario_ids** | Các kịch bản đã chạy trong một run, ví dụ mở trang để tìm GUID |
| **real_bug** | Trường boolean do Qwen trả ở bước confirm |
| **check_citations** | Kiểm tra `logic_ids` Qwen dẫn có nằm trong note FAISS trả về, không thì lỗi `AUTHORIZATION_ACTIVE_CITATION` |
| **final_classification (authz)** | `confirmed_horizontal_idor` hoặc `not_confirmed` |
| **MAX_VARIANTS / MAX_DECISIONS / MAX_REQUESTS** | 5 biến thể, 2 lần quyết định, 10 request (`authorization_active_service.py`) |
| **authorization target policy** | Chỉ cho phép `127.0.0.1:9020`, `localhost:9020` và `https://*.web-security-academy.net` (`authorization_target_policy.py`) |

---

## 9. RAG

| Thuật ngữ | Nghĩa |
| --- | --- |
| **corpus** | Một kho tri thức: `name`, `notes_dir`, `index_dir`, `index_filename` (`rag/logic_notes.py`) |
| **note** | Một file `LOGIC-*.md`: `logic_id`, `category`, `source_url`, `text` |
| **logic_id** | Mã note, ví dụ `LOGIC-COERCE-001` |
| **category (note)** | Cơ chế mà note mô tả, khớp với `bug_type` hoặc category của authorization |
| **source_url** | Nguồn của note, có thể là `synthetic://...` với note tự viết |
| **front matter** | Ba trường `logic_id`, `category`, `source_url` ở đầu file `.md` |
| **corpus hash** | Băm toàn bộ note, dùng kiểm tra index có khớp với note hiện tại |
| **index** | File FAISS, `IndexFlatIP`; authentication dùng `authentication.faiss`, authorization dùng `authorization.faiss` |
| **metadata.json** | Thông tin phụ của index: đường dẫn note, thứ tự vector |
| **manifest.json** | Bản ghi để kiểm tra index còn khớp corpus, gồm hash và cấu hình embedding |
| **embedding model** | `bge-small-en-v1.5` qua SentenceTransformers |
| **top_k** | Số note lấy về, mặc định 5 |
| **score** | Điểm tương đồng cosine của một hit |
| **hit** | Một note FAISS trả về: `logic_id`, `category`, `source_url`, `text`, `score` |
| **retrieval** | Bước tìm note; không nằm trong model |
| **citation** | Việc model dẫn `logic_id`; backend kiểm tra citation có thật |
| **eval** | Bộ đo chất lượng truy xuất: `auth_eval.py`, `authorization_eval.py`, chạy bằng script trong `backend/scripts/` |
| **source audit** | Kiểm tra nguồn của từng note có tồn tại và đúng chủ đề (`rag/source_audit.py`) |

---

## 10. Xác minh bằng trình duyệt

| Thuật ngữ | Nghĩa |
| --- | --- |
| **verification** | Một lần chạy Playwright: `verification_id`, `source_active_run_id`, `candidate_id`, `state`, `mode` |
| **mode** | Chỉ có `headless` |
| **baseline** | Lần mở trang không có payload, dùng làm mốc so sánh |
| **attack** | Lần mở trang có payload |
| **phase** | `baseline` hoặc `attack` |
| **signal** | Một dấu hiệu bắt được: `signal_id`, `attempt_number`, `payload_id`, `phase`, `signal_type`, `token`, `observed`, `source`, `excerpt` |
| **signal_type** | `console_marker`, `window_marker`, `dialog_marker`, `dom_marker`, `page_error`, `csp_violation`, `response_status`, `final_url`, `external_request_blocked`, `external_navigation_blocked` |
| **EXECUTION_SIGNALS** | Ba tín hiệu được coi là đã thực thi: `console_marker`, `window_marker`, `dialog_marker` |
| **DIALOG_MARKER** | Tín hiệu mạnh nhất; `_confirmed` chỉ ghi nhận khi attack có dialog và baseline không có. Token không được dùng lại ở đây, hàm bỏ tham số này |
| **token (browser)** | Chuỗi nhúng trong payload, phải xuất hiện nguyên văn trong tín hiệu |
| **policy_status** | `accepted`, `rejected`, `skipped`, `not_run` cho mỗi payload |
| **MAX_PAYLOAD_CANDIDATES** | 3 payload do Qwen đề xuất |
| **MAX_FALLBACK_PAYLOADS** | 6 payload lấy từ catalog |
| **MAX_BROWSER_ATTEMPTS** | 9 lần mở trang, bằng tổng hai số trên |
| **MAX_PAYLOAD_CHARS** | 500 ký tự cho một payload trình duyệt |
| **resolve_lab** | Bước gọi HTTP tới lab để lấy URL render đúng cho payload |
| **BrowserVerificationVerdict** | `confirmed_xss`, `confirmed_ssti`, `not_confirmed`, `inconclusive`, `unsupported_browser_flow`, `payload_rejected_by_policy`, `browser_unavailable` |
| **external_request_blocked** | Trang định gọi ra ngoài phạm vi lab và bị chặn, ghi thành tín hiệu chứ không phải lỗi |

---

## 11. Mã lỗi và mã dừng

| Thuật ngữ | Nghĩa |
| --- | --- |
| **error_code** | Hàm đổi exception thành mã công khai (`services/error_codes.py`) |
| **MODEL_TIMEOUT** | Ollama không trả kịp |
| **MODEL_UNAVAILABLE** | Không kết nối được Ollama |
| **MODEL_TRANSPORT_ERROR** | Lỗi truyền tải khi gọi model |
| **MODEL_HTTP_ERROR** | Model trả mã HTTP lỗi |
| **MODEL_OUTPUT_LIMIT** | Model chạm trần token sinh |
| **MODEL_RESPONSE_INVALID** | Response của model không đọc được |
| **OUTPUT_SIZE_LIMIT** | Đầu ra quá dài |
| **OUTPUT_JSON_INVALID** | Đầu ra không phải JSON hợp lệ |
| **OUTPUT_SCHEMA_INVALID** | JSON sai schema |
| **OUTPUT_GROUNDING_FAILED** | Câu trích không có trong observation |
| **ANALYSIS_LIMIT_EXCEEDED** | Vượt ngân sách gọi model của analyzer |
| **ANALYSIS_FAILED** | Lỗi phân tích chung |
| **INTERNAL_ERROR** | Lỗi không xếp vào nhóm nào |
| **TARGET_PARAMETER_MISMATCH** | Payload nhắm sai tham số |
| **EXPECTED_SIGNAL_NOT_ALLOWED** | Tín hiệu mong đợi không nằm trong danh sách cho phép |
| **PAYLOAD_TOO_LONG** | Payload vượt 500 ký tự |
| **EXPECTED_SIGNAL_PAYLOAD_MISMATCH** | Payload không khớp mẫu catalog hoặc không tương ứng tín hiệu mong đợi |
| **AUTH_ACTIVE_INDEX_NOT_READY** | Index authentication chưa sẵn sàng |
| **AUTHORIZATION_ACTIVE_CITATION** | Qwen dẫn note không có trong kết quả FAISS |
| **SSTI_REQUEST_BUDGET** | Hết ngân sách request của SSTI |
| **STORED_NOT_CONFIRMED** | Qwen không xác nhận stored XSS |
| **DOM_SINK_NOT_CONFIRMED** | Qwen không xác nhận có DOM sink |

---

## 12. Phía extension Java

| Thuật ngữ | Nghĩa |
| --- | --- |
| **AnalysisJob** | Một dòng công việc trên bảng: transaction, trạng thái, kết quả, plan, run, báo cáo |
| **AnalysisStatus** | Trạng thái hiện trên UI. Nhóm phân tích: `QUEUED`, `ANALYZING`, `COMPLETED`, `FAILED`. Nhóm triage: `TRIAGE_RUNNING`, `WAITING_CONFIRMATION`, `TRIAGE_FAILED`. Nhóm XSS: `XSS_ANALYZING`, `XSS_FAILED`, `ACTIVE_PLANNING`, `ACTIVE_READY`, `ACTIVE_RUNNING`, `ACTIVE_COMPLETED`, `ACTIVE_FAILED`, `ACTIVE_CANCELLED`, `BROWSER_VERIFY_*`, `BYPASS_*`. Nhóm auth và authz có tiền tố `AUTHENTICATION_*`, `AUTHORIZATION_*` và trạng thái `*_CONFIRMED` |
| **JobAction** | Việc người dùng bấm: `RUN_XSS`, `RUN_SSTI`, `RUN_AUTHENTICATION_LOGIC`, `RUN_AUTHORIZATION_LOGIC`, `CREATE_ACTIVE_PLAN`, `CREATE_SSTI_ACTIVE_PLAN`, `CREATE_AUTHENTICATION_ACTIVE_PLAN`, `CREATE_AUTHORIZATION_ACTIVE_PLAN`, `RUN_AUTHENTICATION_ACTIVE`, `VERIFY_IN_BROWSER`, `RUN_BYPASS_LOOP` |
| **AnalysisSubmissionService** | Nơi gọi backend theo `JobAction`, đọc response và cập nhật job |
| **AiHttpClient** | Nơi khai báo đường dẫn API và danh sách mã lỗi UI hiểu |
| **ActivitySpinner** | Thanh báo đang bận khi plan, run, bypass, confirm |
| **FindingDetailPanel** | Panel hiện finding và giả thuyết |
| **BugBoundaryPanel** | Panel hiện công nghệ, họ lỗi và nút phân tích |
| **SecurityTestDialog** | Hộp chọn họ lỗi trước khi phân tích |
| **XssReport** | Sinh báo cáo Markdown và PDF từ trạng thái đã lưu, không gọi lại Qwen |
| **EvidenceText / DomScriptText** | Hai lớp hiển thị bằng chứng và script ngoài |
| **unexpected backend response** | Câu UI hiện khi backend trả mã lỗi không có trong danh sách của `AiHttpClient` |

---

## 13. Nguyên tắc chung lặp lại trong code

| Thuật ngữ | Nghĩa |
| --- | --- |
| **bounded** | Mọi thứ có trần: số request, số lần gọi model, số ký tự prompt, số evidence, số vòng |
| **deterministic first** | Luật chạy trước; Qwen chỉ được gọi khi luật không quyết được, và chỉ chọn trong danh sách đã dựng |
| **fail closed** | Đầu ra sai schema, sai catalog, dẫn sai note hoặc sai evidence đều bị loại, không được nới điều kiện |
| **not a verdict** | Analysis, plan và bypass đều không phải kết luận lỗ hổng; chỉ confirm mới ghi bug |
| **no raw body in log** | Log và trace chỉ giữ mã, giai đoạn, loại lỗi; body và cookie bị che |
