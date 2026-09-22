# AI integration — trạng thái và quy ước hiện tại

Tài liệu dành cho thành viên và AI agent tiếp quản project. Đây là mô tả code/contract
hiện có; kế hoạch, nhật ký triển khai và kết quả nghiệm thu từng bước nằm trong `plan/`
local. Người clone repo không cần `plan/` để hiểu hoặc chạy project.

## Project đang dừng ở đâu

Ứng dụng vẫn ở **v0.0**. Burp → FastAPI → RuleAnalyzer → Finding/UI đang hoạt động mặc định.
`ANALYZER_MODE` chấp nhận `rule|mock|llm`.

Đã có adapter Ollama hoạt động độc lập, model input/output AI, XssPromptBuilder,
XssStructuredOutputParser kiểm tra JSON/schema/source grounding, XssFindingMapper và
LLMAnalyzer orchestration.
Với input một ký tự như Academy `search=a`, nhiều literal match có thể chạm giới
hạn reflection và đặt `truncated=true`. Khi đó chỉ kết luận inconclusive là có
cơ sở; Ollama adapter áp JSON Schema theo từng lượt gọi để giới hạn evidence rỗng
và các trường reflection null. `LLMClient.generate(prompt)` vẫn giữ nguyên cho
adapter khác, parser không sửa output sai sau khi model trả về.

**AI-11 đã nghiệm thu luồng kỹ thuật trên một Academy transaction thật:** user gửi
`GET /?search=a` từ Burp và thấy hai Finding inconclusive. Hai lần replay fixture
từ chính bản capture đó qua backend và Qwen thật đều hoàn tất với hai Finding;
job ID liên kết được `llm_call`, `output_parse`, `grounding`, `analysis_complete`
trong log. Khi tắt Ollama, Burp hiển thị Failed với thông báo cố định và backend
ghi `MODEL_UNAVAILABLE`; Ollama sau đó đã bật lại. Fixture chỉ qua kiểm tra dữ
liệu nhạy cảm tự động; user chủ động bỏ bước review thủ công. Chi tiết từng lần
chạy nằm trong `plan/` local. Kết quả này chưa đo độ chính xác phát hiện XSS;
literal match `Sec-Fetch-Site: none` với văn bản không liên quan còn gây nhiễu.
Project vẫn ở v0.0 và mode mặc định vẫn là `rule`.
LLM mode hiện có `CandidateSelector` deterministic trước Qwen: một fixture Academy
đã được kiểm tra lại với code mới, giữ query `search=a`, lọc header nhiễu, gọi
Qwen một lần rồi qua parser/grounding và trả một Finding inconclusive. Đây là
quyết định chọn input cần phân tích, không phải điểm rủi ro XSS hay bằng chứng
request đã tạo ra chuỗi trong response.
Sau đó `EvidenceSelector` dedupe exact occurrence, giữ đại diện theo context và
chọn tối đa 5 vị trí theo tín hiệu lexical deterministic. Prompt, parser grounding
và Finding/UI dùng chính tập đã chọn; occurrence bị bỏ không được coi là an toàn.
Fixture Academy chạy lại qua Qwen thật: 20 observed occurrence, 5 selected,
heading tìm kiếm đứng đầu và 1 Finding inconclusive. Burp UI đã hiển thị kết quả
và vẫn phản hồi trong lúc model chạy khoảng 52 giây. Đây là kiểm chứng pipeline,
chưa phải đánh giá độ chính xác XSS hay nguồn gốc từng match một ký tự.
Không bật RAG, DOM XSS, browser automation hoặc tự động fuzz trong scope này.

```text
Hiện đang chạy:
Transaction → RuleAnalyzer → Normalizer → Features/context → Finding[]

Pipeline AI đã ghép và được composition root chọn khi mode=llm:
Transaction → Normalizer → Features → CandidateSelector → eligible input indices
eligible input + Features → EvidenceSelector → selected occurrences
selected occurrences + Transaction + Features → XssAnalysisInputBuilder → XssAnalysisInput
XssAnalysisInput → XssPromptBuilder → prompt string
Prompt string → OllamaClient → raw model text
raw model text + XssAnalysisInput → XssStructuredOutputParser → grounded XssAnalysisResult
grounded XssAnalysisResult + XssAnalysisInput → XssFindingMapper → Finding
Transaction → LLMAnalyzer → list[Finding]

Còn thiếu:
dataset có nhãn độc lập → benchmark chất lượng model; RAG chưa triển khai
```

## Điểm vào code

| File dưới backend/app/ | Trách nhiệm |
|---|---|
| domain/interfaces/llm_client.py | Port `generate(prompt: str) -> str` |
| infrastructure/llm/ollama_config.py | Config URL/model/timeout, đọc env rõ ràng |
| infrastructure/llm/ollama_client.py | HTTP transport Ollama, trả nguyên response text |
| domain/models/xss_analysis_input.py | Evidence nội bộ của một input được chọn |
| features/candidate_selector.py | Chấm điểm và xếp thứ tự reflected input trước LLM |
| features/evidence_selector.py | Dedupe và chọn tối đa 5 occurrence/context trước prompt |
| services/xss_analysis_input_builder.py | Mapping transaction/normalized/features sang input AI |
| domain/models/xss_analysis_result.py | Schema output AI nội bộ |
| prompts/xss_prompt_builder.py | Tạo prompt reflected-XSS từ input và output schema |
| parsers/xss_structured_output_parser.py | Parse JSON strict, validate schema và đối chiếu source |
| services/xss_finding_mapper.py | Mapping deterministic từ result đã grounded sang Finding |
| infrastructure/analyzers/llm_analyzer.py | Orchestration pipeline reflected XSS |
| main.py | Composition root cho rule/mock/llm và safe error mapping |

Giữ dependency direction theo [team rules](../INFINITE_MONKEY_RULES.md).
Không đưa HTTP transport, prompt dài, JSON parser hoặc mapping vào cùng LLMAnalyzer;
analyzer chỉ phối hợp các component. Không đổi public Finding để thích ứng model.

## Input AI

Builder nhận `HttpTransaction`, `NormalizedHttpTransaction`, `InjectionFeatures` từ
cùng transaction và `input_index` tường minh. Một object ứng với một input; index
không phải ID bền vững. Không gộp duplicate theo tên hoặc chỉ giữ reflection đầu tiên.

Selector chấm location, context mạnh nhất, độ dài value và phân bố tối đa 20 match
đã quan sát. Query/form/JSON/path dùng ngưỡng 3; header/cookie/unknown dùng ngưỡng
7. Candidate đủ điểm được gọi theo score giảm dần, rồi nhóm primary trước secondary,
rồi index gốc. Chỉ các candidate được giữ mới tính vào giới hạn 20 model call;
không còn candidate thì trả `findings=[]` mà không gọi Qwen. Log chỉ ghi số lượng
trước/sau lọc. Match ngắn trong một response có thể là trùng hợp; selector không
xác minh nguồn gốc reflection từ một cặp request/response.

EvidenceSelector làm việc trên từng candidate đã giữ: gộp bản sao exact, chọn
đại diện tốt nhất của mỗi context, lấp slot còn lại theo điểm và sắp kết quả
theo điểm/offset. `observed_count` tính sau dedupe; `evidence_sampled=true` khi
selected ít hơn observed. Cờ này độc lập với `truncated` của extractor. Log chỉ
ghi số lượng, context enum và cờ coverage; không ghi parameter, URL hoặc excerpt.
Prompt và mapper không tự cắt/chèn thêm occurrence. Nếu extractor truncated,
chỉ chấp nhận inconclusive; nếu chỉ sampled, candidate có thể hợp lệ nhưng
harmless bị cấm. Selection không chứng minh provenance của literal match.

Output có method, path URL, parameter, reflection, response metadata và warnings:

- Parameter: name/value/location/occurrence/path, giữ duplicate và nguồn input.
- Reflection: found, selected locations[] (context/offset/length/excerpt),
  truncated, observed_count, evidence_sampled.
- Response: status, content_type. Không thêm raw transaction/body/header thành field riêng.
- Context: HTML_TEXT, HTML_ATTRIBUTE, JAVASCRIPT, URL hoặc UNKNOWN.
- Offset là Unicode code point của body gốc, không phải byte hoặc UTF-16 Java.

`found=false` không khẳng định no_xss. Giữ coverage warnings khi dữ liệu bị bỏ qua
hoặc vượt giới hạn. Đây không phải redaction: parameter được chọn và excerpt có thể
chứa dữ liệu nhạy cảm. Token budget cho prompt chưa được triển khai.

## Output AI

`XssAnalysisResult` có 8 field **bắt buộc**:

| Field | Contract |
|---|---|
| classification | reflected_xss_candidate / harmless_reflection / insufficient_evidence / no_xss |
| xss_type | reflected hoặc null |
| parameter | string hoặc null |
| context | 5 context ở trên hoặc null |
| confidence | Số hữu hạn trong [0, 1] |
| evidence | list[string], cho phép []; mỗi string dài ít nhất 1 |
| explanation, recommendation | string dài ít nhất 1 |

Nullable vẫn required: ghi null khác với bỏ field. Schema strict, cấm field lạ,
không ép confidence string/bool thành số và không nhận NaN/Infinity.

Model này tự nó chỉ kiểm tra schema. Raw output phải đi qua XssStructuredOutputParser
cùng đúng XssAnalysisInput trước khi được xem là grounded. Không dùng object chỉ mới qua
model_validate hoặc raw model text như một Finding đã được xác minh. `candidate` không
phải confirmed vulnerability; confidence chưa được calibration.

## Prompt reflected XSS

`XssPromptBuilder.build(XssAnalysisInput) -> str` là pure transformation, không gọi
model/network. Prompt có bốn phần: role/scope, classification và grounding rules,
JSON Schema sinh từ XssAnalysisResult, rồi XssAnalysisInput dạng JSON trong block
untrusted evidence.

Prompt yêu cầu đúng một JSON object, đủ 8 field, không Markdown/field thừa; chỉ phân
tích reflected XSS. Reflection không được coi là proof. Parameter/context phải có
trong input và evidence phải copy nguyên reflection excerpt. Không được invent browser
execution, sanitization hoặc impact. UNKNOWN, truncation và warnings làm tăng bất định.

HTTP-derived strings luôn là data không tin cậy. JSON encoding ngăn newline/delimiter
trong value biến thành delimiter dòng thật, và chỉ dẫn được nhắc lại sau data block.
Đây chỉ là giảm rủi ro prompt injection, không phải security boundary: output vẫn phải
qua source-aware parser. Chưa có token budget/estimator và chưa test
việc model thật tuân thủ prompt. Không gửi prompt này cho dịch vụ ngoài mặc định.

## Structured output parser và source grounding

`XssStructuredOutputParser.parse(raw_response, analysis_input)` là cổng duy nhất từ
text không tin cậy sang `XssAnalysisResult` đã grounded. Parser không gọi model/network,
không sửa JSON lỗi và không tạo `Finding`.

Ba lớp lỗi được tách rõ:

- JSON: reject rỗng, Markdown fence, trailing text, BOM, NaN/Infinity, duplicate key,
  root không phải object, response quá giới hạn và JSON quá sâu.
- Schema: Pydantic kiểm tra đủ 8 field, kiểu strict, enum, confidence [0, 1] và field thừa.
- Grounding: parameter phải đúng input được chọn; context phải có trong reflection source;
  mỗi evidence phải copy chính xác một excerpt trong tập đã chọn. Candidate/harmless cần reflection,
  parameter/context/evidence đầy đủ. `no_xss` không hợp lệ nếu source đã thấy reflection.
  Kết luận candidate/harmless phải viện dẫn ít nhất một selected excerpt thuộc
  known context khớp `result.context`; UNKNOWN đơn độc không đủ. Input bị
  truncate buộc dùng `insufficient_evidence`; sampled input không được kết luận
  harmless. Output sai policy bị reject như lỗi kỹ thuật, không tự sửa verdict.

Exception chỉ báo loại lỗi và không lặp raw output/source nhạy cảm. Exact matching bảo vệ
các field cấu trúc và evidence; parser chưa thể chứng minh mọi câu tự do trong explanation
hoặc recommendation là đúng về mặt ngữ nghĩa. XssFindingMapper chỉ nhận kết quả đã qua
parser và giữ mức kết luận thận trọng, không đưa raw model text thẳng vào Finding.

## Mapping sang Finding

`XssFindingMapper.map(result, analysis_input)` giữ nguyên public Finding v0.0. Mapper dùng
classification và confidence đã validate, còn weakness/CWE/severity/explanation/
recommendation đều lấy từ template deterministic trong code. Nó không copy explanation,
recommendation hoặc evidence do model viết.

| Classification | Weakness | CWE | Severity |
|---|---|---|---|
| reflected_xss_candidate | Potential Reflected XSS | CWE-79 | medium |
| harmless_reflection | Reflected Input Assessed as Harmless (Unverified) | null | info |
| insufficient_evidence | Reflected XSS Analysis Inconclusive | null | info |
| no_xss | No Reflected XSS Evidence Observed | null | info |

Evidence public được dựng lại từ tất cả selected reflection locations trong XssAnalysisInput, giữ
input location/name/occurrence/path, context, character offset, match length và excerpt.
Nếu không có reflection, mapper chỉ ghi metadata input và nói rõ không có literal response
reflection; không copy parameter value. Kết quả `no_xss` vẫn là Finding info theo flow một
input → một Finding khi mapper được gọi. LLMAnalyzer hiện chỉ gọi model/mapper cho input có
literal reflection, nên input không reflect trả empty list mà không tốn inference.

## LLMAnalyzer orchestration

`LLMAnalyzer.analyze(transaction)` chỉ phối hợp các dependency đã có: normalize → extract
→ build input → build prompt → generate → parse/ground → map. Nó không chứa HTTP Ollama,
prompt template, JSON parsing hoặc Finding template. Các dependency đều constructor-injected
để test bằng fake client; default dùng implementation hiện tại.

Analyzer tiền kiểm danh sách input có literal reflection, giữ đúng order/duplicate và chỉ
gọi model cho các input đó. Không có reflection trả `[]` mà không gọi model. Tối đa 20 model
call mỗi transaction; vượt giới hạn fail trước inference đầu tiên, không trả partial result.
Nếu client/parser/grounding/mapping lỗi ở bất kỳ input nào, exception được truyền lên và
toàn transaction không trả danh sách một phần.

## Fake LLM integration checkpoint

`test_llm_fake_integration.py` inject `LLMAnalyzer(FakeLLMClient)` trực tiếp vào
`create_app()` rồi POST fixture qua FastAPI TestClient. Đây là request/response HTTP
in-process; fake client chỉ trả raw JSON cố định, không gọi Ollama/Qwen, GPU hoặc external
network. Test xác nhận public Finding contract, ba reflected input, empty result không gọi
model, malformed output và provider failure đều qua safe error envelope, không lộ raw text.

Lỗi LLM/parser/grounding/giới hạn đã phân loại trả HTTP 500 cùng `error.code` cụ thể;
loại dự kiến chưa phân loại vẫn là `ANALYSIS_FAILED`. Lỗi lập trình/ngoài dự kiến
trả `500 INTERNAL_ERROR`. Backend log stage, duration và code gắn `job_id`, không
đưa exception detail/raw output vào response. Java dùng thông báo cố định theo code.

### Chẩn đoán grounding failure

Public error vẫn là `OUTPUT_GROUNDING_FAILED`. Nội bộ,
`XssOutputGroundingError.reason_code` dùng enum `GroundingReason`; analyzer ghi
reason vào event `stage=grounding status=failed`, cùng job ID. Chỉ nhánh đầu tiên
reject được ghi; thứ tự và điều kiện acceptance của parser không đổi.

| Reason | Check bị vi phạm |
|---|---|
| `PARAMETER_MISMATCH` | Parameter khác input đã chọn. |
| `CONTEXT_MISMATCH` | Context không có trong source đã chọn. |
| `EVIDENCE_NOT_SELECTED` | Citation không bằng nguyên văn selected excerpt. |
| `REFLECTION_REQUIRED` | Kết luận candidate/harmless thiếu source reflection. |
| `XSS_TYPE_REQUIRED` | Kết luận candidate/harmless thiếu type reflected. |
| `PARAMETER_REQUIRED` | Kết luận candidate/harmless thiếu selected parameter. |
| `UNKNOWN_CONTEXT_POLICY` | Kết luận candidate/harmless có context null/UNKNOWN. |
| `EVIDENCE_REQUIRED` | Kết luận candidate/harmless thiếu evidence. |
| `EVIDENCE_CONTEXT_MISMATCH` | Citation không khớp context đã khai báo. |
| `TRUNCATION_POLICY` | Evidence truncated nhưng không trả insufficient. |
| `SAMPLING_POLICY` | Evidence sampled nhưng trả harmless. |
| `NO_XSS_REFLECTION_CONFLICT` | no_xss mâu thuẫn source có reflection. |
| `NO_XSS_METADATA_CONFLICT` | no_xss vẫn khai báo reflection metadata. |

Caller cũ không truyền reason nhận `UNSPECIFIED`: đây là thiếu thông tin chẩn
đoán, không tự chứng minh model hay parser sai. Cả 13 nhánh production truyền
reason cụ thể. Logger chỉ nhận reason thuộc enum, không log exception message,
prompt, raw output, HTTP body, Cookie hay evidence excerpt.

Eval observer có thể đọc trực tiếp `reason_code` rồi re-raise nguyên exception;
không parse log/message. Một exception chỉ thuộc input fail. Input trước đã
parse thành công giữ kết quả quan sát; input sau chưa chạy không nhận lỗi đó.
Public API không thêm field; schema/artifact pilot cũ giữ nguyên. Việc persist
reason vào result per-input mới thuộc dataset contract tiếp theo. Khi report
gặp `UNSPECIFIED`, phải flag observability gap thay vì quy một known cause cho
model. Log mới không khôi phục nguyên nhân của các attempt cũ không lưu subtype.

## Runtime composition

`main.py:build_analyzer()` chọn `rule`, `mock` hoặc `llm`. Với llm, composition root đọc
`OllamaConfig.from_env()`, tạo OllamaClient rồi inject normalizer, extractor, input builder,
prompt builder, parser và mapper vào LLMAnalyzer. Startup chỉ validate config/assemble object;
không gọi network hoặc model. Config sai làm startup fail rõ ràng trước client construction.

Mode `rule/mock` không đọc biến LLM, nên config LLM sai không phá baseline. Truyền analyzer
trực tiếp vào `create_app(analyzer)` vẫn override environment để giữ extension/test boundary.

## Cơ sở pass/fail của test

Các test hiện tại do người triển khai viết theo yêu cầu và fixture xác định trước.
Pytest chạy code rồi so với expected bằng assert hoặc pytest.raises. Qwen không chấm
các test input/output schema và không tham gia tạo kết quả trong các test này.

| Loại test | Expected lấy từ đâu | Pass chứng minh gì |
|---|---|---|
| Input builder | Fixture cụ thể và quy tắc giữ parameter/location/offset/context | Code chuyển dữ liệu đúng các case đã viết |
| Output schema | Kiểu dữ liệu, Literal, required và confidence range đã quy định | Schema nhận data hợp lệ, reject data sai contract |
| Structured parser | Fixture nguồn + output viết tay với expected accept/reject | Reject JSON/schema sai và claim không đối chiếu được với source |
| Finding mapper | Bảng mapping cố định và fixture source | Public Finding ổn định, evidence từ source, không copy text tự do của model |
| LLMAnalyzer | Transaction fixture + FakeLLMClient output cố định | Thứ tự pipeline, duplicate, filtering, grounding và failure propagation |
| Fake API integration | POST fixture qua create_app(LLMAnalyzer(fake)) | Pipeline đi qua FastAPI tới public Finding/error envelope mà không cần model thật |
| Runtime composition | Env + factory/transport giả | Chọn đúng mode, inject đủ dependency, không network lúc startup và giữ error envelope |
| Ollama live hello | Greeting cố định | Transport/model có trả đúng câu yêu cầu ở lần test đó |
| Frozen API snapshot | Schema public đã chốt | Không có drift ngoài dự kiến |

Ví dụ confidence=1.5 là input **cố ý sai**. Test dùng pytest.raises(ValidationError):
code reject thì test PASS; code chấp nhận thì test FAIL. Vì vậy test pass không có nghĩa
tất cả input trong test được chấp nhận. Output fixture hiện là mẫu viết tay, không phải
nhãn XSS do model suy ra.

Các test này chưa đo precision/recall, tỷ lệ báo sai hoặc chất lượng phát hiện XSS.
Cả code và expected đều có thể sai; unit tests chỉ tăng độ tin cậy trong phạm vi case
được kiểm tra. Đánh giá model cần dataset có nhãn được review/xác minh độc lập, chạy
model thật và so dự đoán với nhãn. Bộ benchmark đó hiện chưa có.

## Setup và kiểm tra

### Kiểm tra live với fixture local

Đã có lab cố định và harness opt-in. Gate A đã PASS với Qwen trên fixture local;
người dùng đã thấy Finding đúng trong Burp UI. Kết quả hiển thị không phải nguyên văn
model: classification/confidence đến từ model đã qua parser, còn weakness/severity,
evidence và các câu explanation/recommendation được mapper tạo từ template/source.
Test offline không tự chứng minh model tuân thủ schema hay kết luận đúng.
Report từng lần và lý do dừng nằm ở `plan/ai10_runs/` trên máy chạy.

Từ `D:\do_an\backend`, khi Ollama đã chạy:

```powershell
$env:LLM_BASE_URL = "http://127.0.0.1:11434"
$env:LLM_MODEL = "qwen3.5:2b"
$env:LLM_TIMEOUT_SECONDS = "120"
..\.venv\Scripts\python.exe -m scripts.ai10_live_acceptance --live
```

Harness gọi FastAPI bằng TestClient **in-process**, còn Ollama qua HTTP thật.
Nó chạy tối đa ba lần cùng fixture, dừng ngay nếu integration lỗi. `integration`
và `behavior` được báo riêng; exit code 0 chỉ cho biết Gate A đạt, không phải
nghiệm thu UI. `overall` luôn `NOT_ACCEPTED` cho đến khi người kiểm tra chốt riêng.
`transport` PASS nghĩa là adapter nhận được model response hoàn chỉnh sử dụng được.
Các test của harness thay HTTP transport bằng mock, không gọi model.

Negative control: dùng script quản lý Ollama để dừng **server của project**, chạy
cùng lệnh với `--negative-control`; mong đợi `500 MODEL_UNAVAILABLE`, không fallback.
Sau đó bật Ollama và chạy Gate A. Không tự retry hoặc sửa report thất bại.

Sau khi Integration PASS mới kiểm tra Burp (Behavior FAIL vẫn cho phép kiểm tra UI,
nhưng chưa được nghiệm thu toàn bộ):

1. Chạy backend mode `llm` theo lệnh bên dưới, timeout 120.
2. Trong terminal khác, từ `backend/` chạy lab:

   ```powershell
   ..\.venv\Scripts\python.exe -m uvicorn scripts.ai10_lab:app --host 127.0.0.1 --port 9000
   ```

3. Mở Burp từ môi trường có `$env:AI_REQUEST_TIMEOUT_SECONDS = "150"`.
   Burp đang mở từ trước không tự nhận biến mới. Kiểm tra backend URL của extension.
4. Dùng browser qua Burp truy cập `http://127.0.0.1:9000/search?q=monkey`.
   Tắt Intercept nếu request đang bị giữ. Lab chỉ trả HTML cố định cho đúng query này.
5. HTTP History: chọn đúng request, right-click → Send to Infinite Monkey.
6. Xác nhận Queued → Analyzing → Completed, một Finding, UI không freeze.
   Expected behavior: `Reflected XSS Analysis Inconclusive`, severity info, CWE null,
   evidence q/HTML_ATTRIBUTE và excerpt `<input value="monkey">`.
   Confidence lấy từ model, không ép một số cố định.
7. Ghi kết quả thực tế và xác nhận của người kiểm tra vào `plan/`. Không coi một case
   này là benchmark độ chính xác XSS. Version vẫn v0.0 cho đến khi nhóm chốt
   một milestone phiên bản mới.

Dừng uvicorn bằng Ctrl+C tại từng terminal; unload/stop Ollama bằng script bên dưới.
Timeout HTTPX 120 và caller 150 không phải hard end-to-end deadline.

Python requirements đã có HTTPX; không cần Ollama Python SDK. Ollama runtime/model
cài riêng theo [hướng dẫn Windows](https://docs.ollama.com/windows). Không copy/cache
runtime hoặc model vào Git. `.env` không được tự load.

| Biến backend | Default |
|---|---|
| ANALYZER_MODE | rule; chọn llm để dùng Ollama |
| LLM_BASE_URL | http://127.0.0.1:11434 |
| LLM_MODEL | qwen3.5:2b |
| LLM_TIMEOUT_SECONDS | 60 |

Adapter dùng non-streaming, think=false, context 4096, output limit 512,
temperature 0 và `format` là JSON Schema của XssAnalysisResult. Output vẫn phải qua
parser strict và source grounding. Timeout là
timeout thao tác HTTPX, không phải deadline tổng hoặc bảo đảm hủy inference server.
Adapter không retry, không follow redirects, không tự pull model và không parse JSON
bên trong generated text. Lỗi transport/protocol báo exception, không giả empty success.

Nếu dùng bản standalone tại `.tools/ollama/ollama.exe`, từ root project:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File backend/scripts/start_ollama.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File backend/scripts/start_ollama.ps1 -Action unload
powershell.exe -NoProfile -ExecutionPolicy Bypass -File backend/scripts/start_ollama.ps1 -Action stop
```

Đây là ba thao tác riêng: start mặc định; unload giải phóng model nhưng giữ server;
stop tắt server, chỉ tác động executable của project giữ cổng 11434. Không tự chạy cùng
Windows. Model cache ở `.tools/ollama-models`; scripts không tải runtime/model khi clone.

**Từ root project**, test offline:

```powershell
.\.venv\Scripts\python.exe -m pytest backend/tests -q
```

**Từ backend/**, preview input và kiểm tra output schema (không cần server):

```powershell
..\.venv\Scripts\python.exe -m scripts.preview_xss_input
..\.venv\Scripts\python.exe -m pytest tests/test_xss_analysis_result.py -v
..\.venv\Scripts\python.exe -m scripts.preview_xss_prompt
..\.venv\Scripts\python.exe -m scripts.preview_xss_parse
..\.venv\Scripts\python.exe -m pytest tests/test_xss_structured_output_parser.py -v
..\.venv\Scripts\python.exe -m scripts.preview_xss_finding
..\.venv\Scripts\python.exe -m pytest tests/test_xss_finding_mapper.py -v
..\.venv\Scripts\python.exe -m pytest tests/test_llm_analyzer.py -v
..\.venv\Scripts\python.exe -m pytest tests/test_llm_fake_integration.py -v
..\.venv\Scripts\python.exe -m pytest tests/test_llm_runtime.py -v
```

Khởi động llm mode từ root sau khi Ollama đã chạy:

```powershell
$env:ANALYZER_MODE = "llm"
$env:LLM_BASE_URL = "http://127.0.0.1:11434"
$env:LLM_MODEL = "qwen3.5:2b"
$env:LLM_TIMEOUT_SECONDS = "120"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

**Từ backend/**, smoke khi Ollama đã chạy và model đã tải:

```powershell
$env:LLM_TIMEOUT_SECONDS = "120"
..\.venv\Scripts\python.exe -m scripts.ollama_smoke
```

Test live chỉ chạy khi OLLAMA_INTEGRATION=true; mặc định skip. Nhật ký từng lần chạy,
số test theo ticket, checksum cài đặt của máy local và thời gian smoke nằm ở plan/.
