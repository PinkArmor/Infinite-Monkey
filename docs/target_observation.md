# TargetObservation V1

Trạng thái: observation, fingerprint, input semantics và correlation vẫn xem được qua preview offline. Mode thử nghiệm `ANALYZER_MODE=llm_context` dùng observation/semantics/correlation/candidate để tạo packet XSS riêng cho Qwen; mode `llm` cũ và mode mặc định giữ nguyên. Packet XSS nay kèm tối đa 8 technology hints có direct evidence, gồm version nếu response công bố; không kèm banner/excerpt thô. Prompt cấm suy XSS, bypass hoặc CVE chỉ từ technology/version.

Flow: HttpTransaction -> TargetObservationBuilder -> TargetObservation -> TechnologyFingerprintEngine + InputSemanticClassifier + InputResponseCorrelator -> VulnerabilityCandidateEngine -> AnalysisContextPreview.

`TargetObservation` chứa facts của đúng một transaction: method/URL/path, headers và cookies theo thứ tự, inputs với location/name/occurrence/path, response status/content type, body scan coverage và warnings. Dữ liệu không có nguồn tin cậy được ghi `UNAVAILABLE` hoặc `UNKNOWN` theo ngữ cảnh; timing và body byte size hiện là `UNAVAILABLE`. Body length được đo bằng ký tự Python, không phải byte. Input coverage `COMPLETE`, `INCOMPLETE` hoặc `UNSUPPORTED` không được suy từ danh sách inputs rỗng.

Builder tái sử dụng `HttpNormalizer`: query, form, JSON lồng nhau, path, headers và cookies. V1 chưa parse input XML, multipart, GraphQL, protobuf hoặc binary. Các transaction đó vẫn có observation và fingerprint từ phần dữ liệu có thể đọc. Response body dạng text/HTML/JSON được scan tối đa 262.144 ký tự: 196.608 ở đầu và 65.536 ở cuối; offset evidence luôn tính theo body gốc. Vùng giữa không được scan khi body lớn, và trạng thái `PARTIAL` thể hiện giới hạn đó.

Catalog `backend/app/observation/fingerprint_rules.json` chứa các dấu hiệu HTTP cho nhiều ecosystem, server và database. Các marker dựa trên HTML chỉ match trên HTML/XHTML response. Rule engine kiểm tra catalog, match dấu hiệu, gộp evidence độc lập và trả `POSSIBLE / PROBABLE / HIGH`. Một `STRONG` đứng một mình chỉ đạt `PROBABLE`; `EXPLICIT` có thể đạt `HIGH` nhưng header/body vẫn có thể bị target giả mạo. Dấu hiệu chỉ từ request đứng một mình tối đa `POSSIBLE`. `evidence_group` chặn cộng hai lần cùng một dấu hiệu. Quan hệ công nghệ có provenance riêng, chỉ một bước và không mạnh hơn kết luận nguồn.

Một số rule trực tiếp nay trích xuất **version được công bố trong response** thành `TechnologyEvidence.observed_version` và `TechnologyConclusion.version`. `version_state` là `OBSERVED`, `UNKNOWN` hoặc `CONFLICT`; khi cùng công nghệ xuất hiện hai version khác nhau trong một transaction, `version` để trống và evidence gốc vẫn được giữ. Coverage ban đầu gồm PHP, WordPress, Drupal, Joomla, Angular, ASP.NET Core, Express, Next.js và các banner nginx/Apache/OpenResty/IIS/Jetty/Uvicorn/Puma/Caddy. Version chỉ gắn với đúng sản phẩm của marker: `Server: nginx/1.27` không phải version của framework/ngôn ngữ backend. Công nghệ suy ra qua relation không kế thừa version; không có marker version thì `UNKNOWN`. Đây là banner/metadata được quan sát, không phải xác minh phần mềm thực sự đang chạy hay tra lỗ hổng. Version có trong preview offline; nhánh prompt XSS hiện chưa dùng technology fingerprint.

`TargetObservation` là dữ kiện quan sát; `TechnologyFingerprintResult` là kết luận deterministic từ dữ kiện đó. Mỗi conclusion có thể giữ cả direct evidence và derived relation trong `provenance`, kèm confidence riêng của từng nguồn support. Derived support không tạo fake HTTP evidence, chỉ đi một bước, và không mạnh hơn công nghệ nguồn. Compound matcher WebForms ghi vị trí gốc của cả hai marker trong `TechnologyEvidence.locators`.

## Technology coverage

Catalog hiện có dấu hiệu cho PHP, Laravel, Symfony, CodeIgniter; WordPress, Drupal, Joomla; Java Servlet, Tomcat, Spring Boot/Spring ecosystem, Jakarta Faces và Jetty; ASP.NET Framework/WebForms/MVC/Core, Blazor Server/WebAssembly, Kestrel và IIS; Express, NestJS, Fastify, Next.js, Angular, Vue, Nuxt và Astro; Django, Flask, FastAPI, Uvicorn; Ruby on Rails và Puma; nginx, Apache HTTP Server, OpenResty, Caddy, Envoy, Cloudflare, Vercel, AWS CloudFront và Netlify. Database được liệt kê riêng bên dưới.

Các framework, runtime, application server, web server, reverse proxy, CDN và hosting là category riêng. Ví dụ `Server: Kestrel` kết luận Kestrel, không tự kết luận Blazor/ASP.NET Core; `Server: uvicorn` không tự kết luận FastAPI; `Server: Puma` không tự kết luận Rails. `Vercel` không tự suy `Next.js`; `Next.js` chỉ suy React với provenance `DERIVED_RELATION`, không tự suy Node.js backend. `Nuxt` có thể suy Vue, không tự suy Node.js backend. Spring Boot có relation riêng đến Spring ecosystem và Java/JVM để giữ one-hop; các relation không tạo bằng chứng HTTP giả.

Các cookie `laravel_session`, `ci_session`, `csrftoken` đứng một mình chỉ cho `POSSIBLE`. Vue `data-v-app`, Spring Boot Whitelabel page và các marker Astro/Nuxt đơn lẻ chỉ đạt `PROBABLE`; hai nhóm dấu hiệu độc lập có thể nâng lên `HIGH`. Tên framework xuất hiện trong prose, đường dẫn chung như `/docs`, JSON error shape mặc định, `session` cookie hay `JSESSIONID` không đủ để gán framework liên quan. Catalog ưu tiên precision; phần lớn Tier B và Go frameworks trong `do_it.md` chưa có rule vì chưa có fixture/bằng chứng HTTP đủ tin cậy.

## Passive database fingerprint

`DATABASE` chỉ xuất hiện khi response body đã lưu chứa dấu hiệu đặc trưng như exception class, driver package hoặc mã lỗi Oracle `ORA-xxxxx`. V1 nhận diện PostgreSQL, MySQL, MariaDB, Microsoft SQL Server, Oracle Database, SQLite, MongoDB và nhóm chung `MySQL/MariaDB`. Một marker `STRONG` đứng một mình đạt `PROBABLE`; driver/exception tự nêu tên DB được rule đánh `EXPLICIT` và có thể đạt `HIGH`.

Engine không gửi payload, replay request hay suy database từ framework/ORM. `SQLSTATE` chung, tên database xuất hiện trong văn bản thường, WordPress, Express hoặc Java Servlet không đủ để tạo database conclusion. Không có conclusion nghĩa là **chưa quan sát được bằng chứng** trong phần body đã scan; nó không chứng minh target không dùng database. DB evidence đi qua cùng body scan và redaction như các công nghệ khác.

## AnalysisContext preview

### Passive input-response correlation

`InputResponseCorrelator` scans only the sanitized `BodyScan` already captured for the selected transaction. It maps each user-controlled query, form, JSON, or path input by `(location, name, occurrence, path)` to zero or more bounded response matches. It records original response offsets, the match representation (`EXACT`, `HTML_ENCODED`, `URL_ENCODED`, `JSON_ESCAPED`), significance, context, and a short excerpt. Identical values supplied by multiple inputs remain visible but are marked `AMBIGUOUS_SHARED_VALUE`; a body scan with an omitted middle reports absence only in the scanned regions. The correlator counts matches in scanned regions and retains up to 32 per input using context diversity before offset order. The LLM packet selects up to eight, preserving sampling coverage; neither count claims to include an unscanned middle region.

Context is a lexical observation: HTML text and attributes, URL-bearing HTML attributes, JavaScript script data, non-JavaScript script data, valid JSON strings, plain text, or unknown. No browser execution is inferred. Reflection enriches only XSS *testing priority*: a meaningful, unambiguous, exact match in HTML text supports XSS `MEDIUM` with an explicit reflection reason; only a match in a non-URL HTML attribute or JavaScript can raise XSS to `HIGH`. A URL-like value reflected in a URL-bearing HTML attribute can add an XSS `MEDIUM` candidate. Encoded, weak, ambiguous, JSON, plain-text, and unknown matches do not independently raise XSS to `HIGH`. Existing SSRF/Open Redirect priorities remain unchanged. A candidate is a review target, never a finding or exploit verdict.

`AnalysisContextPreview.correlations` includes the result with bounded excerpts and coverage counts. The preview is a review/debug artifact; `llm_context` builds a dedicated `XssLlmAnalysisInput` from one candidate and does not serialize the whole preview into a prompt. The legacy `llm` prompt and analyzer remain unchanged.

Input semantics và vulnerability candidates là nhánh deterministic riêng ở `backend/app/classification/`. Builder không gắn semantic tags vào `ObservedInput.tags` nữa; classifier đọc observation và tạo `InputSemanticResult` với `InputReference(name, location, occurrence, path)`. Tên parameter được chuẩn hóa camelCase/snake_case theo rule JSON, value URL/host chỉ là dấu hiệu bổ trợ và không đọc value đã `REDACTED`. Candidate engine đọc semantic tags, không dùng technology hoặc response timing để tự tạo bug. Một input có thể có nhiều loại candidate; nhiều rule cùng loại được gộp, priority là mức cao nhất. Candidate chỉ ưu tiên **nơi cần kiểm tra**, không chứng minh lỗ hổng. Reflection details now appear in correlations; XSS candidates may carry bounded supporting_signals for review.

`TargetObservation` và `TechnologyFingerprintResult` không giữ giá trị raw của Cookie, Authorization, API key, token hoặc password mà detector nhận biết. Secret phát hiện trong request hoặc `Set-Cookie` của response cũng được che khi phản chiếu vào body. Candidate result chỉ chứa input reference, tags, rule IDs và lý do cố định từ catalog; không chứa input value. Các input thường như `q=monkey` được giữ.

`AnalysisContextPreview` là bản sao đã giới hạn cho downstream; nó không sửa observation gốc. Preview bỏ text trong body scan, chỉ giữ ranges/coverage và HTTP excerpts tối đa 2.048 ký tự mỗi chiều. Giới hạn V1: URL 2.048, input value 512, header value 512, technology excerpt 120 ký tự; tối đa 128 inputs/evidences/semantics, 256 candidates và 64 request/response headers mỗi chiều. Candidate của input bị loại khỏi semantic preview cũng bị loại khỏi candidate preview. `preview_lists` ghi số lượng gốc/số lượng xuất/truncated; `preview_truncated_fields` ghi những trường bị cắt. Đây là bản để kiểm tra ranh giới dữ liệu, chưa phải input đang gửi cho model.

Redaction V1 dựa trên tên/location, định dạng JWT/Bearer, secret lấy được từ request và cookie/sensitive header của response; nó che cả dạng HTML/URL/JSON escape phổ biến của secret đã biết. Với `Set-Cookie`, chỉ value của cookie được thu làm secret, không thu `HttpOnly`, `Secure`, `SameSite`. Khi số lượng secret vượt budget, toàn bộ text value được che và warning được thêm. Nó không thể nhận diện mọi credential mới trong response hoặc field có tên chưa biết. Không dùng preview chưa review để gửi traffic thật cho model. Raw transaction vẫn tồn tại trong pipeline hiện tại và cần được xử lý theo chính sách dữ liệu của project.

Từ `backend/`, xem JSON fixture mẫu bằng:

```powershell
..\.venv\Scripts\python.exe -m scripts.preview_analysis_context tests/fixtures/observation_mixed.json
..\.venv\Scripts\python.exe -m scripts.preview_analysis_context tests/fixtures/observation_mixed_database.json
..\.venv\Scripts\python.exe -m scripts.preview_analysis_context tests/fixtures/observation_database_negative.json
..\.venv\Scripts\python.exe -m scripts.preview_analysis_context tests/fixtures/observation_technology_stack.json
```

Gate observation V1 đã được dùng để thiết kế packet riêng cho `llm_context`; JSON preview vẫn là công cụ review và không được serialize nguyên khối vào prompt. Khi gửi traffic thật tới local Qwen, người vận hành vẫn cần xem dữ liệu nhạy cảm chưa được detector nhận biết và chọn đúng request trong Burp.
