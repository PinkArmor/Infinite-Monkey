# Kế hoạch và bản chốt đầu vào của lượt đánh giá lại ngày 08/12/2026

Lượt này là lượt kiểm chứng: đo lại các con số của Chương 3 trong `DATN_Release_11.docx` rồi đối chiếu. Không sửa analyzer, luật, prompt, ngưỡng, kho tri thức, lab, bộ ca, nhãn hay bài kiểm thử. Đề bài của lượt là tệp `prompt_claude_code_danh_gia_lai_toan_bo (1).md` (SHA-256 `fedcc828b1fe…`, bản có phần G bốn cấu hình), được người hướng dẫn lượt đo chọn ngày 08/12/2026.

Tệp này được commit trước phép đo đầu tiên. Mọi quy tắc tính dưới đây không đổi sau khi commit.

## 1. Quyết định đã duyệt trước khi chạy

| Điểm | Quyết định |
|---|---|
| Bản đề bài | bản `(1)`: phần G gồm Rules only, Model only, Model + Rules, Model + Rules + RAG |
| Nơi lưu | thư mục này, commit cục bộ trên nhánh `fix/tai-progress-hardening`, không push; không sửa tệp docx |
| Số "lần đo đầu" | năm họ phân tích bằng luật: chạy lại trên commit cũ trong git worktree riêng, chế độ rule (cách b). Bộ 115 ca: chỉ đối chiếu với dữ liệu thô của đợt 07/12 (cách c) |
| Phạm vi | A đến I. Không làm J |
| Thứ tự | phần không gọi mô hình trước; lượt 1 của C và G; ZAP; rồi lượt 2 và 3 của C và G |
| Cài thêm phần mềm | không cài gì. Thiếu .NET SDK và thư viện template thì ghi "không đo được" |

## 2. Bản chốt đầu vào

| Mục | Giá trị |
|---|---|
| Commit được đo | `3ef37eb24d059eea85b00b4c0837cd37593b2331` (nhánh `fix/tai-progress-hardening`), `git status` sạch trước khi tạo thư mục này. Các commit của lượt này chỉ thêm tệp dưới `docs/do-luong/2026-12-08-danh-gia-lai/` |
| Mô hình ngôn ngữ | `qwen3.5:2b`, digest `0689d44085e06d165161a8a9a1731344278cfb5aade63a3c3dbdb48ab54b130a`, 1,9 tỉ tham số, Q8_0, Ollama 0.40.19 tại `127.0.0.1:11434` |
| Tham số sinh | `num_ctx 4096`, `num_predict 512`, `temperature 0` (`backend/app/infrastructure/llm/ollama_client.py:56`) |
| Embedding | `BAAI/bge-small-en-v1.5` (bản ONNX trong bộ đệm `~/.cache/infinite-monkey/embeddings`), FAISS |
| Backend | khởi động không đặt biến môi trường: `ANALYZER_MODE=rule`, `FAMILY_REVIEW=none`, `COMMAND_INJECTION_PLANNER=qwen`, `LLM_TIMEOUT_SECONDS=60`, `RAG_RETRIEVER=bm25`, `LLM_CONTEXT_MAX_CALLS_PER_JOB=3` |
| Ngưỡng giữ Finding của luật | `KEEP_RULE_CONFIDENCE = 0.0` (`backend/app/infrastructure/analyzers/common/family_analyzer.py:27`), là hằng số trong mã, không phải tham số cấu hình |
| Ngân sách request mặc định | khảo sát sơ bộ 12 (3 tới 40); XSS 5; SSTI 3; OS Command Injection 9 (trong đó 3 cho nhánh đầu ra); XXE 4; Authorization Logic 10 request, 5 biến thể, 2 quyết định; JWT/OAuth và Context Access tối đa 3 biến thể mỗi ứng viên. Bộ chạy không gửi tham số ngân sách nào |
| Máy đo | HP Victus, Intel Core i5-12500H, GPU NVIDIA GeForce RTX 3050 Ti Laptop 4 GiB, Windows 11 (10.0.26300) với WSL2 Kali Rolling, nhân 6.6.87.2, 2 bộ xử lý, RAM 5,8 GiB, swap 2 GiB |
| Phần mềm | Python 3.12.15 (`.venv`), JDK 21 cho Maven, ZAP 2.17.0, ruby, php, node 22, go. Không có `dotnet`, `composer` |

Danh sách tệp ca, nhãn, bộ truy vấn, kho tri thức và chỉ mục kèm SHA-256: `cases/chot_dau_vao.sha256` (114 dòng). Trong đó:

| Bộ | Tệp chốt | Nội dung |
|---|---|---|
| 57 ca của năm họ (vòng một) | `cases/B1_57_ca.csv` | 57 mã ca dạng `MFA-L`, `NOSQLI-L`, `RESET-L`, `SQLI-L`, `VAC-L` trong `backend/tests/fixtures/cases/`, 25 dương và 32 âm, kèm SHA-256 từng tệp. Hiện 45 ca mang `dataset=lab_capture` và 12 ca mang `dataset=regression` |
| 20 ca Juice Shop (vòng hai) | `cases/B2_20_ca.csv` | 20 mã ca `R2-*`, 7 dương và 13 âm. Hiện 15 ca `juice_shop`, 5 ca `regression` |
| 115 ca của tám họ | `cases/B_<họ>.csv` | bản sao nguyên byte của `docs/do-luong/2026-12-07/cases/` (đã kiểm bằng `sha256sum -c`), 57 dương và 58 âm |
| Kịch bản độ phủ | `cases/C_kich_ban.csv` | bản sao nguyên byte của đợt 07/12 |
| 4 tuyến lab 9009 cho ZAP | `cases/F2_sql_injection.csv`, `cases/F2_quy_tac.md`, `cases/F_zap_quy_tac.md` | bản sao nguyên byte |
| 7 request sạch | `cases/H_request_sach.csv` | mới, theo Bảng 3.5 và đoạn dưới bảng |
| Truy vấn kho năm họ | `backend/tests/fixtures/rag_queries.json` | 34 truy vấn có nhãn |
| Truy vấn bốn kho logic | `backend/app/rag/{auth,authorization,jwt_oauth,context_access}_eval.py` | hằng `CASES` trong từng tệp |

Script đo trong `scripts/`: `harness.py`, `adapters/`, `do_mot_ho.sh`, `start_labs.sh`, `run_c_extra.py`, `f_zap.py`, `tong_hop_b.py`, `g_luot_mau.py` là bản sao của đợt 07/12, chỉ đổi đường dẫn thư mục trong chú thích và trong biến `HERE` của `do_mot_ho.sh`, để kết quả ghi vào `raw/` của thư mục này. Script mới: `nam_ho.py` (B, G), `h_request_sach.py` (H), `f_truy_xuat.py` (F).

## 3. Quy tắc tính, chốt trước khi đo

Mọi bộ ca đã từng dùng để sửa luật hay sửa luồng là in-sample ở lượt này: bộ 57 ca, bộ 20 ca và bộ 115 ca. Cột "Mẫu" của bộ 115 ca giữ nghĩa của đợt 07/12 (lab viết sau lần sửa cuối của dịch vụ tính tới trước ngày 07/12) và không được hiểu là ngoài mẫu đối với mã hiện tại.

**Năm họ phân tích bằng luật (B, G).** Dự đoán của một ca là tập tên weakness của các Finding không phải chẩn đoán. Hai cách đếm được báo cáo cạnh nhau, vì quyển dùng cả hai:

- Theo ca (cách của vòng hai và của OWASP Benchmark): ca dương là TP khi tập dự đoán giao với tập mong đợi khác rỗng, ngược lại là FN. Ca âm là FP khi tập dự đoán khác rỗng, ngược lại là TN. TPR = TP/(TP+FN), FPR = FP/(FP+TN), Youden = TPR − FPR, precision = TP/(TP+FP), recall = TPR, F1 = 2TP/(2TP+FP+FN).
- Theo tên weakness (cách của `app/evaluation/metrics.py`, nguồn của các số F1 vòng một trong quyển): TP, FP, FN đếm theo từng tên weakness của từng ca; TN đếm theo ca.
- Ca có lỗi (analyzer ném ngoại lệ) không có dự đoán cuối: tách riêng, không vào TP/FP/FN/TN. Ca có Finding chẩn đoán nhưng vẫn có đầu ra cuối: chấm đầu ra cuối, đếm chẩn đoán riêng.
- Ở các cấu hình có mô hình: "Finding của luật bị xóa" = tên weakness có ở kết quả chỉ luật của chính ca đó mà không có ở đầu ra cuối. "FP mô hình thêm" = tên weakness có ở đầu ra cuối, không có ở kết quả chỉ luật và không có trong tập mong đợi.
- Mẫu số bằng 0 thì ghi "không xác định".

**Tám họ trên 115 ca (C).** Giữ nguyên `cases/README.md` của đợt 07/12: hệ thống dương khi và chỉ khi nhãn giao diện là `Confirmed`. Lượt này chạy 3 lượt độc lập cho mỗi họ, tag `l1`, `l2`, `l3`. Một lượt hỏng vì hạ tầng (mô hình bị diệt vì hết bộ nhớ, WSL tắt, lab Windows trả 504 vì interop treo) được giữ trong `raw/`, đánh dấu hỏng, và đo lại dưới tag `l1b`, `l2b`... Tiêu chí "hỏng vì hạ tầng" là mã lỗi `MODEL_UNAVAILABLE`, `MODEL_TRANSPORT_ERROR` hoặc response 504 của lab trong dữ liệu thô, không phải kết quả TP/FN.

**ZAP (D).** Giữ nguyên `cases/F_zap_quy_tac.md` và `cases/F2_quy_tac.md`.

**Độ phủ (E).** E1: một kịch bản hoàn thành khi đạt điều kiện ở `cases/C_kich_ban.csv`; với ba lượt, báo cáo từng lượt. E2: một lab hoặc thử thách được tính là "phát hiện bằng luật một transaction" khi có ít nhất một ca dương của lab đó là TP theo cách đếm theo ca; "thêm phân tích chuỗi" khi `SequenceAnalysisService` sinh Finding trên cặp capture đã lưu của lab đó.

**Truy xuất (F).** Hit@1, Hit@3, Hit@5, MRR tính trên truy vấn có nhãn, bằng đúng hàm chấm của từng kho. Truy vấn âm đạt khi hệ thống không trả ghi chú nào.

**Phần G.** Bốn cấu hình trên bộ 57 ca, phân tích ngoại tuyến trên transaction đã lưu:

| Cấu hình | Cách dựng | Số lượt |
|---|---|---|
| Rules only | `build_family_analyzers()` | 3 (để lấy thời gian) |
| Model only | sẽ kiểm tra đường gọi trong repo; nếu không có đường nào tắt được luật mà không sửa mã thì ghi "chưa đo được" kèm dẫn chứng | -- |
| Model + Rules | `build_family_analyzers(llm_client=ollama_findings_client())`, như `FAMILY_REVIEW=llm` | 3 |
| Model + Rules + RAG | thêm `knowledge_base_retrievers()`, như `FAMILY_REVIEW=rag`, `RAG_RETRIEVER=bm25` mặc định | 3 |

Thời gian mỗi ca là thời gian đồng hồ của một lời gọi `analyze`, đơn vị ms/ca. Thời gian nạp mô hình đo riêng bằng `load_duration` của Ollama: lần đầu sau khi gỡ mô hình khỏi bộ nhớ (`keep_alive: 0`) và lần kế tiếp. Ngưỡng cũ 0,7 không phải tham số cấu hình nên không chạy lại; số của ngưỡng đó chỉ đối chiếu với log cũ (cách c).

**Phần H.** Lượt chạy thử, không tính precision hay recall.

## 4. Ánh xạ từng phần tới lệnh và cách kiểm

Cách kiểm: (a) chạy lại trên cây mã hiện tại, (b) chạy lại trên commit cũ, (c) chỉ đối chiếu với log hoặc dữ liệu thô đã lưu, (d) không kiểm được.

| Phần | Lệnh | Cách kiểm | Ước tính |
|---|---|---|---|
| A | `cd backend && ../.venv/bin/python -m pytest -q -p no:cacheprovider` (toàn bộ và ba nhóm tệp theo dòng `cmd:` của log 07/12); `cd burp-extension && JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 ./mvnw -o test`; bảy bài tích hợp Java với Backend và lab 9009 thật | (a) | 15 phút |
| B1 | `scripts/nam_ho.py --bo 57 --cau-hinh rules` | (a) | 1 phút |
| B2 | `scripts/nam_ho.py --bo 20 --cau-hinh rules` | (a) | 1 phút |
| B3 | cùng script với `--backend <worktree>/backend`: worktree tại `845b68a` (ngay trước sáu commit sửa của vòng một) và tại `e3c6328` (ngay trước commit sửa của vòng hai `918c723`). Tệp ca và nhãn là bản hiện tại. Số gốc trong `plan/` chỉ đối chiếu | (b) và (c) | 10 phút |
| B4 | đếm ca `dataset=regression` trong hai danh sách chốt và trong bộ `JS-*` | (a) | 1 phút |
| C | `bash scripts/do_mot_ho.sh <log> <họ> <tag> <cổng...>` cho tám họ, 3 lượt | (a); "lần đo đầu" là (c) | khoảng 55 phút mỗi lượt |
| D | `scripts/f_zap.py` cho 115 ca và `bo=F2` cho 4 tuyến lab 9009 | (a) | 30 phút |
| E1 | từ kết quả C và `scripts/run_c_extra.py` | (a) | 5 phút |
| E2 | từ kết quả B1, B2 và `SequenceAnalysisService` trên cặp capture đã lưu | (a) trên capture, (c) với bảng cũ | 10 phút |
| E3 | tìm log và ghi chép đã lưu | (c) hoặc (d) | -- |
| F | `python -m app.rag.evaluate --backend hybrid -v --json <tệp>`; `scripts/f_truy_xuat.py` | (a) | 10 phút |
| G | `scripts/nam_ho.py --bo 57 --cau-hinh {rules,model_rules,model_rules_rag}`, mỗi cấu hình 3 lượt | (a); số ngưỡng 0,7 là (c) | khoảng 25 phút mỗi lượt |
| H | `scripts/h_request_sach.py` | (a) | 5 phút |
| I | tra cứu chỉ đọc | -- | song song |

## 5. Phần biết trước là không làm được

| Hạng mục | Lý do |
|---|---|
| Kịch bản C# của lab Authentication | máy đo không có .NET SDK; không cài thêm |
| SSTI trên Twig, Smarty, FreeMarker | thiếu thư viện; không cài thêm |
| XSS 13/24, SSTI 4/7, IDOR 3/5 trên Academy | không gửi request ra ngoài máy; chỉ tìm log đã lưu |
| Phép đo với ngưỡng cũ 0,7 | ngưỡng là hằng số trong mã |
| Chụp lại ca trên Juice Shop | không cần: B2 chạy trên capture đã lưu trong `backend/tests/fixtures/cases/` |

## 6. Ghi chú về nguyên tắc "cây mã sạch"

Trong lúc đo, `git status` chỉ được phép có tệp mới dưới `docs/do-luong/2026-12-08-danh-gia-lai/`. Mỗi lượt đo ghi mã commit ở dòng đầu log. Các commit của lượt này không chạm tệp nào ngoài thư mục đó.
