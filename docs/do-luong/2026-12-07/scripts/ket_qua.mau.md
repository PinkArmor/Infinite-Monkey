# Kết quả đo bổ sung cho Chương 3

Tệp này sinh từ `scripts/ket_qua.mau.md` bằng `scripts/viet_bang.py`. Mọi bảng số của mục B, C, D, E, F được tính lại từ tệp trong `raw/` mỗi lần sinh, không gõ tay. Số thập phân viết ba chữ số với dấu phẩy. Dấu `--` nghĩa là không tính được vì mẫu số bằng 0.

Đọc cùng `gioi_han.md`. Tệp đó ghi những gì không đo được, những chỗ lệch so với luật đã chốt và nguyên nhân của từng ca sai.

## Thông tin chung cho mọi bảng

| Mục | Giá trị |
|---|---|
| Ngày đo | 07/12/2026, giờ Việt Nam (UTC+7) |
| Máy | HP Victus, Intel Core i5-12500H, GPU NVIDIA GeForce RTX 3050 Ti Laptop 4 GiB (driver 610.91), Windows 11 với WSL2 |
| WSL2 | Kali GNU/Linux Rolling, nhân 6.6.87.2-microsoft-standard-WSL2, 2 bộ xử lý, swap 2 GB. RAM 3 GB cho các lượt trước 10:00, RAM 6 GB cho các lượt từ 10:03 (xem cột giờ ở từng bảng) |
| Mô hình ngôn ngữ | `qwen3.5:2b`, ID `0689d44085e0`, 1,9 tỉ tham số, lượng tử hóa Q8_0, 2,7 GB, phục vụ bằng Ollama 0.40.19 tại `127.0.0.1:11434` |
| Embedding | `BAAI/bge-small-en-v1.5`; fastembed 0.9.1, onnxruntime 1.31.1, faiss-cpu 1.15.1 |
| Backend | Python 3.12, FastAPI 0.115.12, Uvicorn 0.34.3, khởi động không đặt biến môi trường nào (`ANALYZER_MODE=rule`, `COMMAND_INJECTION_PLANNER=qwen`, `LLM_TIMEOUT_SECONDS=60`) |
| Trình duyệt xác minh XSS | Chromium của Playwright 1.65.3 |
| Nhánh | `fix/tai-progress-hardening` |
| Đích | chỉ các lab chạy trên `127.0.0.1` của máy đo và Juice Shop chạy bằng Docker trên `127.0.0.1:3000` |

## A. Bài kiểm thử hợp đồng v0.0

| Bộ kiểm thử | Trước khi sửa hợp đồng (59b119b) | Sau ADR 006 (656c87e) | Cây mã cuối (c62a4b0) |
|---|---|---|---|
| `pytest` toàn bộ Backend | 1 494 passed, 19 skipped, 1 failed | 1 495 passed, 19 skipped, 0 failed | 1 523 passed, 19 skipped, 0 failed |
| `tests/test_frozen_contract.py` | 1 failed | passed | passed |
| Bốn họ OS Command, XXE, JWT/OAuth, Context Access (6 tệp test) | chưa đo riêng | chưa đo riêng | 55 passed, 0 failed |
| Năm họ phân tích bằng luật (12 tệp test) | chưa đo riêng | chưa đo riêng | 383 passed, 1 skipped, 0 failed |
| XSS, SSTI, Authentication Logic, Authorization Logic (25 tệp test) | chưa đo riêng | chưa đo riêng | 432 passed, 17 skipped, 0 failed |
| Phần dùng chung cho mọi họ (phần còn lại của tổng) | chưa đo riêng | chưa đo riêng | 653 passed, 1 skipped, 0 failed |
| `mvn test` phía Java | chưa đo riêng | chưa đo riêng | 142 tests, 0 failures, 0 errors, 7 skipped |

Nguyên nhân bài kiểm thử hợp đồng không đạt: trường `suggested_family` của response `/api/v1/triage` đã mở từ 4 lên 8 giá trị khi tám họ mới được gộp vào, còn tệp `docs/contracts/analyze-v0.0.openapi.json` vẫn ghi 4 giá trị. Cách sửa: cập nhật tệp hợp đồng và ghi quyết định ở `docs/adr/006-bug-boundary-suggested-family-enum.md`. Bài kiểm thử `backend/tests/test_frozen_contract.py` không bị sửa. Số 1 494 passed, 1 failed ở cột đầu lấy từ Bảng 3.3 của `DATN_Release_1.docx` (lượt chạy ngày 06/12/2026), không chạy lại hôm nay. So với cột giữa, cây mã cuối có thêm 28 ca: 5 bài kiểm thử của các bản sửa ở ADR 007 và 23 ca vòng ba của mục E. 19 ca bỏ qua là bộ lab so sánh runtime cần binary Windows. 7 bài Java bỏ qua là bài tích hợp cần Backend thật.

- Lệnh chạy lại: `cd backend && ../.venv/bin/python -m pytest -q -p no:cacheprovider` và `cd burp-extension && JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 ./mvnw -o test`
- Bốn họ: `cd backend && ../.venv/bin/python -m pytest -q tests/test_command_injection_active.py tests/test_xxe_active.py tests/test_jwt_oauth_active.py tests/test_jwt_oauth_rag.py tests/test_context_access_active.py tests/test_context_access_rag.py`
- Log: `raw/A_pytest.txt` (656c87e, 01:34), `raw/A_pytest_cuoi.txt`, `raw/A_pytest_bon_ho.txt` và `raw/A_maven_cuoi.txt` (cây mã cuối, 11:05–11:07); `raw/A_pytest_nam_ho_luat.txt` và `raw/A_pytest_xss_ssti_authn_authz.txt` (12:24, commit `2f5fbf9`, danh sách tệp test nằm ở dòng `cmd:` của từng log)
- Mô hình: không dùng. Máy: như bảng thông tin chung.

## B. Độ khớp theo ca của tám họ trên lab cục bộ

Bộ ca: 115 ca (57 dương, 58 âm) ở `cases/B_<họ>.csv`, commit `e170e9d` lúc 01:55, trước lượt đo đầu tiên của mục B (01:57). Luật tính ở `cases/README.md`: hệ thống kết luận dương khi và chỉ khi giao diện ghi `Confirmed`.

### B1. Lần đo đầu, trước khi sửa

<!--BANG:B1-->

Tính gộp cả 115 ca, chỉ để đối chiếu: TP 38, FN 19, FP 0, TN 58, TPR 0,667, FPR 0,000, Youden 0,667. Hai dòng `--` là hai nhóm ngoài mẫu chỉ có ca âm.

| Họ | Tag | Giờ đo | RAM của WSL | Cổng lab |
|---|---|---|---|---|
| XSS | lan2 | 08:44–08:54 | 3 GB | 9001 9009 |
| SSTI | lan1 | 02:11–02:14 | 3 GB | 9001 9002 9009 |
| OS Command Injection | lan1 | 01:59–02:10 | 3 GB | 9003 9004 9005 |
| XXE | lan1 | 01:57–01:58 | 3 GB | 9006 |
| Authentication Logic | lan2 | 09:25–09:27 | 3 GB | 9010 9112 9113 9114 9115 9117 9007 9008 |
| JWT và OAuth 2.0 | lan1 | 09:09–09:15 | 3 GB | 9007 |
| Authorization Logic | lan3 | 09:19–09:25 | 3 GB | 9020 |
| Context-Dependent Access Control | lan2 | 08:58–09:03 | 3 GB | 9008 |

- Lệnh chạy lại một họ: `bash docs/do-luong/2026-12-07/scripts/do_mot_ho.sh <thư mục log> <họ> <tag mới> <cổng lab...>`, ví dụ `bash docs/do-luong/2026-12-07/scripts/do_mot_ho.sh /tmp/labs jwt_oauth lan9 9007`. Script khởi động một Backend mới, bật đúng các lab của họ, nạp mô hình rồi gọi `scripts/harness.py`. Bộ chạy từ chối ghi đè một tag đã có.
- Mã được đo: mã Backend và Extension của commit `59b119b`. HEAD lúc đo nằm giữa `06486c5` và `0187177`; so với `59b119b`, các commit tới `e051238` chỉ thêm tệp dưới `docs/do-luong/`, ADR 006 và tệp hợp đồng (`git diff --stat 59b119b e051238`).
- Mô hình: `qwen3.5:2b` (ID `0689d44085e0`). Máy và ngày: như bảng thông tin chung, giờ ở bảng trên.
- Dữ liệu thô: `raw/B_<họ>_<tag>.jsonl` (mọi lời gọi Backend và mọi response) và `raw/B_<họ>_<tag>.csv`.

### B2. Đo lại sau khi sửa mã, trên cùng bộ ca

Sau lần đo đầu, mã được sửa ở hai commit `1011302` và `aea9172` (mô tả ở `docs/adr/007-deterministic-continuations-for-model-choices.md`). Bộ ca, nhãn và luật tính không đổi. Các bản sửa được viết sau khi đọc kết quả của chính những ca này, nên **mọi số ở bảng này là in-sample đối với bản sửa**, kể cả các dòng ghi "ngoài mẫu" (cột Mẫu giữ nguyên nghĩa ban đầu: lab được viết sau lần sửa cuối của dịch vụ tính tới trước ngày đo).

<!--BANG:B2-->

Tính gộp cả 115 ca, chỉ để đối chiếu: TP 55, FN 2, FP 0, TN 58, TPR 0,965, FPR 0,000, Youden 0,965.

| Họ | Tag | Giờ đo | RAM của WSL | Commit lúc đo |
|---|---|---|---|---|
| XSS | sau1 | 10:18–10:30 | 6 GB | aea9172 |
| SSTI | sau1 | 09:34–09:37 | 3 GB | 1011302 |
| OS Command Injection | sau2 | 10:03–10:11 | 6 GB | aea9172 |
| XXE | sau1 | 10:33–10:34 | 6 GB | c62a4b0 (mã như aea9172) |
| Authentication Logic | sau1 | 10:35–10:37 | 6 GB | c62a4b0 (mã như aea9172) |
| JWT và OAuth 2.0 | sau2 | 10:12–10:17 | 6 GB | aea9172 |
| Authorization Logic | sau1 | 09:43–09:49 | 3 GB | 1011302 |
| Context-Dependent Access Control | sau1 | 09:37–09:41 | 3 GB | 1011302 |

OS Command Injection được sửa hai lần. Lượt `sau1` (sau commit `1011302`) cho kết quả kém hơn lần đo đầu, 8 trên 18 ca dương: bản sửa đầu làm lộ một lỗi khác (mô hình chọn dừng ở bước quyết định đo thời gian trên bốn tuyến POSIX ẩn đầu ra), cộng với việc lab Windows không trả lời trong lượt đó (xem B11). Commit `aea9172` sửa tiếp, lượt `sau2` là số ở bảng. Số 18 trên 18 vì vậy là kết quả sau hai vòng chỉnh trên cùng bộ ca.

- Lệnh chạy lại, mô hình, máy: như B1. Dữ liệu thô: `raw/B_<họ>_<tag>.*` với tag ở bảng trên.

### B3. Bảng phụ theo luật lỏng, lần đo đầu

Luật lỏng tính hệ thống dương khi giao diện ghi `Confirmed`, `Needs verification` hoặc `Potential finding`. Bảng này không thay bảng chính.

<!--BANG:B3-->

### B4. Bảng phụ theo luật lỏng, sau khi sửa

<!--BANG:B4-->

Khác biệt lớn nhất giữa B3 và B4 nằm ở SSTI: ở lần đo đầu, cả 6 ca âm của SSTI hiện nhãn `Needs verification` dù Backend kết luận `no_template_signal`. Commit `1011302` sửa cách giao diện gắn nhãn cho hai kết luận `no_template_signal` và `reflected_not_evaluated` thành `Not confirmed`.

### B5. Nhãn giao diện theo họ, lần đo đầu

<!--BANG:B5-->

### B6. Nhãn giao diện theo họ, sau khi sửa

<!--BANG:B6-->

Nhãn `Failed` ở Authentication Logic và Authorization Logic đều rơi vào ca âm: Backend trả `AUTH_ACTIVE_NO_CANDIDATE` hoặc `AUTHORIZATION_ACTIVE_NO_CANDIDATE` vì không tìm thấy điểm thử trên tuyến lành tính. Theo luật đã chốt, `Failed` tính là âm.

### B7. Ca hệ thống kết luận sai ở lần đo đầu

<!--BANG:B7-->

Nguyên nhân của từng nhóm ca ở `gioi_han.md`, mục 3.

### B8. Ca hệ thống kết luận sai sau khi sửa

<!--BANG:B8-->

### B9. Thời gian và số request, lần đo đầu

<!--BANG:B9-->

### B10. Thời gian và số request, sau khi sửa

<!--BANG:B10-->

Thời gian là thời gian đồng hồ của cả chuỗi lời gọi cho một ca, gồm thời gian mô hình trả lời. Hai bảng không so sánh trực tiếp được về thời gian: phần lớn lần đo đầu chạy khi WSL có 3 GB RAM, một phần lần đo lại chạy khi WSL có 6 GB.

### B11. Các lượt bị hỏng, giữ nguyên trong `raw/` và không dùng cho B1, B2

<!--BANG:B11-->

Sáu lượt đầu của bảng hỏng vì môi trường: nhân Linux diệt tiến trình mô hình do hết bộ nhớ (WSL 3 GB), hoặc WSL bị tắt giữa lượt (`xss lan1` dừng sau 2 ca, `authorization_logic lan1` không ghi được ca nào). Lượt `os_command_injection sau1` là lượt đo thật của bản sửa đầu, được giữ vì nó cho thấy bản sửa đó chưa đủ. Việc đo lại sau một lượt hỏng vì môi trường là một chỗ lệch so với luật "mỗi họ chạy một lượt" đã chốt; xem `gioi_han.md`, mục 2.

## C. Độ phủ theo kịch bản của OS Command Injection, XXE và JWT/OAuth 2.0

Kịch bản và điều kiện hoàn thành ở `cases/C_kich_ban.csv`, commit `e170e9d` trước khi đo. Kịch bản gắn với một ca của mục B dùng lại kết quả của ca đó. Sáu kịch bản còn lại (năm lớp chặn của XXE và hủy lượt chạy) đo bằng `scripts/run_c_extra.py`.

<!--BANG:C-->

- Lệnh chạy lại sáu kịch bản riêng: bật lab 9006 và 9003 bằng `scripts/start_labs.sh <thư mục log> 9006 9003`, bật Backend, rồi `.venv/bin/python docs/do-luong/2026-12-07/scripts/run_c_extra.py <log lab 9006> <log lab 9003> <tag mới>`.
- Sáu kịch bản riêng được đo hai lượt: `raw/C_kich_ban_bo_sung_lan1.jsonl` (02:11, mã `59b119b`, WSL 3 GB) cho cột lần đo đầu và `raw/C_kich_ban_bo_sung_lan2.jsonl` (10:37, commit `c62a4b0`, WSL 6 GB) cho cột sau sửa. Hai lượt cho cùng kết quả ở cả sáu kịch bản. Lượt `lan1` chạy khi lab chưa bật `PYTHONUNBUFFERED`, nên phép đếm request trong log của lab ở lượt đó kém tin cậy hơn lượt `lan2`.
- Kịch bản hủy, ở cả hai lượt: trạng thái cuối `CANCELLED`, bộ đếm ngân sách dừng ở 3 trên 9, lab nhận 2 request của lượt chạy và không nhận thêm request nào trong 2,5 giây sau khi hủy. Điều kiện đã chốt (trạng thái cuối là cancelled, số request nhỏ hơn 9) đạt. Bộ đếm ngân sách (3) lớn hơn số request lab thật sự nhận (2) một đơn vị: Backend giữ chỗ ngân sách trước khi gửi và request thứ ba không được gửi đi. Phép kiểm chặt hơn do script tự đặt (hai số phải bằng nhau) vì vậy ghi `hoan_thanh: false` trong tệp thô.
- `C-XXE-one-callback` không đo được: lab 9006 không có tuyến nào chỉ phân giải một trong hai thực thể.
- Mô hình và máy: như bảng thông tin chung. Năm lớp chặn của XXE không gọi mô hình.

## D. Chất lượng truy xuất của kho năm họ

Bộ truy vấn: `cases/D_truy_van_kho_nam_ho.csv`, bản xuất của `backend/tests/fixtures/rag_queries.json`, 34 truy vấn có nhãn, 0 truy vấn âm, commit `407cd83` trước khi đo. Kho chỉ có ghi chú cho ba trong năm họ (MFA/2FA, Account Recovery/Password Reset, Vertical Access Control). Thư mục ghi chú của SQL Injection và NoSQL Injection rỗng.

<!--BANG:D-->

Dòng dùng cho Bảng 3.7 là `hybrid`, cả kho. Truy vấn duy nhất không đứng hạng 1 ở `hybrid` là "switch POST to GET to bypass the admin-roles check" (hạng 3).

- Lệnh chạy lại: `cd backend && ../.venv/bin/python -m app.rag.evaluate --backend hybrid -v --json <tệp>` (đổi `hybrid` thành `bm25` hoặc `dense` cho hai dòng đối chiếu).
- Commit `407cd83`, 01:44, WSL 3 GB. Mô hình ngôn ngữ: không dùng. Embedding: `BAAI/bge-small-en-v1.5` qua fastembed 0.9.1.
- Dữ liệu thô: `raw/D_retrieval_{hybrid,bm25,dense}.{json,txt}`.

## E. Vòng ba trên Juice Shop

Kế hoạch ở `cases/E_vong3_ke_hoach.md` (commit `ba2d5d6`). Ca và nhãn ở `cases/E_vong3_ca.csv`, commit `1271ef4` lúc 10:12, trước lượt đo (10:13, commit `bfda3dd`). Juice Shop 20.4.0-SNAPSHOT (image `bkimminich/juice-shop:latest`, ID `9eed3be3cde5`) khởi động lại sạch, 0 trên 118 thử thách đã giải. 8 thử thách chưa dùng ở hai vòng trước được giải bằng tay qua script: `christmasSpecialChallenge`, `ephemeralAccountantChallenge` và 6 thử thách đặt lại mật khẩu. Chế độ `rule`, không có mô hình.

<!--BANG:E-->

Ngoài bảng: hai lượt khai thác thành công trả mã 200 và không có chữ ký lỗi (`q='))--` ở tìm kiếm, UNION 13 cột ở trường email của đăng nhập) không sinh Finding nào. Chúng không được gán nhãn `vulnerable` hay `benign`, giống cách xử lý ở vòng hai: `cases/E_vong3_ngoai_bang.md`, `raw/E_vong3_ngoai_bang.json`.

- Lệnh chạy lại: `docker start juice-shop`, rồi `.venv/bin/python docs/do-luong/2026-12-07/scripts/e_vong3_giai.py` (giải và chụp), `e_vong3_nhap.py` (nhập ca vào `backend/tests/fixtures/cases/`), `e_vong3_do.py <tag mới>` (đo).
- Commit lúc đo `1271ef4`; bộ phân tích bằng luật của hai họ này không bị sửa trong ngày 07/12/2026. Mô hình: không dùng. WSL 6 GB.
- Dữ liệu thô: `raw/E_vong3_lan1.json`, `raw/E_vong3/`.

## F. Đối chứng với ZAP

Luật tính ở `cases/F_zap_quy_tac.md`, commit `ca511a9` lúc 10:05, trước khi quét (10:38). ZAP 2.17.0 có sẵn trên máy, add-on `ascanrules-release-78`, chính sách quét mặc định, chạy daemon với `-silent`. ZAP quét đúng 115 ca của mục B, mỗi ca một URL, `recurse=false`.

<!--BANG:F-->

Cách đọc bảng (chi tiết ở `gioi_han.md`, mục 7):

- ZAP không báo nhầm ca âm nào (0 trên 58), giống hệ thống.
- XSS: ZAP phát hiện 7 trên 8, sót tuyến phản chiếu trong chuỗi JavaScript (`B-XSS-P06`). Hệ thống xác nhận 3 trên 8 ở lần đo đầu và 7 trên 8 sau sửa, sót tuyến POST form (`B-XSS-P07`) mà ZAP phát hiện được.
- OS Command Injection: ZAP phát hiện cả 9 tuyến trả đầu ra và không phát hiện tuyến nào trong 9 tuyến ẩn đầu ra. Hệ thống xác nhận 12 trên 18 ở lần đo đầu (sót cả 6 tuyến Windows) và 18 trên 18 sau sửa.
- ZAP gửi trung bình từ 156 tới 731 request cho mỗi ca tùy họ. Hệ thống gửi tối đa 9.
- Số 0 của ZAP ở SSTI và XXE đến từ cách dựng lab, không phải từ ZAP: lab SSTI chỉ đánh giá đúng chuỗi probe cố định của hệ thống, lab XXE chỉ phân giải thực thể trỏ về địa chỉ callback của Backend. Số 0 ở bốn họ lỗi logic là điều biết trước vì chính sách quét mặc định không nhắm tới chúng. Alert duy nhất ở nhóm này là External Redirect trên tuyến `authorize` của lab JWT/OAuth.
- `B-XSS-P01` gặp lỗi của công cụ ở lượt chính (`url_not_found`: lời gọi quét tới trước khi ZAP kịp đưa request đầu tiên vào cây Sites). Lượt quét lại `lan2` gặp đúng lỗi đó. Sau khi script được sửa để chờ cây Sites, lượt `lan3` quét được ca này. Cả ba lượt nằm trong `raw/`.

- Lệnh chạy lại: bật mọi lab bằng `scripts/start_labs.sh <thư mục log>`, chạy `zaproxy -daemon -silent -host 127.0.0.1 -port 8090 -dir <thư mục tạm> -config api.disablekey=true`, rồi `.venv/bin/python docs/do-luong/2026-12-07/scripts/f_zap.py`.
- Commit `c62a4b0`, 10:38–11:02, ca quét lại lúc 11:03, WSL 6 GB. Mô hình: không dùng.
- Dữ liệu thô: `raw/F_zap.jsonl` (mọi alert của từng ca), `raw/F_zap.csv`, `raw/F_zap_lan2.*`, `raw/F_zap_lan3.*`.

## F2. Phần của năm họ phân tích bằng luật trong phép đối chứng với ZAP

Bộ 115 ca của mục B và F chỉ gồm tám họ có luồng kiểm thử chủ động theo kế hoạch. Để bảng đối chứng có đủ mười ba họ, SQL Injection được đo thêm trên lab cục bộ ở cổng 9009, là lab duy nhất của năm họ phân tích bằng luật có cặp tuyến có lỗi và đã vá. Bộ ca `cases/F2_sql_injection.csv` (4 ca, in-sample) và luật tính `cases/F2_quy_tac.md` được commit ở `2f5fbf9` lúc 12:20, trước khi chạy (12:21). NoSQL Injection, MFA/2FA, Account Recovery/Password Reset và Vertical Access Control không có lab như vậy nên không đo được.

<!--BANG:F2-->

- Lệnh chạy lại hệ thống: `BO=F2 bash docs/do-luong/2026-12-07/scripts/do_mot_ho.sh <thư mục log> sql_injection <tag mới> 9009`. Lệnh chạy lại ZAP: bật lab 9009 và ZAP như mục F, rồi `.venv/bin/python docs/do-luong/2026-12-07/scripts/f_zap.py bo=F2 tag=<tag mới> sql_injection`.
- Commit `2f5fbf9`, 12:21–12:22, WSL 6 GB. Chế độ `rule`, mô hình không tham gia. ZAP 2.17.0, chính sách quét mặc định.
- Số request của hệ thống gồm bước khảo sát sơ bộ và phép thử chủ động.
- Dữ liệu thô: `raw/F2_sql_injection_lan1.{jsonl,csv}`, `raw/F_zap_F2_lan1.{jsonl,csv}`.

## G. Hướng dẫn chạy tay trên Burp

Tệp `huong_dan_burp.md`. Giá trị mong đợi trong hướng dẫn lấy từ một lượt chạy mẫu trên lab 9009 ở chế độ `rule`: `raw/G_luot_mau_9009.json`. Phần chụp màn hình trên Burp do người thực hiện.
