# Bộ ca và luật tính, chốt trước khi đo

Các tệp trong thư mục này được commit trước khi lượt đo đầu tiên của từng mục chạy. Sau khi
commit, không ca nào được thêm, bỏ hay đổi nhãn. Nếu một ca phải loại vì lab không chạy được,
ca đó vẫn nằm trong tệp và được ghi "không đo được" ở `gioi_han.md`.

## Mục B: tám họ trên lab cục bộ

Tệp `B_<họ>.csv` sinh bằng `scripts/make_cases_b.py`.

- Ca dương là một tuyến có lỗi của lab. Ca âm là tuyến đã vá, hoặc tuyến lành tính có cùng
  hình dạng request khi lab không có tuyến đã vá.
- Nhãn lấy từ mã nguồn lab (cột `can_cu_nhan`), không lấy từ đầu ra của hệ thống. Riêng bộ
  XSS được kiểm thêm bằng trình duyệt, không qua Backend: `B_xss_kiem_nhan.txt`.
- Request của mỗi ca là request bình thường mà người kiểm thử chụp được trước khi chạy phép
  thử. Hệ thống tự sinh mọi biến thể tấn công.
- Cột `mau`: `ngoai-mau` khi tệp lab chứa tuyến được commit lần đầu sau commit cuối cùng sửa
  dịch vụ của họ đó, và tuyến không xuất hiện trong test, script hay bộ đánh giá của họ đó.
  Mọi trường hợp khác là `in-sample`. Kết quả báo cáo tách hai loại.

Cách chạy mỗi ca (hiện thực ở `scripts/harness.py` và `scripts/adapters/`):

1. Backend khởi động đúng lệnh trong tài liệu chạy sản phẩm, không đặt biến môi trường:
   `cd backend && ../.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000`.
   Khi đó `ANALYZER_MODE=rule`, `COMMAND_INJECTION_PLANNER=qwen`, mô hình `qwen3.5:2b` qua
   Ollama ở `127.0.0.1:11434`, `LLM_TIMEOUT_SECONDS=60`.
2. Bộ chạy gửi request bình thường tới lab, chụp response, rồi gọi Backend theo đúng thứ tự
   Extension gọi: `/triage`, `/preliminary/inputs`, sau đó chuỗi lời gọi của họ được chọn.
3. Ngân sách request là hằng số của Backend. Bộ chạy không gửi tham số ngân sách nào, giống
   Extension.
4. Ở mọi bước giao diện bắt người dùng chọn, bộ chạy lấy lựa chọn mặc định hoặc lựa chọn
   được giao diện đề xuất. Bộ chạy bấm mọi nút mà giao diện bật, theo thứ tự Create Active
   Plan, Run Active Agent, Try Bypass Payloads (chỉ khi nút này bật và Confirm Execution
   chưa bật), Confirm Execution. Bộ chạy không thử lại.
5. Adapter không được đọc nhãn và không rẽ nhánh theo tên tuyến, cổng hay mã ca.

Luật tính:

- Kết luận của hệ thống là nhãn mà giao diện hiển thị cho job (`ui/JobSummary.verification`).
  Ca được tính là **dương** khi và chỉ khi nhãn đó là `Confirmed`. Mọi nhãn khác, kể cả
  `Needs verification`, `Not confirmed` và `Failed`, tính là **âm**.
- TP: ca dương, hệ thống dương. FN: ca dương, hệ thống âm. FP: ca âm, hệ thống dương.
  TN: ca âm, hệ thống âm. TPR = TP/(TP+FN). FPR = FP/(FP+TN). Youden = TPR − FPR.
- Bảng phụ dùng luật lỏng: hệ thống dương khi nhãn là `Confirmed`, `Needs verification`
  hoặc `Potential finding`. Bảng phụ được báo cáo cùng bảng chính, không thay bảng chính.
- Một ca gặp lỗi của Backend hoặc của mô hình được tính theo nhãn `Failed`, tức âm, và
  được liệt kê riêng. Không chạy lại để lấy kết quả tốt hơn.
- Mỗi họ chạy một lượt. Nếu bộ chạy có lỗi của chính nó (sai định dạng lời gọi so với
  Extension) thì lượt đó được giữ nguyên trong `raw/`, lỗi được sửa, và lượt chạy lại mang
  tag khác. Cả hai lượt đều được báo cáo.

## Mục C: độ phủ theo kịch bản

Tệp `C_kich_ban.csv` liệt kê kịch bản của ba họ và điều kiện "hoàn thành" của từng kịch
bản. Phần lớn kịch bản dùng lại kết quả của ca tương ứng ở mục B, không chạy lại. Các kịch
bản còn lại chạy bằng `scripts/run_c_extra.py`. Kịch bản không có tuyến lab tương ứng được
tính là chưa hoàn thành, kèm lý do.

## Mục D: truy xuất của kho năm họ

Tệp `D_truy_van_kho_nam_ho.csv` là bản xuất của `backend/tests/fixtures/rag_queries.json`
(34 truy vấn, không có truy vấn âm), đúng bộ mà `python -m app.rag.evaluate` dùng.
