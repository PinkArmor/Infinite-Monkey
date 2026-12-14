# Adapter của từng họ

Mỗi tệp `adapters/<họ>.py` hiện thực đúng chuỗi lời gọi Backend mà Extension Burp thực hiện
khi người dùng chọn họ đó và bấm lần lượt các nút với lựa chọn mặc định.

```python
def run(ctx, case, transaction) -> dict
```

- `ctx.call(method, path, body)` gọi `http://127.0.0.1:8000/api/v1/<path>` và ghi log;
  `ctx.poll(path, done, interval)` hỏi lại như Extension; `ctx.triage` là response của
  `/triage`; `ctx.job_id` là UUID của job; `ctx.note(text)` ghi chú vào log.
- `case` KHÔNG có nhãn. Adapter không được rẽ nhánh theo tên tuyến, cổng hay mã ca.
- Ở bước giao diện bắt người dùng chọn, adapter lấy lựa chọn mặc định của giao diện.
- Trả về `ket_luan_goc` (chuỗi kết luận nguyên văn của Backend), `nhan_ui` (nhãn mà
  `ui/JobSummary.verification` hiển thị: Confirmed, Not confirmed, Needs verification,
  Potential finding, Informational, Failed, Cancelled), `confidence`, `so_request` (số
  request Backend gửi tới đích) và `loi`.

Quy tắc tính (chốt trước khi đo): ca được tính là hệ thống kết luận DƯƠNG khi và chỉ khi
`nhan_ui == "Confirmed"`. Cột `duong_long` (Confirmed, Needs verification hoặc Potential
finding) chỉ dùng cho bảng phụ.
