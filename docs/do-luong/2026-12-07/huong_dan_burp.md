# Hướng dẫn chạy tab Preliminary Test và tab Behavioral Analysis trong Burp Suite

Mục đích: có một lượt chạy thật trong Burp Suite của hai tab này và ba ảnh chụp màn hình
nền sáng để đưa vào báo cáo. Người làm: một thành viên của nhóm, khoảng 15 phút.

Các giá trị ở cột "Kết quả mong đợi" là số đo ngày 07/12/2026 khi gọi đúng các route mà hai
tab này gọi, với lựa chọn mặc định của giao diện (`scripts/g_luot_mau.py`, log ở
`raw/G_luot_mau_9009.json`, commit `06486c5`). Lượt đó chạy ngoài Burp Suite. Nếu trong Burp
Suite ra số khác thì ghi lại số thật và báo cho nhóm, không sửa ảnh.

## 1. Chuẩn bị

Mở ba cửa sổ dòng lệnh WSL, đứng ở thư mục gốc của repo.

Cửa sổ 1, Backend ở cổng 8000, không đặt biến môi trường nào:

```bash
cd backend && ../.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Cửa sổ 2, lab SQL Injection ở cổng 9009:

```bash
cd backend && ../.venv/bin/python -m uvicorn labs.sql_injection:app --host 127.0.0.1 --port 9009
```

Cửa sổ 3 dùng để kiểm tra nhanh:

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8000/docs                             # 200
curl -s -o /dev/null -w "%{http_code}\n" "http://127.0.0.1:9009/vulnerable/product?productId=1"  # 200
```

Trong Burp Suite:

1. **Settings → User interface → Display → Theme: Light**. Ảnh trong báo cáo dùng nền sáng.
2. **Extensions → Installed**: gỡ bản Extension cũ nếu có, rồi **Add → Java** và chọn
   `burp-extension/target/infinite-monkey-0.0.jar` (bản dựng ngày 06/12/2026, trùng với
   `Downloads\infinite-monkey-0.0-ui6.jar`).
3. **Proxy → Intercept**: tắt Intercept.

Lab này chỉ đọc cơ sở dữ liệu SQLite trong bộ nhớ. Chỉ chạy các bước dưới đây với lab ở
`127.0.0.1`.

## 2. Request mẫu

Mở trình duyệt của Burp (**Proxy → Open browser**) và vào đúng địa chỉ sau, không thêm ký tự
nào vào tham số:

```
http://127.0.0.1:9009/vulnerable/product?productId=1
```

Request chụp được trong **Proxy → HTTP history**:

```http
GET /vulnerable/product?productId=1 HTTP/1.1
Host: 127.0.0.1:9009
```

Response mong đợi: mã 200, thân HTML có tên sản phẩm, danh mục và giá.

Chọn đúng một dòng đó, chuột phải → **Send to Infinite Monkey** (có thể nằm trong menu con
**Extensions**). Mở tab **Infinite Monkey**, chờ dòng job chuyển sang **Waiting Confirmation**
rồi bấm vào dòng đó.

## 3. Tab Preliminary Test

| Bước | Thao tác | Kết quả mong đợi |
|---|---|---|
| 3.1 | Mở tab **Preliminary Test** | Bảng **Input Surface & Test Configuration** có một dòng: input `productId`, vị trí `query`, kiểu `integer`, đã được tick sẵn |
| 3.2 | Giữ nguyên phần **Probe groups** | Ba nhóm được tick sẵn: Unique marker, Character handling, Type validation. Hai nhóm Encoding handling và Input boundary không tick |
| 3.3 | Giữ nguyên **Request budget** | Giá trị 12. Dòng ước lượng ghi số request tối đa của lựa chọn hiện tại |
| 3.4 | Bấm **Run Preliminary Test**, đọc hộp thoại **Confirm preliminary test** rồi đồng ý | Hộp thoại nêu đích `127.0.0.1:9009`, phương thức GET và số request tối đa |
| 3.5 | Chờ lượt chạy kết thúc | **Run state**: Completed. **Requests sent**: 9 of 12. Bảng **Requests sent by the preliminary test** có 9 dòng: 2 dòng baseline mã 200, 6 dòng mã 500, 1 dòng mã 404 |

**Ảnh 1.** Chụp toàn bộ tab **Preliminary Test** sau bước 3.5. Ảnh phải thấy được: dòng
input `productId` đã tick, ba nhóm khảo sát, dòng **Requests sent 9 of 12** và bảng 9 request.

## 4. Tab Behavioral Analysis

| Bước | Thao tác | Kết quả mong đợi |
|---|---|---|
| 4.1 | Mở tab **Behavioral Analysis** | Bảng **Observations** có 6 dòng. Một dòng có **Behavior** là Error signature, **Strength** là strong, nội dung "A single quote on productId (query) returned HTTP 500 with a SQLite error; the baseline returned HTTP 200." |
| 4.2 | Xem bảng **Recommended Security Tests** | SQL Injection ở mức **Recommended**. XSS, NoSQL Injection, OS Command Injection và SSTI ở mức Insufficient evidence. Bảy họ thuộc nhóm Authentication và Broken Access Control ở mức Context required. XXE ở mức Unsupported |

Sáu quan sát đo được ngày 07/12/2026:

| ID | Behavior | Strength | Tóm tắt |
|---|---|---|---|
| obs-1 | Reflection | weak | chuỗi đánh dấu gửi ở `productId` xuất hiện lại trong response |
| obs-2 | Status differential | weak | 4 phép khảo sát trả mã 500, baseline trả mã 200 |
| obs-3 | Reflection | weak | chuỗi đánh dấu nằm trong chuỗi tổng hợp xuất hiện lại trong response |
| obs-4 | Error signature | strong | một dấu nháy đơn trả mã 500 kèm lỗi SQLite |
| obs-5 | Type validation | weak | giá trị sai kiểu `abc` trả mã 500 |
| obs-6 | Status differential | weak | giá trị âm trả mã 404 |

**Ảnh 2.** Chụp toàn bộ tab **Behavioral Analysis** sau bước 4.2. Ảnh phải thấy được cả hai
bảng: 6 quan sát và dòng SQL Injection ở mức Recommended.

## 5. Chạy phép thử được đề xuất

| Bước | Thao tác | Kết quả mong đợi |
|---|---|---|
| 5.1 | Ở tab **Behavioral Analysis**, bấm **Run Recommended Tests...** | Hộp thoại chọn phép thử mở ra, SQL Injection đứng đầu và đã được tick |
| 5.2 | Giữ tick ô **Active probing for SQL Injection and NoSQL Injection**, bấm **Run Selected Test** và đồng ý ở hộp thoại xác nhận | Job chuyển sang trạng thái đang phân tích rồi Completed |
| 5.3 | Mở tab **Overview** của job | Trạng thái kiểm chứng **Confirmed**. Một Finding: "SQL Injection (error-based indicator)", mức high, confidence 0,9. Phép thử dùng 5 request. Dòng job trong bảng được in đậm trên nền đỏ nhạt |

**Ảnh 3.** Chụp tab **Overview** của job sau bước 5.3, thấy được dòng job ở bảng phía trên và
nhãn **Confirmed**.

## 6. Lượt đối chứng trên tuyến đã vá (không bắt buộc chụp)

Lặp lại mục 2 đến mục 5 với địa chỉ `http://127.0.0.1:9009/patched/product?productId=1`.

| Chỗ xem | Kết quả mong đợi |
|---|---|
| Tab Preliminary Test | Requests sent: 9 of 12. Hai baseline mã 200, bảy phép khảo sát mã 404 |
| Tab Behavioral Analysis | 1 quan sát. Không họ nào ở mức Recommended, SQL Injection ở mức Insufficient evidence |
| Chạy SQL Injection có Active probing | 6 request, 0 Finding, không có nhãn Confirmed |

## 7. Ghi lại sau khi chụp

1. Lưu ba ảnh dạng PNG, không cắt mất thanh tiêu đề của tab, đặt tên
   `burp-preliminary-test.png`, `burp-behavioral-analysis.png`, `burp-overview-confirmed.png`.
2. Ghi ngày giờ chạy, phiên bản Burp Suite (**Help → About**) và tên tệp JAR đã nạp.
3. Chép phần log của cửa sổ 1 trong khoảng thời gian chạy vào một tệp văn bản và gửi kèm ảnh.
4. Nếu một con số trên màn hình khác bảng ở trên, ghi số thật vào tệp đó.

Lưu ý khi đọc ảnh: request do Backend gửi không đi qua Burp Suite nên không hiện trong
**Proxy → HTTP history**. Chúng được liệt kê ở bảng của tab Preliminary Test.
