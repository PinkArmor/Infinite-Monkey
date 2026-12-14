# Hướng dẫn nghiệm thu phần của Tài trên Burp Suite

Phạm vi: năm họ SQL Injection, NoSQL Injection, MFA/2FA, Account Recovery/Password Reset, Vertical Access Control; kho tri thức của năm họ; tiện ích mở rộng. Các bước dưới đây dùng bài thực hành của PortSwigger Web Security Academy và bài thực hành cục bộ cổng 9009.

## 1. Khởi động

```bash
# Dịch vụ phân tích (từ thư mục gốc của repo)
cd backend
RAG_RETRIEVER=hybrid ../.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# Bài thực hành SQL cục bộ (tùy chọn, dùng khi không có mạng)
../.venv/bin/python -m uvicorn labs.sql_injection:app --host 127.0.0.1 --port 9009

# Tiện ích mở rộng
cd ../burp-extension
JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 ./mvnw -o package    # target/infinite-monkey-0.0.jar
```

`RAG_RETRIEVER=hybrid` cần `backend/requirements-rag.txt` và mô hình embedding đã tải (`python -m app.rag.dense --prepare`). Bỏ biến này thì dịch vụ dùng BM25, không cần gì thêm. Nạp tệp JAR ở Burp Suite, Extensions, Add, loại Java.

## 2. SQL Injection và NoSQL Injection từ một request sạch

Cách làm chung: duyệt chức năng được nêu trong mô tả bài, chọn request trong Proxy, HTTP history, bấm chuột phải, gửi sang tiện ích mở rộng, bấm **Run Security Test...**, tick họ cần thử, giữ ô cho phép phép thử chủ động, xác nhận. Không gõ payload nào.

| Bài thực hành | Request sạch | Kết quả mong đợi ở dòng của họ đó |
|---|---|---|
| Mười bài có lỗi ở bộ lọc danh mục (WHERE, UNION, examining the database) | `GET /filter?category=<một danh mục>` | Confirmed, cặp điều kiện TRUE/FALSE trên `category` |
| SQL injection vulnerability allowing login bypass | `POST /login` với tên và mật khẩu bất kỳ | Confirmed trên `username`: lỗi máy chủ đi theo tính chẵn lẻ của dấu nháy hai lần |
| Blind SQL injection with conditional responses | `GET /` (có cookie `TrackingId`) | Confirmed, cặp TRUE/FALSE được gửi hai lần vì hai trang chỉ khác một dòng |
| Blind SQL injection with conditional errors | `GET /` | Confirmed, chẵn lẻ của dấu nháy hai lần |
| Visible error-based SQL injection | `GET /` | Confirmed, chẵn lẻ của dấu nháy kèm chữ ký lỗi |
| Blind SQL injection with time delays (hai bài) | `GET /` | Confirmed, độ trễ 3 giây với đối chứng trễ 0 và một lần lặp; lượt chạy mất khoảng 15 giây |
| SQL injection with filter bypass via XML encoding | `POST /product/stock` (bấm Check stock) | Confirmed trên `productId`, `storeId`; mục Limitations ghi filter trả 403 và giá trị được gửi lại bằng tham chiếu ký tự XML |
| Blind SQL injection with out-of-band (hai bài) | `GET /` | Không có kết quả phát hiện: giới hạn đã biết, cần máy chủ nhận tương tác |
| Detecting NoSQL injection | `GET /filter?category=<một danh mục>` | Confirmed, cặp JavaScript TRUE/FALSE |
| Exploiting NoSQL operator injection to bypass authentication | `POST /login` với wiener:peter | Confirmed trên `username` và `password`, cặp toán tử `$ne`/`$eq` |
| Exploiting NoSQL injection to extract data | `GET /user/lookup?user=wiener` (sau khi đăng nhập) | Confirmed, cặp JavaScript TRUE/FALSE |
| Exploiting NoSQL operator injection to extract unknown fields | `POST /login` với carlos và mật khẩu sai | Confirmed trên `password`: `$eq` giữ nguyên trang từ chối, `$ne` đổi thành "Account locked" |

Khi không có mạng, bài thực hành cổng 9009 có đủ các dạng trên, mỗi tuyến có lỗi đi kèm một tuyến đã vá để đối chứng:

| Tuyến | Request sạch | Mong đợi |
|---|---|---|
| `/vulnerable/search?category=Gifts` | GET | Confirmed (chẵn lẻ của dấu nháy, có chữ ký SQLite) |
| `/vulnerable/product?productId=1` | GET | Confirmed (cặp điều kiện dạng số) |
| `/vulnerable/login` | POST form `username=administrator&password=guess` | Confirmed (chẵn lẻ hai lần) |
| `/vulnerable/track` | GET với `Cookie: TrackingId=k3Yx9QmTt1pZ; session=s1` | Confirmed (cặp điều kiện gửi hai lần) |
| `/vulnerable/stock` | POST XML `<stockCheck><productId>1</productId><storeId>1</storeId></stockCheck>` | Confirmed sau khi chuyển sang tham chiếu ký tự XML |
| các tuyến `/patched/...` tương ứng | như trên | không có kết quả phát hiện |

## 3. MFA/2FA, Account Recovery/Password Reset, Vertical Access Control

Ba họ này đọc giao dịch mà người kiểm thử đã gửi. Với một giao dịch: gửi sang tiện ích mở rộng rồi chọn họ. Với một cặp: chọn hai dòng trong Proxy history, bấm chuột phải, **Analyze selected sequence with Infinite Monkey...**, rồi chọn quan hệ.

| Bài thực hành | Giao dịch | Mong đợi |
|---|---|---|
| 2FA simple bypass | `POST /login` của carlos; cặp `POST /login` rồi `GET /my-account?id=carlos` (quan hệ "MFA / 2FA: session used before the code step") | một giao dịch: Session issued before second factor ở mức giả thuyết; cặp: mức 0,9 |
| 2FA broken logic | `GET /login2` và `POST /login2` với cookie `verify=carlos` | MFA step trusts client-supplied account identifier |
| 2FA bypass using a brute-force attack | `POST /login2` với một mã bốn chữ số | Low-entropy MFA code (brute-force risk) |
| Password reset broken logic | `POST /forgot-password?temp-forgot-password-token=` với token rỗng và `username=carlos` | Password reset accepted without a token; trusts client-supplied account identifier |
| Password reset poisoning via middleware | `POST /forgot-password` kèm `X-Forwarded-Host` | Password reset poisoning via host header (unverified) |
| Password brute-force via password change | `POST /my-account/change-password` với `username=carlos` | Password reset trusts client-supplied account identifier (mức 0,4) |
| Unprotected admin functionality | `GET /robots.txt`; `GET /administrator-panel` không cookie | Administrative interface path disclosed; reachable without admin credentials |
| Unprotected admin functionality with unpredictable URL | `GET /` | Administrative interface path disclosed |
| User role controlled by request parameter | `GET /admin` với cookie `Admin=true` | Privilege level controlled by client-supplied value (mức 0,8) |
| User role can be modified in user profile | `POST /my-account/change-email` có `roleid` | Role attribute accepted in account update |
| URL-based access control can be circumvented | `GET /` kèm `X-Original-URL: /admin` | Access control bypass via URL override header |
| Method-based, Referer-based, Multi-step | cặp bị từ chối rồi được nhận của cùng phiên wiener (quan hệ "Vertical Access Control: refused, then accepted") | Access control bypass confirmed by a refused control request |

## 4. Kho tri thức

Sau mỗi kết quả phát hiện của năm họ, tab **Knowledge / RAG** liệt kê tối đa năm đoạn ghi chú được truy xuất cho tên điểm yếu vừa báo: định danh ghi chú, mục (Mechanism, Trigger conditions, Confirmation), điểm xếp hạng và nguồn công khai. Dòng Retrieval nêu bộ truy xuất đang dùng. Báo cáo ở chế độ Technical có mục **Knowledge references** với cùng danh sách.

Đo lại chất lượng truy xuất, không cần mô hình ngôn ngữ:

```bash
cd backend
../.venv/bin/python -m app.rag.evaluate --backend bm25 -v
../.venv/bin/python -m app.rag.evaluate --backend hybrid -v
```

## 5. Đo lại toàn bộ

```bash
cd backend && ../.venv/bin/python -m pytest -q -p no:cacheprovider
cd ../burp-extension && JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 ./mvnw -o test
# Trên Academy (cần phiên đăng nhập portswigger.net lưu ở PSW_STATE):
cd ../docs/do-luong/2026-12-14-academy/scripts
python do_probe.py <tag> --cheo && python cham_probe.py <tag>
```
