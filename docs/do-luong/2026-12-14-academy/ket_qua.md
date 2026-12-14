# Kết quả đo trên PortSwigger Web Security Academy, ngày 14/12/2026

Tệp này sinh bằng `scripts/viet_ket_qua.py` từ mẫu `scripts/ket_qua.mau.md`. Mọi bảng số được tính lại từ tệp trong `raw/` mỗi lần sinh, không gõ tay. Quy tắc đếm và nhãn: `ke_hoach.md`, viết trước lượt đo đầu tiên.

## Thông tin chung

| Mục | Giá trị |
|---|---|
| Ngày đo | 14/12/2026, giờ Việt Nam (UTC+7) |
| Đích | 36 bài thực hành của PortSwigger Web Security Academy thuộc năm họ do Tài phụ trách (`cases/labs.json`); mô tả công khai của từng bài ở `cases/mo_ta_lab.json` |
| Lượt `trước` | commit `0021ecd` của nhánh `fix/tai-progress-hardening`, chưa sửa gì |
| Lượt `sau` | commit `0021ecd` cộng các thay đổi chưa commit của ngày 14/12; 16 ký tự đầu SHA-256 của `git diff HEAD` cộng tệp mới dưới `backend/app` và `backend/labs`: `d0e02952e617a782` |
| Backend | khởi động không đặt biến môi trường: `ANALYZER_MODE=rule`, `FAMILY_REVIEW=none`, `RAG_RETRIEVER=bm25`. Không lượt nào gọi mô hình ngôn ngữ |
| Máy đo | máy của các đợt trước (WSL2 Kali, Python 3.12); bài thực hành chạy trên máy chủ của PortSwigger nên thời gian phản hồi gồm độ trễ mạng, khoảng 1 giây mỗi request |

Cả 36 bài đã được dùng để tìm và sửa lỗi trong chính đợt này, và Academy đã là tập trong mẫu từ vòng một. **Mọi số dưới đây là số trong mẫu**: chúng cho biết công cụ xử lý được những dạng bài nào, không chứng minh khả năng tổng quát hóa.

## 1. Độ phủ theo bài thực hành

Một bài đạt khi có ít nhất một ca dương của bài đó được báo đúng. Với hai họ injection, "báo đúng" nghĩa là giao diện ghi Confirmed cho đúng đầu vào mà mô tả bài nêu là có lỗi, xuất phát từ một request sạch và lựa chọn mặc định của dịch vụ. Với ba họ còn lại, "báo đúng" nghĩa là tên weakness mong đợi xuất hiện trên giao dịch hoặc cặp giao dịch có nhãn.

| Họ | Cách đo | Số bài | Đạt, trước khi sửa | Đạt, sau khi sửa |
|---|---|---:|---:|---:|
| SQL Injection | phép thử chủ động từ request sạch, lựa chọn mặc định | 18 | 5 | 16 |
| NoSQL Injection | phép thử chủ động từ request sạch, lựa chọn mặc định | 4 | 1 | 4 |
| MFA/2FA | luật trên giao dịch của người kiểm thử và phân tích chuỗi | 3 | 3 | 3 |
| Account Recovery/Password Reset | luật trên giao dịch của người kiểm thử và phân tích chuỗi | 3 | 2 | 3 |
| Vertical Access Control | luật trên giao dịch của người kiểm thử và phân tích chuỗi | 8 | 8 | 8 |
| Cả năm họ | | 36 | 19 | 34 |
| Tỉ lệ | | | 19/36 = 0,528 | 34/36 = 0,944 |

Hai bài không đạt ở lượt sau là hai bài out-of-band của SQL Injection. Mô tả của chúng ghi truy vấn chạy bất đồng bộ và không ảnh hưởng tới response; dịch vụ phân tích không có máy chủ nhận tương tác DNS nên không có kênh nào để xác nhận. Điều này đã được ghi ở `ke_hoach.md` mục 5 trước khi đo.

## 2. Phép thử chủ động từ request sạch (SQL Injection, NoSQL Injection)

Mỗi bài cho hai request sạch: request của chức năng được mô tả có lỗi và request xem một trang sản phẩm. Đơn vị ca là cặp (request, đầu vào). Hệ thống báo dương khi và chỉ khi có Finding mang `probe.confirmation` trỏ đúng đầu vào của ca.

### 2.1. Lựa chọn mặc định của dịch vụ (số chính)

Không gửi `input_ids`, không gửi `request_budget`: như khi người kiểm thử bấm chạy mà không chọn gì. Ca dương mà dịch vụ không chọn để thử được tính là FN.

| Họ | Lượt | Ca dương | TP | FN | Ca âm | FP | TPR | FPR | Youden |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| NoSQL Injection | trước | 6 | 1 | 5 | 20 | 0 | 0,167 | 0,000 | 0,167 |
| NoSQL Injection | sau | 6 | 5 | 1 | 20 | 0 | 0,833 | 0,000 | 0,833 |
| SQL Injection | trước | 27 | 5 | 22 | 91 | 0 | 0,185 | 0,000 | 0,185 |
| SQL Injection | sau | 27 | 22 | 5 | 91 | 0 | 0,815 | 0,000 | 0,815 |

Ca âm chéo họ (phép thử của họ còn lại trên cùng các request), lượt trước: 144 ca, 0 ca bị báo Confirmed, 12 ca có Finding chưa xác nhận. Lượt sau: 144 ca, 0 ca bị báo Confirmed, 16 ca có Finding chưa xác nhận.

### 2.2. Từng đầu vào một lời gọi riêng

Mọi đầu vào thay được, kể cả cookie phiên và header, mỗi đầu vào một lời gọi với ngân sách mặc định. Tập ca giống mục 2.1; khác ở chỗ mọi ca, kể cả ca âm ở cookie phiên và header, đều thực sự nhận phép thử, và kết quả không phụ thuộc vào việc dịch vụ chọn đầu vào nào.

| Họ | Lượt | Ca dương | TP | FN | Ca âm | FP | TPR | FPR | Youden |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| NoSQL Injection | trước | 6 | 1 | 5 | 20 | 0 | 0,167 | 0,000 | 0,167 |
| NoSQL Injection | sau | 6 | 5 | 1 | 20 | 0 | 0,833 | 0,000 | 0,833 |
| SQL Injection | trước | 27 | 7 | 20 | 91 | 0 | 0,259 | 0,000 | 0,259 |
| SQL Injection | sau | 27 | 23 | 4 | 91 | 0 | 0,852 | 0,000 | 0,852 |

### 2.3. Từng bài, lựa chọn mặc định

### Lượt `truoc_mac_dinh`

| Bài thực hành | Họ | Ca dương | TP | FN | Ca âm | FP | Báo, chưa xác nhận (dương/âm) | Số request | Đạt | Phép đối chứng đạt |
|---|---|---:|---:|---:|---:|---:|---|---:|:---:|---|
| Exploiting NoSQL operator injection to bypass authentication | NoSQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 11 | không | – |
| Detecting NoSQL injection | NoSQL Injection | 1 | 0 | 1 | 5 | 0 | 1/0 | 8 | không | – |
| Exploiting NoSQL injection to extract data | NoSQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 8 | có | TRUE/FALSE pair (JavaScript context) |
| Exploiting NoSQL operator injection to extract unknown fields | NoSQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 11 | không | – |
| Blind SQL injection with conditional errors | SQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 6 | không | – |
| Blind SQL injection with conditional responses | SQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 6 | không | – |
| SQL injection vulnerability in WHERE clause allowing retrieval of hidden data | SQL Injection | 1 | 0 | 1 | 5 | 0 | 1/0 | 11 | không | – |
| SQL injection attack, listing the database contents on non-Oracle databases | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| SQL injection attack, listing the database contents on Oracle | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| SQL injection vulnerability allowing login bypass | SQL Injection | 2 | 0 | 2 | 6 | 0 | 2/0 | 15 | không | – |
| Blind SQL injection with out-of-band data exfiltration | SQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 6 | không | – |
| Blind SQL injection with out-of-band interaction | SQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 6 | không | – |
| SQL injection attack, querying the database type and version on Oracle | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| Blind SQL injection with time delays and information retrieval | SQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 6 | không | – |
| Blind SQL injection with time delays | SQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 6 | không | – |
| SQL injection UNION attack, determining the number of columns returned by the query | SQL Injection | 1 | 0 | 1 | 5 | 0 | 1/0 | 11 | không | – |
| SQL injection UNION attack, retrieving data from other tables | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| SQL injection UNION attack, retrieving multiple values in a single column | SQL Injection | 1 | 0 | 1 | 5 | 0 | 1/0 | 11 | không | – |
| SQL injection UNION attack, finding a column containing text | SQL Injection | 1 | 0 | 1 | 5 | 0 | 1/0 | 11 | không | – |
| SQL injection attack, querying the database type and version on MySQL and Microsoft | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| Visible error-based SQL injection | SQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 6 | không | – |
| SQL injection with filter bypass via XML encoding | SQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 6 | không | – |

| Họ | Bài | Bài đạt | Độ phủ | Ca dương | TP | FN | Ca âm | FP | TPR | FPR | Youden |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| NoSQL Injection | 4 | 1 | 0,250 | 6 | 1 | 5 | 20 | 0 | 0,167 | 0,000 | 0,167 |
| SQL Injection | 18 | 5 | 0,278 | 27 | 5 | 22 | 91 | 0 | 0,185 | 0,000 | 0,185 |
| Cả hai họ | 22 | 6 | 0,273 | 33 | 6 | 27 | 111 | 0 | 0,182 | 0,000 | 0,182 |

Ca âm chéo họ (phép thử của họ còn lại trên cùng các request): 144 ca, 0 ca bị báo Confirmed, 12 ca có Finding chưa xác nhận.

### Lượt `sau_mac_dinh`

| Bài thực hành | Họ | Ca dương | TP | FN | Ca âm | FP | Báo, chưa xác nhận (dương/âm) | Số request | Đạt | Phép đối chứng đạt |
|---|---|---:|---:|---:|---:|---:|---|---:|:---:|---|
| Exploiting NoSQL operator injection to bypass authentication | NoSQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 13 | có | $ne/$eq operator pair |
| Detecting NoSQL injection | NoSQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 10 | có | TRUE/FALSE pair (JavaScript context) |
| Exploiting NoSQL injection to extract data | NoSQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 10 | có | TRUE/FALSE pair (JavaScript context) |
| Exploiting NoSQL operator injection to extract unknown fields | NoSQL Injection | 2 | 1 | 1 | 5 | 0 | 0/0 | 17 | có | $ne/$eq operator pair |
| Blind SQL injection with conditional errors | SQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 19 | có | the server error follows quote parity twice |
| Blind SQL injection with conditional responses | SQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 17 | có | TRUE/FALSE pair (string context) |
| SQL injection vulnerability in WHERE clause allowing retrieval of hidden data | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| SQL injection attack, listing the database contents on non-Oracle databases | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| SQL injection attack, listing the database contents on Oracle | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| SQL injection vulnerability allowing login bypass | SQL Injection | 2 | 1 | 1 | 6 | 0 | 1/0 | 18 | có | the server error follows quote parity twice |
| Blind SQL injection with out-of-band data exfiltration | SQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 20 | không | – |
| Blind SQL injection with out-of-band interaction | SQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 20 | không | – |
| SQL injection attack, querying the database type and version on Oracle | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| Blind SQL injection with time delays and information retrieval | SQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 19 | có | time delay (PostgreSQL syntax) |
| Blind SQL injection with time delays | SQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 19 | có | time delay (PostgreSQL syntax) |
| SQL injection UNION attack, determining the number of columns returned by the query | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| SQL injection UNION attack, retrieving data from other tables | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| SQL injection UNION attack, retrieving multiple values in a single column | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| SQL injection UNION attack, finding a column containing text | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| SQL injection attack, querying the database type and version on MySQL and Microsoft | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 11 | có | TRUE/FALSE pair (string context) |
| Visible error-based SQL injection | SQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 11 | có | the error follows quote parity |
| SQL injection with filter bypass via XML encoding | SQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 18 | có | TRUE/FALSE pair (numeric context) |

| Họ | Bài | Bài đạt | Độ phủ | Ca dương | TP | FN | Ca âm | FP | TPR | FPR | Youden |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| NoSQL Injection | 4 | 4 | 1,000 | 6 | 5 | 1 | 20 | 0 | 0,833 | 0,000 | 0,833 |
| SQL Injection | 18 | 16 | 0,889 | 27 | 22 | 5 | 91 | 0 | 0,815 | 0,000 | 0,815 |
| Cả hai họ | 22 | 20 | 0,909 | 33 | 27 | 6 | 111 | 0 | 0,818 | 0,000 | 0,818 |

Ca âm chéo họ (phép thử của họ còn lại trên cùng các request): 144 ca, 0 ca bị báo Confirmed, 16 ca có Finding chưa xác nhận.

### 2.4. Từng bài, từng đầu vào một lời gọi, lượt sau

### Lượt `sau_moi_dau_vao`

| Bài thực hành | Họ | Ca dương | TP | FN | Ca âm | FP | Báo, chưa xác nhận (dương/âm) | Số request | Đạt | Phép đối chứng đạt |
|---|---|---:|---:|---:|---:|---:|---|---:|:---:|---|
| Exploiting NoSQL operator injection to bypass authentication | NoSQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 30 | có | $ne/$eq operator pair |
| Detecting NoSQL injection | NoSQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 26 | có | TRUE/FALSE pair (JavaScript context) |
| Exploiting NoSQL injection to extract data | NoSQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 26 | có | TRUE/FALSE pair (JavaScript context) |
| Exploiting NoSQL operator injection to extract unknown fields | NoSQL Injection | 2 | 1 | 1 | 5 | 0 | 0/0 | 34 | có | $ne/$eq operator pair |
| Blind SQL injection with conditional errors | SQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 52 | có | the server error follows quote parity twice |
| Blind SQL injection with conditional responses | SQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 50 | có | TRUE/FALSE pair (string context) |
| SQL injection vulnerability in WHERE clause allowing retrieval of hidden data | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 43 | có | TRUE/FALSE pair (string context) |
| SQL injection attack, listing the database contents on non-Oracle databases | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 43 | có | TRUE/FALSE pair (string context) |
| SQL injection attack, listing the database contents on Oracle | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 43 | có | TRUE/FALSE pair (string context) |
| SQL injection vulnerability allowing login bypass | SQL Injection | 2 | 2 | 0 | 6 | 0 | 0/0 | 52 | có | the server error follows quote parity twice |
| Blind SQL injection with out-of-band data exfiltration | SQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 54 | không | – |
| Blind SQL injection with out-of-band interaction | SQL Injection | 2 | 0 | 2 | 5 | 0 | 0/0 | 54 | không | – |
| SQL injection attack, querying the database type and version on Oracle | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 43 | có | TRUE/FALSE pair (string context) |
| Blind SQL injection with time delays and information retrieval | SQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 52 | có | time delay (PostgreSQL syntax) |
| Blind SQL injection with time delays | SQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 52 | có | time delay (PostgreSQL syntax) |
| SQL injection UNION attack, determining the number of columns returned by the query | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 43 | có | TRUE/FALSE pair (string context) |
| SQL injection UNION attack, retrieving data from other tables | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 43 | có | TRUE/FALSE pair (string context) |
| SQL injection UNION attack, retrieving multiple values in a single column | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 43 | có | TRUE/FALSE pair (string context) |
| SQL injection UNION attack, finding a column containing text | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 43 | có | TRUE/FALSE pair (string context) |
| SQL injection attack, querying the database type and version on MySQL and Microsoft | SQL Injection | 1 | 1 | 0 | 5 | 0 | 0/0 | 43 | có | TRUE/FALSE pair (string context) |
| Visible error-based SQL injection | SQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 44 | có | the error follows quote parity |
| SQL injection with filter bypass via XML encoding | SQL Injection | 2 | 2 | 0 | 5 | 0 | 0/0 | 52 | có | TRUE/FALSE pair (numeric context) |

| Họ | Bài | Bài đạt | Độ phủ | Ca dương | TP | FN | Ca âm | FP | TPR | FPR | Youden |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| NoSQL Injection | 4 | 4 | 1,000 | 6 | 5 | 1 | 20 | 0 | 0,833 | 0,000 | 0,833 |
| SQL Injection | 18 | 16 | 0,889 | 27 | 23 | 4 | 91 | 0 | 0,852 | 0,000 | 0,852 |
| Cả hai họ | 22 | 20 | 0,909 | 33 | 28 | 5 | 111 | 0 | 0,848 | 0,000 | 0,848 |

## 3. Phân tích thụ động và chuỗi (MFA/2FA, Account Recovery/Password Reset, Vertical Access Control)

Các giao dịch được chụp một lần bằng `scripts/do_passive.py chup` (các request của lời giải chính thức, kèm vài request duyệt bình thường làm ca âm), rồi cùng bộ giao dịch đó được phân tích bằng cây mã trước và sau khi sửa.

| Họ | Lượt | Ca dương | TP | FN | Ca âm | FP | TPR | FPR | Youden |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| MFA/2FA | trước | 5 | 5 | 0 | 6 | 0 | 1,000 | 0,000 | 1,000 |
| MFA/2FA | sau | 5 | 5 | 0 | 6 | 0 | 1,000 | 0,000 | 1,000 |
| Account Recovery/Password Reset | trước | 3 | 2 | 1 | 6 | 0 | 0,667 | 0,000 | 0,667 |
| Account Recovery/Password Reset | sau | 3 | 3 | 0 | 6 | 0 | 1,000 | 0,000 | 1,000 |
| Vertical Access Control | trước | 12 | 11 | 1 | 13 | 0 | 0,917 | 0,000 | 0,917 |
| Vertical Access Control | sau | 12 | 11 | 1 | 13 | 0 | 0,917 | 0,000 | 0,917 |

### Lượt `truoc`

| Bài thực hành | Họ | Ca dương | TP | FN | Ca âm | FP | Đạt | Ca được báo đúng | Ca dương bị sót |
|---|---|---:|---:|---:|---:|---:|:---:|---|---|
| 2FA broken logic | MFA/2FA | 2 | 2 | 0 | 2 | 0 | có | mo_trang_ma_cho_tai_khoan_khac (một giao dịch); gui_ma_cho_tai_khoan_khac (một giao dịch) | – |
| 2FA bypass using a brute-force attack | MFA/2FA | 1 | 1 | 0 | 2 | 0 | có | gui_ma_sai (một giao dịch) | – |
| 2FA simple bypass | MFA/2FA | 2 | 2 | 0 | 2 | 0 | có | buoc_mat_khau (một giao dịch); bo_qua_buoc_ma (chuỗi) | – |
| Password reset broken logic | Account Recovery/Password Reset | 1 | 1 | 0 | 2 | 0 | có | dat_lai_token_rong (một giao dịch) | – |
| Password brute-force via password change | Account Recovery/Password Reset | 1 | 0 | 1 | 2 | 0 | không | – | doi_mat_khau_username_khac (một giao dịch) |
| Password reset poisoning via middleware | Account Recovery/Password Reset | 1 | 1 | 0 | 2 | 0 | có | yeu_cau_kem_x_forwarded_host (một giao dịch) | – |
| Method-based access control can be circumvented | Vertical Access Control | 1 | 1 | 0 | 2 | 0 | có | post_bi_tu_choi_roi_get_duoc_nhan (chuỗi) | – |
| Multi-step process with no access control on one step | Vertical Access Control | 1 | 1 | 0 | 2 | 0 | có | buoc_mot_bi_tu_choi_roi_buoc_hai_duoc_nhan (chuỗi) | – |
| Referer-based access control | Vertical Access Control | 1 | 1 | 0 | 2 | 0 | có | khong_referer_roi_co_referer (chuỗi) | – |
| User role can be modified in user profile | Vertical Access Control | 2 | 2 | 0 | 1 | 0 | có | doi_email_kem_roleid (một giao dịch); doi_email_thuong (một giao dịch) | – |
| User role controlled by request parameter | Vertical Access Control | 1 | 1 | 0 | 2 | 0 | có | admin_voi_cookie_true (một giao dịch) | – |
| Unprotected admin functionality with unpredictable URL | Vertical Access Control | 3 | 2 | 1 | 1 | 0 | có | trang_chu_co_script (một giao dịch); form_dang_nhap (một giao dịch) | trang_quan_tri_phien_vo_danh (một giao dịch) |
| Unprotected admin functionality | Vertical Access Control | 2 | 2 | 0 | 1 | 0 | có | robots (một giao dịch); trang_quan_tri_khong_cookie (một giao dịch) | – |
| URL-based access control can be circumvented | Vertical Access Control | 1 | 1 | 0 | 2 | 0 | có | x_original_url (một giao dịch) | – |

| Họ | Bài | Bài đạt | Ca dương | TP | FN | Ca âm | FP | TPR | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| MFA/2FA | 3 | 3 | 5 | 5 | 0 | 6 | 0 | 1,000 | 0,000 |
| Account Recovery/Password Reset | 3 | 2 | 3 | 2 | 1 | 6 | 0 | 0,667 | 0,000 |
| Vertical Access Control | 8 | 8 | 12 | 11 | 1 | 13 | 0 | 0,917 | 0,000 |
| Cả ba họ | 14 | 13 | 20 | 18 | 2 | 25 | 0 | 0,900 | 0,000 |

### Lượt `sau`

| Bài thực hành | Họ | Ca dương | TP | FN | Ca âm | FP | Đạt | Ca được báo đúng | Ca dương bị sót |
|---|---|---:|---:|---:|---:|---:|:---:|---|---|
| 2FA broken logic | MFA/2FA | 2 | 2 | 0 | 2 | 0 | có | mo_trang_ma_cho_tai_khoan_khac (một giao dịch); gui_ma_cho_tai_khoan_khac (một giao dịch) | – |
| 2FA bypass using a brute-force attack | MFA/2FA | 1 | 1 | 0 | 2 | 0 | có | gui_ma_sai (một giao dịch) | – |
| 2FA simple bypass | MFA/2FA | 2 | 2 | 0 | 2 | 0 | có | buoc_mat_khau (một giao dịch); bo_qua_buoc_ma (chuỗi) | – |
| Password reset broken logic | Account Recovery/Password Reset | 1 | 1 | 0 | 2 | 0 | có | dat_lai_token_rong (một giao dịch) | – |
| Password brute-force via password change | Account Recovery/Password Reset | 1 | 1 | 0 | 2 | 0 | có | doi_mat_khau_username_khac (một giao dịch) | – |
| Password reset poisoning via middleware | Account Recovery/Password Reset | 1 | 1 | 0 | 2 | 0 | có | yeu_cau_kem_x_forwarded_host (một giao dịch) | – |
| Method-based access control can be circumvented | Vertical Access Control | 1 | 1 | 0 | 2 | 0 | có | post_bi_tu_choi_roi_get_duoc_nhan (chuỗi) | – |
| Multi-step process with no access control on one step | Vertical Access Control | 1 | 1 | 0 | 2 | 0 | có | buoc_mot_bi_tu_choi_roi_buoc_hai_duoc_nhan (chuỗi) | – |
| Referer-based access control | Vertical Access Control | 1 | 1 | 0 | 2 | 0 | có | khong_referer_roi_co_referer (chuỗi) | – |
| User role can be modified in user profile | Vertical Access Control | 2 | 2 | 0 | 1 | 0 | có | doi_email_kem_roleid (một giao dịch); doi_email_thuong (một giao dịch) | – |
| User role controlled by request parameter | Vertical Access Control | 1 | 1 | 0 | 2 | 0 | có | admin_voi_cookie_true (một giao dịch) | – |
| Unprotected admin functionality with unpredictable URL | Vertical Access Control | 3 | 2 | 1 | 1 | 0 | có | trang_chu_co_script (một giao dịch); form_dang_nhap (một giao dịch) | trang_quan_tri_phien_vo_danh (một giao dịch) |
| Unprotected admin functionality | Vertical Access Control | 2 | 2 | 0 | 1 | 0 | có | robots (một giao dịch); trang_quan_tri_khong_cookie (một giao dịch) | – |
| URL-based access control can be circumvented | Vertical Access Control | 1 | 1 | 0 | 2 | 0 | có | x_original_url (một giao dịch) | – |

| Họ | Bài | Bài đạt | Ca dương | TP | FN | Ca âm | FP | TPR | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| MFA/2FA | 3 | 3 | 5 | 5 | 0 | 6 | 0 | 1,000 | 0,000 |
| Account Recovery/Password Reset | 3 | 3 | 3 | 3 | 0 | 6 | 0 | 1,000 | 0,000 |
| Vertical Access Control | 8 | 8 | 12 | 11 | 1 | 13 | 0 | 0,917 | 0,000 |
| Cả ba họ | 14 | 14 | 20 | 19 | 1 | 25 | 0 | 0,950 | 0,000 |

Ca dương còn sót ở lượt sau là trang quản trị của bài "Unprotected admin functionality with unpredictable URL" được gọi bằng một phiên vô danh: request có cookie `session` nhưng chưa đăng nhập, và một giao dịch không cho biết cookie đó thuộc vai trò nào. Bài này vẫn đạt nhờ ca lộ đường dẫn quản trị trong script.

Một nhãn do người đo gán sai đã được sửa trước khi chấm: trang đăng nhập của bài nói trên ban đầu được gán là ca âm, trong khi thân response đã chụp có đoạn script mang đường dẫn quản trị như mọi trang HTML khác của bài. Ghi chú nằm ngay trong `cases/passive_cases.json`.

## 4. Kho tri thức và truy xuất

Đo bằng `python -m app.rag.evaluate --backend <bm25|dense|hybrid> --json ...`; tệp kết quả ở `raw/truy_xuat_*.json`. Một đoạn được tính là trúng khi nó thuộc ghi chú mong đợi.

| Phép đo | Số ca | Bộ truy xuất | Hit@1 | Hit@3 | Hit@5 | MRR |
|---|---:|---|---:|---:|---:|---:|
| Truy vấn có nhãn (tên weakness và câu hỏi của người kiểm thử) | 107 | bm25 | 0,916 | 0,963 | 0,981 | 0,940 |
| Truy vấn có nhãn (tên weakness và câu hỏi của người kiểm thử) | 107 | dense | 0,822 | 0,963 | 0,991 | 0,887 |
| Truy vấn có nhãn (tên weakness và câu hỏi của người kiểm thử) | 107 | hybrid | 0,888 | 0,963 | 0,981 | 0,926 |
| Ca có nhãn (truy vấn do bộ phân tích dựng lúc chạy) | 94 | bm25 | 0,872 | 0,979 | 0,979 | 0,926 |
| Ca có nhãn (truy vấn do bộ phân tích dựng lúc chạy) | 94 | dense | 0,883 | 0,947 | 0,979 | 0,919 |
| Ca có nhãn (truy vấn do bộ phân tích dựng lúc chạy) | 94 | hybrid | 0,904 | 0,979 | 0,979 | 0,936 |
| Giao dịch ngoài phạm vi (đạt khi không truy xuất) | 50 | – | 50/50 đạt | | | |

Theo họ, bộ truy xuất hybrid:

| Họ | Số ghi chú | Số đoạn | Truy vấn có nhãn | Hit@1 | Hit@5 | Ca có nhãn | Hit@1 | Hit@5 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SQL Injection | 12 | 36 | 26 | 0,885 | 0,923 | 19 | 0,737 | 1,000 |
| NoSQL Injection | 5 | 15 | 20 | 0,850 | 1,000 | 17 | 0,882 | 1,000 |
| MFA/2FA | 7 | 21 | 15 | 0,867 | 1,000 | 11 | 1,000 | 1,000 |
| Account Recovery/Password Reset | 9 | 27 | 22 | 0,909 | 1,000 | 24 | 1,000 | 1,000 |
| Vertical Access Control | 8 | 24 | 24 | 0,917 | 1,000 | 23 | 0,913 | 0,913 |

Bộ câu hỏi và ngữ liệu do cùng một người viết trong cùng một đợt, nên đây cũng là số trong mẫu. Nhãn của "ca có nhãn" suy từ trường `weaknesses` ở front matter của ghi chú và từ `expected` của fixture, không suy từ thứ hạng trả về. Các ca trượt hẳn ở phép đo thứ hai là những fixture mà luật không sinh finding và bộ phân tích coi là không liên quan, nên không có lượt truy xuất nào.

## 5. Bộ kiểm thử phần mềm

| Bộ | Kết quả |
|---|---|
| pytest toàn bộ Backend (`raw/pytest.txt`) | 1555 passed, 19 skipped, 1 warning in 37.89s |
| Maven, tiện ích mở rộng (`raw/maven.txt`) | 144 tests, 0 failures, 0 errors, 8 skipped; BackendIntegrationTest với Backend và bài thực hành cổng 9009 thật: 7 đạt, 1 bỏ qua |

Số bài đạt cho biết mã chạy đúng với bài kiểm thử; nó không đo khả năng phát hiện lỗ hổng.

## 6. Giới hạn của lượt đo

- Mọi số là số trong mẫu (xem đầu tệp). Số ngoài mẫu gần nhất của năm họ vẫn là ba vòng Juice Shop của các đợt trước; lượt này không chạy lại Juice Shop.
- Phép thử độ trễ chỉ được chạy trên đích PostgreSQL (hai bài time-delay) và đã thử tay dạng MySQL trên bài "querying the database type and version on MySQL and Microsoft". Dạng Oracle không chạy được trên các bài Oracle của Academy vì tài khoản ứng dụng không có quyền gọi `DBMS_PIPE`; dạng Microsoft SQL Server chưa có đích nào để thử.
- Ngân sách mặc định 12 request chia cho tối đa ba đầu vào. Ở bài đăng nhập, đầu vào thứ hai hết ngân sách trước khi phép chẵn lẻ lặp hai lần chạy xong, nên nó dừng ở mức cần kiểm chứng.
- Request do dịch vụ phân tích gửi không đi qua Burp Suite. Luồng trong Burp Suite thật (nạp JAR, tab Knowledge / RAG, hộp thoại chuỗi mới) chưa được ghi lại ở lượt này; phần đã kiểm là bộ kiểm thử Java và `BackendIntegrationTest` chạy với Backend và bài thực hành cục bộ cổng 9009.
- Ba họ phân tích bằng luật được đo trên giao dịch mà người kiểm thử đã gửi theo lời giải của bài; công cụ không tự tìm ra các request đó.
- Giao dịch đầy đủ của mục 3 mang cookie phiên của instance nên không nằm trong repo; `raw/passive_*` chỉ giữ dòng request, mã trạng thái và kết quả. Muốn phân tích lại phải chụp lại bằng `scripts/do_passive.py chup`.
- `raw/probe_sau1_mac_dinh` là một lượt chạy trung gian, trước bước dọn mã cuối; nó cho cùng kết quả với `raw/probe_sau_mac_dinh` và không được dùng trong bảng nào.
