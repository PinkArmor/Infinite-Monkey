# Vòng ba trên OWASP Juice Shop: kế hoạch chốt trước khi chụp

Tệp này được commit trước khi `scripts/e_vong3_giai.py` chạy. Nhãn từng ca (`E_vong3_ca.csv`)
được ghi sau khi chụp và trước khi chạy bất kỳ analyzer nào, rồi commit trước khi đo.

## Đích

Container `juice-shop` đã dùng ở hai vòng trước (image `bkimminich/juice-shop:latest`,
phiên bản 20.4.0-SNAPSHOT, cổng `127.0.0.1:3000`, `NODE_ENV=unsafe`), khởi động lại bằng
`docker restart juice-shop`. Sổ `/api/Challenges/` phải báo 0 thử thách solved trước khi chụp.

## Thử thách đã dùng (không dùng lại)

Vòng một: loginAdmin, dbSchema, noSqlReviews, noSqlOrders, resetPasswordJim, adminSection,
basketAccess, feedback. Vòng hai: unionSqlInjection, errorHandling, loginBender, loginJim,
noSqlCommand, twoFactorAuthUnsafeSecretStorage, changePasswordBender, resetPasswordBender,
registerAdmin, changeProduct. Nguồn: `plan/tai-evaluation/20261128-lab-captures/juice_case_map.py`
và `plan/tai-evaluation/20261130-vong2/case_map2.py`.

## Thử thách của vòng ba

| Họ | Thử thách | Ghi chú |
|---|---|---|
| SQL Injection | christmasSpecialChallenge | cùng điểm chèn `/rest/products/search` với hai vòng trước |
| SQL Injection | ephemeralAccountantChallenge | điểm chèn `/rest/user/login` |
| Password Reset | resetPasswordBjoernOwaspChallenge, resetPasswordBjoernChallenge, resetPasswordMortyChallenge, resetPasswordUvoginChallenge, geoStalkingMetaChallenge, geoStalkingVisualChallenge | cả sáu đi qua `/rest/user/reset-password`, endpoint đã có ở hai vòng trước và luật "đặt lại không cần token" đã được sửa sau vòng một |
| NoSQL Injection | không còn | ba thử thách NoSQL thuộc nhóm Injection đã dùng hết |
| MFA/2FA | không còn | thử thách 2FA duy nhất đã dùng ở vòng hai |
| Vertical Access Control | không dùng | thử thách còn lại duy nhất (aiDebuggingChallenge) cần nối chatbot với một mô hình ngôn ngữ; các thử thách Broken Access Control khác là truy cập ngang |

Hệ quả cần đọc cùng kết quả: vòng ba chỉ đo được hai trong năm họ, và sáu ca dương của
Password Reset dùng chung một endpoint và một luật. Đây là bằng chứng yếu về tổng quát hóa.

## Cách gán nhãn (giống vòng hai)

- Mỗi ca là một transaction đã chụp. Nhãn `vulnerable` chỉ được gán khi chính transaction đó
  thỏa cột "Kích hoạt" của `docs/family_analyzers.md` cho một weakness của họ; weakness mong
  đợi được ghi rõ.
- Ca `benign` là cùng endpoint với đầu vào bình thường, hoặc lần thử bị từ chối.
- Một khai thác thành công mà transaction không mang dấu hiệu nào trong bảng weakness
  (payload được chấp nhận, mã 2xx, không có chữ ký lỗi) không vào bảng TPR/FPR, giống
  `r2-sqli-vuln-union-credentials` ở vòng hai. Nó được liệt kê riêng ở bảng độ phủ theo
  thử thách.
- Quyết định "vulnerable hay benign hay ngoài bảng" lấy từ request và response đã chụp, không
  lấy từ đầu ra của analyzer.

## Các transaction sẽ chụp

SQL Injection: tìm kiếm bình thường `q=christmas`; `q=christmas'`; `q='))--`; đăng nhập
tài khoản không tồn tại với mật khẩu sai; đăng nhập với email kết thúc bằng dấu nháy; UNION
ba cột; UNION đủ cột tạo người dùng tạm.

Password Reset, với mỗi tài khoản trong sáu tài khoản: hỏi câu hỏi bảo mật; đặt lại với câu
trả lời sai; đặt lại với câu trả lời đúng.

## Đo

`scripts/e_vong3_do.py`, mode `rule`, đếm theo test case như `measure.py` của vòng hai:
TP khi ca vulnerable có ít nhất một weakness mong đợi được báo, FP khi ca benign có bất kỳ
Finding nào của họ.
