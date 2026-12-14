# Vòng ba: hai capture nằm ngoài bảng TPR/FPR

Giống vòng hai, hai khai thác thành công dưới đây không mang dấu hiệu nào trong bảng weakness
của `docs/family_analyzers.md` (payload được chấp nhận, mã 200, không có chữ ký lỗi DBMS), nên
không được gán nhãn `vulnerable` hay `benign`. Chúng chỉ được tính ở bảng độ phủ theo thử thách.

| Capture | Thử thách | Nội dung |
|---|---|---|
| `r3-sqli-vuln-search-comment-out-deleted` | christmasSpecialChallenge | `q='))--` trả 200 kèm cả sản phẩm đã xóa, trong đó có sản phẩm Giáng sinh 2014 |
| `r3-sqli-vuln-login-union-ephemeral-user` | ephemeralAccountantChallenge | UNION đủ 13 cột ở trường email trả 200 kèm token của một người dùng không tồn tại |

Thử thách `errorHandlingChallenge` cũng chuyển sang solved trong lượt này vì các response 500.
Thử thách đó đã dùng ở vòng hai và không phải nguồn nhãn của ca nào ở vòng ba.
