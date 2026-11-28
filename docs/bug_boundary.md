# Bug Boundary — trạng thái triển khai

Hiện trạng 2026-11-18: dialog hỗ trợ XSS, SSTI, Authentication Logic và
Horizontal IDOR ở trạng thái `supported_now`. Bốn lựa chọn dùng các route độc lập;
triage chỉ đưa ra review hint và không xác nhận lỗ hổng.

`POST /api/v1/triage` là bước phân luồng thụ động trước XSS analysis. Nó nhận `request` và `response` tùy chọn, trả Technology summary, review hints độc lập cho Injection/Authentication/Authorization, evidence ID riêng `b1`, `b2`..., action state và analyzer mode backend. Rule catalog nằm ở `backend/app/services/bug_boundary_rule_catalog.json`; service tính rule ở `bug_boundary_service.py`. Qwen không tham gia triage.

XSS, SSTI, Authentication Logic, Horizontal IDOR, SQL Injection, NoSQL Injection, MFA, Password Reset và Vertical Access Control là `supported_now` trên dialog Burp. OS Command Injection và SSRF vẫn là `triage_only`; object access chung là `future`. Nhãn `planned`, `future` và `triage_only` nghĩa là nút Run Security Test chưa chạy họ đó. Injection dùng rule/prompt; Authentication Logic và Horizontal IDOR dùng RAG với LLM; năm họ passive đi `/api/v1/family/{family}/analyze` và phân tích nhiều transaction đi `/api/v1/sequence/analyze`. Tên endpoint/parameter chỉ tạo gợi ý review mức thấp, không xác nhận bug. Nút **Run Security Test...** mở dialog **Choose a Security Test** từ `family_catalog` và cho chọn đúng một analyzer; XSS gợi ý mạnh được chọn sẵn và giữ luồng active/bypass riêng. Không có response thì nút chạy test bị tắt.

Extension giữ cùng một job khi triage, phân tích XSS hoặc retry. Triage lỗi có **Retry Triage**; XSS lỗi giữ triage result và có **Retry XSS**. `Clear`/`Clear History` hủy task của job đã xóa. `/api/v1/analyze` vẫn nhận `HttpTransaction` gồm request + response theo contract v0.0; body, Finding schema và analyzer mode selection không đổi. Mode hiện trong UI là `rule`, `mock`, `llm`, `llm_context` hoặc `unknown`; mode `llm_context` không tự chứng minh tên model cụ thể. Trong `rule` và `mock`, `/analyze` vẫn trả baseline/test findings theo mode cũ; nhãn nút XSS là gate người dùng chọn, không biến các mode này thành detector XSS chuyên biệt.

Automated checks đã bao phủ rule catalog, request-only triage, override gate, retry, cancellation, Java client parsing và Java → FastAPI trên rule mode. **Burp GUI thực tế chưa được recheck sau thay đổi này**; cần kiểm tra thao tác right-click, chọn job, các nút, popup và status trực tiếp trong Burp trước khi coi milestone nghiệm thu xong.
