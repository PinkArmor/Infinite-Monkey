"""Adapter họ XXE: đúng chuỗi lời gọi Backend của Extension cho MỘT transaction, lựa chọn mặc định.

Chuỗi (sau /triage và /preliminary/inputs mà harness.py đã gọi; đường dẫn Java tính từ
burp-extension/src/main/java/):
  1. Tích ô XXE -> SELECT_XXE: không gọi Backend (service/AnalysisSubmissionService.java:574-580).
  2. "Create Active Plan" -> POST xxe/active/plan, thân {"request": transaction.request}
     (http/AiHttpClient.java:313-325); response được kiểm như AiHttpClient.java:326-345.
  3. Giữ vị trí XML mà hộp chọn đặt sẵn (xem b).
  4. "Run XXE Check" + OK ở hộp xác nhận -> POST xxe/active/runs, thân {run_id, plan_id,
     candidate_id, user_confirmed: true} (AiHttpClient.java:348-363); run_id = id của job
     (AnalysisSubmissionService.java:1769) = ctx.job_id. Lời gọi đồng bộ, response là kết quả
     cuối (AiHttpClient.java:364-374). Không huỷ, không hỏi lại, không chạy lại.

Chỗ "người dùng mặc định làm gì" chưa rõ và cách chốt:
  a. Ô XXE chỉ tích được khi SecurityTestDialog.isXxeRunnable đúng (ui/SecurityTestDialog.java:
     159-176, 294-333, 405-415). `selectable` lặp lại đúng điều kiện đó; nếu sai thì Extension
     không gọi được xxe/active/*, job đứng ở "Waiting Confirmation" và JobSummary.verification
     trả NONE "—" (ui/JobSummary.java:49, 369): nhan_ui = "—", loi = EXT_XXE_NOT_SELECTABLE.
  b. Vị trí XML: hộp chọn chỉ chứa candidate `testable` theo thứ tự của plan
     (ui/ActiveTestPanel.java:1087-1097); mục đặt sẵn là mục người dùng đang chọn cho CHÍNH job
     đó, nếu chưa có thì là selectedCandidateId = recommended_candidate_id (ActiveTestPanel.java:
     327, 1066-1069; model/AnalysisJob.java:348-353); không khớp mục nào thì là mục đầu
     (ActiveTestPanel.java:1084, 1104). Job mới chưa có lựa chọn nào -> adapter lấy
     recommended_candidate_id, hoặc candidate testable đầu tiên nếu id đó không testable.
  c. Ô XXE chỉ được tích sẵn khi triage gợi ý xxe (SecurityTestDialog.java:161-177). Đợt đo chạy
     theo họ nên coi như người dùng tự tích XXE; adapter không đọc suggested_family.
  d. Thứ tự khoá của `request` theo record model/HttpRequestData.java:7-13; khoá thiếu gửi null
     vì Gson serializeNulls (AiHttpClient.java:75).
  e. Lỗi: status khác 200 -> Extension đọc error.code (AiHttpClient.java:326, 364, 1232-1241),
     job thành ACTIVE_FAILED (AnalysisSubmissionService.java:1749-1757, 1785-1803;
     AnalysisJob.java:356-365) -> "Failed" (JobSummary.java:368). `loi` giữ nguyên mã của Backend
     (Extension đổi mã ngoài danh sách :1242-1391 thành UNKNOWN_BACKEND_ERROR; mọi mã XXE_* đều
     có trong danh sách). Mã bắt đầu bằng EXT_ do adapter đặt cho lỗi phía Extension: không tới
     được Backend/quá 150 s, hoặc response 200 không qua được kiểm tra của Extension
     (IOException -> cũng ACTIVE_FAILED).

nhan_ui theo JobSummary.verification (ui/JobSummary.java:322-327, 373-380), xét trên `weakness`
viết thường: chứa "cancelled" -> Cancelled; "not confirmed" -> Not confirmed; "confirmed" ->
Confirmed; còn lại -> Needs verification.

so_request: Backend không có bộ đếm. Mỗi lần gửi tới đích là một lần `_send` (một `client.stream`,
không theo redirect, không thử lại) và mỗi lần đó thêm đúng một dòng evidence
(backend/app/services/xxe_active_service.py:282-284, 292-301, 319-338, 392-408, 650-687), nên
so_request = len(findings[0].evidence), tính cả lần gửi lỗi kết nối (error=request_error).
Khi lỗi: bước plan không gửi gì tới đích (:115-158) -> 0; bước run trả 422 thì lỗi phát sinh
trước lần gửi đầu (:160-270) -> 0; lỗi khác ở bước run -> để trống vì không biết.
Số callback không có trường riêng: đếm dòng evidence có "callback_observed=True" (:401).
"""

import re

REQUEST_FIELDS = ("method", "url", "headers", "body", "parameters", "header_entries")
# SecurityTestDialog.java:305-307; cờ mặc định của Java: \w, \s và (?i) chỉ tính ASCII.
XML_BODY = re.compile(
    r"\s*(?:<\?xml\b[^?]*\?>\s*)?<(?!html(?:\s|>))[A-Za-z_][\w.:-]*(?:\s|>)", re.A | re.I)


def selectable(request: dict, triage: dict | None) -> bool:
    """SecurityTestDialog.isXxeRunnable (SecurityTestDialog.java:294-333)."""
    body = request.get("body")
    if (request.get("method") or "").upper() not in {"POST", "PUT", "PATCH"}:
        return False
    if not body or not body.strip():
        return False
    if request.get("header_entries") is not None:
        headers = [(h["name"], h["value"]) for h in request["header_entries"]]
    else:
        headers = list((request.get("headers") or {}).items())
    xml_type = any(
        name.lower() == "content-type" and (
            "+xml" in value.lower()
            or value.split(";", 1)[0].strip().lower() in {"application/xml", "text/xml"})
        for name, value in headers)
    if not XML_BODY.match(body) and not xml_type:
        return False
    if triage is None:  # triage lỗi: XXE vẫn chọn được (SecurityTestDialog.java:330)
        return True
    return any(f.get("family") == "xxe" and f.get("support_status") == "supported_now"
               for f in triage.get("family_catalog") or [])


def error_code(status: int, payload) -> str:
    """Mã mà AiHttpClient.backendError đọc (AiHttpClient.java:1232-1241), giữ nguyên văn."""
    payload = payload if isinstance(payload, dict) else {}
    if status == 0:
        return f"EXT_TRANSPORT:{payload.get('_transport_error')}"
    error = payload.get("error") if payload.get("status") == "error" else None
    code = error.get("code") if isinstance(error, dict) else None
    return code if isinstance(code, str) else f"UNKNOWN_BACKEND_ERROR:HTTP_{status}"


def plan_valid(plan) -> bool:
    """Các kiểm tra của AiHttpClient.createXxeActivePlan (AiHttpClient.java:328-341)."""
    if not isinstance(plan, dict) or not isinstance(plan.get("candidates"), list):
        return False
    items = plan["candidates"]
    expires = plan.get("expires_in_seconds")
    return (isinstance(plan.get("plan_id"), str)
            and isinstance(expires, int) and expires >= 1
            and plan.get("request_budget_total") == 4 and 1 <= len(items) <= 512
            and all(isinstance(c, dict) and isinstance(c.get("candidate_id"), str) for c in items)
            and any(c.get("testable") is True for c in items)
            and any(c["candidate_id"] == plan.get("recommended_candidate_id") for c in items)
            and plan.get("planner_source") in {"qwen", "rule"})


def result_valid(result) -> bool:
    """AiHttpClient.runXxeActivePlan + validateFinding (AiHttpClient.java:366-370, 1587-1610)."""
    if not isinstance(result, dict) or result.get("status") != "success":
        return False
    findings = result.get("findings")
    if not isinstance(findings, list) or len(findings) != 1 or not isinstance(findings[0], dict):
        return False
    f = findings[0]
    number = f.get("confidence")
    return (all(isinstance(f.get(k), str) for k in ("weakness", "explanation", "recommendation"))
            and f.get("severity") in {"info", "low", "medium", "high", "critical"}
            and isinstance(f.get("cwe"), (str, type(None)))
            and isinstance(number, (int, float)) and not isinstance(number, bool)
            and 0 <= number <= 1 and isinstance(f.get("evidence"), list)
            and all(isinstance(e, dict) and isinstance(e.get("location"), str)
                    and isinstance(e.get("description"), str) for e in f["evidence"]))


def ui_label(weakness: str) -> str:
    """JobSummary.verification cho job XXE có finding (JobSummary.java:322-327, 373-380)."""
    text = weakness.lower()
    # "XXE active check cancelled" còn đưa job về ACTIVE_CANCELLED (AnalysisSubmissionService.java:
    # 1770-1775), JobSummary.java:322 trả Cancelled trước khi xét finding: cùng kết quả.
    if "cancelled" in text:
        return "Cancelled"
    if "not confirmed" in text:
        return "Not confirmed"
    if "confirmed" in text:
        return "Confirmed"
    return "Needs verification"


def outcome(label: str, code: str, sent, weakness: str = "", confidence="") -> dict:
    return {"ket_luan_goc": weakness, "nhan_ui": label, "confidence": confidence,
            "so_request": sent, "loi": code}


def run(ctx, case, transaction) -> dict:
    request = transaction["request"]
    if not selectable(request, ctx.triage):
        ctx.note("isXxeRunnable = false: ô XXE bị khoá, Extension không gọi xxe/active/*")
        return outcome("—", "EXT_XXE_NOT_SELECTABLE", 0)

    # "Create Active Plan"
    status, plan = ctx.call("POST", "xxe/active/plan",
                            {"request": {key: request.get(key) for key in REQUEST_FIELDS}})
    if status != 200:
        return outcome("Failed", error_code(status, plan), 0)
    if not plan_valid(plan):
        return outcome("Failed", "EXT_INVALID_XXE_PLAN_RESPONSE", 0)

    # Hộp chọn vị trí XML: chỉ candidate testable; đặt sẵn recommended_candidate_id.
    shown = [c for c in plan["candidates"] if c.get("testable") is True]
    chosen = next((c for c in shown if c["candidate_id"] == plan["recommended_candidate_id"]),
                  shown[0])
    ctx.note(f"plan: {len(plan['candidates'])} candidate, {len(shown)} testable; đặt sẵn "
             f"{chosen.get('path')} [{chosen.get('location')}, {chosen.get('priority')}] "
             f"id={chosen['candidate_id']} recommended={plan['recommended_candidate_id']}; "
             f"planner_source={plan['planner_source']}; reason={plan.get('planner_reason')}")

    # "Run XXE Check" + OK ở hộp xác nhận (ActiveTestPanel.java:194-209, 1161-1185)
    status, result = ctx.call("POST", "xxe/active/runs", {
        "run_id": ctx.job_id, "plan_id": plan["plan_id"],
        "candidate_id": chosen["candidate_id"], "user_confirmed": True})
    if status != 200:
        return outcome("Failed", error_code(status, result), 0 if status == 422 else "")
    if not result_valid(result):
        return outcome("Failed", "EXT_INVALID_XXE_RUN_RESPONSE", "")

    finding = result["findings"][0]
    lines = [item["description"] for item in finding["evidence"]]
    ctx.note(f"so_request = len(evidence) = {len(lines)}; callback_observed=True ở "
             f"{sum('callback_observed=True' in line for line in lines)} exchange; "
             f"error=request_error ở {sum('error=request_error' in line for line in lines)}")
    return outcome(ui_label(finding["weakness"]), "", len(lines),
                   finding["weakness"], finding["confidence"])
