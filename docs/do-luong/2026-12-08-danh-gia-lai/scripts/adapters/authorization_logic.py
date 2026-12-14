"""Adapter họ authorization_logic ("Horizontal IDOR Review"): đúng chuỗi lời gọi của Extension.

Chuỗi, mỗi nút bấm MỘT lần, theo thứ tự nút trên tab Active Test (ui/ActiveTestPanel.java:54-57):
  1. Chọn "Horizontal IDOR Review" -> RUN_AUTHORIZATION_LOGIC -> POST authorization/analyze, thân
     là transaction trần (http/AiHttpClient.java:495-503). Cổng: canRunAuthorization
     (service/AnalysisSubmissionService.java:1384-1395, ui/SecurityTestDialog.java:373-386).
  2. "Create Active Plan" -> POST authorization/active/plan {transaction,
     victim_object_reference:"", victim_marker:""} (AiHttpClient.java:530-533;
     ui/InfiniteMonkeyTab.java:319-325 luôn trả ""). Cổng: analyze đã có kết quả
     (ActiveTestPanel.java:798-804, AnalysisSubmissionService.java:488-490).
  3. "Run Active Agent" + OK ở hộp xác nhận (ActiveTestPanel.java:1391-1427) -> POST
     authorization/active/runs {plan_id, candidate_id, user_confirmed:true}
     (AiHttpClient.java:559-562).
  4. "Confirm Execution" -> POST authorization/active/runs/{run_id}/confirm, không thân
     (AiHttpClient.java:584-592), CHỈ khi nút bật: canVerifyInBrowser
     (ActiveTestPanel.java:1803-1823), trùng cổng ở AnalysisSubmissionService.java:1545-1552
     (run COMPLETED và final_classification == confirmed_horizontal_idor).
HTTP khác 200, lỗi truyền tải, hoặc response 200 không qua kiểm tra của AiHttpClient làm job hỏng
ở bước đó và adapter dừng. Nhãn theo JobSummary.verification (ui/JobSummary.java:311-314,
343-349, 361-363, 368): có confirmation -> Confirmed / Not confirmed; có run.result -> Needs
verification / Not confirmed; chỉ có giả thuyết -> Needs verification; trạng thái hỏng -> Failed;
còn lại là "—" (Verification.NONE).

Chỗ "mặc định của người dùng" không rõ, và cách chốt:
  a. Hộp chọn chỉ tích sẵn họ được triage gợi ý (SecurityTestDialog.java:161-177). Adapter luôn
     chọn họ này khi ô chọn được bật, kể cả khi triage gợi ý họ khác (xem cột goi_y_triage).
  b. analyze trả 0 giả thuyết: "Create Active Plan" vẫn bật (chỉ đòi authorizationResult != null)
     nên vẫn bấm.
  c. Sau khi có plan, CẢ "Run Active Agent" lẫn "Confirm Execution" đều bật
     (ActiveTestPanel.java:1820, run == null -> true). Adapter bấm theo thứ tự nút: Run trước.
     Ứng viên là mục đầu của hộp chọn = candidates[0] (ActiveTestPanel.java:93-96, 198, 819).
     Nếu bấm Confirm trước, Extension tự chạy với plan.selected_candidate_id
     (AnalysisSubmissionService.java:1533-1540), giá trị này có thể khác candidates[0].
  d. Run hỏng (HTTP lỗi hoặc state FAILED): Extension không lưu run
     (model/AnalysisJob.java:1033-1041) nên "Confirm Execution" VẪN bật, và nếu bấm sẽ gửi lại
     POST runs. Đó là một lần thử lại; adapter không bấm và dừng. Cũng không dùng
     RETRY_AUTHORIZATION_LOGIC, không tạo lại plan.
  e. `loi` giữ mã gốc của Backend; Extension đổi mã ngoài danh sách thành UNKNOWN_BACKEND_ERROR
     (AiHttpClient.java:1232-1393). TRIAGE_FAILED, EXT_*, TRANSPORT_*, RUN_* là mã của adapter.
  f. Độ dài chuỗi đo bằng đơn vị UTF-16 như Java; isBlank() được xấp xỉ bằng str.strip().

so_request: Backend không có bộ đếm (`_requests_sent`, authorization_active_service.py:123, không
được dùng). Suy từ response: mỗi biến thể đã thử là 1 request (`_run_variants`, :405-418, bằng
len(tested_variant_ids)); confirm phát lại 0 hoặc 1 request (bằng len(confirm.evidence),
:299-307, :534-535); với đích http://127.0.0.1|localhost, trước MỖI request đó có thêm 1
`POST /lab/reset` (:444-452). Không có request nền (bản gốc lấy từ transaction đã chụp); plan
không gửi gì tới đích loopback. Bỏ sót: request đã gửi trước khi run kết thúc FAILED hoặc trả lỗi
(không có result để đếm, ghi 0); /lab/reset gửi hỏng vẫn được tính (Backend nuốt lỗi); các GET
dò tìm ở bước plan với host Academy. Ba thành phần được ghi riêng bằng ctx.note.
"""

from math import isfinite
from urllib.parse import urlsplit

FAMILY = "authorization_logic"
RUN_POSITIVE = "confirmed_horizontal_idor"


def jlen(text: str) -> int:
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def bounded(obj: dict, name: str, limit: int) -> bool:
    """AiHttpClient.boundedString (:1709-1712): chuỗi không trống và không dài quá `limit`."""
    value = obj.get(name)
    return isinstance(value, str) and bool(value.strip()) and jlen(value) <= limit


def texts(values, maximum: int, limit: int) -> bool:
    """AiHttpClient.validateStringList (:1699-1707)."""
    return (isinstance(values, list) and len(values) <= maximum
            and all(isinstance(v, str) and v.strip() and jlen(v) <= limit for v in values))


def analysis_valid(body) -> bool:
    """Kiểm tra của Extension với response analyze (AiHttpClient.java:506-521, 1681-1697)."""
    if not isinstance(body, dict):
        return False
    hypotheses, sources = body.get("hypotheses"), body.get("retrieved_sources")
    if not (isinstance(hypotheses, list) and isinstance(sources, list)):
        return False
    return (body.get("category") == "authorization" and bounded(body, "observed", 4000)
            and bounded(body, "endpoint_function", 240) and len(hypotheses) <= 3
            and all(isinstance(h, dict) and bounded(h, "type", 80) and bounded(h, "reason", 240)
                    and texts(h.get("evidence"), 8, 200)
                    and texts(h.get("missing_information"), 4, 200)
                    and texts(h.get("recommended_checks"), 3, 200) for h in hypotheses)
            and len(sources) <= 5
            and all(isinstance(s, dict) and bounded(s, "logic_id", 64)
                    and bounded(s, "category", 80) and bounded(s, "source_url", 300)
                    and type(s.get("score")) in (int, float) and isfinite(s["score"])
                    for s in sources)
            and body.get("needs_verification") is True)


def error_code(status: int, payload) -> str:
    """Mã mà AiHttpClient.backendError (:1232-1241) đọc từ {"status":"error","error":{"code"}}."""
    if not isinstance(payload, dict):
        return "UNKNOWN_BACKEND_ERROR"
    if status == 0:
        return f"TRANSPORT_{payload.get('_transport_error')}"
    error = payload.get("error") if payload.get("status") == "error" else None
    code = error.get("code") if isinstance(error, dict) else None
    return code if isinstance(code, str) else "UNKNOWN_BACKEND_ERROR"


def ui_label(state: dict) -> str:
    """Thứ tự ưu tiên của JobSummary.verification cho job họ này."""
    confirm, result = state["confirm"], state["result"]
    if confirm is not None:
        return "Confirmed" if confirm.get("confirmed") is True else "Not confirmed"
    if result is not None:
        return ("Needs verification" if result.get("final_classification") == RUN_POSITIVE
                else "Not confirmed")
    if state["types"]:
        return "Needs verification"
    return "Failed" if state["failed"] else "—"


def variant_text(variant: dict) -> str:
    """Một biến thể; value_preview là định danh đối tượng nạn nhân do Backend tự chọn."""
    mutations = variant.get("mutations") or []
    return (f"{variant.get('variant_id')}: {variant.get('method')} {variant.get('url')} "
            f"headers={variant.get('headers')} body={variant.get('body')!r} "
            f"doi_tuong_nan_nhan={sorted({str(m.get('value_preview')) for m in mutations})} "
            f"notes={[i for m in mutations for i in m.get('logic_ids') or []]}")


def evidence_text(ids: list, evidence: list) -> list[str]:
    """owner/marker chỉ khác rỗng khi Backend thấy chúng trong thân response của đích."""
    return [f"{name}: HTTP {(e.get('response') or {}).get('status_code')} "
            f"owner={e.get('owner')!r} marker={e.get('marker')!r}"
            for name, e in zip(ids, evidence)]


def finish(ctx, transaction: dict, state: dict, loi: str) -> dict:
    result, confirm, types = state["result"] or {}, state["confirm"] or {}, state["types"]
    parts = urlsplit(transaction["request"]["url"])
    # Cùng quy tắc với `_local` của Backend (authorization_active_service.py:1680-1685).
    local = parts.scheme == "http" and (parts.hostname or "").lower() in {"127.0.0.1",
                                                                          "localhost"}
    variants = len(result.get("tested_variant_ids") or [])
    replays = len(confirm.get("evidence") or [])
    resets = variants + replays if local else 0
    ctx.note(f"so_request = bien_the {variants} + phat_lai_confirm {replays} + lab_reset {resets}")
    hypotheses = "-" if types is None else f"{len(types)}:{','.join(types)}"
    confirmed = str(confirm["confirmed"]).lower() if "confirmed" in confirm else "-"
    return {"ket_luan_goc": f"hypotheses={hypotheses}; run={state['run']}; confirm={confirmed}",
            "nhan_ui": ui_label(state), "confidence": "",
            "so_request": variants + replays + resets, "loi": loi}


def run(ctx, case, transaction) -> dict:
    state = {"types": None, "result": None, "confirm": None, "failed": False, "run": "-"}

    def stop(loi: str = "", failed: bool = True) -> dict:
        state["failed"] = bool(loi) and failed
        return finish(ctx, transaction, state, loi)

    triage = ctx.triage
    if triage is None:  # job ở TRIAGE_FAILED: ô "Horizontal IDOR Review" không bật
        return stop("TRIAGE_FAILED")
    capabilities = triage.get("backend_capabilities") or {}
    runnable = (transaction.get("response") is not None
                and capabilities.get("authorization_analysis_supported") is True
                and any(f.get("family") == FAMILY and f.get("support_status") == "supported_now"
                        for f in triage.get("family_catalog") or []))
    if not runnable:  # job vẫn ở WAITING_CONFIRMATION, không có gì để hiển thị
        return stop("EXT_NOT_RUNNABLE", failed=False)

    status, analysis = ctx.call("POST", "authorization/analyze", transaction)
    if status != 200:
        return stop(error_code(status, analysis))
    if not analysis_valid(analysis):
        return stop("EXT_INVALID_RESPONSE")
    state["types"] = [h["type"] for h in analysis["hypotheses"]]
    sources = [(s["logic_id"], s["category"], s["score"]) for s in analysis["retrieved_sources"]]
    ctx.note(f"analyze: hypothesis types={state['types']}; endpoint_function="
             f"{analysis['endpoint_function']!r}; retrieved logic ids={sources}")

    status, plan = ctx.call("POST", "authorization/active/plan", {
        "transaction": transaction, "victim_object_reference": "", "victim_marker": ""})
    if status != 200:
        return stop(error_code(status, plan))
    candidates = plan.get("candidates") if isinstance(plan, dict) else None
    if not (isinstance(candidates, list) and candidates and isinstance(candidates[0], dict)
            and plan.get("status") == "success" and bounded(plan, "plan_id", 64)):
        return stop("EXT_INVALID_RESPONSE")  # AiHttpClient.java:544-549
    candidate = candidates[0]
    sources = [(s.get("logic_id"), s.get("category")) for s in plan.get("retrieved_sources") or []]
    ctx.note(f"plan: candidate={candidate.get('candidate_id')} bug_type="
             f"{candidate.get('bug_type')} source_logic_ids={candidate.get('source_logic_ids')}; "
             f"selected_candidate_id={plan.get('selected_candidate_id')} selected_variant_ids="
             f"{plan.get('selected_variant_ids')} used_logic_ids={plan.get('used_logic_ids')}; "
             f"decision_reason={plan.get('decision_reason')!r}; preview={plan.get('preview')!r}; "
             f"retrieved logic ids={sources}; victim_object_reference va victim_marker gui di "
             f"deu rong, Backend tu suy ra: "
             f"{[variant_text(v) for v in candidate.get('variants') or []]}")

    candidate_id = candidate.get("candidate_id")
    if candidate_id is None:  # ActiveTestPanel.java:199: bấm nút không làm gì
        return stop("EXT_NO_CANDIDATE_ID", failed=False)
    status, started = ctx.call("POST", "authorization/active/runs", {
        "plan_id": plan["plan_id"], "candidate_id": candidate_id, "user_confirmed": True})
    if status != 200:
        return stop(error_code(status, started))
    if not (isinstance(started, dict) and started.get("status") == "success"
            and bounded(started, "run_id", 64)):
        return stop("EXT_INVALID_RESPONSE")  # AiHttpClient.java:572-575
    if started.get("state") != "COMPLETED":  # AnalysisSubmissionService.java:1495-1499
        state["run"] = f"{started.get('state')}:{started.get('error')}"
        return stop(f"RUN_{state['run']}")
    result = state["result"] = started.get("result")
    if result is not None:
        state["run"] = str(result.get("final_classification"))
        tested = result.get("tested_variant_ids") or []
        ctx.note(f"run: {state['run']}; tested={tested} winner={result.get('winning_variant_id')} "
                 f"untested={result.get('untested_variant_ids')} replanned="
                 f"{result.get('replanned_variant_ids')}; explanation="
                 f"{result.get('explanation')!r}; "
                 f"evidence={evidence_text(tested, result.get('evidence') or [])}")

    has_payload = bool(plan.get("selected_variant_ids")) or any(
        isinstance(c, dict) and c.get("variants") for c in candidates)
    if not (has_payload and result and result.get("final_classification") == RUN_POSITIVE):
        return stop()  # "Confirm Execution" tắt: người dùng phải dừng ở đây
    status, confirm = ctx.call("POST", f"authorization/active/runs/{started['run_id']}/confirm")
    if status != 200:
        return stop(error_code(status, confirm))
    if not (isinstance(confirm, dict) and confirm.get("status") == "success"):
        return stop("EXT_INVALID_RESPONSE")  # AiHttpClient.java:596-597
    state["confirm"] = confirm
    replay = confirm.get("evidence") or []
    ctx.note(f"confirm: confirmed={confirm.get('confirmed')} classification="
             f"{confirm.get('classification')}; explanation={confirm.get('explanation')!r}; "
             f"replay={evidence_text([result.get('winning_variant_id')] * len(replay), replay)}")
    return stop()
