"""Adapter họ Authentication Logic: đúng chuỗi lời gọi Backend của Extension Burp.

Chuỗi (Java dưới burp-extension/src/main/java/; mọi POST kèm X-Infinite-Monkey-Job-Id):
  0. Cổng chọn họ: triage thành công, authentication_analysis_supported, family_catalog có
     authentication_logic = supported_now, có response (ui/SecurityTestDialog.java:343-356,
     service/AnalysisSubmissionService.java:1619-1630). Không qua cổng thì không gọi gì.
  1. RUN_AUTHENTICATION_LOGIC (SecurityTestDialog.java:431) -> POST authentication/analyze, thân
     là transaction trần (http/AiHttpClient.java:404-415).
  2. "Create Active Plan" -> POST authentication/active/plan {transaction, hypothesis_types};
     hypothesis_types = `type` của MỌI hypothesis, đúng thứ tự, [] khi không có
     (AnalysisSubmissionService.java:898-901, AiHttpClient.java:466-468).
  3. "Run Active Agent" + OK ở hộp xác nhận -> POST authentication/active/runs
     {plan_id, candidate_id, user_confirmed: true} (AiHttpClient.java:624-627).
  4. "Confirm Execution" -> POST authentication/active/runs/{run_id}/confirm, không thân
     (AiHttpClient.java:656-667), CHỈ khi nút bật: run COMPLETED, có result,
     final_classification == confirmed_bypass (ui/ActiveTestPanel.java:1825-1836).

Chỗ "người dùng mặc định làm gì" chưa rõ và cách đã chốt:
  a. analyze trả 0 hypothesis: Create Active Plan vẫn bật vì chỉ cần authenticationResult khác null
     (ActiveTestPanel.java:1439-1444, AnalysisSubmissionService.java:533-535) -> vẫn gọi plan, [].
  b. Candidate mặc định: hộp chọn tự trỏ vào plan.selected_candidate_id (lựa chọn của LLM), không
     khớp thì mục đầu (ActiveTestPanel.java:93-96, 1516-1523). Người dùng không đổi.
  c. Một bước lỗi thì dừng. Giao diện vẫn cho bấm lại (plan sau lỗi plan; run sau run FAILED vì plan
     còn giữ, model/AnalysisJob.java:903-911) hoặc chọn candidate khác; adapter không làm.
  d. Response 200 mà AiHttpClient coi là sai dạng (:416-436, :479-492, :668-693, :1681-1712) làm
     bước đó thất bại; adapter kiểm y hệt (độ dài theo đơn vị UTF-16), `loi` = EXT_INVALID_RESPONSE.
  e. `loi` giữ NGUYÊN mã Backend. Extension đổi mã ngoài danh sách của nó thành
     UNKNOWN_BACKEND_ERROR (AiHttpClient.java:1232-1392; ví dụ AUTH_ACTIVE_MODEL_UNAVAILABLE,
     AUTH_ACTIVE_INDEX_NOT_READY, AUTH_ACTIVE_OUTPUT_*); nhãn giao diện không phụ thuộc mã. Mã do
     adapter đặt: TRIAGE_FAILED, FAMILY_NOT_RUNNABLE, BACKEND_UNAVAILABLE:<lỗi>,
     EXT_INVALID_RESPONSE, RUN_FAILED:<run.error>.
  f. Nhãn theo JobSummary.verification (ui/JobSummary.java:295-370): confirmation -> Confirmed /
     Not confirmed (:307-310); không thì run có result -> Needs verification (confirmed_bypass) /
     Not confirmed (:336-342); không thì còn hypothesis -> Needs verification (:361-363), KỂ CẢ khi
     plan hay run vừa lỗi; không thì trạng thái lỗi -> Failed (:368); còn lại "—" (chỉ khi triage
     thành công mà không qua cổng 0).

so_request: Backend không có bộ đếm. Mỗi biến thể đã chạy = 1 POST .../lab/reset + 1 request đột
biến (services/authentication_active_service.py:297-301, 348-351); confirm = 1 reset + 1 phát lại
(:445-446). Adapter tính len(tested_variant_ids) [số reset: SUY TỪ MÃ NGUỒN, response không ghi,
reset lỗi vẫn là một lần gửi] + len(evidence) [request đột biến, có trong response] + 2 nếu confirm
trả 200; hai thành phần ghi riêng trong note. Không đếm được: run state FAILED (không có result,
0..6 request đã gửi) -> để trống; confirm lỗi (0..2 request) -> không cộng.

confidence: họ này không có. retrieved_sources[].score (cosine của truy hồi, ghi vào note) và
cvss_score (bảng tĩnh theo bug_type) không phải độ tin cậy của kết luận.
"""

import json
import math

FAMILY = "authentication_logic"


def bounded(obj: dict, limit: int, *names: str) -> None:
    """`boundedString` (AiHttpClient.java:1709-1712): chuỗi có mặt, không trắng, không quá dài."""
    for name in names:
        value = obj[name]
        if (not isinstance(value, str) or not value.strip()
                or len(value.encode("utf-16-le")) // 2 > limit):
            raise ValueError(name)


def array(obj: dict, name: str, low: int, high: float) -> list:
    values = obj[name]
    if not isinstance(values, list) or not low <= len(values) <= high:
        raise ValueError(name)
    return values


def check_analysis(p: dict) -> None:
    """AiHttpClient.java:416-436 và 1681-1707."""
    if p["category"] != "authentication" or p["needs_verification"] is not True:
        raise ValueError("category/needs_verification")
    bounded(p, 4000, "observed")
    bounded(p, 240, "endpoint_function")
    for item in array(p, "hypotheses", 0, 3):
        bounded(item, 80, "type")
        bounded(item, 240, "reason")
        for name, most in (("evidence", 8), ("missing_information", 4), ("recommended_checks", 3)):
            for value in array(item, name, 0, most):
                bounded({name: value}, 200, name)
    for source in array(p, "retrieved_sources", 0, 5):
        bounded(source, 64, "logic_id")
        bounded(source, 80, "category")
        bounded(source, 300, "source_url")
        score = source["score"]
        number = isinstance(score, (int, float)) and not isinstance(score, bool)
        if not number or not math.isfinite(score):
            raise ValueError("score")


def check_plan(p: dict) -> None:
    """AiHttpClient.java:479-492."""
    bounded(p, 64, "plan_id")
    bounded(p, 128, "selected_candidate_id")
    bounded(p, 240, "decision_reason")
    array(p, "candidates", 1, 16)
    array(p, "retrieved_sources", 0, math.inf)


def check_run(p: dict) -> None:
    """AiHttpClient.java:680-693."""
    bounded(p, 64, "run_id", "plan_id")
    if p["state"] not in {"COMPLETED", "FAILED"} or not isinstance(p["selected_candidate"], dict):
        raise ValueError("state/selected_candidate")


def check_confirm(p: dict) -> None:
    """AiHttpClient.java:668-677."""
    bounded(p, 64, "run_id", "classification", "bug_type")


def step(ctx, path: str, body: dict | None, check) -> tuple[dict | None, str]:
    """Một POST như AiHttpClient: khác 200 -> mã lỗi (backendError, :1232-1241); 200 sai dạng ->
    IOException. Cả hai làm bước đó thất bại: trả (None, mã)."""
    status, payload = ctx.call("POST", path, body)
    if status == 0:
        return None, f"BACKEND_UNAVAILABLE:{payload.get('_transport_error')}"
    if status != 200:
        error = payload.get("error") if isinstance(payload, dict) else None
        code = error.get("code") if isinstance(error, dict) else None
        known = isinstance(code, str) and payload.get("status") == "error"
        return None, code if known else "UNKNOWN_BACKEND_ERROR"
    try:
        if check is not check_analysis and payload["status"] != "success":
            raise ValueError("status")
        check(payload)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        ctx.note(f"{path}: Extension coi response 200 là sai dạng ({type(exc).__name__}: {exc})")
        return None, "EXT_INVALID_RESPONSE"
    return payload, ""


def note(ctx, title: str, /, **fields) -> None:
    ctx.note(f"{title}: " + json.dumps(fields, ensure_ascii=False))


def ui_label(hypotheses: int, result: dict | None, confirmation: dict | None, failed: bool) -> str:
    """Thứ tự ưu tiên của JobSummary.verification (JobSummary.java:307-310, 336-342, 361-368)."""
    if confirmation is not None:
        return "Confirmed" if confirmation.get("confirmed") is True else "Not confirmed"
    if result is not None:
        bypass = result.get("final_classification") == "confirmed_bypass"
        return "Needs verification" if bypass else "Not confirmed"
    if hypotheses > 0:
        return "Needs verification"
    return "Failed" if failed else "—"


def run(ctx, case: dict, transaction: dict) -> dict:
    out = {"ket_luan_goc": "", "nhan_ui": "—", "confidence": "", "so_request": 0, "loi": ""}
    triage = ctx.triage
    if triage is None:  # job dừng ở TRIAGE_FAILED, không chọn được họ; JobSummary.java:368
        return {**out, "nhan_ui": "Failed", "loi": "TRIAGE_FAILED"}
    capable = (triage.get("backend_capabilities") or {}).get("authentication_analysis_supported")
    listed = any(isinstance(row, dict) and row.get("family") == FAMILY
                 and row.get("support_status") == "supported_now"
                 for row in triage.get("family_catalog") or [])
    if capable is not True or not listed or transaction.get("response") is None:
        return {**out, "loi": "FAMILY_NOT_RUNNABLE"}

    plan = started = confirmation = None
    types: list[str] = []
    analysis, error = step(ctx, "authentication/analyze", transaction, check_analysis)
    if analysis is not None:
        types = [item["type"] for item in analysis["hypotheses"]]
        note(ctx, "analyze", hypothesis_types=types, retrieved_logic_id_category_score=[
            [s["logic_id"], s["category"], s["score"]] for s in analysis["retrieved_sources"]])
        plan, error = step(ctx, "authentication/active/plan",
                           {"transaction": transaction, "hypothesis_types": types}, check_plan)
    if plan is not None:
        candidates = {item["candidate_id"]: item for item in plan["candidates"]}
        chosen = plan["selected_candidate_id"]
        if chosen not in candidates:
            chosen = next(iter(candidates))
        note(ctx, "plan", selected_candidate_id=plan["selected_candidate_id"],
             candidate_sent=chosen, bug_type=candidates[chosen].get("bug_type"),
             label=candidates[chosen].get("label"),
             selected_variant_ids=plan.get("selected_variant_ids"),
             used_logic_ids=plan.get("used_logic_ids"), candidates=list(candidates),
             retrieved_logic_ids=[s.get("logic_id") for s in plan["retrieved_sources"]],
             decision_reason=plan["decision_reason"])
        started, error = step(ctx, "authentication/active/runs", {
            "plan_id": plan["plan_id"], "candidate_id": chosen, "user_confirmed": True}, check_run)
    result = started.get("result") if started is not None else None
    requests: int | str = 0
    if started is not None:
        if started["state"] != "COMPLETED":  # AnalysisSubmissionService.java:952-956
            error = f"RUN_FAILED:{started.get('error') or 'Authentication active run failed.'}"
        found = result or {}
        tested, evidence = found.get("tested_variant_ids") or [], found.get("evidence") or []
        requests = len(tested) + len(evidence) if result is not None else ""
        note(ctx, "run", state=started["state"], error=started.get("error"),
             final_classification=found.get("final_classification"), tested_variant_ids=tested,
             winning_variant_id=found.get("winning_variant_id"),
             replanned_variant_ids=found.get("replanned_variant_ids"),
             untested_variant_ids=found.get("untested_variant_ids"),
             status_and_signals=[[(e.get("response") or {}).get("status_code"),
                                  e.get("observed_signals")] for e in evidence],
             so_request_reset_suy_tu_ma_nguon=len(tested) if result is not None else None,
             so_request_dot_bien_trong_response=len(evidence) if result is not None else None)
    if (started is not None and started["state"] == "COMPLETED" and result is not None
            and result.get("final_classification") == "confirmed_bypass"):
        confirmation, error = step(ctx, f"authentication/active/runs/{started['run_id']}/confirm",
                                   None, check_confirm)
        if confirmation is None:
            ctx.note("confirm lỗi: 0..2 request tới đích không đếm được, không cộng vào so_request")
        else:
            requests += 2  # 1 reset (suy từ mã nguồn) + 1 phát lại (evidence của confirm)
            note(ctx, "confirm", confirmed=confirmation.get("confirmed"),
                 classification=confirmation["classification"],
                 replayed_variant_ids=sorted({str(m.get("variant_id"))
                                              for m in confirmation.get("mutations") or []}),
                 observed_signals=[e.get("observed_signals")
                                   for e in confirmation.get("evidence") or []])
    run_text = "-" if started is None else (
        str(result.get("final_classification")) if result is not None
        else f"FAILED({started.get('error')})")
    confirm_text = "-" if confirmation is None else str(confirmation.get("confirmed")).lower()
    hypotheses_text = "-" if analysis is None else f"{len(types)}:{','.join(types)}"
    return {**out, "ket_luan_goc": f"hypotheses={hypotheses_text}; run={run_text}; "
                                   f"confirm={confirm_text}",
            "nhan_ui": ui_label(len(types), result, confirmation, bool(error)),
            "so_request": requests, "loi": error}
