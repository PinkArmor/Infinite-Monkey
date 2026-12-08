"""Họ Context-Dependent Access Control: đúng chuỗi lời gọi Backend của Extension Burp.

Chuỗi (mỗi nút bấm đúng một lần, chỉ khi giao diện bật nút; không gọi lại, không gọi thêm):
  0. Cổng chọn họ canRunContextAccess (service/AnalysisSubmissionService.java:1606-1617,
     ui/SecurityTestDialog.java:358-371): triage thành công, có response, family_catalog có họ này
     ở "supported_now", backend_capabilities.authorization_analysis_supported == true.
  1. RUN_CONTEXT_ACCESS -> POST context-access/analyze, thân = transaction trần
     (http/AiHttpClient.java:398-437).
  2. "Create Active Plan" -> POST context-access/active/plan {transaction, hypothesis_types}
     (AiHttpClient.java:460-493). hypothesis_types = `type` của MỌI hypothesis ở bước 1, giữ thứ
     tự, không khử trùng (AnalysisSubmissionService.java:898-901). Nút bật khi bước 1 thành
     công, kể cả khi có 0 hypothesis (ui/ActiveTestPanel.java:1439-1444).
  3. "Run Active Agent" + OK ở hộp xác nhận -> POST context-access/active/runs
     {plan_id, candidate_id, user_confirmed: true} (AiHttpClient.java:621-639). Đồng bộ, không poll.
  4. "Confirm Execution" -> POST context-access/active/runs/{run_id}/confirm, không thân
     (AiHttpClient.java:656-678), CHỈ khi run COMPLETED, có result và final_classification ==
     "confirmed_bypass" (ActiveTestPanel.java:1825-1836, AnalysisSubmissionService.java:541-550).

Chỗ "người dùng mặc định làm gì" chưa rõ và cách chốt:
  a. Hộp chọn chỉ tích sẵn họ mà triage gợi ý (SecurityTestDialog.java:145-177). Ở đây người dùng
     tự tích họ này (tiền đề của phép đo); cổng 0 vẫn áp dụng. Cổng đóng -> không có lời gọi nào,
     nhãn là "—" (Verification.NONE, ui/JobSummary.java:49,369), hoặc "Failed" nếu triage hỏng.
  b. Ứng viên mặc định: hộp chọn đặt sẵn vào plan.selected_candidate_id (ActiveTestPanel.java:
     1516-1523); không ứng viên nào khớp thì mục đầu tiên vẫn được chọn (CandidateList.addItem,
     ActiveTestPanel.java:93-96). Adapter không thử ứng viên khác.
  c. Sau một run not_confirmed, "Run Active Agent" và "Create Active Plan" vẫn bật và dòng
     "Next step" còn gợi ý bấm Run lần nữa (ActiveTestPanel.java:498-501,1444,1524). Adapter
     dừng ở đó: bấm lại là chạy lại hoặc đổi ứng viên, không còn là lựa chọn mặc định.
  d. Bước lỗi: Extension có Retry (AnalysisSubmissionService.java:518-529), adapter không gọi
     lại. Mã khác 200 -> job thất bại ở bước đó, `loi` = error.code nguyên văn (Extension còn gộp
     mã ngoài danh sách thành UNKNOWN_BACKEND_ERROR, AiHttpClient.java:1232-1393; chỉ đổi câu
     thông báo). Lỗi truyền tải -> "EXT_IO_ERROR:..."; run trả 200 với state=FAILED ->
     "RUN_STATE_FAILED:<error>" (AnalysisSubmissionService.java:952-956).
  e. Response 200 phải qua các kiểm tra phía Extension (AiHttpClient.java:416-436, 479-492,
     668-677, 680-693, 1681-1738); không qua là IOException -> job thất bại, `loi` =
     "EXT_INVALID_RESPONSE:<trường>". Không tái hiện: lỗi kiểu khi Gson ánh xạ các trường khác.
  f. nhan_ui theo JobSummary.verification (JobSummary.java:295-370): confirmation -> run.result
     -> có hypothesis -> trạng thái thất bại. Hệ quả: plan/run lỗi sau khi analyze trả >= 1
     hypothesis vẫn hiện "Needs verification"; confirm lỗi vẫn giữ run (AnalysisJob.java:903-911)
     nên cũng là "Needs verification"; run state=FAILED không để lại run trên job.

so_request: Backend không có bộ đếm; analyze và plan không gửi gì tới đích. Mỗi biến thể được
chạy = 2 request (baseline gửi lại + biến thể; context_access_active_service.py:476-487; không
theo redirect, không gửi lại: active_http_transport.py:41-46) => 2 x len(result.
tested_variant_ids), cộng 2 khi confirm trả 200 (:341). Bỏ sót: run state=FAILED (result = null)
và run/confirm lỗi không mang mã CONTEXT_ACCESS_ACTIVE_* (các mã này được ném trước khi gửi):
số request đã gửi trước ngoại lệ không được báo, khi đó cột là CẬN DƯỚI và log có ghi chú.
"""

import math

FAMILY = "context_access_control"
PRE_SEND = "CONTEXT_ACCESS_ACTIVE_"


def need(ok: bool, name: str) -> None:
    if not ok:
        raise ValueError(name)


def bounded(obj: dict, **limits: int) -> None:
    """boundedString (AiHttpClient.java:1709-1738): chuỗi không trắng, độ dài UTF-16 như Java."""
    for name, limit in limits.items():
        value = obj[name]
        need(isinstance(value, str) and bool(value.strip())
             and len(value.encode("utf-16-le", "surrogatepass")) // 2 <= limit, name)


def listed(obj: dict, name: str, low: int, high: float) -> list:
    need(isinstance(obj[name], list) and low <= len(obj[name]) <= high, name)
    return obj[name]


def check_analysis(root: dict) -> None:
    need(root["category"] == FAMILY, "category")
    bounded(root, observed=4000, endpoint_function=240)
    for item in listed(root, "hypotheses", 0, 3):
        bounded(item, type=80, reason=240)
        for name, high in (("evidence", 8), ("missing_information", 4), ("recommended_checks", 3)):
            for value in listed(item, name, 0, high):
                bounded({name: value}, **{name: 200})
    for item in listed(root, "retrieved_sources", 0, 5):
        bounded(item, logic_id=64, category=80, source_url=300)
        score = item["score"]
        need(isinstance(score, (int, float)) and not isinstance(score, bool)
             and math.isfinite(score), "score")
    need(root.get("needs_verification") is True, "needs_verification")


def check_plan(root: dict) -> None:
    need(root["status"] == "success", "status")
    bounded(root, plan_id=64, selected_candidate_id=128, decision_reason=240)
    listed(root, "candidates", 1, 16)
    listed(root, "retrieved_sources", 0, math.inf)


def check_run(root: dict) -> None:
    need(root["status"] == "success", "status")
    bounded(root, run_id=64, plan_id=64)
    need(root["state"] in ("COMPLETED", "FAILED"), "state")
    need(isinstance(root["selected_candidate"], dict), "selected_candidate")


def check_confirm(root: dict) -> None:
    need(root["status"] == "success", "status")
    bounded(root, run_id=64, classification=64, bug_type=64)


def step(ctx, path: str, body: dict | None, check) -> tuple[dict, str]:
    """Một lời gọi như AiHttpClient. Trả (payload, lỗi); lỗi "" nghĩa là Extension nhận kết quả."""
    status, payload = ctx.call("POST", path, body)
    if status == 0:
        return payload, f"EXT_IO_ERROR:{payload.get('_transport_error')}"
    if status != 200:  # backendError, AiHttpClient.java:1232-1241
        wrapped = isinstance(payload, dict) and payload.get("status") == "error"
        error = payload.get("error") if wrapped else None
        code = error.get("code") if isinstance(error, dict) else None
        return payload, code if isinstance(code, str) else "UNKNOWN_BACKEND_ERROR"
    try:
        check(payload)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        return payload, f"EXT_INVALID_RESPONSE:{exc}"
    return payload, ""


def ui_label(hypotheses: list | None, run_kept: dict | None, confirm: dict | None,
             failed: bool) -> str:
    """JobSummary.verification (ui/JobSummary.java:295-370) cho một job chỉ chạy họ này."""
    if confirm is not None:  # :307-310
        return "Confirmed" if confirm.get("confirmed") is True else "Not confirmed"
    if run_kept is not None and run_kept.get("result") is not None:  # :336-342
        bypass = run_kept["result"].get("final_classification") == "confirmed_bypass"
        return "Needs verification" if bypass else "Not confirmed"
    if hypotheses:  # :361-363
        return "Needs verification"
    return "Failed" if failed else "—"  # :368-369


def chain(ctx, transaction: dict, s: dict) -> str:
    """Bấm lần lượt các nút. Trả mã lỗi của bước làm job thất bại, "" khi không bước nào lỗi."""
    analysis, error = step(ctx, "context-access/analyze", transaction, check_analysis)
    if error:
        return error
    s["hyp"] = [item["type"] for item in analysis["hypotheses"]]
    ctx.note(f"analyze: logic_ids={[x['logic_id'] for x in analysis['retrieved_sources']]} "
             f"hypothesis_types={s['hyp']}")

    plan, error = step(ctx, "context-access/active/plan",
                       {"transaction": transaction, "hypothesis_types": s["hyp"]}, check_plan)
    if error:
        return error
    by_id = {item["candidate_id"]: item for item in plan["candidates"]}
    chosen = plan["selected_candidate_id"]
    if chosen not in by_id:
        chosen = plan["candidates"][0]["candidate_id"]
    ctx.note(f"plan: logic_ids={[x.get('logic_id') for x in plan['retrieved_sources']]} "
             f"used_logic_ids={plan.get('used_logic_ids')} candidates={list(by_id)} "
             f"llm_selected={plan['selected_candidate_id']} ui_default={chosen} "
             f"bug_type={by_id[chosen].get('bug_type')} label={by_id[chosen].get('label')!r} "
             f"selected_variant_ids={plan.get('selected_variant_ids')}")

    run_, error = step(ctx, "context-access/active/runs",
                       {"plan_id": plan["plan_id"], "candidate_id": chosen,
                        "user_confirmed": True}, check_run)
    result = run_.get("result") if not error and run_["state"] == "COMPLETED" else None
    if isinstance(result, dict):
        tested = result.get("tested_variant_ids") or []
        s["sent"] += 2 * len(tested)
        s["run_text"] = str(result.get("final_classification"))
        signals = [item.get("observed_signals") for item in result.get("evidence") or []]
        ctx.note(f"run: {s['run_text']} tested={tested} winning={result.get('winning_variant_id')} "
                 f"untested={result.get('untested_variant_ids')} signals={signals}")
    elif not error.startswith(PRE_SEND):
        s["partial"] = True
    if error:
        return error
    if run_["state"] != "COMPLETED":
        s["run_text"] = f"FAILED:{run_.get('error')}"
        return f"RUN_STATE_FAILED:{run_.get('error')}"
    s["run"] = run_
    if not (isinstance(result, dict) and result.get("final_classification") == "confirmed_bypass"):
        return ""  # nút Confirm Execution không bật: người dùng dừng ở đây

    confirm, error = step(ctx, f"context-access/active/runs/{run_['run_id']}/confirm", None,
                          check_confirm)
    if error:
        s["partial"] = s["partial"] or not error.startswith(PRE_SEND)
        return error
    s["confirm"] = confirm
    s["sent"] += 2
    signals = [item.get("observed_signals") for item in confirm.get("evidence") or []]
    ctx.note(f"confirm: confirmed={confirm.get('confirmed')} "
             f"classification={confirm['classification']} signals={signals}")
    return ""


def run(ctx, case, transaction) -> dict:
    s = {"hyp": None, "run": None, "confirm": None, "run_text": "-", "sent": 0, "partial": False}
    triage, failed = ctx.triage or {}, True
    if not triage:
        loi = "TRIAGE_FAILED"  # job TRIAGE_FAILED: hộp chọn không có họ này
    elif not (transaction.get("response")
              and (triage.get("backend_capabilities") or {}).get(
                  "authorization_analysis_supported") is True
              and any(item.get("family") == FAMILY and item.get("support_status") == "supported_now"
                      for item in triage.get("family_catalog") or [])):
        loi, failed = "FAMILY_NOT_RUNNABLE", False  # job vẫn Waiting Confirmation, nhãn "—"
        ctx.note("cổng canRunContextAccess đóng: ô chọn họ bị vô hiệu, không có lời gọi nào")
    else:
        loi = chain(ctx, transaction, s)
        failed = bool(loi)
    if s["partial"]:
        ctx.note(f"so_request={s['sent']} là CẬN DƯỚI: run/confirm lỗi không báo số request đã gửi")
    hyp = "-" if s["hyp"] is None else f"{len(s['hyp'])}:{','.join(s['hyp'])}"
    confirm = "-" if s["confirm"] is None else str(s["confirm"].get("confirmed") is True).lower()
    return {
        "ket_luan_goc": f"hypotheses={hyp}; run={s['run_text']}; confirm={confirm}",
        "nhan_ui": ui_label(s["hyp"], s["run"], s["confirm"], failed),
        "confidence": "",
        "so_request": s["sent"],
        "loi": loi,
    }
