"""Adapter họ OS Command Injection: đúng chuỗi lời gọi Backend mà Extension Burp thực hiện.

Đường dẫn Java tính từ burp-extension/src/main/java/. Bộ chạy đã gọi `triage` và
`preliminary/inputs`; adapter làm tiếp, không đọc `case` (kể cả cột `vi_tri_input`):
  1. Run Security Test... -> tick "OS Command Injection" -> Run Selected Test, tức
     JobAction.CREATE_COMMAND_INJECTION_ACTIVE_PLAN (ui/SecurityTestDialog.java:429,
     service/AnalysisSubmissionService.java:600-606, 731-737)
     -> POST command-injection/active/plan, thân {request, response nếu có, technology_hint
     nếu không rỗng} (http/AiHttpClient.java:839-844).
  2. Nút "Run Active Agent" rồi OK ở hộp xác nhận (ui/ActiveTestPanel.java:194-210, 1133-1159)
     -> POST command-injection/active/runs {plan_id, candidate_id, user_confirmed: true}
     (AiHttpClient.java:876-879).
  3. Ngủ 250 ms rồi GET command-injection/active/runs/{run_id}, lặp tới khi state là
     COMPLETED/FAILED/CANCELLED/STOPPED_BY_LIMIT (AnalysisSubmissionService.java:836-846,
     model/CommandInjectionActiveRun.java:19-22). Không huỷ, không gọi lại, không tạo plan lần
     hai, không chờ giữa plan và run (plan sống 600 s).

Những chỗ "mặc định của người dùng" không hiển nhiên và cách đã chốt:
  a. technology_hint: giao diện không có ô nhập; chỉ có commandInjectionTechnologyHint
     (AnalysisSubmissionService.java:779-793) suy từ `technologies` của triage. Triage hỏng thì
     gợi ý rỗng và khoá bị bỏ (AiHttpClient.java:843-844). Adapter coi một response triage 200
     là qua được bước kiểm của Extension (AiHttpClient.java:707-771, 1632-1670), không kiểm lại.
  b. Ô tick: khi triage thành công, ô chỉ bấm được nếu family_catalog có os_command_injection
     ở mức supported_now (SecurityTestDialog.java:159, 176, 280-292); không thì adapter dừng,
     nhãn "—". Ô chỉ được tick SẴN khi họ này là gợi ý của triage (cột goi_y_triage);
     adapter luôn coi người dùng tự tick đúng một ô này.
  c. Ứng viên: mục đầu của hộp chọn = candidates[0] theo thứ tự Backend trả về
     (ActiveTestPanel.java:93-96, 941-959). Người dùng thật có thể chọn tham số khác;
     quy ước đợt đo là lấy mặc định, kể cả khi qwen xếp nhầm.
  d. Hộp xác nhận 9 request: người dùng bấm OK; user_confirmed luôn true (AiHttpClient.java:879).
  e. Hỏi lại: tự lặp bằng ctx.call chứ không dùng ctx.poll, vì với họ này Extension ngủ trước
     khi GET và coi job hỏng ngay ở lần GET lỗi đầu tiên (AnalysisSubmissionService.java:
     836-846, 865-879); ngưỡng bốn lần lỗi chỉ có ở :1300 và :1345 (họ khác). Extension không
     có hạn chót; POLL_SAFETY_LIMIT_S chỉ để bộ đo không treo, chạm tới thì ghi là Failed.
  f. Nhãn: thứ tự của JobSummary.verification (ui/JobSummary.java:315-322, 368) trên trạng
     thái job của model/AnalysisJob.java:666-691. Bước nào lỗi thì job ACTIVE_FAILED -> "Failed".
  g. `loi`: mã nguyên văn của Backend. Danh sách mã Extension chấp nhận
     (AiHttpClient.java:1297-1309, 1357-1359) chứa mọi mã họ này trả qua HTTP nên hai bên
     trùng nhau; thân lỗi không đọc được -> UNKNOWN_BACKEND_ERROR (AiHttpClient.java:1233).
     Response 200 sai khuôn (AiHttpClient.java:855-871, 920-933) -> INVALID_*_RESPONSE.
"""

import time

PLAN = "command-injection/active/plan"
RUNS = "command-injection/active/runs"
FAMILY = "os_command_injection"
POLL_INTERVAL_S = 0.25  # Thread.sleep(250), AnalysisSubmissionService.java:837
POLL_SAFETY_LIMIT_S = 600.0  # chỉ của bộ đo
TERMINAL = {"COMPLETED", "FAILED", "CANCELLED", "STOPPED_BY_LIMIT"}
STATES = TERMINAL | {"QUEUED", "RUNNING"}  # AiHttpClient.java:925
# AnalysisJob.commandInjectionRunUpdated (model/AnalysisJob.java:666-681)
JOB_STATUS = {"COMPLETED": "ACTIVE_COMPLETED", "FAILED": "ACTIVE_FAILED",
              "STOPPED_BY_LIMIT": "ACTIVE_FAILED", "CANCELLED": "ACTIVE_CANCELLED"}
JAVA_TRIM = "".join(map(chr, range(33)))  # String.trim() bỏ mọi ký tự <= U+0020


def technology_hint(triage: dict | None) -> str:
    """commandInjectionTechnologyHint (AnalysisSubmissionService.java:779-793), từng bước."""
    if not triage or triage.get("technologies") is None:
        return ""
    names: list[str] = []
    for item in triage["technologies"]:
        category, name = item.get("category"), item.get("technology")
        if not isinstance(category, str) or category.startswith("HTTP_"):
            continue
        name = name.strip(JAVA_TRIM) if isinstance(name, str) else ""
        if name and name not in names:  # filter(nonNull) -> trim -> bỏ rỗng -> distinct
            names.append(name)
    return ", ".join(names[:2])  # limit(2) rồi String.join(", ")


def error_code(status: int, payload) -> str:
    """Mã lỗi như AiHttpClient.backendError (AiHttpClient.java:1232-1241) đọc từ thân lỗi."""
    if not isinstance(payload, dict):
        return "UNKNOWN_BACKEND_ERROR"
    if status == 0:  # IOException ở Extension: "Backend unavailable or returned an invalid ..."
        return f"BACKEND_UNAVAILABLE:{payload.get('_transport_error')}"
    error = payload.get("error") if payload.get("status") == "error" else None
    code = error.get("code") if isinstance(error, dict) else None
    return code if isinstance(code, str) else "UNKNOWN_BACKEND_ERROR"


def bounded(value, limit: int) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= limit


def plan_valid(plan) -> bool:
    """Điều kiện Extension đòi ở response plan (AiHttpClient.java:855-871)."""
    if not isinstance(plan, dict):
        return False
    candidates, probes = plan.get("candidates"), plan.get("recommended_probe_ids")
    return (plan.get("status") == "success" and bounded(plan.get("plan_id"), 64)
            and isinstance(candidates, list) and 1 <= len(candidates) <= 2048
            and isinstance(probes, list) and len(probes) == 2
            and plan.get("planner_source") in {"qwen", "rule"})


def run_valid(run) -> bool:
    """Điều kiện Extension đòi ở response run (AiHttpClient.java:920-933)."""
    return (isinstance(run, dict) and run.get("status") == "success"
            and bounded(run.get("run_id"), 64) and run.get("state") in STATES
            and isinstance(run.get("exchanges"), list) and len(run["exchanges"]) <= 9)


def outcome(run: dict | None, job_status: str, loi: str) -> dict:
    """Dòng kết quả; nhãn theo đúng thứ tự JobSummary.verification (ui/JobSummary.java:315-368)."""
    run = run or {}
    result = run.get("result")
    verdict = (result or {}).get("verdict")
    if result is not None:  # :316-321, xét trước mọi trạng thái job
        confirmed = isinstance(verdict, str) and verdict.startswith("confirmed")
        label = "Confirmed" if confirmed else "Not confirmed"
    elif job_status == "ACTIVE_CANCELLED":  # :322
        label = "Cancelled"
    else:  # :368-369; job không có finding thụ động nào nên các nhánh giữa không áp dụng
        label = "Failed" if job_status == "ACTIVE_FAILED" else "—"
    state = run.get("state")
    conclusion = [verdict or "", f"state={state}" if state and state != "COMPLETED" else ""]
    return {"ket_luan_goc": " ".join(filter(None, conclusion)), "nhan_ui": label,
            "confidence": (result or {}).get("confidence", ""),
            "so_request": run.get("request_budget_used", 0), "loi": loi}


def note_run(ctx, run: dict) -> None:
    exchanges = run.get("exchanges") or []
    steps = [f"#{e.get('request_number')} {e.get('kind')} {e.get('probe_id')} "
             f"http={e.get('response_status_code')} {e.get('elapsed_ms')}ms "
             f"marker_moi={e.get('marker_is_new_vs_baseline')} loi={e.get('error_code')}"
             for e in exchanges]
    timing = sum(e.get("kind") in {"control", "timing_probe"} for e in exchanges)
    next_step = [f"{d.get('source')}: {d.get('reason')}" for d in run.get("decision_trace") or []
                 if d.get("stage") == "next_step"]
    ctx.note(f"run {run.get('state')}/{run.get('stage')}; pha timing "
             f"{'CÓ chạy' if timing else 'KHÔNG chạy'} ({timing} request control/timing_probe); "
             f"quyết định next_step: {next_step or 'không có'}; "
             f"evidence_summary: {(run.get('result') or {}).get('evidence_summary')}; "
             f"exchanges: {steps}")


def run(ctx, case, transaction) -> dict:
    triage = ctx.triage
    if triage is not None and not any(
            f.get("family") == FAMILY and f.get("support_status") == "supported_now"
            for f in triage.get("family_catalog") or []):
        ctx.note("ô OS Command Injection không bấm được trong hộp chọn; không gọi gì thêm")
        return outcome(None, "WAITING_CONFIRMATION", "TEST_NOT_SELECTABLE")

    hint = technology_hint(triage)
    body = {"request": transaction["request"]}
    if transaction.get("response") is not None:
        body["response"] = transaction["response"]
    if hint.strip():
        body["technology_hint"] = hint
    ctx.note(f"technology_hint gửi đi: {hint!r}"
             + ("" if hint.strip() else " (rỗng: bỏ khoá technology_hint)")
             + ("" if triage is not None else "; triage thất bại nên không có gợi ý"))
    status, plan = ctx.call("POST", PLAN, body)
    if status != 200:
        return outcome(None, "ACTIVE_FAILED", error_code(status, plan))
    if not plan_valid(plan):
        return outcome(None, "ACTIVE_FAILED", "INVALID_PLAN_RESPONSE")
    chosen = plan["candidates"][0]
    ctx.note(f"planner_source={plan['planner_source']} ({plan.get('planner_reason')}); "
             f"chọn candidates[0] trong {len(plan['candidates'])} ứng viên: "
             f"{chosen.get('source')} {chosen.get('name')}#{chosen.get('occurrence')} "
             f"path={chosen.get('path')} priority={chosen.get('priority')}; "
             f"probe: {plan['recommended_probe_ids']}; timing: {plan.get('timing_probe_id')} "
             f"đối chứng {plan.get('timing_control_id')}")

    status, current = ctx.call("POST", RUNS, {"plan_id": plan["plan_id"],
                                              "candidate_id": chosen.get("candidate_id"),
                                              "user_confirmed": True})
    if status != 200:
        return outcome(None, "ACTIVE_FAILED", error_code(status, current))
    if not run_valid(current):
        return outcome(None, "ACTIVE_FAILED", "INVALID_RUN_RESPONSE")
    deadline = time.monotonic() + POLL_SAFETY_LIMIT_S
    while current["state"] not in TERMINAL:
        time.sleep(POLL_INTERVAL_S)
        status, polled = ctx.call("GET", f"{RUNS}/{current['run_id']}", job_header=False)
        if status != 200 or not run_valid(polled):
            # commandInjectionActiveFailed giữ run cuối (chưa có result) -> ACTIVE_FAILED.
            note_run(ctx, current)
            return outcome(current, "ACTIVE_FAILED", error_code(status, polled)
                           if status != 200 else "INVALID_RUN_RESPONSE")
        current = polled
        if time.monotonic() > deadline and current["state"] not in TERMINAL:
            note_run(ctx, current)
            return outcome(current, "ACTIVE_FAILED", "HARNESS_POLL_DEADLINE")
    note_run(ctx, current)
    return outcome(current, JOB_STATUS[current["state"]], current.get("error") or "")
