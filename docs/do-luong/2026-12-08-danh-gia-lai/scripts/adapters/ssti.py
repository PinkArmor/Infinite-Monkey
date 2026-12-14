"""Adapter họ SSTI: chuỗi lời gọi Backend mà Extension thực hiện khi người dùng chọn SSTI cho
một transaction rồi bấm lần lượt mọi nút giao diện bật, với lựa chọn mặc định.

Chuỗi lời gọi (Java dưới burp-extension/src/main/java/; ASS = service/
AnalysisSubmissionService.java, ATP = ui/ActiveTestPanel.java, AHC = http/AiHttpClient.java,
AJ = model/AnalysisJob.java):
  0. Hộp chọn phép thử chỉ cho tick SSTI khi có response và triage trả family_catalog có
     ssti/supported_now (ui/SecurityTestDialog.java:176,272-278). Không đạt: dừng, không gọi gì.
  1. RUN_SSTI -> POST ssti/analyze, thân là transaction trần (AHC:288-296; ASS:661-665,1806-1835).
  2. "Create Active Plan" -> POST ssti/active/plan {"transaction"} (AHC:806-829; ASS:593-599).
  3. "Run Active Agent" -> POST ssti/active/runs {plan_id, candidate_id, user_confirmed: true}
     (AHC:935-952), rồi lặp "ngủ 1000 ms, GET ssti/active/runs/{id}" tới trạng thái kết thúc
     (ASS:1025-1047; model/XssActiveRun.java:23-26).
  4. Nếu "Confirm Execution" tắt còn "Try Bypass Payloads" bật (ATP:1867-1889): bấm, nhận OK ở
     hộp thoại, POST .../{id}/bypass thân "{}" không kèm job id (AHC:954-966), hỏi lại mỗi
     1000 ms (ASS:1287-1306).
  5. Nếu "Confirm Execution" bật, tức run COMPLETED và template_evaluated (ATP:1838-1849):
     POST .../{id}/confirm không thân, đồng bộ (AHC:1035-1048; ASS:1255-1285).
Lời gọi khác 200 xử lý như Extension: job sang trạng thái lỗi của bước đó (AJ:531-548,633-650,
773-790,836-853), phần đã có được giữ, `loi` nhận error.code. Một run kết thúc FAILED không có
mã lỗi: `loi` = "RUN_FAILED: <chuỗi error của run>".

`nhan_ui` theo đúng thứ tự của JobSummary.verification (ui/JobSummary.java:295-370). Hệ quả đã
kiểm trong mã: run xong mà không qua confirm luôn là "Needs verification" (kể cả
no_template_signal); lỗi ở plan/run sau khi analyze đã trả finding là "Potential finding" hoặc
"Informational", không phải "Failed"; job không có gì và không lỗi hiện "—" (Verification.NONE).

`so_request` = số phần tử `steps` của bản run cuối cùng nhận được + số request của confirm.
  - ĐẾM: mỗi probe và mỗi lần đọc trang bình luận /post?postId=N (Backend ghi một step cho mỗi
    cái, cộng dồn qua run và bypass; `request_budget_used` không đếm trang bình luận và bị đặt
    lại về 0 khi bypass bắt đầu nên không dùng làm tổng); confirm thành công tính 2 (baseline +
    tấn công) cộng 2 x số trang bình luận. Con số confirm suy từ mã
    (backend/app/services/ssti_active_service.py:290-308), Backend không báo bộ đếm nào.
  - KHÔNG ĐẾM: các bước chuyển hướng cùng origin Backend tự đi theo; request của một confirm trả
    lỗi; probe gửi sau bản run cuối cùng mà adapter nhận được khi vòng hỏi lại bị lỗi.

Chỗ "người dùng mặc định làm gì" chưa rõ và cách chốt:
  a. Analyze lỗi: nút Create Active Plan vẫn bật vì job vẫn là job SSTI (ATP:615-625,1768-1770;
     AJ:531-548 giữ selectionSource) -> adapter vẫn bấm tiếp, nhãn tính trên trạng thái cuối.
  b. Ứng viên: phần tử đầu của combo, đúng thứ tự plan (ATP:687-694). Không đọc `vi_tri_input`.
  c. Hộp thoại xác nhận bypass: người dùng bấm OK (ui/InfiniteMonkeyTab.java:461; ATP:536-560).
     Run Active Agent của SSTI không có hộp thoại (ATP:194-210).
  d. Sau khi một bước lỗi hay xong, Create Active Plan / Run Active Agent vẫn bật; adapter không
     bấm lại (không thử lại) và không bấm Cancel Active.
  e. Vòng hỏi lại của run chính không dung lỗi: lần GET lỗi đầu tiên làm job ACTIVE_FAILED
     (ASS:1041,1063-1068). `ctx.poll` bỏ qua ba lần lỗi nên ở đây adapter tự lặp bằng ctx.call.
     Vòng của bypass dừng ở lần lỗi thứ tư liên tiếp (ASS:1291-1302), khớp `ctx.poll`; khác biệt
     còn lại: ctx.poll GET ngay rồi mới ngủ, Extension ngủ rồi mới GET.
  f. Extension không đặt hạn cho vòng hỏi lại; bộ đo dừng sau 600 s, ghi `loi` = POLL_LIMIT và
     tính nhãn theo trạng thái lúc dừng.
  g. Response 200: Extension còn kiểm dạng JSON. Adapter chỉ lặp lại phép kiểm quyết định nút
     Run (1..64 ứng viên, 1..16 mục catalog, AHC:823-829); các response 200 khác coi là hợp lệ.
  h. Nhãn "—" nằm ngoài bảy nhãn của README; adapter trả đúng "—" thay vì ép sang nhãn khác.
Adapter không đọc `case`.
"""

import time

RUNS = "ssti/active/runs"
POLL_S = 1.0  # Thread.sleep(1000), ASS:1036,1293
POLL_LIMIT_S = 600.0
TERMINAL = {"COMPLETED", "FAILED", "CANCELLED", "STOPPED_BY_LIMIT"}
# ATP.isActiveBusy (ATP:1792-1796) và JobSummary.statusKind (ui/JobSummary.java:84-120).
BUSY = {"ACTIVE_PLANNING", "ACTIVE_RUNNING", "BROWSER_VERIFY_RUNNING", "BYPASS_RUNNING"}
FAILED = {"FAILED", "TRIAGE_FAILED", "ACTIVE_FAILED", "BROWSER_VERIFY_FAILED", "BYPASS_FAILED"}
SEVERITY = {"info": 0, "informational": 0, "none": 0, "low": 1, "medium": 2, "moderate": 2,
            "high": 3, "critical": 4}  # JobSummary.Severity.parse, ui/JobSummary.java:29-39


def error_code(status: int, payload) -> str:
    """Mã lỗi của một lời gọi khác 200 (AHC.backendError chỉ đọc error.code)."""
    if status == 0:
        return f"TRANSPORT_{payload.get('_transport_error')}"
    error = payload.get("error") if isinstance(payload, dict) else None
    return (error.get("code") if isinstance(error, dict) else None) or f"HTTP_{status}"


def fail(ctx, job: dict, step: str, status: int, payload, job_status: str) -> None:
    code = error_code(status, payload)
    job["status"] = job_status
    job["errors"].append(code)
    ctx.note(f"{step}: HTTP {status} {code} -> job {job_status}")


def show_run(job: dict, run: dict) -> None:
    """AnalysisJob.activeUpdated (AJ:607-631): bản run mới và trạng thái job theo run.state."""
    job["run"] = run
    job["status"] = {"COMPLETED": "ACTIVE_COMPLETED", "FAILED": "ACTIVE_FAILED",
                     "STOPPED_BY_LIMIT": "ACTIVE_FAILED",
                     "CANCELLED": "ACTIVE_CANCELLED"}.get(run.get("state"), "ACTIVE_RUNNING")


def record_run(job: dict, step: str) -> None:
    run = job["run"]
    result = run.get("result") or {}
    job["verdicts"].append(f"{step}={result.get('final_classification') or run.get('state')}")
    if run.get("state") in {"FAILED", "STOPPED_BY_LIMIT"}:
        job["errors"].append(f"RUN_{run['state']}: {run.get('error')}")
    elif run.get("state") not in TERMINAL and job["status"] == "ACTIVE_RUNNING":
        job["errors"].append("POLL_LIMIT")


def gate(job: dict) -> str:
    """Nút nào đang bật: "confirm" (ATP:1838-1849), "bypass" (ATP:1867-1889) hoặc ""."""
    run = job["run"] or {}
    result = run.get("result")
    if (not job["plan"] or job["status"] in BUSY or not run.get("selected_candidate")
            or not result or run.get("state") != "COMPLETED"):
        return ""
    if result.get("final_classification") == "template_evaluated":
        return "confirm"
    asked = any(entry.get("proposed_action") == "REQUEST_BYPASS"
                and entry.get("policy_result") == "accepted"
                for entry in run.get("decision_trace") or [])
    return "bypass" if asked else ""


def ui_label(job: dict) -> str:
    """JobSummary.verification (ui/JobSummary.java:295-370), các nhánh job SSTI chạm tới."""
    seen = job["verification"]
    if seen:
        if seen.get("verdict") in {"confirmed_xss", "confirmed_ssti"}:
            return "Confirmed"
        if seen.get("verdict") == "browser_unavailable":
            return "Failed"
        if seen.get("state") in {"completed", "failed", "cancelled"}:
            return "Not confirmed"
    if job["status"] == "ACTIVE_CANCELLED":
        return "Cancelled"
    result = (job["run"] or {}).get("result")
    if result:
        # Hai mã cuối là kết cục âm của lượt chạy SSTI; JobSummary nhận chúng từ bản sửa
        # sau lượt đo gốc (lan1 đo với bản chỉ có hai mã đầu).
        harmless = {"no_active_reflection_signal", "harmless_encoded_reflection",
                    "no_template_signal", "reflected_not_evaluated"}
        return ("Not confirmed" if result.get("final_classification") in harmless
                else "Needs verification")
    findings = (job["result"] or {}).get("findings")
    if findings:
        ranks = [SEVERITY.get(str(item.get("severity") or "").strip().lower())
                 for item in findings]
        ranks = [rank for rank in ranks if rank is not None]
        return "Informational" if ranks and max(ranks) == 0 else "Potential finding"
    return "Failed" if job["status"] in FAILED else "—"


def press_buttons(ctx, job: dict, transaction: dict) -> None:
    catalog = (ctx.triage or {}).get("family_catalog") or []
    if not transaction.get("response") or not any(
            item.get("family") == "ssti" and item.get("support_status") == "supported_now"
            for item in catalog):
        job["errors"].append("SSTI_NOT_OFFERED")
        ctx.note("hộp chọn phép thử không cho tick SSTI (triage lỗi hoặc danh mục thiếu ssti)")
        return
    status, payload = ctx.call("POST", "ssti/analyze", transaction)
    if status == 200:
        job.update(status="COMPLETED", result=payload)
    else:
        fail(ctx, job, "analyze", status, payload, "FAILED")

    status, plan = ctx.call("POST", "ssti/active/plan", {"transaction": transaction})
    if status != 200:
        fail(ctx, job, "plan", status, plan, "ACTIVE_FAILED")
        return
    candidates = plan.get("candidates") or []
    if not (1 <= len(candidates) <= 64 and 1 <= len(plan.get("payload_catalog") or []) <= 16):
        job["status"] = "ACTIVE_FAILED"
        job["errors"].append("INVALID_PLAN_RESPONSE")
        return
    job.update(status="ACTIVE_READY", plan=plan)

    chosen = candidates[0]
    ctx.note(f"ứng viên mặc định {chosen.get('source')}:{chosen.get('name')} "
             f"trong {len(candidates)} ứng viên")
    status, run = ctx.call("POST", RUNS, {"plan_id": plan["plan_id"],
                                          "candidate_id": chosen["candidate_id"],
                                          "user_confirmed": True})
    if status != 200:
        fail(ctx, job, "run", status, run, "ACTIVE_FAILED")
        return
    path = f"{RUNS}/{run['run_id']}"
    show_run(job, run)
    deadline = time.monotonic() + POLL_LIMIT_S
    while job["run"].get("state") not in TERMINAL and time.monotonic() < deadline:
        time.sleep(POLL_S)
        status, payload = ctx.call("GET", path, job_header=False)
        if status != 200:
            fail(ctx, job, "hỏi lại run", status, payload, "ACTIVE_FAILED")
            break
        show_run(job, payload)
    record_run(job, "run")

    if gate(job) == "bypass":
        job["status"] = "BYPASS_RUNNING"
        status, payload = ctx.call("POST", path + "/bypass", {}, job_header=False)
        if status == 200 and payload.get("state") not in TERMINAL:
            show_run(job, payload)
            status, payload = ctx.poll(path, lambda seen: seen.get("state") in TERMINAL, POLL_S)
        if status == 200:
            show_run(job, payload)
            record_run(job, "bypass")
        else:
            fail(ctx, job, "bypass", status, payload, "BYPASS_FAILED")

    if gate(job) == "confirm":
        job["status"] = "BROWSER_VERIFY_RUNNING"
        status, payload = ctx.call("POST", path + "/confirm")
        if status != 200:
            fail(ctx, job, "confirm", status, payload, "BROWSER_VERIFY_FAILED")
            return
        done = payload.get("state") == "completed"
        job.update(verification=payload,
                   status="BROWSER_VERIFY_COMPLETED" if done else "BROWSER_VERIFY_FAILED")
        job["verdicts"].append(f"confirm={payload.get('verdict')}")
        pages = sum("Post " in (step.get("observation") or "")
                    for step in job["run"].get("steps") or [])
        job["confirm_requests"] = 2 + 2 * pages


def run(ctx, case, transaction) -> dict:
    job = {"status": "WAITING_CONFIRMATION" if ctx.triage else "TRIAGE_FAILED",
           "result": None, "plan": None, "run": None, "verification": None,
           "verdicts": [], "errors": [], "confirm_requests": 0}
    press_buttons(ctx, job, transaction)
    last_run = job["run"] or {}
    run_result = last_run.get("result") or {}
    return {
        "ket_luan_goc": "; ".join(job["verdicts"]),
        "nhan_ui": ui_label(job),
        "confidence": (job["verification"]["confidence"] if job["verification"]
                       else run_result.get("observation_confidence", "")),
        "so_request": len(last_run.get("steps") or []) + job["confirm_requests"],
        "loi": "; ".join(job["errors"]),
    }
