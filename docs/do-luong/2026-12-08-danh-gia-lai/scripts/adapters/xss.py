"""Adapter họ XSS: chuỗi lời gọi Backend của Extension khi người dùng chọn XSS cho MỘT
transaction rồi bấm mọi nút giao diện bật, theo thứ tự chuẩn, với lựa chọn mặc định.

Chuỗi lời gọi (Java dưới burp-extension/src/main/java/; ASS = service/AnalysisSubmissionService
.java, ATP = ui/ActiveTestPanel.java, AHC = http/AiHttpClient.java):
  1. Hộp chọn: RUN_XSS khi triage có bug_boundary.actions.run_xss_analysis.state == "enabled",
     ngược lại ANALYZE_XSS_ANYWAY (đồng ý hộp thoại); cả hai là POST analyze với transaction
     trần (ui/SecurityTestDialog.java:266-270,425-427; ui/InfiniteMonkeyTab.java:417-437;
     ASS:667-676,1959-1964). Ghi chú của ca ghi nhánh nào đã áp dụng.
  2. "Create Active Plan" (chỉ bật khi analyze thành công, ATP:615-625): POST xss/active/plan
     {transaction} (AHC:776-804).
  3. "Run Active Agent": POST xss/active/runs {plan_id, candidate_id, user_confirmed:true}, rồi
     lặp [ngủ 1000 ms, GET xss/active/runs/{id}] tới trạng thái cuối (ASS:1025-1047).
  4. Cổng nút PHÍA EXTENSION trên kết quả (ATP:1838-1918, trùng ASS:1075-1172):
     - "Confirm Execution" bật: POST xss/browser-verifications {source_active_run_id,
       candidate_id, user_confirmed:true, mode:"headless"} + GET mỗi 1000 ms (ASS:1183-1208);
     - nếu không, "Try Bypass Payloads" bật: đồng ý hộp thoại, POST xss/bypass-runs
       {source_active_run_id, candidate_id, user_confirmed:true} + GET mỗi 1000 ms
       (ASS:1311-1351); sau đó nếu "Confirm Execution" bật (bypass completed và có payload
       executed) thì bấm, thân kèm bypass_run_id, xong GET MỘT lần xss/bypass-runs/{id}
       (ASS:1193-1214);
     - cả hai nút khoá: dừng tại đó như người dùng.
  Lỗi Backend (khác 200) không ném ra: job hỏng ở bước đó như Extension (xssFailed /
  activeFailed / browserVerificationFailed / bypassFailed, model/AnalysisJob.java:474-853),
  `nhan_ui` vẫn tính theo JobSummary.verification, `loi` = error.code nguyên văn của Backend.
  Run / verification / bypass tự kết thúc ở trạng thái lỗi (HTTP vẫn 200) thì `loi` là mã trong
  result.limitations[0] của run, hoặc chuỗi `error` của verification / bypass.

Chỗ "người dùng mặc định làm gì" chưa rõ và cách chốt:
  a. Cả hai nút cùng bật: bấm Confirm Execution trước, vì giao diện nhắc và tô đậm nút đó
     trước (ATP:488-497,513-521). Sau một lần Confirm trực tiếp, adapter KHÔNG bấm tiếp Try
     Bypass Payloads dù nút còn bật: giao diện vẫn chỉ nhắc Confirm, và khi cổng trực tiếp đúng
     thì Confirm không bao giờ gửi bypass_run_id (ASS:1193-1194) nên bypass không thể đổi nhãn;
     bấm Confirm lần hai là thử lại. Ghi chú của ca ghi rõ khi tình huống này xảy ra.
  b. Ứng viên mặc định = candidates[0]: hộp chọn đặt sẵn chỉ số 0, giao diện ghi "The run uses
     the first candidate." (ATP:687-693).
  c. Mỗi nút bấm đúng một lần: không Retry XSS, không tạo lại plan, không Confirm lần hai.
  d. Extension không có hạn chót khi hỏi lại; POLL_LIMIT_S chỉ chống treo bộ chạy (chạm hạn:
     loi=ADAPTER_POLL_DEADLINE). Vòng hỏi của run và verification hỏng ngay ở lần GET lỗi đầu
     tiên (ASS:1035-1045,1201-1208); chỉ vòng bypass chịu 3 lần lỗi liên tiếp (ASS:1336-1347).
     `ctx.poll` chịu 3 lần cho mọi vòng, nên `follow(strict=True)` soát lại log và coi bất kỳ
     lần GET lỗi nào là hỏng bước. GET của vòng bypass có timeout 20 s ở Extension (AHC:1115);
     `ctx.poll` không nhận timeout nên vòng đó dùng 150 s.
  e. Extension kiểm hình dạng response (AHC:272-286,790-803); adapter chỉ lặp lại các kiểm có
     thể đổi luồng: status == "success", findings là mảng, plan có 1..64 candidates và 1..16
     payload_catalog. Vi phạm: loi=INVALID_BACKEND_RESPONSE.
  f. Nếu analyze trả finding có weakness chứa "Template Injection", Extension coi job là SSTI
     và chuyển sang ssti/active/* (ATP:1768-1777; ASS:1028,1136-1143). Adapter không hiện thực
     nhánh đó: dừng với loi=ADAPTER_SSTI_BRANCH_NOT_IMPLEMENTED (ca không đo được).
  g. Triage thành công nhưng ô XSS bị khoá (SecurityTestDialog.java:395-402): không gọi gì,
     `nhan_ui` = "—" (Verification.NONE), loi=XSS_NOT_RUNNABLE_IN_CHOOSER. Triage hỏng thì còn
     đường ANALYZE_XSS_ANYWAY (SecurityTestDialog.java:398; ASS:659-675).
  h. Chỉ xét ô XSS của hộp chọn. Họ khác được triage tick sẵn sẽ chạy trên dòng job nhân bản
     riêng (ui/InfiniteMonkeyTab.java:381-408), không đổi chuỗi lời gọi của job XSS.

`so_request` = request_budget_used của active run (mỗi probe step một request) + số
payload_attempts có executed == true của bypass run. KHÔNG tính, vì Backend không có bộ đếm:
request đi theo redirect / mở trang stored / gửi lại CSRF bên trong một probe; các lượt tải
trang của Chromium (mỗi payload executed tải trang gốc + trang tấn công, luồng form thêm một
POST); request phụ dò lab-sheet; toàn bộ lưu lượng của browser verification (số payload
executed của bước đó chỉ ghi vào ghi chú). Rỗng khi active run chưa tới trạng thái cuối.
"""

import time

POLL_S = 1.0  # Thread.sleep(1000): ASS:1036,1202,1338
POLL_LIMIT_S = 1800.0  # chỉ chống treo; Extension không có hạn chót
RUN_DONE = {"COMPLETED", "FAILED", "CANCELLED", "STOPPED_BY_LIMIT"}  # model/XssActiveRun.java:23
VERIFY_DONE = {"completed", "failed", "cancelled"}  # model/BrowserVerificationResponse.java:25
BYPASS_DONE = {"completed", "failed"}  # model/XssBypassRun.java:28
# JobSummary.statusKind == FAILED (ui/JobSummary.java:107-117), các trạng thái job XSS chạm tới.
FAILED_STATUSES = {"TRIAGE_FAILED", "XSS_FAILED", "ACTIVE_FAILED", "BROWSER_VERIFY_FAILED",
                   "BYPASS_FAILED"}
# JobSummary.Severity.parse (ui/JobSummary.java:29-39).
SEVERITY = {"info": 0, "informational": 0, "none": 0, "low": 1, "medium": 2, "moderate": 2,
            "high": 3, "critical": 4}


def problem(status: int, payload: dict, done: set | None = None) -> str:
    """Rỗng khi response dùng được; ngược lại là mã lỗi (error.code của Backend nếu có)."""
    if status == 0:
        return str(payload.get("_transport_error") or "TRANSPORT_ERROR")
    if status != 200:
        error = payload.get("error")
        return str((error.get("code") if isinstance(error, dict) else None) or f"HTTP_{status}")
    if payload.get("status") != "success":
        return "INVALID_BACKEND_RESPONSE"
    return "ADAPTER_POLL_DEADLINE" if done and payload.get("state") not in done else ""


def follow(ctx, path: str, first: dict, done: set, strict: bool) -> tuple[int, dict]:
    """Vòng `while (!x.terminal()) { sleep(1000); GET }` của Extension."""
    if first.get("state") in done:
        return 200, first
    time.sleep(POLL_S)
    status, payload = ctx.poll(path, lambda item: item.get("state") in done, POLL_S, POLL_LIMIT_S)
    if strict:  # run và verification: lần GET lỗi đầu tiên đã làm hỏng bước (mục d)
        for call in ctx.record["backend_calls"]:
            if call["method"] == "GET" and call["path"] == path and call["status_code"] != 200:
                return call["status_code"], call["response"]
    return status, payload


def start_and_follow(ctx, job: dict, key: str, path: str, body: dict, id_field: str,
                     done: set, strict: bool, failed_status: str) -> bool:
    """POST khởi động rồi hỏi lại tới trạng thái cuối; lỗi thì job hỏng ở bước này."""
    job[key] = None  # activeReady / browserVerificationStarting / bypassStarting xoá kết quả cũ
    status, first = ctx.call("POST", path, body)
    loi = problem(status, first)
    if not loi:
        job[key] = first
        status, last = follow(ctx, f"{path}/{first[id_field]}", first, done, strict)
        loi = problem(status, last, done)
    if loi:
        job.update(status=failed_status, loi=loi)
        return False
    job[key] = last
    return True


def fresh_token_passed(run: dict) -> bool:
    summary = (run.get("result") or {}).get("evidence_summary") or run.get("evidence_summary")
    return (summary or {}).get("verification_status") == "passed"


def direct_confirm(run: dict) -> bool:
    """directBrowserConfirm (ASS:1096-1110), cũng là hai nhánh đầu của ATP:1850-1856."""
    result = run.get("result") or {}
    verdict = result.get("final_classification")
    return run.get("state") == "COMPLETED" and (
        (verdict == "possible_xss_needs_browser_verify" and fresh_token_passed(run))
        or (verdict == "no_active_reflection_signal"
            and "stored_form_not_in_http_body" in (result.get("limitations") or [])))


def bypass_sent_payload(bypass: dict | None) -> bool:
    """bypassReadyForConfirm (ATP:1860-1865) = bypassSentPayload (ASS:1112-1117)."""
    return bool(bypass) and bypass.get("state") == "completed" and any(
        item.get("executed") for item in bypass.get("payload_attempts") or [])


def buttons(job: dict) -> tuple[bool, bool]:
    """(Confirm Execution bật?, Try Bypass Payloads bật?): canVerifyInBrowser (ATP:1838-1858)
    và canRunBypassLoop (ATP:1867-1918), nhánh XSS, khi không bước nào đang chạy."""
    run = job["run"]
    if (not run or not run.get("selected_candidate") or not run.get("result")
            or run.get("state") != "COMPLETED"):
        return False, False
    verdict = run["result"].get("final_classification")
    requested = any(entry.get("proposed_action") == "REQUEST_BYPASS"
                    and entry.get("policy_result") == "accepted"
                    for entry in run.get("decision_trace") or [])
    bypass = run["selected_candidate"].get("source") in {"query", "form"} and (
        (verdict == "harmless_encoded_reflection" and fresh_token_passed(run))
        or (verdict == "reflected_but_needs_bypass_attempt" and fresh_token_passed(run))
        or requested)
    return direct_confirm(run) or bypass_sent_payload(job["bypass"]), bypass


def confirm_execution(ctx, job: dict) -> None:
    """Nút "Confirm Execution": verifyInBrowser (ASS:1183-1214; thân ở AHC:1059-1064)."""
    run, bypass = job["run"], job["bypass"]
    body = {"source_active_run_id": run["run_id"],
            "candidate_id": run["selected_candidate"]["candidate_id"],
            "user_confirmed": True, "mode": "headless"}
    from_bypass = bypass_sent_payload(bypass) and not direct_confirm(run)
    if from_bypass:
        body["bypass_run_id"] = bypass["bypass_run_id"]
    if not start_and_follow(ctx, job, "verify", "xss/browser-verifications", body,
                            "verification_id", VERIFY_DONE, True, "BROWSER_VERIFY_FAILED"):
        return
    done = job["verify"]["state"] == "completed"
    job["status"] = "BROWSER_VERIFY_COMPLETED" if done else "BROWSER_VERIFY_FAILED"
    job["loi"] = job["verify"].get("error") or job["loi"]
    if from_bypass:  # làm mới verdict của bypass; GET này có timeout 20 s (AHC:1115)
        status, fresh = ctx.call("GET", f"xss/bypass-runs/{bypass['bypass_run_id']}",
                                 job_header=False, timeout=20.0)
        if problem(status, fresh):
            job.update(status="BROWSER_VERIFY_FAILED", loi=problem(status, fresh))
        else:
            job["bypass"] = fresh


def press_buttons(ctx, job: dict, transaction: dict) -> None:
    triage = ctx.triage
    if triage:  # isXssRunnable (ui/SecurityTestDialog.java:395-402)
        supported = (triage.get("backend_capabilities") or {}).get("xss_analysis_supported")
        listed = any(item.get("family") == "xss" and item.get("support_status") == "supported_now"
                     for item in triage.get("family_catalog") or [])
        if not (supported and listed):
            ctx.note("chooser: ô XSS bị khoá (isXssRunnable sai), không chạy được XSS")
            job["loi"] = "XSS_NOT_RUNNABLE_IN_CHOOSER"
            return
    actions = ((triage or {}).get("bug_boundary") or {}).get("actions") or {}
    if (actions.get("run_xss_analysis") or {}).get("state") == "enabled":
        ctx.note("chooser: RUN_XSS")
    else:
        ctx.note("chooser: ANALYZE_XSS_ANYWAY (đồng ý hộp thoại xác nhận)"
                 + ("" if triage else "; triage hỏng nên đi đường manual override"))
    status, analysis = ctx.call("POST", "analyze", transaction)
    loi = problem(status, analysis)
    if not loi and not isinstance(analysis.get("findings"), list):
        loi = "INVALID_BACKEND_RESPONSE"
    if loi:  # xssFailed: result rỗng nên "Create Active Plan" khoá
        job.update(status="XSS_FAILED", loi=loi)
        return
    job.update(status="COMPLETED", result=analysis)
    if any("Template Injection" in (item.get("weakness") or "")
           for item in analysis["findings"]):
        ctx.note("analyze trả finding Template Injection: Extension chuyển job sang SSTI (mục f)")
        job["loi"] = "ADAPTER_SSTI_BRANCH_NOT_IMPLEMENTED"
        return

    status, plan = ctx.call("POST", "xss/active/plan", {"transaction": transaction})
    loi = problem(status, plan)
    candidates = plan.get("candidates") or []
    if not loi and not (plan.get("plan_id") and 1 <= len(candidates) <= 64
                        and 1 <= len(plan.get("payload_catalog") or []) <= 16):
        loi = "INVALID_BACKEND_RESPONSE"
    if loi:  # activeFailed: không có plan nên "Run Active Agent" khoá
        job.update(status="ACTIVE_FAILED", loi=loi)
        return
    job["status"] = "ACTIVE_READY"
    ctx.note(f"ứng viên mặc định: {candidates[0].get('source')}:{candidates[0].get('name')} "
             f"(1/{len(candidates)})")
    body = {"plan_id": plan["plan_id"], "candidate_id": candidates[0]["candidate_id"],
            "user_confirmed": True}
    if not start_and_follow(ctx, job, "run", "xss/active/runs", body, "run_id", RUN_DONE,
                            True, "ACTIVE_FAILED"):
        return
    run = job["run"]
    # activeUpdated (model/AnalysisJob.java:607-614)
    job["status"] = {"COMPLETED": "ACTIVE_COMPLETED",
                     "CANCELLED": "ACTIVE_CANCELLED"}.get(run["state"], "ACTIVE_FAILED")
    if run["state"] != "COMPLETED":  # Backend đặt mã lỗi vào result.limitations[0]
        job["loi"] = next(iter((run.get("result") or {}).get("limitations") or []), run["state"])

    confirm, bypass = buttons(job)
    if confirm:
        if bypass:
            ctx.note("Confirm Execution và Try Bypass Payloads cùng bật: chỉ bấm Confirm (mục a)")
        confirm_execution(ctx, job)
    elif bypass:
        ctx.note('bấm "Try Bypass Payloads" và đồng ý hộp thoại')
        body = {"source_active_run_id": run["run_id"],
                "candidate_id": run["selected_candidate"]["candidate_id"],
                "user_confirmed": True}
        if start_and_follow(ctx, job, "bypass", "xss/bypass-runs", body, "bypass_run_id",
                            BYPASS_DONE, False, "BYPASS_FAILED"):
            done = job["bypass"]["state"] == "completed"
            job["status"] = "BYPASS_COMPLETED" if done else "BYPASS_FAILED"
            job["loi"] = job["bypass"].get("error") or job["loi"]
        if buttons(job)[0]:
            confirm_execution(ctx, job)
        else:
            ctx.note("sau bypass, Confirm Execution vẫn khoá: dừng")
    else:
        ctx.note("Confirm Execution và Try Bypass Payloads đều khoá sau active run: dừng")


def ui_label(job: dict) -> str:
    """JobSummary.verification (ui/JobSummary.java:295-370), các nhánh một job XSS chạm tới."""
    verify, bypass, run = job["verify"], job["bypass"], job["run"]
    if verify:
        if verify.get("verdict") in {"confirmed_xss", "confirmed_ssti"}:
            return "Confirmed"
        if verify.get("verdict") == "browser_unavailable":
            return "Failed"
        if verify.get("state") in VERIFY_DONE:
            return "Not confirmed"
    if bypass and bypass.get("verdict") == "confirmed_xss":
        return "Confirmed"
    if job["status"] == "ACTIVE_CANCELLED":
        return "Cancelled"
    if run and run.get("result"):
        verdict = run["result"].get("final_classification")
        quiet = {"no_active_reflection_signal", "harmless_encoded_reflection",
                 "no_template_signal", "reflected_not_evaluated"}
        return "Not confirmed" if verdict in quiet else "Needs verification"
    findings = (job["result"] or {}).get("findings")
    if findings:  # chỉ có finding thụ động: theo mức cao nhất (topSeverity, :264-283)
        names = [(item.get("severity") or "").strip().lower() for item in findings]
        ranks = [SEVERITY[name] for name in names if name in SEVERITY]
        return "Informational" if ranks and max(ranks) == 0 else "Potential finding"
    return "Failed" if job["status"] in FAILED_STATUSES else "—"


def run(ctx, case: dict, transaction: dict) -> dict:
    # `case` không được dùng: Extension không biết tuyến, cổng hay mã ca.
    job = {"status": "WAITING_CONFIRMATION" if ctx.triage else "TRIAGE_FAILED",
           "result": None, "run": None, "verify": None, "bypass": None, "loi": ""}
    press_buttons(ctx, job, transaction)
    active, verify, bypass = job["run"] or {}, job["verify"] or {}, job["bypass"] or {}
    result = active.get("result") or {}
    parts = [f"run={result.get('final_classification')}"] if result else []
    parts += [f"verify={verify.get('verdict')}"] if verify else []
    parts += [f"bypass={bypass.get('verdict')}"] if bypass else []
    probes = int(active.get("request_budget_used") or 0)
    sent = sum(1 for item in bypass.get("payload_attempts") or [] if item.get("executed"))
    replayed = sum(1 for item in verify.get("payload_attempts") or [] if item.get("executed"))
    finished = active.get("state") in RUN_DONE
    if finished:
        ctx.note(f"so_request = {probes} probe (request_budget_used) + {sent} payload bypass "
                 f"executed; không tính {replayed} payload executed của browser verification")
    confidence = (verify.get("confidence", "") if verify.get("state") in VERIFY_DONE
                  else result.get("observation_confidence", ""))
    return {"ket_luan_goc": "; ".join(parts), "nhan_ui": ui_label(job), "confidence": confidence,
            "so_request": probes + sent if finished else "", "loi": job["loi"]}
