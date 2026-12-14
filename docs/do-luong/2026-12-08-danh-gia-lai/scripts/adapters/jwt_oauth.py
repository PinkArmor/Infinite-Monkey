"""Adapter họ JWT & OAuth: chuỗi lời gọi Backend của Extension khi chọn "JWT & OAuth Review".

Căn cứ Java (dưới burp-extension/src/main/java/): ASS = service/AnalysisSubmissionService.java,
AHC = http/AiHttpClient.java, ATP = ui/ActiveTestPanel.java, JS = ui/JobSummary.java. Mỗi nút
được bấm đúng một lần và chỉ khi giao diện bật nút đó; không thử lại, không gọi /retrieve hay
GET run (Extension không gọi hai tuyến đó).

  0. Cổng RUN_JWT_OAUTH: triage thành công, có response đã chụp, backend_capabilities.
     authentication_analysis_supported, family_catalog có jwt_oauth ở supported_now
     (ASS:1619-1630, ui/SecurityTestDialog.java:343-356). Không qua cổng thì không gọi gì:
     `loi` = JWT_OAUTH_NOT_RUNNABLE:TRIAGE_FAILED (nhãn Failed) hoặc :GATE (nhãn "—").
  1. POST jwt-oauth/analyze, thân là transaction trần (AHC:404-415).
  2. "Create Active Plan" -> POST jwt-oauth/active/plan {"transaction", "hypothesis_types"};
     hypothesis_types = `type` của MỌI giả thuyết bước 1, giữ thứ tự, không khử trùng, [] khi
     không có giả thuyết (ASS:898-901, AHC:466-468).
  3. "Run Active Agent" + OK ở hộp xác nhận -> POST jwt-oauth/active/runs {"plan_id",
     "candidate_id", "user_confirmed": true} (AHC:624-627). Đồng bộ, không poll.
  4. "Confirm Execution" -> POST jwt-oauth/active/runs/{run_id}/confirm, không thân
     (AHC:658-666), CHỈ khi run COMPLETED, có result, final_classification ==
     "confirmed_bypass" (ATP:1825-1836, ASS:541-547).
Response 200 phải qua đúng phép kiểm của Extension (AHC:416-433, 480-488, 668-673, 680-688,
1681-1712); không qua thì job hỏng ở bước đó như khi Backend trả lỗi.

Chỗ "mặc định của người dùng" không hiển nhiên và cách đã chốt:
  a. analyze trả 0 giả thuyết (kể cả câu "không phải luồng JWT/OAuth"): Create Active Plan vẫn
     bật vì chỉ cần authenticationResult != null (ATP:615-625, 1444; ASS:533-535) -> adapter
     vẫn bấm, gửi hypothesis_types = [].
  b. Ứng viên mặc định: ô chọn đặt sẵn vào ứng viên có candidate_id == selected_candidate_id,
     không khớp thì ứng viên đầu (ATP:93-96, 1516-1522); nút Run đọc đúng ô đó (ATP:198-199).
     Không gửi variant id: Backend tự chạy các biến thể mô hình đã chọn cho ứng viên ấy.
  c. Hộp "Confirm JWT & OAuth active run" (ATP:562-599): coi như bấm OK.
  d. Sau một bước lỗi hoặc một run not_confirmed, Create Active Plan / Run Active Agent vẫn bật
     (ATP:1444, 1524): người dùng CÓ THỂ lập kế hoạch lại hay chọn ứng viên khác; adapter dừng
     vì đó là thử lại / lựa chọn không mặc định.
  e. run trả 200 nhưng state FAILED: Extension coi bước chạy hỏng, hiện run.error
     (ASS:952-956), Confirm Execution không bật; `loi` = RUN_FAILED:<run.error>.
  f. `loi` giữ mã gốc error.code; Extension đổi mã ngoài danh sách thành UNKNOWN_BACKEND_ERROR
     (AHC:1232-1392), việc đó chỉ đổi câu thông báo. Lỗi vận chuyển/timeout và response không
     hợp lệ không có mã Backend: ghi BACKEND_UNAVAILABLE:<bước>:<loại> và
     INVALID_BACKEND_RESPONSE:<bước> (tên do adapter đặt). Trong ket_luan_goc, `plan=` là
     candidate_id đã gửi đi; "-" nghĩa là chưa tới bước đó.

nhan_ui theo thứ tự của JobSummary.verification (JS:307-310, 336-342, 361-363, 368): có
confirmation -> Confirmed / Not confirmed; có run.result -> Needs verification
(confirmed_bypass) / Not confirmed; chỉ còn giả thuyết -> Needs verification; job hỏng ->
Failed; ngoài ra "—" (Verification.NONE, JS:49). Hệ quả: plan hoặc run hỏng mà analyze đã có
giả thuyết thì nhãn là "Needs verification", không phải "Failed".

so_request: Backend không có bộ đếm. Suy từ response: mỗi phần tử `evidence` là một biến thể đã
chạy xong = 1 request gốc gửi lại (baseline) + 1 request đột biến; biến thể gửi lại mã hai lần
(mutation có value_preview "__REPLAY_TWICE__") thêm 1 (SVC = backend/app/services/
jwt_oauth_active_service.py:503-525, 1057, 1076). Cộng run và confirm; analyze và plan không
gửi gì tới đích. Không đếm được: request đã gửi trước khi run FAILED hoặc trước lỗi
500/timeout/response hỏng ở run hay confirm -> ghi ">=N" (N = phần chắc chắn). Lỗi
JWT_OAUTH_ACTIVE_* và 422 thân sai phát sinh trước mọi request (SVC:260-265, 363-376) nên vẫn
là số đúng. Không tính request chụp của bộ chạy và lời gọi Ollama.
"""

import math

REPLAY = "__REPLAY_TWICE__"
BEFORE_SEND = ("JWT_OAUTH_ACTIVE_", "INVALID_HTTP_TRANSACTION")


def _bounded(obj, **limits: int) -> bool:
    """boundedString của AHC cho từng trường: chuỗi không trắng, không quá giới hạn (UTF-16)."""
    return isinstance(obj, dict) and all(
        isinstance(obj.get(name), str) and obj[name].strip()
        and len(obj[name].encode("utf-16-le", "surrogatepass")) // 2 <= limit
        for name, limit in limits.items())


def _texts(values, maximum: int) -> bool:
    """validateStringList của AHC: tối đa `maximum` chuỗi, mỗi chuỗi không trắng và <= 200."""
    return (isinstance(values, list) and len(values) <= maximum
            and all(_bounded({"v": v}, v=200) for v in values))


def _valid_analysis(b: dict) -> bool:
    hypotheses, sources = b.get("hypotheses"), b.get("retrieved_sources")
    return (b.get("category") == "jwt_oauth" and _bounded(b, observed=4000, endpoint_function=240)
            and isinstance(hypotheses, list) and len(hypotheses) <= 3
            and all(_bounded(h, type=80, reason=240) and _texts(h.get("evidence"), 8)
                    and _texts(h.get("missing_information"), 4)
                    and _texts(h.get("recommended_checks"), 3) for h in hypotheses)
            and isinstance(sources, list) and len(sources) <= 5
            and all(_bounded(s, logic_id=64, category=80, source_url=300)
                    and type(s.get("score")) in (int, float) and math.isfinite(s["score"])
                    for s in sources)
            and b.get("needs_verification") is True)


def _valid_plan(b: dict) -> bool:
    candidates = b.get("candidates")
    return (b.get("status") == "success" and isinstance(candidates, list)
            and 1 <= len(candidates) <= 16 and all(isinstance(c, dict) for c in candidates)
            and _bounded(b, plan_id=64, selected_candidate_id=128, decision_reason=240)
            and isinstance(b.get("retrieved_sources"), list))


def _valid_run(b: dict) -> bool:
    return (b.get("status") == "success" and _bounded(b, run_id=64, plan_id=64)
            and b.get("state") in {"COMPLETED", "FAILED"}
            and isinstance(b.get("selected_candidate"), dict))


def _valid_confirm(b: dict) -> bool:
    return b.get("status") == "success" and _bounded(b, run_id=64, classification=64, bug_type=64)


def _step(ctx, name: str, path: str, body, valid) -> tuple[dict | None, str]:
    """Một lời gọi của Extension: (response, "") hoặc (None, mã lỗi) như backendError của AHC."""
    status, payload = ctx.call("POST", path, body)
    payload = payload if isinstance(payload, dict) else {}
    if status == 200 and valid(payload):
        return payload, ""
    error = payload.get("error") if payload.get("status") == "error" else None
    code = error.get("code") if isinstance(error, dict) else None
    if status == 0:
        code = f"BACKEND_UNAVAILABLE:{name}:{payload.get('_transport_error')}"
    elif status == 200:
        code = f"INVALID_BACKEND_RESPONSE:{name}"
    elif not isinstance(code, str):
        code = "UNKNOWN_BACKEND_ERROR"
    ctx.note(f"{name}: HTTP {status} -> {code}; job dừng ở bước này")
    return None, code


def _sent(part: dict) -> int:
    """Số request tới đích của một run.result hoặc một confirm (docstring, mục so_request)."""
    return 2 * len(part.get("evidence") or []) + sum(
        1 for m in part.get("mutations") or [] if m.get("value_preview") == REPLAY)


def _outcome(ctx, s: dict, error: str = "", failed: bool | None = None) -> dict:
    """Dòng kết quả; nhan_ui theo JobSummary.verification. `failed`: job ở trạng thái hỏng."""
    hypotheses, result, confirmation = s["hypotheses"], s["result"], s["confirmation"]
    types = [h["type"] for h in hypotheses or []]
    failed = bool(error) if failed is None else failed
    if not s["exact"]:
        ctx.note(f"so_request >={s['sent']} là CẬN DƯỚI: bước run/confirm lỗi ({error}), "
                 "Backend không báo số request đã gửi tới đích trước khi lỗi")
    if confirmation is not None:
        label = "Confirmed" if confirmation.get("confirmed") is True else "Not confirmed"
    elif result is not None:
        bypass = result.get("final_classification") == "confirmed_bypass"
        label = "Needs verification" if bypass else "Not confirmed"
    else:
        label = "Needs verification" if types else "Failed" if failed else "—"
    raw = "hypotheses={}; plan={}; run={}; confirm={}".format(
        "-" if hypotheses is None else f"{len(types)}:{','.join(types)}", s["plan"], s["run"],
        "-" if confirmation is None else str(confirmation.get("confirmed")).lower())
    return {"ket_luan_goc": raw, "nhan_ui": label, "confidence": "",
            "so_request": s["sent"] if s["exact"] else f">={s['sent']}", "loi": error}


def run(ctx, case, transaction) -> dict:
    # `case` không được dùng: Extension chỉ có transaction và kết quả triage.
    s = {"hypotheses": None, "plan": "-", "run": "-", "result": None, "confirmation": None,
         "sent": 0, "exact": True}
    triage = ctx.triage
    if triage is None:  # job đứng ở TRIAGE_FAILED: ô "JWT & OAuth Review" không tick được
        return _outcome(ctx, s, "JWT_OAUTH_NOT_RUNNABLE:TRIAGE_FAILED")
    supported = (triage.get("backend_capabilities") or {}).get("authentication_analysis_supported")
    if not (transaction.get("response") is not None and supported is True
            and any(isinstance(f, dict) and f.get("family") == "jwt_oauth"
                    and f.get("support_status") == "supported_now"
                    for f in triage.get("family_catalog") or [])):
        # Job vẫn ở WAITING_CONFIRMATION (không hỏng) nhưng ô chọn không tick được.
        return _outcome(ctx, s, "JWT_OAUTH_NOT_RUNNABLE:GATE", failed=False)

    analysis, error = _step(ctx, "analyze", "jwt-oauth/analyze", transaction, _valid_analysis)
    if analysis is None:  # AUTHENTICATION_FAILED: authenticationResult == null, Create Plan tắt
        return _outcome(ctx, s, error)
    s["hypotheses"] = analysis["hypotheses"]
    types = [h["type"] for h in analysis["hypotheses"]]
    retrieved = [x["logic_id"] for x in analysis["retrieved_sources"]]
    ctx.note(f"analyze: retrieved_logic_ids={retrieved} hypothesis_types={types}"
             f" endpoint_function={analysis['endpoint_function']!r}")

    plan, error = _step(ctx, "plan", "jwt-oauth/active/plan",
                        {"transaction": transaction, "hypothesis_types": types}, _valid_plan)
    if plan is None:  # AUTHENTICATION_ACTIVE_FAILED, không có ứng viên: Run Active Agent tắt
        return _outcome(ctx, s, error)
    offered = plan["candidates"]
    chosen = next((c for c in offered if c.get("candidate_id") == plan["selected_candidate_id"]),
                  offered[0])
    s["plan"] = str(chosen.get("candidate_id"))
    ctx.note(f"plan: retrieved_logic_ids={[x.get('logic_id') for x in plan['retrieved_sources']]}"
             f" candidates={[c.get('candidate_id') for c in offered]}"
             f" selected_candidate={s['plan']} mechanism={chosen.get('bug_type')}"
             f" used_logic_ids={plan.get('used_logic_ids')}"
             f" selected_variant_ids={plan.get('selected_variant_ids')}"
             f" decision_reason={plan['decision_reason']!r}")

    started, error = _step(ctx, "run", "jwt-oauth/active/runs",
                           {"plan_id": plan["plan_id"], "candidate_id": chosen.get("candidate_id"),
                            "user_confirmed": True}, _valid_run)
    if started is None:
        s["exact"] = error.startswith(BEFORE_SEND)
        return _outcome(ctx, s, error)
    if started["state"] != "COMPLETED":  # authenticationActiveFailed(run.error); không có result
        s["run"], s["exact"] = f"FAILED:{started.get('error')}", False
        return _outcome(ctx, s, f"RUN_FAILED:{started.get('error')}")
    result = started.get("result") if isinstance(started.get("result"), dict) else None
    s["result"], s["run"] = result, "COMPLETED:no_result"
    if result is not None:
        s["run"], s["sent"] = str(result.get("final_classification")), _sent(result)
        ctx.note(f"run: mechanism={result.get('bug_type')}"
                 f" tested={result.get('tested_variant_ids')}"
                 f" winning={result.get('winning_variant_id')}"
                 f" untested={result.get('untested_variant_ids')} so_request_run={s['sent']}"
                 f" signals={[e.get('observed_signals') for e in result.get('evidence') or []]}")
    if result is None or result.get("final_classification") != "confirmed_bypass":
        return _outcome(ctx, s)  # Confirm Execution không bật: người dùng dừng ở đây

    confirm_path = f"jwt-oauth/active/runs/{started['run_id']}/confirm"
    confirmation, error = _step(ctx, "confirm", confirm_path, None, _valid_confirm)
    if confirmation is None:  # AUTHENTICATION_ACTIVE_FAILED; run.result vẫn còn trên job
        s["exact"] = error.startswith(BEFORE_SEND)
        return _outcome(ctx, s, error)
    s["confirmation"], s["sent"] = confirmation, s["sent"] + _sent(confirmation)
    ctx.note(f"confirm: confirmed={confirmation.get('confirmed')}"
             f" classification={confirmation['classification']} so_request_confirm="
             f"{_sent(confirmation)} replayed="
             f"{[m.get('variant_id') for m in confirmation.get('mutations') or []]}")
    return _outcome(ctx, s)
