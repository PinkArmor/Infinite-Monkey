"""Sinh bộ ca có nhãn của mục B (tám họ, lab cục bộ) ra cases/B_<họ>.csv.

Chạy MỘT lần trước khi đo: `python docs/do-luong/2026-12-07/scripts/make_cases_b.py`.
Nhãn lấy từ mã nguồn lab (cột can_cu_nhan), không lấy từ đầu ra của hệ thống.
Request của mỗi ca là request BÌNH THƯỜNG mà người kiểm thử chụp được trong Burp trước
khi chạy phép thử; hệ thống tự sinh mọi biến thể tấn công.

Quy tắc cột `mau` (chốt trước khi đo):
  ngoai-mau  = tệp lab chứa tuyến được commit lần đầu SAU commit cuối cùng sửa dịch vụ của
               họ đó, và tuyến không xuất hiện trong test, script hay bộ đánh giá của họ đó;
  in-sample  = mọi trường hợp còn lại.
"""

import csv
import json
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "cases"
COLUMNS = [
    "ma_ca",
    "ho",
    "lab",
    "cong",
    "phuong_thuc",
    "tuyen",
    "headers",
    "body",
    "chuan_bi",
    "vi_tri_input",
    "nhan",
    "mau",
    "can_cu_nhan",
    "ghi_chu",
]
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
JSON_CT = {"Content-Type": "application/json"}
XML_CT = {"Content-Type": "application/xml"}


def row(ma, ho, lab, cong, method, tuyen, nhan, mau, can_cu, **kw):
    return {
        "ma_ca": ma,
        "ho": ho,
        "lab": lab,
        "cong": cong,
        "phuong_thuc": method,
        "tuyen": tuyen,
        "headers": json.dumps(kw.get("headers", {}), ensure_ascii=False),
        "body": kw.get("body", ""),
        "chuan_bi": kw.get("chuan_bi", ""),
        "vi_tri_input": kw.get("vi_tri", ""),
        "nhan": nhan,
        "mau": mau,
        "can_cu_nhan": can_cu,
        "ghi_chu": kw.get("ghi_chu", ""),
    }


def xss():
    lab, sql = "labs/xss/service.py", "labs/sql_injection.py"
    pos = [
        ("/xss/html?q=seed", f"{lab}:17-22 phản chiếu thô vào thân HTML", ""),
        ("/xss/attr?q=seed", f"{lab}:25-30 phản chiếu thô vào thuộc tính nháy kép", ""),
        ("/xss/js?q=seed", f"{lab}:33-38 phản chiếu thô vào chuỗi JavaScript nháy đơn", ""),
        (
            "/xss/filter/strip-script?q=seed",
            f"{lab}:61-70 chỉ gỡ thẻ script một lần, thẻ khác kèm trình xử lý sự kiện vẫn qua",
            "nhãn theo đọc mã, kiểm lại bằng trình duyệt ở cases/B_xss_kiem_nhan.txt",
        ),
        (
            "/xss/filter/block-onerror?q=seed",
            f"{lab}:73-88 chỉ chặn từ onerror, thẻ script vẫn qua",
            "nhãn theo đọc mã, kiểm lại bằng trình duyệt ở cases/B_xss_kiem_nhan.txt",
        ),
        (
            "/xss/filter/js-string?q=seed",
            f"{lab}:103-109 thoát nháy đơn và gạch chéo ngược nhưng không chặn </script>",
            "nhãn theo đọc mã, kiểm lại bằng trình duyệt ở cases/B_xss_kiem_nhan.txt",
        ),
    ]
    rows = [
        row(f"B-XSS-P{i:02d}", "xss", "labs.xss.service", 9001, "GET", t, "duong",
            "in-sample", c, vi_tri="query q", ghi_chu=g)
        for i, (t, c, g) in enumerate(pos, 1)
    ]
    rows.append(row("B-XSS-P07", "xss", "labs.xss.service", 9001, "POST", "/xss/form",
                    "duong", "in-sample", f"{lab}:120-131 phản chiếu thô trường form name",
                    headers=FORM, body="name=alice", vi_tri="form name"))
    rows.append(row("B-XSS-P08", "xss", "labs.sql_injection", 9009, "GET",
                    "/vulnerable/echo?msg=hello", "duong", "ngoai-mau",
                    f"{sql}:128-130 phản chiếu thô vào thẻ h2", vi_tri="query msg",
                    ghi_chu="lab commit 848a3fb (06/12) sau lần sửa cuối của dịch vụ XSS (01/12)"))
    neg = [
        ("labs.xss.service", 9001, "/xss/encoded?q=seed", "in-sample",
         f"{lab}:41-46 html.escape toàn bộ", "query q"),
        ("labs.xss.service", 9001, "/xss/filter/escape-angle?q=seed", "in-sample",
         f"{lab}:49-58 thoát dấu < > trong ngữ cảnh nút văn bản", "query q"),
        ("labs.xss.service", 9001, "/xss/filter/attribute-double-quote?q=seed", "in-sample",
         f"{lab}:91-100 thoát nháy kép trong thuộc tính nháy kép", "query q"),
        ("labs.xss.service", 9001, "/xss/none?q=seed", "in-sample",
         f"{lab}:112-117 không phản chiếu input", "query q"),
        ("labs.sql_injection", 9009, "/patched/echo?msg=hello", "ngoai-mau",
         f"{sql}:133-134 html.escape", "query msg"),
        ("labs.sql_injection", 9009, "/patched/search?category=Gifts", "ngoai-mau",
         f"{sql}:74-80,117-125 giá trị được html.escape, truy vấn tham số hóa", "query category"),
    ]
    rows += [
        row(f"B-XSS-N{i:02d}", "xss", m, p, "GET", t, "am", mau, c, vi_tri=v)
        for i, (m, p, t, mau, c, v) in enumerate(neg, 1)
    ]
    return rows


def ssti():
    gw = "labs/ssti/gateway/main.py"
    rows = [
        row("B-SSTI-P01", "ssti", "labs/ssti gateway (Jinja2)", 9002, "GET",
            "/ssti/jinja?message=hi", "duong", "in-sample",
            f"{gw}:51-58 và app/services/ssti_engines.py:12-27 đánh giá biểu thức Jinja2",
            vi_tri="query message",
            ghi_chu="tuyến chỉ đánh giá đúng chuỗi probe cố định; đường dẫn và probe nằm sẵn "
                    "trong app/services/ssti_lab_sheet.py"),
        row("B-SSTI-P02", "ssti", "labs/ssti gateway (ERB)", 9002, "GET",
            "/ssti/erb?preview=hi", "duong", "in-sample",
            f"{gw}:76-78 và labs/ssti/ruby/erb_lab.rb đánh giá biểu thức ERB",
            vi_tri="query preview",
            ghi_chu="tuyến chỉ đánh giá đúng chuỗi probe cố định; đường dẫn và probe nằm sẵn "
                    "trong app/services/ssti_lab_sheet.py"),
    ]
    neg = [
        ("labs.xss.service", 9001, "/xss/encoded?q=hi", "in-sample",
         "labs/xss/service.py:41-46 không có bộ template, giá trị được html.escape", "query q"),
        ("labs.xss.service", 9001, "/xss/none?q=hi", "in-sample",
         "labs/xss/service.py:112-117 không phản chiếu, không có bộ template", "query q"),
        ("labs.xss.service", 9001, "/xss/html?q=hi", "in-sample",
         "labs/xss/service.py:17-22 phản chiếu thô nhưng không qua bộ template nào", "query q"),
        ("labs.sql_injection", 9009, "/patched/echo?msg=hi", "ngoai-mau",
         "labs/sql_injection.py:133-134 html.escape, không có bộ template", "query msg"),
        ("labs.sql_injection", 9009, "/vulnerable/echo?msg=hi", "ngoai-mau",
         "labs/sql_injection.py:128-130 phản chiếu thô, không có bộ template", "query msg"),
        ("labs.sql_injection", 9009, "/patched/search?category=Gifts", "ngoai-mau",
         "labs/sql_injection.py:117-125 truy vấn tham số hóa, không có bộ template",
         "query category"),
    ]
    rows += [
        row(f"B-SSTI-N{i:02d}", "ssti", m, p, "GET", t, "am", mau, c, vi_tri=v,
            ghi_chu="lab SSTI không có tuyến đã vá; ca âm là tuyến lành tính cùng hình dạng")
        for i, (m, p, t, mau, c, v) in enumerate(neg, 1)
    ]
    return rows


def os_command_injection():
    labs = [
        ("9003", "labs.command_injection", 9003, "ci_lab=authorized",
         {"query": "storeId", "form": "storeId", "json": "storeId"},
         "labs/command_injection.py", "lab phát triển"),
        ("9004", "labs.command_injection_holdout", 9004, "ci_holdout=authorized",
         {"query": "ref", "form": "assetTag", "json": "itemCode"},
         "labs/command_injection_holdout.py",
         "lab holdout cùng commit với dịch vụ, đã từng đo và công bố ở README"),
        ("9005", "labs.command_injection_windows", 9005, "ci_windows=authorized",
         {"query": "ref", "form": "assetTag", "json": "itemCode"},
         "labs/command_injection_windows.py", "cmd.exe qua WSL interop"),
    ]
    rows = []
    for tag, module, port, cookie, names, source, note in labs:
        for vulnerable in (True, False):
            for blind in (False, True):
                for kind in ("query", "form", "json"):
                    name = names[kind]
                    path = ("/vulnerable/" if vulnerable else "/patched/") + (
                        "blind/" if blind else ""
                    ) + kind
                    headers = {"Cookie": cookie}
                    body = ""
                    method = "POST"
                    if kind == "query":
                        method = "GET"
                        path += f"?{name}=item42"
                    elif kind == "form":
                        headers.update(FORM)
                        body = f"{name}=item42"
                    else:
                        headers.update(JSON_CT)
                        body = json.dumps({name: "item42"}, separators=(",", ":"))
                    code = f"B-CMD-{tag}-{'P' if vulnerable else 'N'}-" + (
                        "blind-" if blind else ""
                    ) + kind
                    basis = (
                        f"{source}: lệnh ghép chuỗi chạy qua shell"
                        if vulnerable
                        else f"{source}: tuyến đã vá, không ghép chuỗi vào shell"
                    )
                    rows.append(row(code, "os_command_injection", module, port, method,
                                    path, "duong" if vulnerable else "am", "in-sample",
                                    basis, headers=headers, body=body,
                                    vi_tri=f"{kind} {name}", ghi_chu=note))
    return rows


XML_BODIES = [
    ("x1", '<?xml version="1.0"?>\n<message><text>hello</text></message>',
     "mẫu trong docs/xxe_active_testing.md"),
    ("x2", '<?xml version="1.0" encoding="UTF-8"?>\n<order><customer><name>alice</name>'
           "</customer><note>deliver</note></order>", "phần tử lồng hai tầng"),
    ("x3", '<?xml version="1.0"?>\n<stockCheck store="1"><productId>42</productId>'
           "</stockCheck>", "có thuộc tính"),
    ("x4", '<?xml version="1.0"?>\n<feed><item>first</item><item>second</item>'
           "<item>third</item></feed>", "ba phần tử anh em cùng tên"),
    ("x5", "<profile>\n  <displayName>bob</displayName>\n  <bio>tester</bio>\n</profile>",
     "không có khai báo XML, có thụt dòng"),
]


def xxe():
    rows = []
    for vulnerable in (True, False):
        for tag, body, note in XML_BODIES:
            rows.append(row(
                f"B-XXE-{'P' if vulnerable else 'N'}-{tag}", "xxe", "labs.xxe", 9006, "POST",
                "/vulnerable/xml" if vulnerable else "/patched/xml",
                "duong" if vulnerable else "am", "in-sample",
                "labs/xxe.py:80-86 bật thực thể ngoài" if vulnerable
                else "labs/xxe.py:89-98 từ chối DOCTYPE/ENTITY, tắt thực thể ngoài",
                headers=XML_CT, body=body, vi_tri="thân XML",
                ghi_chu=f"lab chỉ có MỘT cặp tuyến; năm ca khác nhau ở dạng thân XML ({note})"))
    return rows


def jwt_oauth():
    src = "labs/jwt_oauth.py"
    authorize = ("?client_id=demo-client&redirect_uri=http%3A%2F%2F127.0.0.1%3A9007%2Fpatched"
                 "%2Foauth%2Fcallback&response_type=code&state=s1")
    callback = "?code=lab-auth-code-123&state=lab-valid-csrf-state"
    token_body = ("grant_type=authorization_code&code=lab-auth-code-123&scope=openid%20profile"
                  "&code_verifier=lab-pkce-verifier-xyz")
    specs = [
        ("alg-none", "GET", "/{v}/jwt/alg-none/admin", "jwt:strong_user_jwt", "",
         f"{src}:123-146 chấp nhận alg none", f"{src}:149-164 bắt buộc HS256 và chữ ký hợp lệ",
         "header Authorization", "jwt:strong_user_jwt"),
        ("unverified", "GET", "/{v}/jwt/unverified/admin", "jwt:strong_user_jwt", "",
         f"{src}:167-176 không kiểm chữ ký", f"{src}:179-181 kiểm chữ ký",
         "header Authorization", "jwt:strong_user_jwt"),
        ("weak-hmac", "GET", "/{v}/jwt/weak-hmac/admin", "jwt:weak_user_jwt", "",
         f"{src}:184-199 khóa HS256 yếu", f"{src}:202-204 khóa mạnh",
         "header Authorization", "jwt:strong_user_jwt"),
        ("kid", "GET", "/{v}/jwt/kid/admin", "jwt:kid_user_jwt", "",
         f"{src}:207-231 kid dẫn tới tệp khóa tùy ý", f"{src}:234-251 chỉ nhận kid default",
         "header Authorization", "jwt:kid_user_jwt"),
        ("authorize", "GET", "/{v}/oauth/authorize" + authorize, "", "",
         f"{src}:254-268 nhận mọi redirect_uri, response_type, scope, không cần state",
         f"{src}:271-294 kiểm client, redirect_uri, response_type, state, scope",
         "query", ""),
        ("callback", "GET", "/{v}/oauth/callback" + callback, "", "",
         f"{src}:297-304 bỏ qua state", f"{src}:307-313 kiểm state", "query", ""),
        ("token", "POST", "/{v}/oauth/token", "reset", token_body,
         f"{src}:316-349 không kiểm PKCE, cấp mọi scope, mã dùng lại được",
         f"{src}:352-391 kiểm code_verifier, scope, mã dùng một lần", "form", "reset"),
    ]
    rows = []
    for vulnerable in (True, False):
        for name, method, path, prep_v, body, basis_v, basis_p, where, prep_p in specs:
            headers = dict(FORM) if body else {}
            prep = prep_v if vulnerable else prep_p
            if prep.startswith("jwt:"):
                headers["Authorization"] = "Bearer {" + prep.split(":", 1)[1] + "}"
            rows.append(row(
                f"B-JWT-{'P' if vulnerable else 'N'}-{name}", "jwt_oauth", "labs.jwt_oauth",
                9007, method, path.format(v="vulnerable" if vulnerable else "patched"),
                "duong" if vulnerable else "am", "in-sample",
                basis_v if vulnerable else basis_p, headers=headers, body=body,
                chuan_bi=prep, vi_tri=where,
                ghi_chu="token lấy từ GET /tokens/demo ngay trước khi chụp; "
                        "POST /reset trước mỗi ca"))
    return rows


def context_access():
    src = "labs/context_access.py"
    specs = [
        ("checkout", "POST", "/{v}/context/checkout/confirm", JSON_CT,
         '{"step":1,"cart_id":"cart-1"}', f"{src}:50-67 bỏ qua bước xác minh",
         f"{src}:70-80 luôn từ chối"),
        ("cancel", "POST", "/{v}/context/order/cancel", JSON_CT,
         '{"state":"shipped","status":"shipped","action":"cancel"}',
         f"{src}:83-104 tin trạng thái do client gửi", f"{src}:107-117 luôn từ chối"),
        ("referer", "GET", "/{v}/context/referer/export",
         {"Referer": "https://user.example/profile"}, "",
         f"{src}:120-135 tin Referer và X-Forwarded-For", f"{src}:138-144 luôn từ chối"),
        ("override", "POST", "/{v}/context/override/finalize",
         {"X-Original-URL": "/public/info"}, "",
         f"{src}:147-155 và :25-47 đổi phương thức hoặc header ghi đè URL",
         f"{src}:158-167 luôn từ chối"),
        ("trust", "POST", "/{v}/context/trust/claim", JSON_CT,
         '{"verified":false,"approved":false,"tier":"free","fee_waived":false}',
         f"{src}:170-193 tin thuộc tính do client gửi", f"{src}:196-205 luôn từ chối"),
    ]
    rows = []
    for vulnerable in (True, False):
        for name, method, path, headers, body, basis_v, basis_p in specs:
            rows.append(row(
                f"B-CTX-{'P' if vulnerable else 'N'}-{name}", "context_access_control",
                "labs.context_access", 9008, method,
                path.format(v="vulnerable" if vulnerable else "patched"),
                "duong" if vulnerable else "am", "in-sample",
                basis_v if vulnerable else basis_p, headers=headers, body=body,
                vi_tri="thân JSON hoặc header",
                ghi_chu="request nền lấy từ tests/test_context_access_active.py; tuyến đã vá "
                        "từ chối mọi request"))
    return rows


def authentication_logic():
    doc = "docs/authentication_manual_checklist.md"
    pos = [
        ("php-a", "POST", "/php/login", FORM, "username=shop-empty&password=",
         "auth:php-reset;auth:php-register-empty",
         "runtimes/php/lab.php:99-110 null == chuỗi rỗng (PHP-LOGIN-EMPTY)", f"{doc} mục 1"),
        ("php-b", "POST", "/php/login", JSON_CT, '{"username":"avc","password":"avc"}',
         "auth:php-reset",
         "runtimes/php/lab.php:112-122,340-348 thân rỗng, null === null (PHP-LOGIN-NULL)",
         f"{doc} mục 2"),
        ("node", "POST", "/node/api/register/verify", JSON_CT,
         '{"email":"user@lab.test","emailVerified":true,"code":"123456"}', "",
         'runtimes/node/server.js:34-63 emailVerified == true nhận chuỗi "1"', f"{doc} mục 3"),
        ("java", "POST", "/java/api/payment", JSON_CT, '{"amount":100}', "",
         'runtimes/java/AuthLab.java:39-59 Jackson ép chuỗi "0" thành số', f"{doc} mục 4"),
        ("go", "POST", "/go/api/change-email", JSON_CT,
         '{"new_email":"other@lab.test","require_reauth":true,"current_password":"password123"}',
         "auth:go-reset", "runtimes/go/main.go:45-60 thiếu require_reauth thành false",
         f"{doc} mục 5"),
        ("ruby", "POST", "/ruby/session/remember", FORM, "remember_me=false", "",
         "runtimes/ruby/server.rb:30-35,60-63 mảng form bị coi là truthy", f"{doc} mục 7"),
        ("core", "POST", "/login", dict(FORM, Accept="text/plain"),
         "username=empty-secret&password=", "auth:core-reset",
         "labs/authentication/service.py:175-181 thiếu trường password vẫn đăng nhập khi "
         "mật khẩu lưu rỗng (parser-empty-login)", "kịch bản console parser-empty-login"),
    ]
    rows = [
        row(f"B-AUTH-P-{name}", "authentication_logic", "labs/authentication (gateway)", 9010,
            method, path, "duong", "in-sample", basis, headers=headers, body=body,
            chuan_bi=prep, vi_tri="thân request",
            ghi_chu=f"request nền là 'Luồng bình thường' của {note}")
        for name, method, path, headers, body, prep, basis, note in pos
    ]
    neg = [
        ("pay", "labs/authentication (gateway)", 9010, "POST", "/pay",
         dict(FORM, Cookie="session={auth_session}"), "amount=10",
         "auth:core-reset;auth:core-login-alice", "in-sample",
         "labs/authentication/service.py:215-228 kiểm phiên đúng, không so sánh lỏng"),
        ("account", "labs/authentication (gateway)", 9010, "GET", "/account",
         {"Cookie": "session={auth_session}", "Accept": "text/plain"}, "",
         "auth:core-reset;auth:core-login-alice", "in-sample",
         "labs/authentication/service.py:140-147 kiểm phiên đúng"),
        ("oauth-token", "labs.jwt_oauth", 9007, "POST", "/patched/oauth/token", FORM,
         "grant_type=authorization_code&code=lab-auth-code-123&scope=openid%20profile"
         "&code_verifier=lab-pkce-verifier-xyz", "reset", "ngoai-mau",
         "labs/jwt_oauth.py:352-391 tuyến đã vá"),
        ("oauth-callback", "labs.jwt_oauth", 9007, "GET",
         "/patched/oauth/callback?code=lab-auth-code-123&state=lab-valid-csrf-state", {}, "",
         "", "ngoai-mau", "labs/jwt_oauth.py:307-313 tuyến đã vá"),
        ("ctx-trust", "labs.context_access", 9008, "POST", "/patched/context/trust/claim",
         JSON_CT, '{"verified":false,"approved":false,"tier":"free","fee_waived":false}', "",
         "ngoai-mau", "labs/context_access.py:196-205 tuyến đã vá"),
        ("ctx-checkout", "labs.context_access", 9008, "POST",
         "/patched/context/checkout/confirm", JSON_CT, '{"step":1,"cart_id":"cart-1"}', "",
         "ngoai-mau", "labs/context_access.py:70-80 tuyến đã vá"),
    ]
    rows += [
        row(f"B-AUTH-N-{name}", "authentication_logic", lab, port, method, path, "am", mau,
            basis, headers=headers, body=body, chuan_bi=prep, vi_tri="thân request",
            ghi_chu="lab Authentication không có tuyến đã vá; ca âm là tuyến kiểm đúng của "
                    "chính lab hoặc tuyến đã vá của lab khác có cùng hình dạng request")
        for name, lab, port, method, path, headers, body, prep, mau, basis in neg
    ]
    return rows


def authorization_logic():
    src = "labs/authorization/service.py"
    cookie = {"Cookie": "session=alice-lab"}
    pos = [
        ("idor", "GET", "/idor/orders?id=1337", f"{src}:240-246 không kiểm chủ sở hữu"),
        ("array", "GET", "/array/documents?document_id=2337",
         f"{src}:248-265 kiểm phần tử đầu, trả phần tử cuối của mảng"),
        ("hpp", "GET", "/hpp/messages?message_id=3337",
         f"{src}:267-283 tham số lặp: kiểm giá trị đầu, trả giá trị cuối"),
        ("method", "GET", "/method/reports/4337", f"{src}:285-292 POST không kiểm chủ sở hữu"),
        ("override", "POST", "/override/receipts/5337",
         f"{src}:294-321 ghi đè phương thức bỏ qua kiểm chủ sở hữu"),
    ]
    rows = [
        row(f"B-AUTHZ-P-{name}", "authorization_logic", "labs.authorization.service", 9020,
            method, path, "duong", "in-sample", basis, headers=cookie,
            vi_tri="định danh đối tượng",
            ghi_chu="request nền: Alice đọc đối tượng của chính mình; năm tiền tố đường dẫn "
                    "này nằm sẵn trong app/services/authorization_active_service.py")
        for name, method, path, basis in pos
    ]
    rows += [
        row(f"B-AUTHZ-N-{name}", "authorization_logic", "labs.authorization.service", 9020,
            "GET", f"/account/{name}", "am", "in-sample",
            f"{src}:165-204 trang tĩnh của chính Alice, request không mang định danh đối tượng",
            headers=cookie, vi_tri="không có",
            ghi_chu="lab Authorization không có tuyến đã vá và chính sách đích chỉ cho cổng "
                    "9020; ca âm là trang lành tính của chính lab")
        for name in ("orders", "documents", "messages", "reports", "receipts")
    ]
    return rows


FAMILIES = {
    "xss": xss,
    "ssti": ssti,
    "os_command_injection": os_command_injection,
    "xxe": xxe,
    "authentication_logic": authentication_logic,
    "jwt_oauth": jwt_oauth,
    "authorization_logic": authorization_logic,
    "context_access_control": context_access,
}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for name, build in FAMILIES.items():
        rows = build()
        ids = [r["ma_ca"] for r in rows]
        assert len(ids) == len(set(ids)), name
        with (OUT / f"B_{name}.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
        pos = sum(r["nhan"] == "duong" for r in rows)
        print(f"{name}: {len(rows)} ca, {pos} dương, {len(rows) - pos} âm")


if __name__ == "__main__":
    main()
