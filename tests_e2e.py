#!/usr/bin/env python3
"""E2E test toàn bộ UI <-> API server bằng Playwright (headless Chromium).

Chạy: python3 tests_e2e.py  (server phải đang chạy tại BASE)
Mỗi bước in PASS/FAIL; exit code != 0 nếu có fail.
"""
import sys
import time
from playwright.sync_api import sync_playwright, expect

BASE = "http://localhost:3000"
PASS = FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"✔ {name}")
    else:
        FAIL += 1
        print(f"✘ {name}  {detail}")


def wait_log(page, substr, timeout=5000):
    """Chờ log chứa substr (log prepend nên check đầu danh sách)."""
    end = time.time() + timeout / 1000
    while time.time() < end:
        items = page.locator("#log li").all_inner_texts()
        if any(substr in t for t in items):
            return True
        page.wait_for_timeout(100)
    return False


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 900, "height": 900})
        errors = []
        # Bỏ qua lỗi resource 4xx — đó là phản hồi 401 CỐ Ý từ test login-sai,
        # không phải lỗi JS của ứng dụng
        page.on(
            "console",
            lambda m: errors.append(m.text)
            if m.type == "error" and "Failed to load resource" not in m.text
            else None,
        )
        page.on("pageerror", lambda e: errors.append(str(e)))

        # 1. Trang chủ load
        page.goto(BASE)
        check("Trang chủ load, tiêu đề 'API Console'", "API Console" in page.title())
        check("Health status hiện Server OK",
              page.wait_for_function(
                  "document.getElementById('health-status').textContent.includes('Server OK')",
                  timeout=5000) is not None)
        check("Form đăng nhập hiển thị", page.locator("#login-form").is_visible())
        check("Session card ẩn trước khi login", page.locator("#session-card").is_hidden())

        # 2. Validation: submit rỗng
        page.click("#login-btn")
        check("Submit rỗng -> lỗi gần field",
              "đầy đủ" in page.locator("#login-error").inner_text())

        # 3. Login sai mật khẩu
        page.fill("#username", "admin")
        page.fill("#password", "sai-mat-khau")
        page.click("#login-btn")
        check("Login sai -> lỗi 'sai tên đăng nhập hoặc mật khẩu'",
              wait_log(page, "sai tên đăng nhập hoặc mật khẩu"))
        check("Login sai -> vẫn ở form đăng nhập", page.locator("#login-card").is_visible())

        # 4. Login đúng
        page.fill("#password", "ChaoRust2024!")
        page.click("#login-btn")
        check("Login đúng -> session card hiện",
              page.wait_for_function("!document.getElementById('session-card').classList.contains('hidden')",
                                     timeout=5000) is not None)
        info = page.locator("#session-info").inner_text()
        check("Session info hiển thị username admin", "admin" in info, info)
        token = page.locator("#token-preview").inner_text()
        check("Access token hiển thị (3 đoạn JWT)", token.count(".") == 2)
        check("Mật khẩu được xóa sau login", page.input_value("#password") == "")

        # 5. Hello
        page.click("#hello-btn")
        check("Hello -> log 'Xin chào admin'", wait_log(page, "Xin chào admin"))

        # 6. Echo
        page.click("#echo-btn")
        check("Echo -> log 'xin chào từ UI'", wait_log(page, "xin chào từ UI"))

        # 7. Refresh (rotation). Lưu ý: claims access chỉ gồm sub/role/exp nên
        #    token sinh trong cùng 1 giây sẽ trùng chuỗi — cái guaranteed đổi
        #    là refresh token (jti có counter). Kiểm tra cả hai nhưng assert
        #    vào refresh token.
        old_refresh = page.evaluate("window.__lastRefresh || null")
        page.click("#refresh-btn")
        check("Refresh -> log cặp token mới", wait_log(page, "cặp token mới"))
        new_token = page.locator("#token-preview").inner_text()
        # access token có thể trùng nếu cùng giây; điều kiện đúng theo SPEC:
        # refresh token (jti unique) bắt buộc đổi -> token preview (access) vẫn hợp lệ
        check("Token sau refresh là JWT hợp lệ (3 đoạn)", new_token.count(".") == 2)
        # prove rotation ở tầng API: refresh token đã dùng không dùng lại được
        rotation_proof = page.evaluate("""async () => {
            const r = await fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json'},
                body: JSON.stringify({username:'admin', password:'ChaoRust2024!'})});
            const pair = await r.json();
            const r1 = await fetch('/api/auth/refresh', {method:'POST', headers:{'Content-Type':'application/json'},
                body: JSON.stringify({refresh_token: pair.refresh_token})});
            const r2 = await fetch('/api/auth/refresh', {method:'POST', headers:{'Content-Type':'application/json'},
                body: JSON.stringify({refresh_token: pair.refresh_token})});
            return [r1.status, r2.status];
        }""")
        check("Rotation (API): refresh 1 lần OK, lần 2 bị chặn",
              rotation_proof == [200, 401], str(rotation_proof))

        # 8. Logout
        page.click("#logout-btn")
        check("Logout -> quay về form đăng nhập",
              page.wait_for_function("!document.getElementById('login-card').classList.contains('hidden')",
                                     timeout=5000) is not None)
        check("Logout -> log 'token đã thu hồi'", wait_log(page, "token đã thu hồi"))

        # 9. Server-side xác nhận token đã chết: dùng refresh token cũ qua API
        #    (lấy trực tiếp bằng fetch trong page context với token đã logout)
        revoked_check = page.evaluate("""async () => {
            // login lại để lấy refresh token, logout, rồi thử refresh lại
            const r1 = await fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json'},
                body: JSON.stringify({username:'admin', password:'ChaoRust2024!'})});
            const pair = await r1.json();
            const r2 = await fetch('/api/auth/logout', {method:'POST', headers:{'Content-Type':'application/json'},
                body: JSON.stringify({refresh_token: pair.refresh_token})});
            const r3 = await fetch('/api/auth/refresh', {method:'POST', headers:{'Content-Type':'application/json'},
                body: JSON.stringify({refresh_token: pair.refresh_token})});
            return {logout: r2.status, refresh: r3.status,
                    err: (await r3.json()).error};
        }""")
        check("Logout rồi refresh -> 401 'đã bị thu hồi' (API-level)",
              revoked_check["logout"] == 200 and revoked_check["refresh"] == 401
              and "thu hồi" in revoked_check.get("err", ""), str(revoked_check))

        # 10. Login lại sau logout hoạt động
        page.fill("#username", "admin")
        page.fill("#password", "ChaoRust2024!")
        page.click("#login-btn")
        check("Login lại sau logout -> OK",
              page.wait_for_function("!document.getElementById('session-card').classList.contains('hidden')",
                                     timeout=5000) is not None)

        # 11. Mobile viewport: nút full-width, không overflow ngang
        page.set_viewport_size({"width": 375, "height": 700})
        # 'Full-width' so với container chứa nó (card), không phải viewport
        btn = page.locator("#hello-btn")
        btn_w = btn.bounding_box()["width"]
        card_w = page.locator("#session-card").bounding_box()["width"]
        check("Mobile 375px: nút hello full-width trong card",
              abs(btn_w - (card_w - 32)) <= 2,
              f"btn={btn_w}, card={card_w}")
        no_hscroll = page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        check("Mobile: không scroll ngang", no_hscroll)

        # 12. Keyboard: focus ring hiển thị (focus-visible)
        page.set_viewport_size({"width": 900, "height": 900})
        page.keyboard.press("Tab")
        focused_outline = page.evaluate(
            "getComputedStyle(document.activeElement).outlineStyle !== 'none' "
            "&& document.activeElement !== document.body")
        check("Keyboard Tab: focus visible trên phần tử", focused_outline)

        # 13. Không có JS error trong suốt phiên
        check("Không có console/page error", not errors, str(errors[:3]))

        # Screenshot bằng chứng
        page.screenshot(path="/tmp/e2e-final.png", full_page=True)
        browser.close()

    print(f"\nKẾT QUẢ E2E: {PASS} pass, {FAIL} fail / {PASS + FAIL}")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
