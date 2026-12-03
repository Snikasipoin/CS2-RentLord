import asyncio
import json
import time
import unittest
from html import escape
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

from funpaybotengine.types.enums import Language, SubcategoryType

from services import funpay_manager as manager


class EngineDeliveryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.page = """<html><body data-app-data='{"locale":"ru","csrf-token":"offline","userId":8}'>
            <header><a class="dropdown-toggle user-link"></a><a class="user-link-dropdown" href="/users/8/"></a>
            <img src="/avatar"><div class="user-link-name">seller</div>
            <a class="menu-item-balance"><span class="badge">15 RUB</span></a>
            <a class="menu-item-langs dropdown-toggle"><i class="menu-icon"></i></a></header>
            <h1 class="page-header">Order #TEST1234</h1>
            <div class="param-item"><h5>Category</h5><div><a href="/lots/1/">CS2</a></div></div>
            <div class="param-item"><h5>Short description</h5><div>Steam</div></div>
            <div class="param-item"><h5>Detailed description</h5><div>FACEIT</div></div>
            <div class="param-item"><h5>Total</h5><div>15 RUB</div></div>
            <div class="chat" data-id="123" data-name="buyer"><div class="chat-header"><div class="media-user">
            <div class="media-user-name"><a href="/users/9/">buyer</a></div><img class="img-circle" src="/avatar">
            <div class="media-user-status">online</div></div></div><div class="chat-message-list"></div></div>
            </body></html>"""
        self.calls, self.forms = [], []
        self.response_mode = "success"
        self.runner_locale = "ru"
        self.lock = asyncio.Lock()
        runtime = NS(resolve_funpay_golden_key=lambda: "offline-test",
                     resolve_funpay_user_agent=lambda: "", get_funpay_op_lock=lambda: self.lock,
                     decrypt=lambda _: "test", generate_steam_guard_code=lambda _: ("TEST1", 25),
                     generate_totp_code=lambda _: ("100000", 25))
        for key, value in {
            "_CTX": runtime, "_FUNPAY_BACKEND_MODE": "engine", "_FUNPAY_ENGINE_ORDER_CACHE": {},
            "_FUNPAY_MIN_SEND_INTERVAL_SECONDS": 0, "_FUNPAY_LAST_SEND_TS": 0,
            "_FUNPAY_GLOBAL_COOLDOWN_UNTIL_TS": 0, "_FUNPAY_GLOBAL_COOLDOWN_REASON": "",
            "_DIAGNOSTICS_ACTIVE": False, "_DIAGNOSTICS_NEXT_TS": 0,
            "_FUNPAY_ENGINE_CLIENT": None, "_FUNPAY_ENGINE_CLIENT_LOOP": None,
            "_FUNPAY_ENGINE_CLIENT_IDENTITY": None,
        }.items():
            self.enterContext(patch.object(manager, key, value))
        self.bot = await manager._funpay_engine_build_bot_async()
        self.addAsyncCleanup(manager.shutdown_funpay_engine)
        self.bot._csrf_token = self.bot._phpsessid = "test"
        self.bot._locale, self.bot._currency = Language.RU, "RUB"
        self.bot._userid, self.bot._username = 8, "seller"
        self.bot._session_updated_at = int(time.time())
        self.legacy = self.enterContext(patch.object(manager, "_funpay_submit_io_job"))
        self.enterContext(patch.object(self.bot.session, "make_request", side_effect=self.transport))

    async def transport(self, method, bot, **kwargs):
        self.calls.append((method.method.value, method.url))
        if method.url == "runner/":
            form = json.loads((await method.data(method, bot))["request"])
            self.forms.append(form)
            node, content = form["data"]["node"], form["data"]["content"]
            if self.response_mode == "timeout":
                raise TimeoutError(content)
            if self.response_mode == "wrong_chat":
                node += 1
            if self.response_mode == "different_text":
                content = content.replace("test-login", "test- login")
            html = f'<div class="chat-msg-item" id="message-77"><div class="chat-msg-text">{escape(content)}</div></div>'
            packet = {"objects": [{"type": "chat_node", "id": node, "tag": "tag", "data": {
                "node": {"id": node, "name": "buyer", "silent": False},
                "messages": [{"html": html}], "hasHistory": False,
            }}]} if self.response_mode != "empty" else {}
            raw = json.dumps(packet)
        elif method.url == "orders/TEST1234/":
            raw = self.page
        elif method.url == "account/balance":
            raw = self.page.replace("</body>", '<span class="balances-value">0 ₽</span>'
                                    '<span class="balances-value">12.50 $</span></body>')
        else:
            self.fail(f"Unexpected request to {method.url}")
        result = await method.to_obj(NS(raw_response=raw, executed_as=bot, headers={}))
        return NS(response_obj=result, cookies={}, locale=self.runner_locale if method.url == "runner/" else "ru",
                  url=method.url)

    async def send_initial(self):
        return await manager.funpay_send_initial_order_message(
            "TEST1234", "test-login", "test-password", "test-email", "test-faceit",
            fallback_chat_id=999,
        )

    async def test_real_sdk_order_to_runner_and_response_parser(self):
        record = await manager.funpay_get_order_record("TEST1234")
        self.assertEqual((record["buyer_username"], record["status"], record["price"]), ("buyer", "PAID", "15.0"))
        result = await self.send_initial()
        self.assertEqual(result.get("message_id"), 77, result)
        self.assertEqual(self.calls, [("GET", "orders/TEST1234/"), ("POST", "runner/")])
        self.assertEqual(self.forms[0]["action"], "chat_message")
        self.assertEqual(self.forms[0]["data"]["node"], 123)
        self.assertNotIn("test-faceit", self.forms[0]["data"]["content"])
        self.assertIn("test-login", self.forms[0]["data"]["content"])
        self.legacy.assert_not_called()

    async def test_faceit_and_steam_codes_use_same_verified_chat(self):
        self.page = self.page.replace(">Steam<", ">Steam + FACEIT<")
        self.assertEqual((await self.send_initial()).get("message_id"), 77)
        self.assertIn("test-faceit", self.forms[0]["data"]["content"])
        for kind, token in (("faceit", "100000"), ("steam", "TEST1")):
            result = await manager.funpay_send_code_to_order("TEST1234", kind, "test-login", "s", "f")
            self.assertEqual(result.get("message_id"), 77, result)
            self.assertIn(f"test-login: {token}", self.forms[-1]["data"]["content"])
        self.assertEqual([f["data"]["node"] for f in self.forms], [123] * 3)

    async def test_sdk_locale_mismatch_after_post_does_not_send_twice(self):
        self.runner_locale = "en"
        result = await self.send_initial()
        self.assertEqual(result.get("message_id"), 77, result)
        self.assertEqual(self.calls, [("GET", "orders/TEST1234/"), ("POST", "runner/")])

    async def test_mismatch_refuses_saved_chat(self):
        self.page = self.page.replace("#TEST1234", "#DIFF1234")
        self.assertIn("не совпадает", (await self.send_initial())["error"])
        self.assertEqual(self.forms, [])
        self.legacy.assert_not_called()

    async def test_missing_chat_refuses_saved_chat(self):
        self.page = self.page.replace('data-id="123"', '')
        self.assertIn("нет ID", (await self.send_initial())["error"])
        self.assertEqual(self.forms, [])

    async def test_empty_response_is_not_a_success(self):
        self.response_mode = "empty"
        self.assertIn("не подтверждена", (await self.send_initial())["error"])
        self.assertEqual(len(self.forms), 1)
        self.legacy.assert_not_called()

    async def test_probe_is_read_only_without_opt_in_or_verified_buyer(self):
        for buyer, send in (("buyer", False), ("other", True)):
            result = await manager.funpay_probe_order_chat("TEST1234", buyer, send=send)
            self.assertIn("не отправлено", result)
            self.assertEqual(self.forms, [])
        result = await manager.funpay_probe_order_chat("TEST1234", "Buyer", send=True)
        self.assertIn("message_id=77", result)
        self.assertEqual(len(self.forms), 1)
        self.assertEqual(self.forms[0]["data"]["content"], "Проверка связи по заказу TEST1234. Отвечать не нужно.")

    async def test_timeout_does_not_repeat_notification_or_leak_body(self):
        self.response_mode = "timeout"
        with self.assertRaises(RuntimeError) as caught:
            await manager.funpay_send_chat_message(123, "test-sensitive-content")
        self.assertNotIn("test-sensitive-content", str(caught.exception))
        self.assertEqual(len(self.forms), 1)
        self.legacy.assert_not_called()

    async def test_unrelated_runner_echo_is_not_confirmation(self):
        for mode in ("wrong_chat", "different_text"):
            self.response_mode = mode
            with self.subTest(mode=mode):
                result = await self.send_initial()
                self.assertIn("не подтвердил", result["error"])
        self.assertEqual(len(self.forms), 2)
        self.legacy.assert_not_called()

    async def test_known_refund_never_delivers_credentials(self):
        self.page = self.page.replace("#TEST1234</h1>", '#TEST1234<span class="text-warning">refund</span></h1>')
        self.assertIn("возвращён", (await self.send_initial())["error"])
        result = await manager.funpay_send_code_to_order("TEST1234", "steam", "login", "test")
        self.assertIn("возвращён", result["error"])
        self.assertEqual(self.forms, [])
        self.legacy.assert_not_called()

    async def test_balance_preserves_all_six_fields(self):
        balance = NS(total_rub=11, withdrawable_rub=1, total_usd=22, withdrawable_usd=2,
                     total_eur=33, withdrawable_eur=3)
        with patch.object(self.bot, "get_offer_page", return_value=NS(user_balance=balance)) as offer:
            result = await manager.funpay_get_balance(detailed=True)
        self.assertEqual(tuple(vars(result["balance"]).values()), (11, 1, 22, 2, 33, 3))
        offer.assert_awaited_once()
        self.legacy.assert_not_called()

    async def test_balance_429_does_not_repeat_or_enqueue_another_press(self):
        error = RuntimeError("HTTP 429")
        error.status = 429
        with patch.object(self.bot, "get_transactions_page", side_effect=error) as wallet:
            for _ in range(2):
                result = await manager.funpay_get_balance()
                self.assertIn("429", result["error"])
            wallet.assert_awaited_once()
        self.legacy.assert_not_called()

    async def test_real_wallet_parser_no_offer_or_rental(self):
        result = await manager.funpay_get_balance()
        self.assertEqual(result.get("wallet"), {"RUB": 0, "USD": 12.5}, result)
        self.assertEqual(self.calls, [("GET", "account/balance")])

    async def test_wallet_timeout_without_suggesting_a_new_lot(self):
        with patch.object(self.bot, "get_transactions_page", side_effect=TimeoutError("secret")):
            result = await manager.funpay_get_balance()
        self.assertIn("/account/balance", result["error"])
        self.assertIn("таймаут", result["error"])
        self.assertNotIn("FUNPAY_BALANCE_LOT_ID", result["error"])
        self.assertNotIn("secret", result["error"])

    async def test_cold_session_timeout_is_not_reported_as_wallet_timeout(self):
        self.bot._session_updated_at = 0
        with patch.object(self.bot, "update", side_effect=TimeoutError()), patch.object(self.bot, "get_transactions_page") as wallet:
            result = await manager.funpay_get_balance()
        wallet.assert_not_called()
        self.assertIn("главная страница", result["error"])

    async def test_diagnostics_without_sales_and_no_mutations(self):
        counters = NS(orders_counters=NS(data=NS(sales=0)), chat_counter=NS(data=NS(counter=0)))
        b = NS(**{field: 0 for suffix in ("rub", "usd", "eur")
                  for field in (f"total_{suffix}", f"withdrawable_{suffix}")})
        with (patch.object(self.bot, "update"), patch.object(self.bot, "runner_request", return_value=counters) as runner,
              patch.object(self.bot, "get_profile_page", return_value=NS(user_id=8, offers=None)),
              patch.object(self.bot, "get_offer_page", return_value=NS(user_balance=b)),
              patch.object(self.bot, "send_message") as send, patch.object(self.bot, "raise_offers") as raise_offers):
            report = await manager.funpay_connection_diagnostics()
            again = await manager.funpay_connection_diagnostics()
        self.assertEqual(report.count(": OK"), 5, report)
        self.assertIn("продаж: 0", report)
        self.assertIn("не выполнялись", report)
        self.assertNotIn("offline-test", report)
        self.assertIn("Запросов не было", again)
        self.assertEqual([o.type for o in runner.await_args.kwargs["objects_to_request"]], ["orders_counters", "chat_counter"])
        send.assert_not_awaited()
        raise_offers.assert_not_awaited()

    async def test_diagnostics_stops_after_timeout_or_rate_limit(self):
        limited = RuntimeError("sensitive")
        limited.status = 429
        for error in (TimeoutError("sensitive"), limited):
            with (patch.object(self.bot, "update", side_effect=error) as update,
                  patch.object(manager, "_DIAGNOSTICS_NEXT_TS", 0)):
                report = await manager.funpay_connection_diagnostics()
                update.assert_awaited_once()
                self.assertEqual(report.count("пропущено"), 4)
                self.assertNotIn("sensitive", report)
                self.assertFalse(manager._DIAGNOSTICS_ACTIVE)
        self.assertGreater(manager._FUNPAY_GLOBAL_COOLDOWN_UNTIL_TS, time.monotonic())
        self.assertEqual(self.calls, [])

    async def test_no_network_for_missing_key_or_malformed_agent(self):
        with patch.object(manager, "resolve_funpay_golden_key", return_value=""):
            self.assertIn("не задан", await manager.funpay_connection_diagnostics())
        with patch.object(manager, "resolve_funpay_user_agent", return_value="bad\r\nsecret"):
            report = await manager.funpay_connection_diagnostics()
            self.assertIn("формата User-Agent", report)
            self.assertNotIn("secret", report)
        self.assertEqual(self.calls, [])

    async def test_worker_does_not_warm_unused_legacy_session(self):
        with (patch.object(manager, "_FUNPAY_SESSION_REFRESH_NEXT_RUN_TS", 1),
              patch.object(manager, "get_funpay_auto_raise_enabled", return_value=False),
              patch.object(manager.asyncio, "to_thread") as sync,
              patch.object(manager.asyncio, "sleep", side_effect=asyncio.CancelledError)):
            with self.assertRaises(asyncio.CancelledError):
                await manager.run_funpay_worker()
        sync.assert_not_called()

    async def test_raise_uses_only_own_active_offer_categories(self):
        offers = SubcategoryType.OFFERS
        category = NS(id=5, name="game", subcategories=[NS(id=10, type=offers), NS(id=11, type=offers)])
        profile = NS(user_id=self.bot.userid, offers={offers: {10: [Mock()], 11: []}})
        with (patch.object(self.bot, "get_profile_page", return_value=profile),
              patch.object(self.bot.storage, "get_categories", return_value=[category]),
              patch.object(self.bot, "raise_offers", return_value=NS(error=False)) as raise_offers,
              patch.object(manager, "_FUNPAY_AUTO_RAISE_ROTATION_OFFSET", 0)):
            result = await manager.funpay_raise_all_lots()
        self.assertEqual(result.get("processed_categories"), 1, result)
        raise_offers.assert_awaited_once_with(5, 10)
        self.legacy.assert_not_called()
