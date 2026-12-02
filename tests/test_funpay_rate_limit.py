import asyncio
import unittest
from datetime import datetime, timezone
from email.utils import format_datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from services import funpay_manager as manager


class RateLimit(Exception):
    status = 429

    def __init__(self, retry_after=None):
        super().__init__("Unexpected response status code 429")
        self.headers = {"Retry-After": retry_after} if retry_after else {}


class FunPayRateLimitTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.now = 1000.0
        self.lock = asyncio.Lock()
        self.old_context = manager._CTX
        manager._CTX = SimpleNamespace(
            get_funpay_op_lock=lambda: self.lock,
            resolve_funpay_golden_key=lambda: "test-key",
            normalize_db_text=lambda value: str(value) if value is not None else None,
        )
        self.old_cooldown = manager._FUNPAY_GLOBAL_COOLDOWN_UNTIL_TS
        self.old_reason = manager._FUNPAY_GLOBAL_COOLDOWN_REASON
        self.old_send = manager._FUNPAY_LAST_SEND_TS
        self.old_cache = manager._FUNPAY_ENGINE_ORDER_CACHE
        manager._FUNPAY_GLOBAL_COOLDOWN_UNTIL_TS = 0
        manager._FUNPAY_LAST_SEND_TS = 0
        manager._FUNPAY_ENGINE_ORDER_CACHE = {}
        self.clock_patch = patch.object(manager, "time", SimpleNamespace(
            monotonic=lambda: self.now,
            time=manager.time.time,
        ))
        self.clock_patch.start()
        self.original_sleep = asyncio.sleep
        self.sleeps = []

        async def sleep(delay):
            self.sleeps.append(delay)
            self.now += delay
            await self.original_sleep(0)

        self.sleep_patch = patch.object(manager.asyncio, "sleep", side_effect=sleep)
        self.sleep_patch.start()

    def tearDown(self):
        self.sleep_patch.stop()
        self.clock_patch.stop()
        manager._CTX = self.old_context
        manager._FUNPAY_GLOBAL_COOLDOWN_UNTIL_TS = self.old_cooldown
        manager._FUNPAY_GLOBAL_COOLDOWN_REASON = self.old_reason
        manager._FUNPAY_LAST_SEND_TS = self.old_send
        manager._FUNPAY_ENGINE_ORDER_CACHE = self.old_cache

    async def test_read_retries_after_server_pause(self):
        read = AsyncMock(side_effect=[RateLimit("180"), "order"])
        result = await manager._funpay_engine_read_async(read, "TEST1234")
        self.assertEqual(result, "order")
        self.assertEqual(read.await_count, 2)
        self.assertEqual(self.sleeps, [180])

    async def test_retry_after_http_date(self):
        header = format_datetime(datetime.fromtimestamp(1900000300, timezone.utc), usegmt=True)
        with patch.object(manager.time, "time", return_value=1900000000):
            manager._funpay_note_rate_limit(RateLimit(header), "test")
        self.assertEqual(manager._FUNPAY_GLOBAL_COOLDOWN_UNTIL_TS, self.now + 300)

    async def test_repeated_429_stops_before_other_lookup_methods(self):
        bot = SimpleNamespace(
            get_order_page=AsyncMock(side_effect=RateLimit()),
            get_chat_page=AsyncMock(),
            get_chat_history=AsyncMock(),
        )
        with self.assertRaises(manager.FunPayRateLimitError):
            await manager._funpay_engine_resolve_order_record_async("TEST1234", bot=bot)
        self.assertEqual(bot.get_order_page.await_count, 2)
        bot.get_chat_page.assert_not_called()
        bot.get_chat_history.assert_not_called()

    async def test_other_read_errors_are_not_retried(self):
        read = AsyncMock(side_effect=ValueError("bad order"))
        with self.assertRaises(ValueError):
            await manager._funpay_engine_read_async(read)
        self.assertEqual(read.await_count, 1)
        self.assertEqual(self.sleeps, [])

    async def test_cancelled_read_is_not_retried(self):
        read = AsyncMock(side_effect=asyncio.CancelledError())
        with self.assertRaises(asyncio.CancelledError):
            await manager._funpay_engine_read_async(read)
        self.assertEqual(read.await_count, 1)

    async def test_waiter_checks_pause_after_acquiring_lock(self):
        await self.lock.acquire()
        entered_at = []

        async def operation():
            async with manager._funpay_operation_guard("queued"):
                entered_at.append(self.now)

        task = asyncio.create_task(operation())
        await self.original_sleep(0)
        manager._funpay_set_global_cooldown(90, "other operation")
        self.lock.release()
        await task
        self.assertEqual(entered_at, [1090])

    async def test_cooldown_extension_is_respected(self):
        manager._funpay_set_global_cooldown(60, "first")

        async def sleep(delay):
            self.now += delay
            if self.now == 1060:
                manager._funpay_set_global_cooldown(30, "extended")

        with patch.object(manager.asyncio, "sleep", side_effect=sleep):
            await manager._funpay_wait_for_global_cooldown_async("test")
        self.assertEqual(self.now, 1090)

    async def test_successful_order_is_cached_without_session_bound_object(self):
        order = SimpleNamespace(
            id="TEST1234", description="CS2 FACEIT", chat_id=123,
            buyer_username="buyer", status="PAID", price=10,
        )
        bot = SimpleNamespace(get_order_page=AsyncMock(return_value=order))
        first = await manager._funpay_engine_resolve_order_record_async("TEST1234", bot=bot)
        second = await manager._funpay_engine_resolve_order_record_async("test1234", bot=bot)
        self.assertEqual(first["chat_id"], second["chat_id"])
        self.assertTrue(second["is_faceit"])
        self.assertIsNone(second["chat_target"])
        self.assertEqual(bot.get_order_page.await_count, 1)
        self.now += manager._FUNPAY_ORDER_CACHE_TTL_SECONDS + 1
        await manager._funpay_engine_resolve_order_record_async("TEST1234", bot=bot)
        self.assertEqual(bot.get_order_page.await_count, 2)

    async def test_send_429_does_not_try_another_send_method(self):
        bot = SimpleNamespace(send_message=AsyncMock(side_effect=RateLimit()), send=AsyncMock())
        with patch.object(manager, "_funpay_engine_resolve_chat_target_async", return_value=None):
            with self.assertRaises(manager.FunPayRateLimitError):
                await manager._funpay_engine_send_message_async(bot, 123, "test", context="test")
        self.assertEqual(bot.send_message.await_count, 1)
        bot.send.assert_not_called()

    async def test_read_before_send_fails_without_retrying_expiring_code(self):
        bot = SimpleNamespace(get_chat_page=AsyncMock(side_effect=RateLimit()), send_message=AsyncMock())
        with self.assertRaises(manager.FunPayRateLimitError):
            await manager._funpay_engine_send_message_async(bot, 123, "code", context="code")
        self.assertEqual(bot.get_chat_page.await_count, 1)
        bot.send_message.assert_not_called()

    async def test_chat_429_never_falls_back_to_legacy_api_and_closes_bot(self):
        bot = object()
        with (
            patch.object(manager, "_funpay_engine_backend_enabled", return_value=True),
            patch.object(manager, "_funpay_engine_build_bot_async", return_value=bot),
            patch.object(manager, "_funpay_engine_send_message_async", side_effect=manager.FunPayRateLimitError("429")),
            patch.object(manager, "_funpay_engine_close_bot_async") as close,
            patch.object(manager, "_funpay_submit_io_job") as legacy,
        ):
            with self.assertRaises(manager.FunPayRateLimitError):
                await manager.funpay_send_chat_message(123, "test")
            close.assert_awaited_once_with(bot)
            legacy.assert_not_called()

    async def test_initial_data_is_sent_once_after_lookup_recovers(self):
        order = SimpleNamespace(
            id="TEST1234", description="CS2 FACEIT", chat_id=123,
            buyer_username="buyer", status="PAID", price=10,
        )
        bot = SimpleNamespace(get_order_page=AsyncMock(side_effect=[RateLimit(), order]))
        with (
            patch.object(manager, "_funpay_engine_backend_enabled", return_value=True),
            patch.object(manager, "_funpay_engine_build_bot_async", return_value=bot),
            patch.object(manager, "_funpay_engine_send_message_async") as send,
            patch.object(manager, "_funpay_engine_close_bot_async") as close,
        ):
            result = await manager.funpay_send_initial_order_message(
                "TEST1234", "test-login", "test-password", "test-email", "test-faceit-password",
            )
        self.assertTrue(result["success"])
        self.assertTrue(result["is_faceit_order"])
        self.assertEqual(send.await_count, 1)
        self.assertEqual(send.call_args.args[1], 123)
        self.assertIn("test-faceit-password", send.call_args.args[2])
        close.assert_awaited_once_with(bot)

    async def test_initial_data_reports_rate_limit_without_chat_not_found(self):
        bot = SimpleNamespace(get_order_page=AsyncMock(side_effect=RateLimit()))
        with (
            patch.object(manager, "_funpay_engine_backend_enabled", return_value=True),
            patch.object(manager, "_funpay_engine_build_bot_async", return_value=bot),
            patch.object(manager, "_funpay_engine_send_message_async") as send,
            patch.object(manager, "_funpay_engine_close_bot_async") as close,
            patch.object(manager, "_funpay_submit_io_job") as legacy,
        ):
            result = await manager.funpay_send_initial_order_message("TEST1234", "test-login", "test-password")
        self.assertIn("HTTP 429", result["error"])
        self.assertNotIn("FunPay debug", result["error"])
        send.assert_not_called()
        legacy.assert_not_called()
        close.assert_awaited_once_with(bot)

    async def test_rental_prefetch_and_send_share_one_engine_lookup(self):
        order = SimpleNamespace(
            id="TEST1234", description="CS2 FACEIT", chat_id=123,
            buyer_username="buyer", status="PAID", price=10,
        )
        bot = SimpleNamespace(get_order_page=AsyncMock(return_value=order))
        with (
            patch.object(manager, "_funpay_engine_backend_enabled", return_value=True),
            patch.object(manager, "_funpay_engine_build_bot_async", return_value=bot),
            patch.object(manager, "_funpay_engine_send_message_async") as send,
            patch.object(manager, "_funpay_engine_close_bot_async"),
            patch.object(manager, "_funpay_submit_io_job") as legacy,
        ):
            record = await manager.funpay_get_order_record("TEST1234")
            result = await manager.funpay_send_initial_order_message("TEST1234", "test-login", "test-password")
        self.assertTrue(record["is_faceit"])
        self.assertTrue(result["success"])
        self.assertEqual(bot.get_order_page.await_count, 1)
        send.assert_awaited_once()
        legacy.assert_not_called()

    async def test_background_worker_defers_requests_during_cooldown(self):
        manager._funpay_set_global_cooldown(120, "test")
        with (
            patch.object(manager.asyncio, "sleep", side_effect=asyncio.CancelledError()),
            patch.object(manager.asyncio, "to_thread") as thread,
            patch.object(manager, "funpay_raise_all_lots") as raise_lots,
        ):
            with self.assertRaises(asyncio.CancelledError):
                await manager.run_funpay_worker()
        thread.assert_not_called()
        raise_lots.assert_not_called()

    async def test_balance_waits_for_shared_cooldown(self):
        manager._funpay_set_global_cooldown(120, "test")

        async def submit(*args):
            self.assertGreaterEqual(self.now, 1120)
            return {"balance": "test"}

        with (
            patch.object(manager, "resolve_funpay_user_agent", return_value="test-agent"),
            patch.object(manager, "_funpay_submit_io_job", side_effect=submit),
        ):
            result = await manager.funpay_get_balance()
        self.assertEqual(result["balance"], "test")


if __name__ == "__main__":
    unittest.main()
