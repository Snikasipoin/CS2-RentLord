import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from requests.exceptions import ConnectTimeout, ReadTimeout

from services import funpay_manager as manager


class FunPayConnectionTests(unittest.TestCase):
    def setUp(self):
        self.wait = patch.object(manager, "_funpay_wait_for_global_cooldown_sync").start()
        self.sleep = patch.object(manager.time, "sleep").start()
        self.addCleanup(patch.stopall)

    def test_connection_recovers_on_second_read(self):
        read = Mock(side_effect=[ConnectTimeout("test timeout"), "balance"])
        self.assertEqual(manager._funpay_call_with_retry_sync(read, retry_network=True), "balance")
        self.assertEqual(read.call_count, 2)
        self.sleep.assert_called_once()

    def test_persistent_timeout_has_only_two_attempts(self):
        read = Mock(side_effect=ConnectTimeout("test timeout"))
        with self.assertRaises(ConnectTimeout):
            manager._funpay_call_with_retry_sync(read, retry_network=True)
        self.assertEqual(read.call_count, 2)

    def test_network_retry_requires_explicit_opt_in(self):
        send = Mock(side_effect=ConnectTimeout("test timeout"))
        with self.assertRaises(ConnectTimeout):
            manager._funpay_call_with_retry_sync(send)
        self.assertEqual(send.call_count, 1)

    def test_parse_errors_are_not_retried(self):
        read = Mock(side_effect=ValueError("invalid balance page"))
        with self.assertRaises(ValueError):
            manager._funpay_call_with_retry_sync(read, retry_network=True)
        self.assertEqual(read.call_count, 1)

    def test_account_init_retries_and_caches_only_loaded_account(self):
        account = SimpleNamespace(get=Mock(side_effect=[ConnectTimeout(), None]))
        with (
            patch.object(manager, "_FUNPAY_ACCOUNT_CACHE", {}),
            patch.object(manager, "_funpay_build_account_sync", return_value=account) as build,
        ):
            first = manager._funpay_build_loaded_account_sync("test-key")
            second = manager._funpay_build_loaded_account_sync("test-key")
        self.assertIs(first, second)
        self.assertEqual(account.get.call_count, 2)
        self.assertEqual(build.call_count, 1)

    def test_failed_account_init_does_not_cache_account(self):
        account = SimpleNamespace(get=Mock(side_effect=ConnectTimeout()))
        with (
            patch.object(manager, "_FUNPAY_ACCOUNT_CACHE", {}) as cache,
            patch.object(manager, "_funpay_build_account_sync", return_value=account),
        ):
            with self.assertRaises(ConnectTimeout):
                manager._funpay_build_loaded_account_sync("test-key")
            self.assertEqual(cache, {})

    def test_balance_network_failure_does_not_scan_lots(self):
        for error in (ConnectTimeout(), ReadTimeout()):
            with self.subTest(error=type(error).__name__):
                account = SimpleNamespace(get_balance=Mock(side_effect=error))
                with (
                    patch.object(manager, "_funpay_build_loaded_account_sync", return_value=account),
                    patch.object(manager, "_funpay_collect_balance_lot_candidates") as scan,
                ):
                    with self.assertRaises(type(error)):
                        manager._funpay_fetch_balance_sync("test-key")
                    scan.assert_not_called()
                    self.assertEqual(account.get_balance.call_count, 2)

    def test_balance_parse_failure_keeps_lot_fallback(self):
        balance = object()
        account = SimpleNamespace(get_balance=Mock(side_effect=[ValueError("old lot"), balance]))
        with (
            patch.object(manager, "_funpay_build_loaded_account_sync", return_value=account),
            patch.object(manager, "_funpay_collect_balance_lot_candidates", return_value=[42]),
        ):
            result = manager._funpay_fetch_balance_sync("test-key")
        self.assertIs(result["balance"], balance)
        self.assertTrue(result["fallback_used"])
        account.get_balance.assert_called_with(lot_id=42)

    def test_fallback_network_failure_stops_remaining_lots(self):
        account = SimpleNamespace(get_balance=Mock(side_effect=[ValueError(), ConnectTimeout(), ConnectTimeout()]))
        with (
            patch.object(manager, "_funpay_build_loaded_account_sync", return_value=account),
            patch.object(manager, "_funpay_collect_balance_lot_candidates", return_value=[42, 43]),
        ):
            with self.assertRaises(ConnectTimeout):
                manager._funpay_fetch_balance_sync("test-key")
        self.assertEqual(account.get_balance.call_count, 3)
        account.get_balance.assert_called_with(lot_id=42)


class BalanceErrorMessageTests(unittest.IsolatedAsyncioTestCase):
    async def test_timeout_returns_readable_message(self):
        with (
            patch.object(manager, "resolve_funpay_golden_key", return_value="test-key"),
            patch.object(manager, "resolve_funpay_user_agent", return_value="test-agent"),
            patch.object(manager, "_FUNPAY_BACKEND_MODE", "legacy"),
            patch.object(manager, "get_funpay_op_lock", return_value=asyncio.Lock()),
            patch.object(manager, "_funpay_submit_io_job", new=AsyncMock(side_effect=ConnectTimeout())),
        ):
            result = await manager.funpay_get_balance()
        self.assertIn("funpay.com", result["error"])
        self.assertNotIn("HTTPSConnectionPool", result["error"])


class SyncRateLimitTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.sleeps = []
        self.old_deadline = manager._FUNPAY_GLOBAL_COOLDOWN_UNTIL_TS
        self.old_reason = manager._FUNPAY_GLOBAL_COOLDOWN_REASON
        manager._FUNPAY_GLOBAL_COOLDOWN_UNTIL_TS = 0

        def sleep(delay):
            self.sleeps.append(delay)
            self.now += delay

        self.clock = patch.object(manager, "time", SimpleNamespace(
            monotonic=lambda: self.now, time=lambda: 1900000000, sleep=sleep,
        ))
        self.clock.start()
        self.random = patch.object(manager.random, "uniform", return_value=0)
        self.random.start()

    def tearDown(self):
        self.random.stop()
        self.clock.stop()
        manager._FUNPAY_GLOBAL_COOLDOWN_UNTIL_TS = self.old_deadline
        manager._FUNPAY_GLOBAL_COOLDOWN_REASON = self.old_reason

    def rate_limit(self, retry_after=None):
        error = RuntimeError("nginx HTTP 429 <html>Too Many Requests</html>")
        error.response = SimpleNamespace(
            status_code=429, headers={"Retry-After": retry_after} if retry_after else {},
        )
        return error

    def test_api_read_waits_full_retry_after(self):
        read = Mock(side_effect=[self.rate_limit("180"), "balance"])
        self.assertEqual(manager._funpay_call_with_retry_sync(read), "balance")
        self.assertEqual(self.sleeps, [180])
        self.assertEqual(read.call_count, 2)

    def test_api_repeated_429_has_longer_pause_and_clean_error(self):
        read = Mock(side_effect=self.rate_limit())
        with self.assertRaises(manager.FunPayRateLimitError) as caught:
            manager._funpay_call_with_retry_sync(read, delay_seconds=2)
        self.assertEqual(read.call_count, 2)
        self.assertEqual(self.sleeps, [60])
        self.assertEqual(manager._FUNPAY_GLOBAL_COOLDOWN_UNTIL_TS - self.now, 120)
        self.assertIn("HTTP 429", str(caught.exception))
        self.assertNotIn("<html>", str(caught.exception))
        self.assertNotIn("Доставка", str(caught.exception))

    def test_api_single_attempt_still_sets_cooldown(self):
        read = Mock(side_effect=self.rate_limit())
        with self.assertRaises(manager.FunPayRateLimitError):
            manager._funpay_call_with_retry_sync(read, retries=1)
        self.assertEqual(read.call_count, 1)
        self.assertEqual(self.sleeps, [])
        self.assertEqual(manager._FUNPAY_GLOBAL_COOLDOWN_UNTIL_TS, 1060)

    def test_sync_wait_honors_extended_cooldown(self):
        manager._funpay_set_global_cooldown(60, "first")
        original_sleep = manager.time.sleep

        def sleep(delay):
            original_sleep(delay)
            if self.now == 1060:
                manager._funpay_set_global_cooldown(30, "extended")

        manager.time.sleep = sleep
        manager._funpay_wait_for_global_cooldown_sync("test")
        self.assertEqual(self.sleeps, [60, 30])


if __name__ == "__main__":
    unittest.main()
