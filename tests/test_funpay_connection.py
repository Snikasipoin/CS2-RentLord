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
            patch.object(manager, "get_funpay_op_lock", return_value=asyncio.Lock()),
            patch.object(manager, "_funpay_submit_io_job", new=AsyncMock(side_effect=ConnectTimeout())),
        ):
            result = await manager.funpay_get_balance()
        self.assertIn("funpay.com", result["error"])
        self.assertNotIn("HTTPSConnectionPool", result["error"])


if __name__ == "__main__":
    unittest.main()
