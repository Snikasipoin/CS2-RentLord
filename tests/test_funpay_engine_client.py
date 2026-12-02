import asyncio
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from services import funpay_manager as manager

try:
    from funpaybotengine.types.enums import Language
except ImportError:
    Language = None


@unittest.skipIf(manager.FunPayEngineBot is None, "FunPayBotEngine is not installed")
class EngineClientTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.saved = (manager._CTX, manager._FUNPAY_ENGINE_CLIENT,
                      manager._FUNPAY_ENGINE_CLIENT_IDENTITY, manager._FUNPAY_ENGINE_CLIENT_LOOP,
                      manager._FUNPAY_ENGINE_ORDER_CACHE)
        manager._FUNPAY_ENGINE_CLIENT = None
        manager._FUNPAY_ENGINE_CLIENT_IDENTITY = None
        manager._FUNPAY_ENGINE_CLIENT_LOOP = None
        manager._FUNPAY_ENGINE_ORDER_CACHE = {}
        self.key = "test-key"
        self.agent = "test-configured-agent"
        manager._CTX = SimpleNamespace(
            resolve_funpay_golden_key=lambda: self.key,
            resolve_funpay_user_agent=lambda: self.agent,
        )

    async def asyncTearDown(self):
        await manager.shutdown_funpay_engine()
        (manager._CTX, manager._FUNPAY_ENGINE_CLIENT,
         manager._FUNPAY_ENGINE_CLIENT_IDENTITY, manager._FUNPAY_ENGINE_CLIENT_LOOP,
         manager._FUNPAY_ENGINE_ORDER_CACHE) = self.saved

    async def test_real_client_reuses_session_and_configured_agent(self):
        first = await manager._funpay_engine_build_bot_async()
        await manager._funpay_engine_close_bot_async(first)
        second = await manager._funpay_engine_build_bot_async()
        self.assertIs(first, second)
        self.assertEqual(first.session._default_headers["User-Agent"], self.agent)

    async def test_two_operations_require_only_one_session_initialization(self):
        first = await manager._funpay_engine_build_bot_async()
        initialized = []

        async def update():
            initialized.append(1)
            first._csrf_token = "test-csrf"
            first._phpsessid = "test-session"
            first._locale = Language.RU
            first._currency = "RUB"
            first._userid = 1
            first._username = "test"
            first._session_updated_at = int(time.time())

        response = SimpleNamespace(response_obj=object(), cookies={}, locale="ru",
                                   url="https://funpay.com/orders/TEST/")
        with (
            patch.object(first, "update", side_effect=update),
            patch.object(first.session, "make_request", new=AsyncMock(return_value=response)),
        ):
            for _ in range(2):
                client = await manager._funpay_engine_build_bot_async()
                await client.get_order_page("TEST")
                await manager._funpay_engine_close_bot_async(client)
        self.assertEqual(len(initialized), 1)

    async def test_changing_key_closes_old_transport_and_clears_order_cache(self):
        first = await manager._funpay_engine_build_bot_async()
        manager._FUNPAY_ENGINE_ORDER_CACHE["TEST"] = (time.monotonic(), {"chat_id": 1})
        self.key = "other-test-key"
        with patch.object(first.session, "close", new=AsyncMock()) as close:
            second = await manager._funpay_engine_build_bot_async()
        self.assertIsNot(first, second)
        close.assert_awaited_once()
        self.assertEqual(manager._FUNPAY_ENGINE_ORDER_CACHE, {})

    async def test_changing_agent_recreates_client_with_new_header(self):
        first = await manager._funpay_engine_build_bot_async()
        self.agent = "other-configured-agent"
        second = await manager._funpay_engine_build_bot_async()
        self.assertIsNot(first, second)
        self.assertEqual(second.session._default_headers["User-Agent"], self.agent)

    async def test_shutdown_closes_shared_transport(self):
        client = await manager._funpay_engine_build_bot_async()
        with patch.object(client.session, "close", new=AsyncMock()) as close:
            await manager._funpay_engine_close_bot_async(client)
            close.assert_not_called()
            await manager.shutdown_funpay_engine()
            close.assert_awaited_once()
            await manager.shutdown_funpay_engine()
            close.assert_awaited_once()
        self.assertIsNone(manager._FUNPAY_ENGINE_CLIENT)

    async def test_legacy_constructor_receives_agent_without_retry(self):
        seen = []

        def constructor(golden_key, user_agent=None):
            seen.append(user_agent)
            return SimpleNamespace(session=SimpleNamespace(close=AsyncMock()))

        with patch.object(manager, "FunPayEngineBot", new=constructor):
            await manager._funpay_engine_build_bot_async()
        self.assertEqual(seen, [self.agent])

    async def test_constructor_type_error_is_not_silently_retried_without_agent(self):
        attempts = []

        def constructor(golden_key, default_headers=None):
            attempts.append(default_headers)
            raise TypeError("test constructor failure")

        with patch.object(manager, "FunPayEngineBot", new=constructor):
            with self.assertRaises(TypeError):
                await manager._funpay_engine_build_bot_async()
        self.assertEqual(len(attempts), 1)


if __name__ == "__main__":
    unittest.main()
