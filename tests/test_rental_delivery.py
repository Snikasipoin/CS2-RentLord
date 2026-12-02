import ast
import logging
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from services.funpay_manager import FunPayRateLimitError


def load_rental_handler(namespace):
    tree = ast.parse((Path(__file__).resolve().parents[1] / "bot.py").read_text(encoding="utf-8-sig"))
    function = next(node for node in tree.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "rent_enter_order")
    function.decorator_list = []
    future = ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0)
    module = ast.fix_missing_locations(ast.Module(body=[future, function], type_ignores=[]))
    exec(compile(module, "bot.py", "exec"), namespace)
    return namespace[function.name]


class RentalDeliveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.message = SimpleNamespace(text="TEST1234", answer=AsyncMock())
        self.state = SimpleNamespace(clear=AsyncMock(), get_data=AsyncMock(return_value={
            "selected_id": 1, "selected_login": "test-login", "rent_package": "steam_faceit",
            "rent_started_at": "2026-01-01T10:00:00", "rent_end": "2026-01-01T11:00:00",
        }))
        account = [None] * 46
        account[44], account[45] = "buyer", 123
        self.namespace = {
            "datetime": datetime, "timezone": timezone, "logging": logging,
            "main_menu": "menu", "cancel_kb": "cancel",
            "cursor": Mock(rowcount=1), "conn": Mock(),
            "parse_funpay_order_ref": Mock(return_value=("TEST1234", "https://funpay.com/orders/TEST1234/")),
            "clear_funpay_order_context": Mock(), "set_funpay_order_context": Mock(),
            "add_rent_history_entry": Mock(), "decrypt": lambda value: value,
            "funpay_get_order_record": AsyncMock(), "funpay_send_initial_order_message": AsyncMock(return_value={"success": True}),
            "copy_buffer_kb": Mock(return_value="copy"), "get_account_by_id": Mock(return_value=account),
        }
        self.namespace["cursor"].fetchone.return_value = (
            "test-login", "test-password", "faceit-url", "test-email", "test-faceit-password", 0,
        )
        self.handler = load_rental_handler(self.namespace)

    async def test_rate_limit_does_not_trigger_second_delivery_lookup(self):
        self.namespace["funpay_get_order_record"].side_effect = FunPayRateLimitError("HTTP 429")
        await self.handler(self.message, self.state)
        self.namespace["funpay_get_order_record"].assert_awaited_once_with("TEST1234")
        self.namespace["funpay_send_initial_order_message"].assert_not_called()
        self.namespace["set_funpay_order_context"].assert_called_once()
        self.state.clear.assert_awaited_once()
        self.assertIn("HTTP 429", self.message.answer.call_args.args[0])

    async def test_faceit_order_keeps_faceit_credentials_and_delivery(self):
        self.namespace["funpay_get_order_record"].return_value = {"is_faceit": True, "description": "CS2 FACEIT"}
        await self.handler(self.message, self.state)
        send = self.namespace["funpay_send_initial_order_message"]
        send.assert_awaited_once()
        self.assertTrue(send.call_args.args[5])
        self.assertIn("Faceit email", self.message.answer.call_args.args[0])
        self.state.clear.assert_awaited_once()

    async def test_steam_order_does_not_include_faceit_credentials(self):
        self.namespace["funpay_get_order_record"].return_value = {"is_faceit": False, "description": "CS2 PRIME"}
        await self.handler(self.message, self.state)
        send = self.namespace["funpay_send_initial_order_message"]
        send.assert_awaited_once()
        self.assertFalse(send.call_args.args[5])
        self.assertNotIn("Faceit email", self.message.answer.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
