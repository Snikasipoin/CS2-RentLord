import importlib.util
import os
import tempfile
import unittest
from contextlib import chdir
from pathlib import Path
from unittest.mock import AsyncMock, patch

from aiogram.types import Message, Update
from cryptography.fernet import Fernet


class TelegramProbeTests(unittest.IsolatedAsyncioTestCase):
    async def test_dispatch_and_permissions_without_polling(self):
        source = Path(__file__).resolve().parents[1] / "bot.py"
        with tempfile.TemporaryDirectory() as tmp, chdir(tmp), patch.dict(os.environ, {
            "DATA_DIR": tmp, "ADMIN_ID": "8", "BOT_TOKEN": "123456:test",
            "ENCRYPTION_KEY": Fernet.generate_key().decode(),
        }), patch("dotenv.load_dotenv", return_value=False):
            spec = importlib.util.spec_from_file_location("offline_rental_bot", source)
            app = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(app)

            async def deliver(uid, chat_type, text):
                update = Update.model_validate({"update_id": 1, "message": {
                    "message_id": 1, "date": 1700000000, "from": {"id": uid, "is_bot": False, "first_name": "A"},
                    "chat": {"id": uid, "type": chat_type}, "text": text,
                }}, context={"bot": app.bot})
                await app.dp.feed_update(app.bot, update)

            try:
                probe = AsyncMock(return_value="test result")
                with patch.object(app, "funpay_probe_order_chat", probe), patch.object(Message, "answer", new=AsyncMock()):
                    for uid, chat_type, suffix, allowed in (
                        (9, "private", " отправить", False), (8, "group", " отправить", False),
                        (8, "private", " опечатка", False), (8, "private", "", True),
                        (8, "private", " отправить", True),
                    ):
                        probe.reset_mock()
                        await deliver(uid, chat_type, "/check_funpay test1234 buyer" + suffix)
                        if allowed:
                            probe.assert_awaited_once_with("TEST1234", "buyer", send=bool(suffix))
                        else:
                            probe.assert_not_called()
                with (patch.object(app, "resolve_funpay_golden_key", return_value=""),
                      patch.object(app, "resolve_funpay_user_agent", return_value=""),
                      patch.object(app, "get_funpay_auto_raise_enabled", return_value=False),
                      patch.object(app, "funpay_connection_diagnostics", return_value="offline report") as diagnose,
                      patch.object(app, "funpay_get_balance", return_value={"wallet": {"USD": 0}}) as balance,
                      patch.object(Message, "answer", new_callable=AsyncMock) as answer):
                    await deliver(8, "private", "🎯 FunPay")
                    keyboard = answer.await_args.kwargs["reply_markup"]
                    self.assertIn("Диагностика связи", [b.text for row in keyboard.keyboard for b in row])
                    await deliver(8, "private", "Диагностика связи")
                    diagnose.assert_awaited_once()
                    self.assertEqual(answer.await_args.args[0], "offline report")
                    await deliver(8, "private", "Баланс FunPay")
                    balance.assert_awaited_once_with(detailed=False)
                    self.assertIn("USD: 0.00", answer.await_args.args[0])
                    self.assertIn("RUB: не указано", answer.await_args.args[0])
                    await deliver(8, "private", "Подробный баланс")
                    balance.assert_awaited_with(detailed=True)
                    await deliver(8, "group", "🎯 FunPay")
                    await deliver(8, "group", "Диагностика связи")
                    diagnose.assert_awaited_once()
            finally:
                app._raw_conn.close()
                await app.bot.session.close()
