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
            try:
                probe = AsyncMock(return_value="test result")
                with patch.object(app, "funpay_probe_order_chat", probe), patch.object(Message, "answer", new=AsyncMock()):
                    for uid, chat_type, suffix, allowed in (
                        (9, "private", " отправить", False), (8, "group", " отправить", False),
                        (8, "private", " опечатка", False), (8, "private", "", True),
                        (8, "private", " отправить", True),
                    ):
                        probe.reset_mock()
                        update = Update.model_validate({"update_id": 1, "message": {
                            "message_id": 1, "date": 1700000000, "from": {"id": uid, "is_bot": False, "first_name": "A"},
                            "chat": {"id": uid, "type": chat_type}, "text": "/check_funpay test1234 buyer" + suffix,
                        }}, context={"bot": app.bot})
                        await app.dp.feed_update(app.bot, update)
                        if allowed:
                            probe.assert_awaited_once_with("TEST1234", "buyer", send=bool(suffix))
                        else:
                            probe.assert_not_called()
            finally:
                app._raw_conn.close()
                await app.bot.session.close()
