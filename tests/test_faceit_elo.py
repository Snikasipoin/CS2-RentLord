import asyncio
import os
import sqlite3
import tempfile
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from cryptography.fernet import Fernet

from services.faceit_elo import DAY, FaceitEloCache, ensure_elo_columns


class EloCacheTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, faceit_url TEXT)")
        self.db.executemany("INSERT INTO accounts VALUES (?, ?)", [(1, "player"), (2, None)])
        ensure_elo_columns(self.db)
        ensure_elo_columns(self.db)
        self.fetch = AsyncMock(return_value={"player_id": "id", "elo": 1500, "error": None})
        self.cache = FaceitEloCache(self.db, self.fetch, lambda: True, lambda: False)

    async def test_daily_manual_and_steam_only(self):
        self.assertEqual((await self.cache.refresh()).updated, 1)
        self.fetch.assert_awaited_once_with("player", cs2_only=True)
        self.assertEqual((await self.cache.refresh()).updated, 0)
        self.assertEqual((await self.cache.refresh(force=True)).updated, 1)
        self.db.execute("UPDATE accounts SET faceit_elo_updated_at = faceit_elo_updated_at - ?", (DAY,))
        self.assertEqual((await self.cache.refresh()).updated, 1)
        self.assertEqual(self.fetch.await_count, 3)

    async def test_rate_limit_keeps_known_elo_and_stops_manual_retries(self):
        await self.cache.refresh()
        self.fetch.return_value = {"error": "HTTP 429"}
        self.assertEqual((await self.cache.refresh(force=True)).failed, 1)
        self.assertEqual(self.db.execute("SELECT faceit_elo FROM accounts WHERE id=1").fetchone(), (1500,))
        self.assertIn("ограничил", (await self.cache.refresh(force=True)).notice)
        self.assertEqual(self.fetch.await_count, 2)

    async def test_profile_changed_during_fetch_and_parallel_button_press(self):
        entered, release = asyncio.Event(), asyncio.Event()

        async def pending(*args, **kwargs):
            entered.set()
            await release.wait()
            return {"player_id": "id", "elo": 1700}

        self.fetch.side_effect = pending
        job = asyncio.create_task(self.cache.refresh())
        await entered.wait()
        self.assertIn("уже идёт", (await self.cache.refresh(force=True)).notice)
        self.db.execute("UPDATE accounts SET faceit_url='other' WHERE id=1")
        release.set()
        self.assertEqual((await job).updated, 0)
        self.assertIsNone(self.db.execute("SELECT faceit_elo FROM accounts WHERE id=1").fetchone()[0])

    async def test_no_cs2_rating_is_cached_but_no_key_makes_no_request(self):
        self.cache.has_key = lambda: False
        self.assertIn("API_KEY", (await self.cache.refresh(force=True)).notice)
        self.fetch.assert_not_awaited()
        self.cache.has_key = lambda: True
        self.fetch.return_value = {"player_id": "id", "elo": None}
        self.assertEqual((await self.cache.refresh()).unranked, 1)
        await self.cache.refresh()
        self.fetch.assert_awaited_once()


class EloMenuTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        spec = spec_from_file_location("elo_test_bot", Path(__file__).resolve().parents[1] / "bot.py")
        cls.app = module_from_spec(spec)
        db = sqlite3.connect(":memory:")
        cls.addClassCleanup(db.close)
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
            "DATA_DIR": tmp, "BOT_TOKEN": "123:test", "ADMIN_ID": "42",
            "ENCRYPTION_KEY": Fernet.generate_key().decode(),
        }), patch("dotenv.load_dotenv"), patch("sqlite3.connect", return_value=db):
            spec.loader.exec_module(cls.app)
        for migrate in (cls.app.ensure_faceit_block_columns, cls.app.ensure_steam_block_columns,
                        cls.app.ensure_steam_presence_columns, cls.app.ensure_funpay_order_columns):
            migrate()
        ensure_elo_columns(db)

    def setUp(self):
        self.db = self.app.conn
        self.db.execute("DELETE FROM accounts")
        self.db.executemany(
            """INSERT INTO accounts (steam_login, faceit_url, faceit_elo_url, faceit_elo)
               VALUES (?, ?, ?, ?)""",
            [("A<&", "profile", "profile", 1820), ("B", None, None, None),
             ("C", "new", "old", 1900)],
        )
        self.message = SimpleNamespace(answer=AsyncMock(), text=None, from_user=SimpleNamespace(id=42))
        self.state = AsyncMock()

    async def test_list_rich_text_keyboard_and_selection(self):
        await self.app.render_accounts_list(self.message, self.state)
        args = self.message.answer.await_args.kwargs
        self.assertIn("A<& · 1820 Elo", args["text"])
        self.assertNotIn("B ·", args["text"])
        self.assertNotIn("1900", args["text"])
        entity, = args["entities"]
        self.assertEqual(entity.type, "bold")
        utf16 = args["text"].encode("utf-16-le")
        self.assertEqual(utf16[2*entity.offset:2*(entity.offset+entity.length)].decode("utf-16-le"), "1820 Elo")
        labels = [btn.text for row in args["reply_markup"].keyboard for btn in row]
        self.assertIn("A<& · 1820 Elo", labels)
        self.assertIn("B", labels)
        self.message.text = labels[labels.index("A<& · 1820 Elo")]
        self.state.get_data.return_value = self.state.update_data.await_args.kwargs
        with patch.object(self.app, "get_account_by_id", return_value=("row",)) as get_account, \
                patch.object(self.app, "build_account_details_text", AsyncMock(return_value="card")):
            await self.app.show_account_details(self.message, self.state)
            aid, = self.db.execute("SELECT id FROM accounts WHERE steam_login='A<&'").fetchone()
            get_account.assert_called_once_with(aid)
            self.state.update_data.assert_awaited_with(selected_id=aid, selected_login="A<&")

    async def test_filtered_large_list_fits_telegram(self):
        self.db.executemany("INSERT INTO accounts (steam_login, faceit_url) VALUES (?, 'p')",
                            [(f"ranked_{i:04d}",) for i in range(160)])
        await self.app.render_accounts_list(self.message, self.state, "free_faceit")
        self.assertGreater(self.message.answer.await_count, 1)
        for call in self.message.answer.await_args_list:
            self.assertLessEqual(len(call.kwargs["text"].encode("utf-16-le")) // 2, 4096)
            self.assertNotIn("Steam only", call.kwargs["text"])

    async def test_status_button_forces_refresh(self):
        self.message.text = "Обновить Elo FACEIT"
        self.assertIn(self.message.text, [b.text for row in self.app.status_menu_kb().keyboard for b in row])
        fetch = AsyncMock(return_value={"player_id": "id", "elo": 1950})
        with patch.object(self.app.faceit_elo_cache, "has_key", return_value=True), \
                patch.object(self.app.faceit_elo_cache, "fetch", fetch):
            await self.app.status_menu_actions(self.message, self.state)
        self.assertIn("Рейтингов получено: 2", self.message.answer.await_args.args[0])
        await self.app.render_accounts_list(self.message, self.state)
        self.assertIn("A<& · 1950 Elo", self.message.answer.await_args.kwargs["text"])
