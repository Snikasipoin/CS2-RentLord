import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass


DAY = 24 * 60 * 60


def ensure_elo_columns(conn):
    columns = {row[1] for row in conn.execute("PRAGMA table_info(accounts)").fetchall()}
    for name, kind in (("faceit_elo", "INTEGER"), ("faceit_elo_url", "TEXT"),
                       ("faceit_elo_updated_at", "INTEGER")):
        if name not in columns:
            conn.execute(f"ALTER TABLE accounts ADD COLUMN {name} {kind}")
    conn.commit()


@dataclass
class EloReport:
    updated: int = 0
    unranked: int = 0
    failed: int = 0
    notice: str = ""

    def summary(self):
        counts = (f"Рейтингов получено: {self.updated}. Без рейтинга CS2: {self.unranked}. "
                  f"Ошибок: {self.failed}.")
        return f"{counts}\n{self.notice}" if self.notice else counts


class FaceitEloCache:
    def __init__(self, conn, fetch: Callable[..., Awaitable[dict]], has_key, maintenance):
        self.conn = conn
        self.fetch = fetch
        self.has_key = has_key
        self.maintenance = maintenance
        self.lock = asyncio.Lock()
        self.pause_until = 0.0

    async def refresh(self, *, force=False):
        result = EloReport()
        if self.lock.locked():
            return EloReport(notice="Обновление Elo уже идёт.")
        async with self.lock:
            if self.maintenance():
                return EloReport(notice="Идёт обслуживание базы. Попробуйте позже.")
            if not self.has_key():
                return EloReport(notice="Не задан FACEIT_API_KEY.")
            if time.monotonic() < self.pause_until:
                return EloReport(notice="FACEIT ограничил запросы. Попробуйте позже.")
            rows = self.conn.execute(
                """SELECT id, faceit_url FROM accounts
                   WHERE TRIM(COALESCE(faceit_url, '')) != ''
                     AND (? OR faceit_elo_url IS NOT faceit_url
                          OR faceit_elo_updated_at IS NULL OR faceit_elo_updated_at <= ?)
                   ORDER BY id""", (force, int(time.time()) - DAY),
            ).fetchall()
            if not rows and force:
                return EloReport(notice="Нет аккаунтов со ссылкой или ником FACEIT.")
            for index, (aid, url) in enumerate(rows):
                if index:
                    await asyncio.sleep(0.3)
                if self.maintenance():
                    result.notice = "Проверка прервана: обслуживание базы."
                    break
                try:
                    stats = await self.fetch(url, cs2_only=True)
                    if self.maintenance():
                        result.notice = "Проверка прервана: обслуживание базы."
                        break
                    error = stats.get("error")
                    if error is not None:
                        result.failed += 1
                        if error == "HTTP 429":
                            self.pause_until = time.monotonic() + 15 * 60
                            result.notice = "FACEIT ограничил запросы. Проверка приостановлена."
                            break
                        if error in {"HTTP 401", "HTTP 403"}:
                            result.notice = "FACEIT отклонил API-ключ. Проверьте его в настройках."
                            break
                        continue
                    elo = stats["elo"]
                    if not stats.get("player_id") or (elo is not None and type(elo) is not int):
                        result.failed += 1
                        continue
                    # The profile may have been edited while the HTTP request was in flight.
                    changed = self.conn.execute(
                        """UPDATE accounts SET faceit_elo = ?, faceit_elo_url = ?,
                                  faceit_elo_updated_at = ? WHERE id = ? AND faceit_url = ?""",
                        (elo, url, int(time.time()), aid, url),
                    ).rowcount
                    self.conn.commit()
                    if changed:
                        if elo is None:
                            result.unranked += 1
                        else:
                            result.updated += 1
                except Exception:
                    logging.exception("FACEIT Elo refresh failed for account id=%s", aid)
                    result.failed += 1
        return result

    async def run(self):
        while True:
            try:
                report = await self.refresh()
                if report.failed:
                    logging.warning("FACEIT Elo: %s", report.summary())
            except Exception:
                logging.exception("FACEIT Elo refresh job failed")
            await asyncio.sleep(15 * 60)
