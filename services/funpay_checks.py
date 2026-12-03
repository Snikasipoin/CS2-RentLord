"""Read-only FunPay probes. Never include request or response bodies in reports."""

import re
import socket

import aiohttp


class CheckError(RuntimeError):
    """Local, safe-to-display description of missing data or configuration."""


def valid_agent(agent):
    return not agent or bool(agent.strip() and not re.search(r"[\x00-\x1f\x7f]", agent))


def connectivity_failure(exc):
    return isinstance(exc, (TimeoutError, ConnectionError, OSError, aiohttp.ClientConnectionError))


def explain(exc):
    if isinstance(exc, CheckError):
        return str(exc)
    if isinstance(exc, TimeoutError):
        return "таймаут: не дождались ответа FunPay с хостинга. Это не доказывает ошибку User-Agent или лота."
    if isinstance(exc, aiohttp.ClientSSLError):
        return "ошибка защищённого соединения (TLS)."
    if isinstance(exc, socket.gaierror) or isinstance(getattr(exc, "os_error", None), socket.gaierror):
        return "хостинг не смог определить адрес funpay.com (DNS)."
    if connectivity_failure(exc):
        return "не удалось установить или сохранить соединение с FunPay."
    status = getattr(exc, "status", None)
    if status == 401 or type(exc).__name__ == "BotUnauthenticatedError":
        return "FunPay не подтвердил авторизацию. Проверьте Golden Key в настройках."
    if status == 403:
        return "FunPay отказал в доступе (HTTP 403). Причину по одному ответу определить нельзя."
    if isinstance(status, int):
        return f"FunPay ответил HTTP {int(status)}."
    return f"не удалось обработать ответ ({type(exc).__name__})."


async def session(bot):
    await bot.update()
    if not bot.initialized or not bot.userid:
        raise CheckError("авторизация не подтверждена.")
    return "авторизация подтверждена"


async def wallet(bot):
    page = await bot.get_transactions_page()
    amounts = {}
    for currency in ("RUB", "USD", "EUR"):
        money = getattr(page, f"{currency.lower()}_balance")
        if money is not None:
            amounts[currency] = money.value
    if not amounts:
        raise CheckError("страница финансов открылась, но суммы не распознаны. Это не означает нулевой баланс.")
    return amounts


async def wallet_status(bot):
    return "получены суммы: " + ", ".join(await wallet(bot))


async def runner_status(bot):
    from funpaybotengine.types.requests import ChatCounterRequestObject, OrdersCountersRequestObject

    response = await bot.runner_request(objects_to_request=[OrdersCountersRequestObject(), ChatCounterRequestObject()])
    orders = getattr(response.orders_counters, "data", None)
    chats = getattr(response.chat_counter, "data", None)
    if not orders or not chats:
        raise CheckError("runner ответил без счётчика заказов или чатов.")
    return f"активных продаж: {orders.sales}, непрочитанных чатов: {chats.counter}"


async def profile_status(bot):
    profile = await bot.get_profile_page(bot.userid)
    if profile.user_id != bot.userid:
        raise CheckError("вернулся профиль другого пользователя.")
    lots = sum(len(items) for group in (profile.offers or {}).values() for items in group.values())
    return f"объявлений в профиле: {lots}"
