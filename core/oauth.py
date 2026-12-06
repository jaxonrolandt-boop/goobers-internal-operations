"""Discord OAuth2 for the panel: sign in, then check the id against a list.

The panel password proves you know a secret. This proves you also hold a
particular Discord account -- the half that cannot be guessed and does not
travel. With panel.require_discord on, both are required: a stolen password
alone opens nothing.

Only the `identify` scope is asked for. The id is the entire point and
nothing else is wanted. The access token Discord returns is read once for
that id and then dropped: never stored, never logged, never handed to the
browser.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

from .security import new_token

AUTHORIZE_URL = "https://discord.com/oauth2/authorize"
TOKEN_URL = "https://discord.com/api/oauth2/token"
USER_URL = "https://discord.com/api/users/@me"
SCOPE = "identify"


class OAuthError(Exception):
    """Anything that went wrong talking to Discord.

    Carries a message fit to show a user: never a token, a code or a secret.
    """


@dataclass
class _Pending:
    payload: dict[str, Any]
    expires_at: float


@dataclass
class FlightStore:
    """Short-lived, single-use, high-entropy tokens carrying a small payload.

    Two jobs. The OAuth `state` that ties a callback back to the request that
    started it, which is what stops someone feeding us a callback we never
    asked for. And the grant the browser trades for a session once Discord
    has vouched for it.

    Both have to be unguessable, so these are 256-bit tokens rather than the
    short numeric codes in core/otp.py. Nobody retypes these, so there is no
    reason to make them small enough to brute force.
    """

    ttl_seconds: float = 600.0
    _items: dict[str, _Pending] = field(default_factory=dict)

    def issue(self, **payload: Any) -> str:
        self._sweep()
        token = new_token(32)
        self._items[token] = _Pending(
            payload=payload, expires_at=time.time() + self.ttl_seconds
        )
        return token

    def peek(self, token: str) -> dict[str, Any] | None:
        """Look at a token's payload without spending it.

        Login peeks rather than redeems, so mistyping the panel password does
        not also burn the Discord sign-in and send you round the loop again.
        The token is spent only once a login actually succeeds; until then the
        password limiter is what stands in the way, which is its job.
        """
        self._sweep()
        entry = self._items.get((token or "").strip())
        if entry is None or entry.expires_at < time.time():
            return None
        return entry.payload

    def spend(self, token: str) -> None:
        """Consume a token without caring whether it was still valid."""
        self._items.pop((token or "").strip(), None)

    def redeem(self, token: str) -> dict[str, Any] | None:
        """Consume a token and return its payload, or None if it is no good.

        Consumed whether or not it had expired: a token presented once is
        spent either way, so a replay cannot keep probing the same value.
        """
        self._sweep()
        entry = self._items.pop((token or "").strip(), None)
        if entry is None or entry.expires_at < time.time():
            return None
        return entry.payload

    def drop_for(self, **match: Any) -> int:
        """Throw away every token whose payload matches. Returns how many.

        Used when an account loses access: a sign-in already half-completed
        must not be allowed to finish.
        """
        doomed = [
            token
            for token, entry in self._items.items()
            if all(entry.payload.get(k) == v for k, v in match.items())
        ]
        for token in doomed:
            self._items.pop(token, None)
        return len(doomed)

    def clear(self) -> None:
        self._items.clear()

    def _sweep(self) -> None:
        now = time.time()
        for token in [t for t, e in self._items.items() if e.expires_at < now]:
            self._items.pop(token, None)


def authorize_url(client_id: str, redirect_uri: str, state: str) -> str:
    """Where to send the browser to start a sign-in."""
    query = urlencode(
        {
            "client_id": str(client_id),
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": SCOPE,
            "state": state,
        }
    )
    return f"{AUTHORIZE_URL}?{query}"


async def exchange_code(
    session: Any, *, client_id: str, client_secret: str, code: str, redirect_uri: str
) -> str:
    """Trade an authorization code for an access token, server side.

    Server side matters: the client secret never reaches the browser, so a
    code intercepted on its own is worth nothing.
    """
    try:
        async with session.post(
            TOKEN_URL,
            data={
                "client_id": str(client_id),
                "client_secret": client_secret,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
            },
        ) as resp:
            if resp.status != 200:
                # Deliberately not echoing the body: it can quote the code back.
                raise OAuthError(f"Discord refused the sign-in ({resp.status})")
            body = await resp.json()
    except OAuthError:
        raise
    except Exception as exc:  # noqa: BLE001 - network, DNS, bad JSON
        raise OAuthError("could not reach Discord to complete the sign-in") from exc

    token = body.get("access_token")
    if not token:
        raise OAuthError("Discord's reply carried no access token")
    return str(token)


async def fetch_user(session: Any, access_token: str) -> dict[str, str]:
    """Read the signed-in account. Returns id, and a name for display."""
    try:
        async with session.get(
            USER_URL, headers={"Authorization": f"Bearer {access_token}"}
        ) as resp:
            if resp.status != 200:
                raise OAuthError(f"could not read the Discord account ({resp.status})")
            body = await resp.json()
    except OAuthError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise OAuthError("could not reach Discord to read the account") from exc

    user_id = body.get("id")
    if not user_id:
        raise OAuthError("Discord returned an account with no id")

    # str, always. Snowflakes are 19 digits and exceed what a JS Number holds
    # exactly, so an id that becomes a number anywhere is an id that silently
    # changes its last digits.
    return {
        "id": str(user_id),
        "name": str(body.get("global_name") or body.get("username") or user_id),
    }
