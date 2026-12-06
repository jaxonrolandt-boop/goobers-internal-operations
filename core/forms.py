"""The shapes the panel lets you build: ticket types and application forms.

Both are lists of small dictionaries stored per server in config.json. They
arrive from a browser, or from somebody editing the file by hand, so nothing
here trusts what it is given: every value is coerced, clipped to the limit
Discord enforces for the place it ends up, and dropped if it cannot be made
sensible. The cogs call the same cleaners when they read the config back, so
a hand edit that breaks a limit degrades into a working panel instead of a
message Discord rejects.

Ids stay strings throughout, for the reason core/config.py spells out.
"""
from __future__ import annotations

import re
import string
from typing import Any

# A Discord select menu holds 25 options, and that is the fallback once there
# are more entries than fit as buttons.
MAX_TICKET_TYPES = 25
MAX_FORMS = 25
# A message row holds five buttons. Past this the panel switches to a menu.
MAX_BUTTONS = 5
# One modal holds five text inputs.
MODAL_INPUTS = 5
MAX_TICKET_QUESTIONS = MODAL_INPUTS
# Three pages of five. More than that and nobody finishes the form.
MAX_FORM_QUESTIONS = 15

QUESTION_LABEL_LIMIT = 45      # Discord's limit on a text input label
PLACEHOLDER_LIMIT = 100
ANSWER_LIMIT = 1000            # an embed field holds 1024
DEFAULT_ANSWER_LENGTH = 300
BUTTON_LABEL_LIMIT = 80
DESCRIPTION_LIMIT = 100        # a select option's description
MESSAGE_LIMIT = 1500
NAME_TEMPLATE_LIMIT = 80
ROLE_LIST_LIMIT = 25

STYLES = ("primary", "secondary", "success", "danger")
QUESTION_STYLES = ("short", "long")

_NOT_SLUG = re.compile(r"[^a-z0-9]+")
_HEX = re.compile(r"#?([0-9a-fA-F]{6})")
_CUSTOM_EMOJI = re.compile(r"<a?:[A-Za-z0-9_]{2,32}:[0-9]{15,22}>")


def slugify(text: Any, fallback: str = "item") -> str:
    """A short id safe to put inside a Discord custom_id."""
    slug = _NOT_SLUG.sub("-", str(text or "").lower()).strip("-")[:40].strip("-")
    return slug or fallback


def clean_text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def clean_colour(value: Any) -> str:
    """"#rrggbb", or "" when it is not a colour."""
    match = _HEX.fullmatch(str(value or "").strip())
    return f"#{match.group(1).lower()}" if match else ""


def colour_int(value: Any, default: int = 0x5B7CFA) -> int:
    cleaned = clean_colour(value)
    return int(cleaned[1:], 16) if cleaned else default


def clean_emoji(value: Any) -> str:
    """A unicode emoji or a custom <:name:id> one, or "".

    This cannot prove a string is an emoji Discord will accept. It only throws
    out the obvious non-starters -- a word typed into the emoji box -- because
    one bad emoji makes Discord reject the whole message it is attached to.
    """
    text = str(value or "").strip()
    if not text:
        return ""
    if _CUSTOM_EMOJI.fullmatch(text):
        return text
    if len(text) > 16 or any(ch.isascii() and ch.isalpha() for ch in text):
        return ""
    return text


def clean_id(value: Any) -> str | None:
    text = str(value or "").strip()
    # isascii() as well: isdigit() alone is true for things like a superscript
    # two, which int() then refuses.
    return text if text.isascii() and text.isdigit() and 15 <= len(text) <= 22 else None


def clean_ids(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value:
        cleaned = clean_id(item)
        if cleaned and cleaned not in out:
            out.append(cleaned)
    return out[:ROLE_LIST_LIMIT]


def _number(value: Any, default: int, low: int, high: int) -> int:
    try:
        number = int(float(value))
    except (TypeError, ValueError, OverflowError):
        # OverflowError is what int() says to an infinity.
        return default
    return max(low, min(high, number))


def clean_question(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, str):
        raw = {"label": raw}
    if not isinstance(raw, dict):
        return None
    label = clean_text(raw.get("label"), QUESTION_LABEL_LIMIT)
    if not label:
        return None
    style = str(raw.get("style") or "short")
    return {
        "label": label,
        "placeholder": clean_text(raw.get("placeholder"), PLACEHOLDER_LIMIT),
        "style": style if style in QUESTION_STYLES else "short",
        "required": bool(raw.get("required", True)),
        "max_length": _number(
            raw.get("max_length"), DEFAULT_ANSWER_LENGTH, 1, ANSWER_LIMIT
        ),
    }


def clean_questions(raw: Any, limit: int) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    out = [q for q in (clean_question(item) for item in raw) if q is not None]
    return out[:limit]


def _unique_id(wanted: str, taken: set[str]) -> str:
    candidate = wanted
    counter = 2
    while candidate in taken:
        suffix = f"-{counter}"
        candidate = wanted[: 40 - len(suffix)] + suffix
        counter += 1
    taken.add(candidate)
    return candidate


def _reserved_ids(raw: list[Any], fallback: str) -> set[str]:
    """The ids the entries arrived with.

    Set aside before any id is made up. A new entry has no id yet and takes
    one from its name; without this, a new "Staff" form placed above an
    existing one would be handed the id "staff", and the existing form --
    with its posted buttons, its waiting applications and the roles it gives
    out -- would be pushed on to "staff-2".
    """
    out: set[str] = set()
    for item in raw:
        if isinstance(item, dict) and str(item.get("id") or "").strip():
            out.add(slugify(item["id"], fallback))
    return out


def _common(
    raw: dict[str, Any], taken: set[str], fallback: str, reserved: set[str]
) -> dict[str, Any] | None:
    """The fields a ticket type and an application form share."""
    label = clean_text(raw.get("label"), BUTTON_LABEL_LIMIT)
    if not label:
        return None
    style = str(raw.get("style") or "primary")
    given = str(raw.get("id") or "").strip()
    if given:
        # Kept if it was already assigned, so renaming a type does not break
        # the buttons already posted in Discord for it.
        entry_id = _unique_id(slugify(given, fallback), taken)
    else:
        entry_id = _unique_id(slugify(label, fallback), taken | reserved)
        taken.add(entry_id)
    return {
        "id": entry_id,
        "label": label,
        "emoji": clean_emoji(raw.get("emoji")),
        "style": style if style in STYLES else "primary",
        "description": clean_text(raw.get("description"), DESCRIPTION_LIMIT),
    }


def clean_ticket_types(raw: Any) -> list[dict[str, Any]]:
    """Ticket types, cleaned. Anything unusable is dropped."""
    if not isinstance(raw, list):
        return []
    taken: set[str] = set()
    reserved = _reserved_ids(raw, "ticket")
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        entry = _common(item, taken, "ticket", reserved)
        if entry is None:
            continue
        entry.update(
            {
                "enabled": bool(item.get("enabled", True)),
                "category_id": clean_id(item.get("category_id")),
                "staff_role_ids": clean_ids(item.get("staff_role_ids")),
                "ping_role_ids": clean_ids(item.get("ping_role_ids")),
                "name_template": clean_text(item.get("name_template"), NAME_TEMPLATE_LIMIT),
                "greeting": clean_text(item.get("greeting"), MESSAGE_LIMIT),
                "colour": clean_colour(item.get("colour")),
                "questions": clean_questions(item.get("questions"), MAX_TICKET_QUESTIONS),
            }
        )
        out.append(entry)
        if len(out) >= MAX_TICKET_TYPES:
            break
    return out


def clean_forms(raw: Any) -> list[dict[str, Any]]:
    """Application forms, cleaned. Anything unusable is dropped."""
    if not isinstance(raw, list):
        return []
    taken: set[str] = set()
    reserved = _reserved_ids(raw, "form")
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        entry = _common(item, taken, "form", reserved)
        if entry is None:
            continue
        entry.update(
            {
                "open": bool(item.get("open", True)),
                "review_channel_id": clean_id(item.get("review_channel_id")),
                "accept_role_ids": clean_ids(item.get("accept_role_ids")),
                "remove_role_ids": clean_ids(item.get("remove_role_ids")),
                "required_role_ids": clean_ids(item.get("required_role_ids")),
                "blocked_role_ids": clean_ids(item.get("blocked_role_ids")),
                "accept_message": clean_text(item.get("accept_message"), MESSAGE_LIMIT),
                "deny_message": clean_text(item.get("deny_message"), MESSAGE_LIMIT),
                "cooldown_hours": _number(item.get("cooldown_hours"), 24, 0, 24 * 365),
                "colour": clean_colour(item.get("colour")),
                "questions": clean_questions(item.get("questions"), MAX_FORM_QUESTIONS),
            }
        )
        out.append(entry)
        if len(out) >= MAX_FORMS:
            break
    return out


def find(items: list[dict[str, Any]], item_id: Any) -> dict[str, Any] | None:
    wanted = str(item_id or "")
    for item in items:
        if item.get("id") == wanted:
            return item
    return None


def pages(questions: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Questions split into modal-sized pages."""
    return [
        questions[start : start + MODAL_INPUTS]
        for start in range(0, len(questions), MODAL_INPUTS)
    ]


def render(template: Any, **values: Any) -> str:
    """str.format that leaves an unknown {placeholder} alone instead of raising.

    These templates are typed into a web form by whoever runs the server, and
    a stray brace in a welcome message must not be able to stop a ticket
    opening.
    """

    class _Tolerant(dict):
        def __missing__(self, key: str) -> str:
            return "{" + key + "}"

    text = str(template or "")
    # Only plain text and whole numbers ever reach the template. Anything else
    # is flattened to text first, so a placeholder can never be used to walk
    # from a value into the objects behind it.
    safe = {
        key: value if isinstance(value, (str, int)) and not isinstance(value, bool) else str(value)
        for key, value in values.items()
    }
    try:
        for _literal, field, spec, _conversion in string.Formatter().parse(text):
            if field is None:
                continue
            # {user.name}, {user[0]}, a nested {} in the format, or padding
            # wide enough to build a huge string: not something a welcome
            # message needs, so the text goes out exactly as typed instead.
            if "." in field or "[" in field or "{" in (spec or ""):
                return text
            if any(int(digits) > 64 for digits in re.findall(r"[0-9]+", spec or "")):
                return text
        return text.format_map(_Tolerant(**safe))
    except (ValueError, IndexError, KeyError, AttributeError, TypeError):
        return text
