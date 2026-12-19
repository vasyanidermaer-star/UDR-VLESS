"""Localize trusted panel literals and a small set of server message fields."""
from functools import lru_cache
import html
import json
from pathlib import Path
import re

from .panel_en import UI, MESSAGES

_CYRILLIC = re.compile("[А-Яа-яЁё]")
_MARKUP = re.compile(r'(?<=>)[^<>]+(?=<)|(?<==)"[^"]*"')
_LITERAL = re.compile(r'"(?:[^"\\\n]|\\.)*"')
_MESSAGES = frozenset(("error", "message", "reason", "native_reason", "note", "warning"))


def _label(value):
    # The catalog has no surrounding whitespace. Keep the spacing of inline
    # elements and concatenations such as " · обновлено " + time.
    key = value.strip()
    if key not in UI:
        return value
    return value.replace(key, UI[key], 1)


def _markup(match):
    raw = match.group()
    if not _CYRILLIC.search(raw):
        return raw
    quoted = raw.startswith('"') and raw.endswith('"')
    text = html.unescape(raw[1:-1] if quoted else raw)
    label = html.escape(_label(text), quote=quoted)
    return '"' + label + '"' if quoted else label


def _script(match):
    raw = match.group()
    if not _CYRILLIC.search(raw):
        return raw
    return json.dumps(_label(json.loads(raw)), ensure_ascii=False)


@lru_cache(maxsize=2)
def english(filename):
    """Render the two static, package-verified assets once per web process."""
    if filename not in ("index.html", "app.js"):
        raise ValueError("Unknown panel asset")
    source = (Path(__file__).parent / "static" / filename).read_text(encoding="utf-8")
    if filename == "app.js":
        return _LITERAL.sub(_script, source).encode()
    markup = _MARKUP.sub(_markup, source)
    return (markup.replace('<html lang="ru">', '<html lang="en">')
            .replace('src="/app.js"', 'src="/app-en.js"')
            .replace('<a id="language" href="/en" lang="en" hreflang="en">English</a>',
                     '<a id="language" href="/" lang="ru" hreflang="ru">Русский</a>').encode())


@lru_cache(maxsize=1)
def _templates():
    # Match the bounded numeric and single-token fields used by config, MTU,
    # routing and benchmark messages. Never execute a format from a response.
    patterns = []
    for key, translation in MESSAGES.items():
        if "%d" not in key and "%s" not in key:
            continue
        label = r"([^\n]{1,80})" if key.startswith("%s:") else r"(\S{1,96})"
        pattern = re.escape(key).replace("%d", r"(-?[0-9]{1,15})").replace("%s", label)
        patterns.append((re.compile(pattern), translation.replace("%d", "%s")))
    return patterns


_FRAGMENTS = sorted((key for key in MESSAGES if "%s" not in key and "%d" not in key),
                    key=len, reverse=True)


def message(value):
    if not _CYRILLIC.search(value):
        return value
    if value in MESSAGES:
        return MESSAGES[value]
    for pattern, translation in _templates():
        match = pattern.fullmatch(value)
        if match:
            return translation % tuple(MESSAGES.get(part, part) for part in match.groups())
    # Some jobs join several complete notices with versions, interface names
    # or counts. Only the fixed phrases are translated. Keep unknown text.
    for phrase in _FRAGMENTS:
        if phrase in value:
            value = value.replace(phrase, MESSAGES[phrase])
            if not _CYRILLIC.search(value):
                break
    return value


def response(data):
    """Never interpolate user input in HTML/JS or rewrite names, links or settings."""
    if isinstance(data, dict):
        return {key: (message(value) if key in _MESSAGES and isinstance(value, str)
                      else response(value)) for key, value in data.items()}
    if isinstance(data, (tuple, list)):
        return [response(item) for item in data]
    return data
