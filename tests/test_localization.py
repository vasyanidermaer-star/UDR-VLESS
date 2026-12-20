"""The localized page must keep exactly the same controls and request data."""
from html.parser import HTMLParser
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from vless import localization as loc


class Layout(HTMLParser):
    def __init__(self):
        super().__init__()
        self.controls = []

    def handle_starttag(self, tag, attrs):
        self.controls.append((tag, [(k, v) for k, v in attrs
                                    if k not in ("title", "aria-label", "placeholder", "alt", "lang", "hreflang")
                                    and not (tag == "a" and k == "href")
                                    and not (tag == "script" and k == "src")]))


class EnglishPanel(unittest.TestCase):
    def test_static_labels_and_control_identity(self):
        base = Path(loc.__file__).parent / "static"
        labels = set()
        original = loc._label

        def label(value):
            labels.add(value.strip())
            return original(value)

        loc.english.cache_clear()
        with patch.object(loc, "_label", label):
            html = loc.english("index.html").decode()
            js = loc.english("app.js").decode()
        self.assertIn('<html lang="en">', html)
        self.assertIn('<script src="/app-en.js"', html)
        self.assertIn('href="/" lang="ru" hreflang="ru">Русский</a>', html)
        self.assertEqual(loc._CYRILLIC.findall(html + js), list("Русский"))
        self.assertEqual(set(loc.UI), labels)
        layouts = []
        for source in ((base / "index.html").read_text(encoding="utf-8"), html):
            layout = Layout()
            layout.feed(source)
            layouts.append(layout.controls)
        self.assertEqual(*layouts)
        self.assertIn('const names = {main:"Primary", backup:"Backup"', js)
        self.assertIn('" · updated "', js)
        self.assertIn('"/api/" + path', js)
        self.assertIs(loc.english("app.js"), loc.english("app.js"))
        for path in ("../web.auth", "index", "/en", "app.css"):
            with self.assertRaises(ValueError):
                loc.english(path)

    def test_release_compatibility_messages_are_static_and_translated(self):
        import ast
        path = Path(loc.__file__).with_name("app_restore.py")
        tree = ast.parse(path.read_text(encoding="utf-8"))
        errors = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Name) and node.func.id == "IncompatibleRelease"]
        self.assertTrue(errors)
        for error in errors:
            self.assertEqual(len(error.args), 1)
            self.assertIsInstance(error.args[0], ast.Constant)
            reason = error.args[0].value
            self.assertIn(reason, loc.MESSAGES)
            self.assertFalse(loc._CYRILLIC.search(loc.message(reason)))

    def test_escaped_labels_and_unknown_text(self):
        with patch.dict(loc.UI, {"Домен": 'My "domain" <&>'}):
            self.assertEqual(loc._MARKUP.sub(loc._markup, '<input title="Домен">'),
                             '<input title="My &quot;domain&quot; &lt;&amp;&gt;">')
            self.assertEqual(loc._MARKUP.sub(loc._markup, "<p>  Домен </p>"),
                             '<p>  My "domain" &lt;&amp;&gt; </p>')
            self.assertEqual(json.loads(loc._LITERAL.sub(loc._script, '" Домен "')), ' My "domain" <&> ')
        self.assertEqual(loc.message("Неизвестный ответ 42 · test"), "Неизвестный ответ 42 · test")

    def test_only_server_messages_not_user_data(self):
        text = "Сначала настройте VLESS."
        source = {"name": text, "host": text, "label": text, "export": {"main": "vless://" + text},
                  "job": {"message": text}, "items": [{"reason": "локальная сеть", "native_reason": None}],
                  "error": "timeout", "note": "", "ok": False}
        view = loc.response(source)
        self.assertEqual(view["job"]["message"], "Configure VLESS first.")
        self.assertEqual(view["items"][0]["reason"], "local network")
        self.assertIsNone(view["items"][0]["native_reason"])
        self.assertEqual(source["job"]["message"], text)
        for key in ("name", "host", "label", "export", "error", "note", "ok"):
            self.assertEqual(source[key], view[key])

    def test_composed_messages_keep_dynamic_values(self):
        for value, expected in (
            ("Время возврата: целое число от 0 до 180.", "Return delay must be an integer from 0 to 180."),
            ("Проверяю MTU 1420 через vlr1e1…", "Testing MTU 1420 via vlr1e1…"),
            ("Основной сервер. Проверяю HTTPS через новый туннель…",
             "Primary server. Checking HTTPS through the new tunnel…"),
            ("Проверьте udr-vless xray status по SSH.", "Run udr-vless xray status over SSH."),
            ("Установлена версия 1.6.0-rc.43.", "Installed version 1.6.0-rc.43."),
            ("Xray отклонил параметры резервного сервера.", "Xray rejected the backup server settings."),
            ("Распознано правил UniFi: 3; явных назначений: 2; служебных DNS-правил: 1.",
             "Recognized 3 UniFi rules, 2 explicit destinations and 1 internal DNS rules."),
        ):
            self.assertEqual(loc.message(value), expected)
        for pattern, fmt in loc._templates():
            self.assertEqual(fmt.count("%s"), pattern.groups)
