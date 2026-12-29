#!/usr/bin/env python3
"""Build a self-contained handbook from the Markdown subset used in the operator guides."""
import argparse
import base64
from hashlib import sha256
from html import escape
from pathlib import Path
import re
import struct
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
PAGES = (
    ("README.md", "Обзор"),
    ("docs/guide.md", "Установка и настройка"),
    ("docs/connections.md", "Группы и локальные прокси"),
    ("docs/channels.md", "Каналы и профили"),
    ("docs/policy.md", "Маршрутизация"),
    ("docs/vps.md", "Собственный VPS"),
    ("docs/operations.md", "Диагностика и доступ"),
    ("docs/SECURITY.md", "Правила UniFi"),
    ("docs/notifications.md", "Уведомления и бот"),
    ("docs/metrics.md", "Мониторинг и API"),
    ("docs/backup.md", "Резервные копии"),
    ("docs/updates.md", "Обновление и откат"),
    ("docs/xray.md", "Версия Xray"),
    ("docs/maintenance.md", "Восстановление"),
    ("docs/PARITY_PROGRESS.md", "Сравнение с UDR-Amnezia"),
)
INLINE = re.compile(r"`([^`\n]+)`|\*\*(.+?)\*\*|(!?)\[([^]\n]+)\]\(([^ )\n]+)\)")
LIST = re.compile(r"^([-*]|\d+\.)(?: +)(.+)$")
HEADING = re.compile(r"^(#{1,4}) (.+)$")


def _digest(content):
    return base64.b64encode(sha256(content.encode("utf-8")).digest()).decode("ascii")


class Handbook:
    def __init__(self, root):
        self.root = root.resolve()
        self.pages = {self.root / path: title for path, title in PAGES}
        self.ids = set()
        self.targets = set()

    @staticmethod
    def anchor(page, fragment=""):
        return page.stem.lower() + ("--" + fragment if fragment else "")

    def register(self, key):
        if key in self.ids:
            raise ValueError(f"Повтор якоря {key}")
        self.ids.add(key)
        return escape(key)

    def link(self, page, label, href, image):
        target = urlsplit(href)
        if target.scheme or target.netloc:
            if image or target.scheme != "https" or not target.netloc:
                raise ValueError(f"{page.name} · неподдерживаемая ссылка {href}")
            return f'<a href="{escape(href)}" rel="noreferrer noopener" target="_blank">{self.inline(page, label)}</a>'
        path = (page.parent / unquote(target.path)).resolve() if target.path else page
        if self.root not in path.parents or path != self.root / "index.html" and not path.is_file():
            raise ValueError(f"{page.name} · неверный путь {href}")
        if image:
            data = path.read_bytes()
            if path.suffix != ".png" or not data.startswith(b"\x89PNG\r\n\x1a\n"):
                raise ValueError(f"{page.name} · нужен локальный снимок PNG")
            width, height = struct.unpack(">II", data[16:24])
            src = base64.b64encode(data).decode("ascii")
            return (f'<figure><img alt="{escape(label)}" width="{width}" height="{height}" '
                    f'src="data:image/png;base64,{src}"><figcaption>{escape(label)}</figcaption></figure>')
        title = self.inline(page, label)
        if path == self.root / "index.html":
            return f'<a href="#readme">{title}</a>'
        if path not in self.pages:
            file = escape(path.relative_to(self.root).as_posix())
            return f'{title} <small>(в архиве · {file})</small>'
        key = self.anchor(path, unquote(target.fragment))
        self.targets.add(key)
        return f'<a href="#{escape(key)}">{title}</a>'

    def inline(self, page, text):
        result, offset = [], 0
        for match in INLINE.finditer(text):
            result.append(escape(text[offset:match.start()]))
            offset = match.end()
            code, bold, image, label, href = match.groups()
            if code:
                result.append(f"<code>{escape(code)}</code>")
            elif bold:
                result.append(f"<strong>{self.inline(page, bold)}</strong>")
            else:
                result.append(self.link(page, label, href, image))
        return "".join(result) + escape(text[offset:])

    def table(self, page, lines):
        rows = [line.strip("|").split("|") for line in lines]
        if (len(rows) < 2 or any(len(row) != len(rows[0]) for row in rows)
                or not all(re.fullmatch(r":?-+:?", s.strip()) for s in rows[1])):
            raise ValueError(f"{page.name} · проверьте таблицу {lines[0]}")
        parts = ['<div class="table" tabindex="0"><table><thead>']
        for i, cells in enumerate(rows):
            if i == 1:
                parts.append("</thead><tbody>")
                continue
            tag = "td" if i else "th"
            parts.append("<tr>" + "".join(f"<{tag}>{self.inline(page, value.strip())}</{tag}>" for value in cells) + "</tr>")
        return "".join(parts) + "</tbody></table></div>"

    def chapter(self, page, number):
        lines = page.read_text(encoding="utf-8").splitlines()
        key = self.register(self.anchor(page))
        if not lines or not lines[0].startswith("# "):
            raise ValueError(f"Нет заголовка в {page.name}")
        blocks = [f'<article id="{key}"><div class="overline">{number:02} / {len(self.pages):02}</div>']
        outline = []
        i = 0
        while i < len(lines):
            line = lines[i]
            i += 1
            if not line.strip():
                continue
            heading = HEADING.fullmatch(line)
            alias = re.fullmatch(r'<a id="([\w-]+)"></a>', line)
            if heading:
                level, title = len(heading[1]), heading[2]
                slug = re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-")
                anchor = self.register(self.anchor(page, slug))
                if level == 2:
                    outline.append(f'<a href="#{anchor}">{escape(title)}</a>')
                blocks.append(f'<h{level} id="{anchor}">{self.inline(page, title)}</h{level}>')
            elif alias:
                anchor = self.register(self.anchor(page, alias[1]))
                blocks.append(f'<span class="anchor" id="{anchor}"></span>')
            elif line.startswith("```"):
                start = i
                while i < len(lines) and lines[i] != "```":
                    i += 1
                if i == len(lines):
                    raise ValueError(f"Незавершённый блок в {page.name}")
                content = escape("\n".join(lines[start:i]))
                blocks.append(f'<div class="sample"><pre tabindex="0"><code>{content}</code></pre></div>')
                i += 1
            elif line.startswith("|"):
                start = i - 1
                while i < len(lines) and lines[i].startswith("|"):
                    i += 1
                blocks.append(self.table(page, lines[start:i]))
            elif LIST.fullmatch(line):
                tag = "ol" if line[0].isdigit() else "ul"
                items = []
                first = LIST.fullmatch(line)[1]
                attr = f' start="{int(first[:-1])}"' if tag == "ol" and first != "1." else ""
                i -= 1
                while i < len(lines):
                    match = LIST.fullmatch(lines[i])
                    if not match or match[1][0].isdigit() != (tag == "ol"):
                        break
                    items.append("<li>" + self.inline(page, match[2]) + "</li>")
                    i += 1
                blocks.append(f"<{tag}{attr}>" + "".join(items) + f"</{tag}>")
            elif line in ("<details>", "</details>"):
                blocks.append(line)
            elif re.fullmatch(r"<summary>.+</summary>", line):
                blocks.append("<summary>" + self.inline(page, line[9:-10]) + "</summary>")
            elif line.startswith("!["):
                blocks.append(self.inline(page, line))
            else:
                blocks.append("<p>" + self.inline(page, line.strip()) + "</p>")
        blocks.append("</article>")
        nav = f'<div><a href="#{key}"><b>{number:02}</b>{escape(self.pages[page])}</a>'
        return nav + '<div class="topics">' + "".join(outline) + "</div></div>", "\n".join(blocks)

    def html(self):
        sections = [self.chapter(page, n) for n, page in enumerate(self.pages, 1)]
        if self.targets - self.ids:
            raise ValueError("Нет целей " + ", ".join(sorted(self.targets - self.ids)))
        source = (self.root / "tools/guide.html").read_text(encoding="utf-8")
        script, = re.findall(r"<script>(.*?)</script>", source, re.S)
        values = {"version": escape((self.root / "VERSION").read_text(encoding="utf-8").strip()),
                  "navigation": "\n".join(section[0] for section in sections),
                  "chapters": "\n".join(section[1] for section in sections),
                  "script_hash": _digest(script)}
        return re.sub(r"{{(\w+)}}", lambda match: values[match[1]], source).encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Не записывать изменения")
    args = parser.parse_args()
    target = ROOT / "index.html"
    try:
        data = Handbook(ROOT).html()
        if args.check:
            if not target.is_file() or target.read_bytes() != data:
                raise ValueError("Обновите index.html командой python3 -IB tools/sync_guide.py")
        else:
            target.write_bytes(data)
        print(f"index.html · {len(PAGES)} разделов · {len(data)} байт")
    except (OSError, ValueError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
