"""Read-only VLESS draft comparison. Never resolve a host or return a raw link."""

from . import chain, config, links, profiles


# Only the same public endpoint details as the channel list, plus fixed enums.
_PUBLIC = ("host", "port", "type", "security", "flow")
_PRIVATE = {
    "credentials": ("uuid", "pbk", "sid", "pqv", "encryption"),
    "handshake": ("sni", "fp", "pcs", "vcn", "alpn", "spx"),
    "transport": ("hosthdr", "path", "service", "mode", "authority"),
}


def _summary(server):
    return {**{key: server[key] for key in _PUBLIC}, "encrypted": server["encryption"] != "none"}


def preview(directory, fields):
    if (not isinstance(fields, dict) or set(fields) != {"profile", "role", "link"}
            or fields["profile"] not in chain.SLOTS or fields["role"] not in (*chain.ROLES, "new")):
        raise ValueError("Проверьте профиль и канал для сравнения.")
    draft = links.parse_vless(fields["link"])
    slot, role = fields["profile"], fields["role"]
    entry = (config.read(directory / "config.json", {}) if slot == "primary"
             else profiles.read_registry(directory).get(slot, {}))
    if not isinstance(entry, dict):
        raise ValueError("Проверьте профиль и канал для сравнения.")
    saved = {key: entry[key] for key in config.ROLES if entry.get(key)}
    saved.update((key, row["link"]) for key, row in zip(chain.EXTRAS, chain.items(entry)))
    if (role in chain.EXTRAS and role not in saved
            or role == "new" and ("main" not in saved or len(saved) >= len(chain.ROLES))):
        raise ValueError("Настройки изменились. Обновите список каналов.")
    current = None
    changed = []
    unreadable = duplicate = False
    for key, link in saved.items():
        try:
            server = links.parse_channel(link)
        except ValueError:
            # Still allow an admin to prepare a replacement for a broken link.
            unreadable = True
            continue
        if key == role:
            current = _summary(server)
            changed = [group for group, keys in _PRIVATE.items()
                       if any(server.get(name) != draft[name] for name in keys)]
        elif server["host"] == draft["host"]:
            duplicate = True
    return dict(current=current, draft=_summary(draft), changed=changed, unreadable=unreadable,
                duplicate=duplicate)
