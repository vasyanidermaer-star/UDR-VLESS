"""Password-confirmed changes to a previously reviewed ingress policy."""
import hmac
import re
import secrets
import time

from . import chain, config, wan_guard as guard, wan_policy as policy

PORTS = [23, 135, 139, 445, 1433, 2323, 3306, 3389, 5432, 5900, 6379, 7547, 8291, 9200, 27017]
FIELDS = {"action", "operation", "policy", "expected"}
INVALID = "Проверьте параметры защиты WAN."
STALE = "Правила или порты WAN изменились. Повторите предварительный просмотр."
# Only the network-tools socket consumes this one-shot, bounded preview.
_review = None


def validate(fields):
    if not isinstance(fields, dict) or set(fields) != FIELDS:
        raise ValueError(INVALID)
    if fields == dict(action="edit", operation="", policy=None, expected=""):
        return
    if (fields["action"] not in ("preview", "apply") or fields["operation"] not in ("set", "geo", "off")
            or not isinstance(fields["expected"], str) or not re.fullmatch("[a-f0-9]{64}", fields["expected"])):
        raise ValueError(INVALID)
    if fields["operation"] == "set":
        policy.validate(fields["policy"])
    elif fields["policy"] is not None:
        raise ValueError(INVALID)


def _snapshot(base):
    if (base / guard._PENDING).exists():
        raise ValueError(STALE)
    old = policy.settings(base)
    interface = policy.interface(base)
    draft = config.read(base / "config.json").get("wan_draft")
    if draft:
        draft = policy.modern(policy.validate(draft))
    return old, draft, chain.revision([old, interface, draft])


def _reviewed(base, previous, revision, cfg, ports):
    old, _, current = _snapshot(base)
    if previous != old or revision != current:
        raise ValueError(STALE)
    if cfg and ports != policy.closed(cfg, policy.interface(base)):
        raise ValueError(STALE)


def execute(fields, base, runtime):
    global _review
    validate(fields)
    action, op = fields["action"], fields["operation"]
    old, draft, revision = _snapshot(base)
    previous = (old or {}).get("policy")
    if action == "edit":
        recommended = policy.closed(dict(closed=PORTS), policy.interface(base))
        return dict(policy=policy.modern(previous) if previous else dict(policy.DEFAULTS),
                    expected=revision, enabled=bool(previous), recommended=recommended, draft=draft)
    if op != "set" and (not previous or op == "geo" and not previous["countries"]):
        raise ValueError(STALE)
    cfg = policy.validate(fields["policy"]) if op == "set" else (previous if op == "geo" else None)
    if action == "preview":
        _review = None
        if fields["expected"] != revision:
            raise ValueError(STALE)
        view = policy.preview(base, cfg) if cfg else dict(wan=policy.interface(base), closed=[], read_only=True)
        if cfg and cfg["closed"] and not view["closed"]:
            raise ValueError("Нет подтверждённых закрытых портов. Проверьте предварительный просмотр.")
        prepared = guard.prepare(base, runtime, cfg, force=op == "geo")
        derived, lists = prepared
        _reviewed(base, old, revision, cfg, view["closed"])
        expected = secrets.token_hex(32)
        _review = dict(expected=expected, base=base, revision=revision, operation=op, cfg=cfg,
                       prepared=prepared, ports=view["closed"], at=time.monotonic())
        return dict(view, expected=expected, operation=op, was_enabled=bool(previous),
                    added=sorted(set(derived["countries"]) - set(cfg["countries"])) if derived else [],
                    geo_count=len(lists[-1]["networks"]) if lists else 0)
    saved = _review
    if (not saved or not hmac.compare_digest(fields["expected"], saved["expected"])
            or saved["base"] != base or saved["revision"] != revision
            or not 0 <= time.monotonic() - saved["at"] < 300
            or saved["cfg"] != cfg or saved["operation"] != op):
        raise ValueError(STALE)
    _review = None
    guard.change(base, runtime, cfg, prior=old, preview=saved["prepared"],
                 verify=lambda: _reviewed(base, old, revision, cfg, saved["ports"]))
    return {"applied": True}
