"""Admin-only tunnel API. Credentials appear only in authenticated POST bodies, never in replies."""

import hmac
import subprocess
import time

from . import config, core
from . import connection_api as groups
from . import connections as db
from . import tunnel_library as library
from . import tunnel_link as link
from . import tunnel_switch as switch

SAFE = groups.SAFE | {
    link.INVALID,
    link.V4,
    link.DUP_KEY,
    link.GROUP,
    library.STALE,
    library.BUSY,
    library.PROBE,
    library.LABEL,
    library.KIND,
    library.COOLDOWN,
    switch.WAIT,
    switch.NOT_READY,
    switch.PAIR,
    switch.PORT,
    switch.NEED_MAIN,
    switch.NO_CHANGE,
    switch.RAIL,
    switch.RESERVED,
    switch.UNSUPPORTED,
    switch.REVIEW,
}
BAD = "Проверьте выбранные туннели, адреса серверов и доступность модулей."
FAILED = "Операция с туннелями не выполнена. Проверьте сетевой агент."


def request(action, fields, base, owner, reauth, *, runtime=config.RUN, network=None, verify=None):
    owner = "tunnels/" + owner
    try:
        link.require(isinstance(fields, dict))
        if action == "status" and not fields:
            return 200, library.view(base, runtime)
        if action == "preview" and set(fields) == {"kind", "label", "files"}:
            return 200, db.preview(
                base, db.inputs(fields["files"]), owner, flat=True, kind=fields["kind"], label=fields["label"]
            )
        if action in ("cancel", "save") and set(fields) == {"token"}:
            return 200, db.finish(base, owner, fields["token"], action == "save")
        if action == "probe":
            library.validate_probe(fields)
            return 200, network("verify-tunnel", fields)
        if action in ("confirm", "revert") and set(fields) == {"id"}:
            return 200, switch.finish(base, runtime, fields["id"], action == "confirm")
        if action == "rename" and set(fields) == {"id", "rev", "label"}:
            return 200, library.edit(base, fields["id"], fields["rev"], label=fields["label"])
        if action == "remove" and set(fields) == {"id", "rev", "password"}:
            if not isinstance(fields["password"], str) or not reauth(fields["password"]):
                return 403, {"error": "Подтвердите пароль администратора."}
            return 200, library.edit(base, fields["id"], fields["rev"], remove=True)
        if action in ("plan", "apply"):
            params = {k: fields[k] for k in ("rev", "choices")}
            link.require(isinstance(params["rev"], str) and isinstance(params["choices"], dict))
            args = (base, runtime, params["rev"], params["choices"])
            if action == "plan" and fields == params:
                info = switch.perform(*args)
                stamp = int(time.monotonic())
                return 200, dict(info, stamp=stamp, review=groups._sign(owner, [params, info], stamp))
            if action == "apply" and set(fields) == set(params) | {"stamp", "review", "password", "ack"}:
                stamp = fields["stamp"]
                ticket = fields["review"]
                link.require(
                    fields["ack"] is True
                    and type(stamp) is int
                    and config.request_current(stamp, time.monotonic(), 180)
                    and isinstance(ticket, str)
                    and len(ticket) == 64,
                    switch.REVIEW,
                )
                if not isinstance(fields["password"], str) or not reauth(fields["password"]):
                    return 403, {"error": "Подтвердите пароль администратора."}

                def matches(info):
                    if not hmac.compare_digest(ticket, groups._sign(owner, [params, info], stamp)):
                        return False
                    if network is not None:
                        try:
                            if network("tunnel-watchdog", {}).get("ok") is not True:
                                raise RuntimeError
                        except ValueError:
                            raise RuntimeError from None
                    return True

                return 200, switch.perform(*args, review=matches, verify=verify)
        return 400, {"error": BAD}
    except core.LockBusy:
        return 409, {"error": library.STALE}
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError, RecursionError) as exc:
        error = str(exc) if isinstance(exc, ValueError) and str(exc) in SAFE else BAD
        return (
            409 if error in (db.TRIAL, db.STALE, switch.WAIT, switch.REVIEW, library.STALE, library.BUSY) else 400
        ), {"error": error}
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return 503, {"error": FAILED}
