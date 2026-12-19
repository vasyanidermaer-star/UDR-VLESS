"""Short-lived compatibility jobs. Results stay in the panel process, scoped to one token."""
import hashlib
import hmac
import re
import secrets
import threading
import time

from . import chain, reports, rest_details, tool_control

TOOLS = {"audit": "audit", "guard-check": "guard-check", "self-check": "self-check",
         "subnets-check": "subnets-check", "selftest": "quick", "selftest-full": "selftest",
         "diagnose": "selftest", "report": None}
LIFETIME = 600
LIMIT = 16
FILE = re.compile(r"awg-report-[0-9]{8}-[0-9]{6}\.txt")
JOB = re.compile(r"[a-f0-9]{32}")


def _number(value):
    return str(value) if type(value) in (int, float) else "-"


def _report(base):
    summary = reports.report(7, base)
    lines = ["UDR-VLESS · 7 days · UTC",
             "from={} until={} samples={}".format(*(_number(summary[k]) for k in ("from", "until", "samples")))]
    for slot in chain.SLOTS:
        row = summary["profiles"].get(slot)
        if row:
            fields = ("up_pct", "switches", "blocked", "wan", "rx", "tx", *chain.ROLES)
            lines.append(slot + " " + " ".join(k + "=" + _number(row.get(k)) for k in fields))
    return ("\n".join(lines) + "\n").encode()


def _checks(kind):
    # No arbitrary command, tool arguments, file names, progress text or raw log lines.
    result = tool_control.request(TOOLS[kind], {})
    ok = result.get("ok") is True
    lines = [kind + (" OK" if ok else " FAILED")]
    if result.get("disabled") is True:
        lines.append("disabled")
    for slot in chain.SLOTS:
        row = result.get("profiles", {}).get(slot)
        if not row:
            continue
        tests = row.get("checks", row)
        keys = ("binding", "blackhole", "guard_ipv4", "guard_ipv6", "route", "duplicates", "emergency")
        fields = [k + "=" + str(int(tests[k])) for k in keys if type(tests.get(k)) is bool]
        if row.get("native_mode") in ("ipv4", "ipv6", "both"):
            fields.append("native=" + row["native_mode"])
        lines.append(" ".join([slot, *fields]))
        for role in chain.ROLES:
            data = row.get("channels", {}).get(role, {})
            if "https_ms" in data:
                lines.append(slot + "/" + role + " https_ms=" + _number(data["https_ms"]))
    for key in ("count", "passed", "failed", "unknown"):
        if type(result.get(key)) is int:
            lines.append(key + "=" + str(result[key]))
    return "\n".join(lines) + "\n", int(not ok)


class Jobs:
    def __init__(self, base, updating):
        self.base = base
        self.updating = updating
        self.lock = threading.Lock()
        self.rows = {}

    def _expire(self):
        now = time.monotonic()
        for key in list(self.rows):
            if self.rows[key]["expires"] <= now:
                del self.rows[key]

    def start(self, header, fields):
        if (not isinstance(fields, dict) or set(fields) != {"tool"} or not isinstance(fields["tool"], str)
                or fields["tool"] not in TOOLS):
            raise ValueError(rest_details.INVALID)
        key = secrets.token_hex(16)
        if not self.updating.acquire(blocking=False):
            return None
        try:
            kind = fields["tool"]
            with self.lock:
                self._expire()
                if len(self.rows) >= LIMIT:
                    del self.rows[next(iter(self.rows))]
                self.rows[key] = dict(owner=hashlib.sha256(header.encode("ascii")).digest(), kind=kind,
                                      out="", rc=None, expires=float("inf"))
            threading.Thread(target=self._run, args=(key, kind), daemon=True).start()
        except (RuntimeError, ValueError, OSError):
            with self.lock:
                self.rows.pop(key, None)
            self.updating.release()
            raise
        return dict(job=key)

    def _run(self, key, kind):
        result = dict(out=kind + " unavailable\n", rc=1)
        try:
            if kind == "report":
                data = _report(self.base)
                with self.lock:
                    used = {row.get("name") for row in self.rows.values()}
                stamp = int(time.time())
                while (name := time.strftime("awg-report-%Y%m%d-%H%M%S.txt", time.gmtime(stamp))) in used:
                    stamp += 1
                result = dict(out=name + "\n", rc=0, name=name, data=data)
            else:
                text, code = _checks(kind)
                result = dict(out=text, rc=code)
        except (ValueError, KeyError, TypeError, OSError, RuntimeError, AttributeError, OverflowError):
            pass
        finally:
            with self.lock:
                self.rows[key].update(result, expires=time.monotonic() + LIFETIME)
                self.updating.release()

    def read(self, header, path):
        route, _, query = path.partition("?")
        owner = hashlib.sha256(header.encode("ascii")).digest()
        if route == "/api/job":
            params = rest_details._query(query, ("id", "from"))
            key, offset = params.get("id", ""), params.get("from", "0")
            if not JOB.fullmatch(key) or not re.fullmatch(r"[0-9]{1,8}", offset):
                raise ValueError(rest_details.INVALID)
            with self.lock:
                self._expire()
                row = self.rows.get(key)
                if row and hmac.compare_digest(row["owner"], owner):
                    return dict(kind=row["kind"], out=row["out"][int(offset):], len=len(row["out"]),
                                done=row["rc"] is not None, rc=row["rc"])
        elif route == "/api/report/file":
            name = rest_details._query(query, ("name",)).get("name", "")
            if not FILE.fullmatch(name):
                raise ValueError(rest_details.INVALID)
            with self.lock:
                self._expire()
                for row in self.rows.values():
                    if row.get("name") == name and hmac.compare_digest(row["owner"], owner):
                        return row["data"]
        else:
            raise ValueError(rest_details.INVALID)
        return None
