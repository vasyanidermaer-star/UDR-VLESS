"""Profile-scoped opt-in to ordinary UniFi forwarding, never an unguarded default route."""
import fcntl
import hashlib
import shutil
import time

from . import config, pbr, profiles, wan

MODES = {"strict": (), "ipv4": (4,), "ipv6": (6,), "both": (4, 6)}
RANGES = {4: wan.RANGES, 6: ("::/1", "8000::/1")}
FAMILY = {4: "inet", 6: "inet6"}
LEASE = 30
INVALID = "Выберите профиль и явно подтвердите передачу защиты трафика правилам UniFi."
STALE = "Изменились каналы, режим IPv6 или защита профиля. Повторите проверку."
CONFLICT = "Сначала верните режим блокировки IPv6. Маршрут IPv6 через туннель уже включён."
UNAVAILABLE = "Исключение для UniFi недоступно. Сохранена блокировка трафика."


def draft(value):
    """Portable preferences only. No binding, interface, consent or expiration travels."""
    if (not isinstance(value, dict) or set(value) != {"mode", "ipv6"}
            or not isinstance(value["mode"], str) or value["mode"] not in MODES
            or value["ipv6"] not in ("block", "route")
            or value["ipv6"] == "route" and 6 in MODES[value["mode"]]):
        raise ValueError(INVALID)
    return dict(value)


def records(base):
    rows = config.read(base / wan.GUARDS, {})
    if not isinstance(rows, dict) or set(rows) - set(wan.SLOTS):
        raise ValueError(INVALID)
    for row in rows.values():
        if (not isinstance(row, dict) or set(row) != {"binding", "mode"}
                or not isinstance(row["mode"], str) or not MODES.get(row["mode"])
                or not isinstance(row["binding"], str) or not wan.HASH.fullmatch(row["binding"])):
            raise ValueError(INVALID)
    return rows


def forget(base, slots, *, flush=None):
    """The caller holds .config.lock. A stale grant cannot return with a restored link."""
    rows = records(base)
    if slots.intersection(rows):
        config.save(base / wan.GUARDS, {slot: row for slot, row in rows.items() if slot not in slots})
        if flush is not None:
            slot, = slots
            _close(flush, MODES[rows[slot]["mode"]], destroy=True)


def permitted(row, binding, cfg):
    if row and row["binding"] == binding and cfg.get("enabled", True):
        if 6 not in MODES[row["mode"]] or cfg.get("ipv6", "block") == "block":
            return row["mode"]
    return "strict"


def live_mode(state):
    """Public worker observation, never used to authorize a rule change."""
    until = state.get("native_until")
    mode = state.get("native_mode")
    live = (isinstance(mode, str) and MODES.get(mode) and state.get("pbr_ok") is True
            and state.get("kill_switch") is False and state.get("active")
            and not state.get("wan_until") and not state.get("native_error")
            and config.request_current(state.get("stamp"), time.monotonic(), 25)
            and type(until) in (float, int) and 0 < until - time.monotonic() <= LEASE)
    return mode if live else None


def view(row, binding, cfg, state):
    mode = permitted(row, binding, cfg)
    ipv6_route = cfg.get("ipv6") == "route"
    key = hashlib.sha256(f"{binding}/{mode}/{ipv6_route}".encode()).hexdigest()
    return dict(mode=mode, current=key, active=live_mode(state) == mode, ipv6_route=ipv6_route,
                error=mode != "strict" and state.get("native_error") is True)


def validate(fields):
    if (not isinstance(fields, dict) or set(fields) != {"profile", "mode", "current", "confirm_native"}
            or fields["profile"] not in wan.SLOTS or not isinstance(fields["mode"], str)
            or fields["mode"] not in MODES or fields["confirm_native"] is not bool(MODES[fields["mode"]])
            or not isinstance(fields["current"], str) or not wan.HASH.fullmatch(fields["current"])):
        raise ValueError(INVALID)


def _owned(cfg, family):
    return wan.owned_set(pbr.native_set(cfg, family), FAMILY[family], RANGES[family], LEASE)


def _ensure(cfg, families, *, cold=()):
    created = []
    try:
        for family in families:
            name = pbr.native_set(cfg, family)
            if not _owned(cfg, family):
                pbr._run("ipset", "create", name, "hash:net", "family", FAMILY[family],
                         "timeout", str(LEASE), "maxelem", "4")
                created.append(family)
            elif family in cold:
                # Never reuse a previous worker's lease before the first verification.
                pbr._run("ipset", "flush", name)
    except (RuntimeError, OSError):
        _close(cfg, created, destroy=True)
        raise


def _close(cfg, families, *, destroy=False):
    failed = False
    for family in families:
        try:
            if not _owned(cfg, family):
                continue
            name = pbr.native_set(cfg, family)
            pbr._run("ipset", "flush", name)
        except (RuntimeError, OSError):
            failed = True
            continue
        if destroy:
            try:
                pbr._run("ipset", "destroy", name)
            except RuntimeError:
                pass  # The old rules may still refer to the now-empty set.
    if failed:
        raise ValueError("Разрешение отозвано. Проверьте блокировку через 30 секунд.")


def cleanup(base, cfg):
    """Run after removing the last rules for a binding, including after an unclean shutdown."""
    if (base / wan.GUARDS).exists() and shutil.which("ipset"):
        _close(cfg, (4, 6), destroy=True)


def configure(fields, base=config.BASE):
    validate(fields)
    slot, mode = fields["profile"], fields["mode"]
    families = MODES[mode]
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        rows = records(base)
        cfg = wan._entry(slot, base)
        binding = wan.current(slot, base)
        if view(rows.get(slot), binding, cfg, {})["current"] != fields["current"]:
            raise ValueError(STALE)
        old = rows.pop(slot, None)
        if families:
            if 6 in families and cfg.get("ipv6", "block") != "block":
                raise ValueError(CONFLICT)
            try:
                if (not cfg.get("enabled", True) or not shutil.which("ipset")
                        or pbr.detect(cfg["rail"]) != pbr._validate(cfg)):
                    raise ValueError(UNAVAILABLE)
                _ensure(cfg, families)
            except (OSError, RuntimeError) as exc:
                raise ValueError(UNAVAILABLE) from exc
            rows[slot] = dict(mode=mode, binding=binding)
        if old:
            try:
                _close(cfg, MODES[old["mode"]], destroy=True)
            except ValueError:
                rows.pop(slot, None)
                config.save(base / wan.GUARDS, rows)
                raise
        config.save(base / wan.GUARDS, rows)


_ERRORS = (ValueError, KeyError, TypeError, RecursionError, RuntimeError, OSError, AttributeError)


def observed(cfg, slot, base, state, generation):
    """Reconstruct a sanctioned exception for diagnostics only, including the live kernel sets."""
    if (not isinstance(state, dict) or not state.get("native_mode") or state.get("generation") != generation
            or state.get("vision_pending") or state.get("mtu_test")):
        return ()
    try:
        session = Session(base, slot)
        mode = session._mode(cfg, generation, state.get("owner_generation"))
        if mode == "strict" or mode != live_mode(state):
            return ()
        for family in MODES[mode]:
            if not _owned(cfg, family):
                return ()
            for member in ("1.1.1.1", "192.0.2.1") if family == 4 else ("2001:db8::1", "fd00::1"):
                pbr._run("ipset", "test", pbr.native_set(cfg, family), member)
        return MODES[mode]
    except _ERRORS:
        return ()


class Session:
    """Only a live, healthy worker renews the short kernel exception on the bound WAN."""
    def __init__(self, base, slot):
        self.base, self.slot = base, slot
        self.last = ()
        self.error = False

    def _mode(self, cfg, generation, owner_generation):
        path = self.base / ("config.json" if self.slot == "primary" else profiles.REGISTRY)
        row = records(self.base).get(self.slot)
        if not row or path.stat().st_mtime_ns != generation:
            return "strict"
        owner = None
        if "shared" in cfg:
            owner = wan._entry("primary", self.base)
            if (self.base / "config.json").stat().st_mtime_ns != owner_generation:
                return "strict"
        return permitted(row, wan.signature(cfg, owner), cfg)

    def prepare(self, cfg, generation, usable, *, owner_generation=None):
        self.error = False
        if "_native" in cfg:
            cfg = {key: value for key, value in cfg.items() if key not in ("_native", "_native_owner")}
        if usable and (self.base / wan.GUARDS).exists():
            try:
                mode = self._mode(cfg, generation, owner_generation)
                families = MODES[mode]
                if families:
                    _ensure(cfg, families, cold=set(families) - set(self.last))
                    self.last = tuple(sorted(set(self.last) | set(families)))
                    return dict(cfg, _native=families, _native_owner=owner_generation)
            except _ERRORS:
                self.error = True
        if self.last:
            try:
                # Flush before changing the firewall, destroy only once unreferenced in finish().
                _close(cfg, self.last)
            except _ERRORS:
                self.error = True
        return cfg

    def finish(self, cfg, generation, active, names, active6=None):
        """Check consent and the installed rules again after changing the route, before renewing."""
        families = pbr.native(cfg) if active and active in names else ()
        try:
            if stale := set(self.last) - set(families):
                _close(cfg, stale, destroy=True)
                self.last = families
            if not families:
                return {}
            with (self.base / ".config.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                mode = self._mode(cfg, generation, cfg.get("_native_owner"))
                if (MODES[mode] != families or active6 and 6 in families
                        or pbr.detect(cfg["rail"]) != pbr._validate(cfg)
                        or not pbr.verified_forwarding(cfg, active, names, active6=active6)
                        or not pbr.effective_route(cfg, active)):
                    raise ValueError(STALE)
                until = time.monotonic() + LEASE
                for family in families:
                    if not _owned(cfg, family):
                        raise ValueError(UNAVAILABLE)
                    for subnet in RANGES[family]:
                        pbr._run("ipset", "add", pbr.native_set(cfg, family), subnet, "timeout", str(LEASE), "-exist")
            return dict(native_mode=mode, native_until=until)
        except _ERRORS:
            self.error = True
            self.close(cfg)
            return {}

    def close(self, cfg):
        if self.last:
            try:
                _close(cfg, self.last, destroy=True)
                self.last = ()
            except _ERRORS:
                self.error = True
