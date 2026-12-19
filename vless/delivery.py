"""HTTPS over VLESS or optional WAN. LAN delivery targets one adjacent recipient."""
import json
import os
import re
import subprocess

from . import chain, config, integrations, notification_target, pbr, profiles, routeconfig, routelists

TELEGRAM = "https://api.telegram.org/bot"
PRIORITY = {"critical": "5", "warning": "4", "info": "3", "ok": "2"}
MAX_REPLY = 131072


class Failure(Exception):
    """No response bodies, endpoint details or secrets in exception messages."""
    def __init__(self, code="network", retry=0):
        self.code = code
        self.retry = retry if type(retry) is int and 0 <= retry <= 86400 else 0
        super().__init__(code)


def paths(allow_wan, base=config.BASE, runtime=config.RUN):
    snapshot = integrations.snapshot(base, runtime)
    registry = profiles.read_registry(base)
    ordered, standby = [], []
    for slot, profile in snapshot["profiles"].items():
        if not profile["enabled"] or not profile["ready"]:
            continue
        for role, row in profile["channels"].items():
            entry = registry.get(slot, {})
            if "shared" in entry:
                names = chain.names(slot, entry, base=base)
                index = chain.ROLES.index(role)
                if index >= len(names):
                    continue
                name = names[index]
            else:
                name = chain.live_device(slot, role, base)
            if row["up"]:
                (ordered if profile["active"] == role else standby).append(name)
    result = list(dict.fromkeys(ordered + standby))
    if allow_wan is True:
        wan = config.read(base / "config.json", {}).get("wan")
        if isinstance(wan, str) and pbr.IFNAME.fullmatch(wan) and wan not in result and wan != "lo":
            result.append(wan)
    return result


def _quote(value):
    if not isinstance(value, str) or "\x00" in value:
        raise Failure("request")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace(
        "\n", "\\n").replace("\t", "\\t") + '"'


def post(url, body, headers, devices, timeout=12, *, lan_ip=None, lan_http=False, lan_spki=None):
    """The complete URL, headers and body are fed on stdin."""
    if body.startswith("@") or len(body) > 32768:
        raise Failure("request")
    if lan_http and set(headers) - {"Content-Type", "Idempotency-Key", "Priority", "Title", "Tags"}:
        raise Failure("request")
    options = ["data-binary = " + _quote(body)]
    for name, value in headers.items():
        if not re.fullmatch(r"[a-zA-Z0-9-]{1,48}", name) or not re.fullmatch(r"[ -~]{1,1024}", value):
            raise Failure("request")
        options.append("header = " + _quote(name + ": " + value))
    return _submit(url, options, devices, timeout, lan_ip=lan_ip, lan_http=lan_http, lan_spki=lan_spki)


def _submit(url, options, devices, timeout, pass_fds=(), *, lan_ip=None, lan_http=False, lan_spki=None):
    if not devices:
        raise Failure("offline")
    host, port = notification_target.endpoint(url, lan_ip, lan_http=lan_http, lan_spki=lan_spki)
    transport = ["--proto", "=http" if lan_http else "=https"]
    if lan_spki:
        # A local administrator may trust an exact SPKI instead of the system CA set.
        # Pinning is independent of curl's CA and name checks. Never retry without the pin.
        transport.extend(("--pinnedpubkey", "sha256//" + lan_spki, "--insecure"))
    if lan_ip is not None:
        if len(devices) != 1 or not devices[0].startswith("br"):
            raise Failure("offline")
        ip = lan_ip
    else:
        try:
            ip = routelists.resolve_public(host)
        except ValueError:
            raise Failure("dns") from None
        if not ip or not routeconfig.public4(ip):
            raise Failure("dns")
    options = ["globoff", "url = " + _quote(url), "resolve = " + _quote(f"{host}:{port}:{ip}"), *options]
    payload = ("\n".join(options) + "\n").encode("utf-8")
    for device in devices:
        if not isinstance(device, str) or not pbr.IFNAME.fullmatch(device):
            continue
        args = ["curl", "-q", "-4", "--silent", *transport, "--noproxy", "*",
                "--connect-timeout", "4", "--max-time", str(timeout), "--max-filesize", str(MAX_REPLY),
                "--interface", "if!" + device, "--write-out", "\n%{http_code}", "--config", "-"]
        try:
            result = subprocess.run(args, input=payload, capture_output=True, timeout=timeout + 2, pass_fds=pass_fds)
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode or len(result.stdout) > MAX_REPLY + 4:
            continue
        content, _, status = result.stdout.rpartition(b"\n")
        if not re.fullmatch(b"[0-9]{3}", status) or status == b"000":
            continue
        try:
            reply = json.loads(content)
        except (ValueError, RecursionError):
            reply = {}
        if 200 <= int(status) < 300:
            return reply
        if status == b"429":
            params = reply.get("parameters") if isinstance(reply, dict) else None
            raise Failure("rate", params.get("retry_after", 60) if isinstance(params, dict) else 60)
        raise Failure("http_" + status.decode("ascii"))
    raise Failure()


def telegram(cfg, method, params, devices, timeout=12):
    if method not in ("getUpdates", "sendMessage", "answerCallbackQuery", "getChat"):
        raise Failure("request")
    response = post(TELEGRAM + cfg["token"] + "/" + method, json.dumps(params),
                    {"Content-Type": "application/json"}, devices, timeout=timeout)
    if not isinstance(response, dict) or response.get("ok") is not True:
        raise Failure("telegram")
    return response.get("result")


DOCUMENT_LIMIT = 50_000_000


def _private(chat, expected):
    return (isinstance(chat, dict) and chat.get("type") == "private" and type(chat.get("id")) is int
            and str(chat["id"]) == expected)


def telegram_backup(cfg, archive, expected, device):
    """The document must be a verified encrypted archive for one private chat."""
    from . import backup_check

    if not chain.allowed(device) or not re.fullmatch(r"[1-9][0-9]{0,17}", cfg["chat"]):
        raise Failure("request")
    data, digest = backup_check.checked_data(archive)
    if expected != digest:
        raise Failure("integrity")
    if len(data) > DOCUMENT_LIMIT:
        raise Failure("size")
    chat = telegram(cfg, "getChat", {"chat_id": cfg["chat"]}, [device])
    if not _private(chat, cfg["chat"]):
        raise Failure("recipient")
    filename = "udr-" + digest + (".udrbak" if archive.suffix == ".udrbak" else ".cms")
    with os.fdopen(os.memfd_create("udr-encrypted-backup", os.MFD_CLOEXEC), "wb") as stream:
        stream.write(data)
        stream.flush()
        fd = stream.fileno()
        form = ["form-string = " + _quote("chat_id=" + cfg["chat"]),
                "form-string = " + _quote("caption=UDR-VLESS SHA-256 " + digest),
                "form-string = " + _quote("disable_content_type_detection=true"),
                "form = " + _quote(f"document=@/proc/self/fd/{fd};type=application/octet-stream;filename={filename}")]
        response = _submit(TELEGRAM + cfg["token"] + "/sendDocument", form, [device], 60, (fd,))
    if not isinstance(response, dict) or response.get("ok") is not True:
        raise Failure("telegram")
    result = response.get("result")
    if not isinstance(result, dict) or not _private(result.get("chat"), cfg["chat"]):
        raise Failure("recipient")
    doc = result.get("document")
    if not isinstance(doc, dict) or doc.get("file_name") != filename or doc.get("file_size") != len(data):
        raise Failure("document")


def telegram_report(cfg, chat, base, runtime, *, authorized):
    """Only the fixed, redacted support projection, via a verified private chat and VLESS."""
    from . import support
    if not isinstance(chat, str) or not re.fullmatch(r"[1-9][0-9]{0,17}", chat) or not authorized():
        raise Failure("recipient")
    devices = [d for d in paths(False,base,runtime) if chain.allowed(d)]
    if not devices:
        raise Failure("offline")
    data = json.dumps(support.cached("support",base,runtime),ensure_ascii=False,indent=2).encode("utf-8")
    if not data or len(data)>262144:
        raise Failure("size")
    if not _private(telegram(cfg,"getChat",{"chat_id":chat},devices), chat) or not authorized():
        raise Failure("recipient")
    filename = "udr-vless-support.json"
    with os.fdopen(os.memfd_create("udr-support", os.MFD_CLOEXEC),"wb") as stream:
        stream.write(data)
        stream.flush()
        fd = stream.fileno()
        form = ["form-string = " + _quote("chat_id=" + chat),
                "form-string = " + _quote("disable_content_type_detection=true"),
                "form = " + _quote(f"document=@/proc/self/fd/{fd};type=application/json;filename={filename}")]
        response = _submit(TELEGRAM + cfg["token"] + "/sendDocument",form,devices[:1],30,(fd,))
    result = response.get("result") if isinstance(response,dict) and response.get("ok") is True else None
    if not isinstance(result,dict) or not _private(result.get("chat"),chat):
        raise Failure("recipient")
    doc = result.get("document")
    if not isinstance(doc,dict) or doc.get("file_name") != filename or doc.get("file_size") != len(data):
        raise Failure("document")


def send(kind, cfg, event, devices):
    message = "UDR-VLESS · " + event["level"].upper() + "\n" + event["text"]
    local = {key: cfg[key] for key in ("lan_ip", "lan_http", "lan_spki") if key in cfg}
    if kind == "telegram":
        telegram(cfg, "sendMessage", {"chat_id": cfg["chat"], "text": message,
                                      "link_preview_options": {"is_disabled": True}}, devices)
    elif kind == "ntfy":
        headers = {"Content-Type": "text/plain; charset=utf-8", "Priority": PRIORITY[event["level"]],
                   "Title": "UDR-VLESS - " + event["level"].upper(), "Tags": event["level"]}
        if cfg["token"]:
            headers["Authorization"] = "Bearer " + cfg["token"]
        post(cfg["url"], message, headers, devices, **local)
    elif kind == "webhook":
        headers = {"Content-Type": "application/json", "Idempotency-Key": event["id"]}
        if cfg["header"]:
            headers[cfg["header"]] = cfg["value"]
        post(cfg["url"], json.dumps(event), headers, devices, **local)
    else:
        raise Failure("request")
