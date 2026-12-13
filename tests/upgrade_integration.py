"""Execute the full installer from a real old checkout to the new release.

All project paths are in a temporary directory, systemctl is simulated.
The source manifest, official Xray archive, Xray config tests, TLS and password
verification are real. No actual router or system service is modified.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OLD=Path(os.environ["OLD_KIT"]).resolve()
ZIP=Path(os.environ["XRAY_ZIP"]).resolve()
XRAY=Path(os.environ["XRAY_BIN"]).resolve()
OLD_VERSION=(OLD/"VERSION").read_text().strip()
NEW_VERSION=(ROOT/"VERSION").read_text().strip()
MULTI_PROFILE = OLD_VERSION in ("1.6.0-rc.65", "1.6.0-rc.67", "1.6.0-rc.68", "1.6.0-rc.69", "1.6.0-rc.70", "1.6.0-rc.71")
sys.path.insert(0,str(ROOT))
from vless import config, upgrade, core, profiles, updates
from test_config import CFG, MAIN, BACKUP
from test_upgrade import PASSWORD


def command(args, **kw):
    return subprocess.run([str(x) for x in args],check=True,capture_output=True,text=True,timeout=120,**kw)


def password_login(app,base):
    code=("import sys; sys.path.insert(0,sys.argv[1]); "
          "from vless import web; "
          "assert web._Auth(sys.argv[2]).login('192.168.84.50','admin',sys.stdin.read())[0]==200")
    command([sys.executable,"-I","-B","-c",code,app,base],input=PASSWORD)


def verify_browser_session(app, base, cookie=None):
    """Use a separate interpreter for each old/new release, as during an upgrade."""
    code = ("import sys; sys.path.insert(0,sys.argv[1]); from vless import web; "
            "auth=web._Auth(sys.argv[2]); ip='192.168.84.50'; ")
    if cookie is None:
        code += "ok,token=auth.login(ip,'admin',sys.stdin.read()); assert ok==200; print(token,auth.session(ip,token))"
        return command([sys.executable, "-IB", "-c", code, app, base], input=PASSWORD).stdout.strip()
    code += "token,csrf=sys.stdin.read().split(); assert auth.session(ip,token)==csrf; assert not auth.session('10.0.0.1',token)"
    command([sys.executable, "-IB", "-c", code, app, base], input=cookie)


def run():
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp)
        base,units,kit,binpath=(tmp/n for n in ("base","units","kit","bin"))
        for p in (base,units,kit,binpath):
            p.mkdir(mode=0o700)
        shutil.copytree(OLD,base/"app")
        shutil.copy2(XRAY,base/"xray")
        (base/"xray").chmod(0o700)
        (base/"udr-vless").write_text("#!/bin/sh\nexit 0\n")
        (base/"udr-vless").chmod(0o700)
        for p in (OLD/"systemd").glob("*.service"):
            shutil.copy2(p,units/p.name)
            # Match install -m 644 even when root extracted git archive with 0664.
            (units / p.name).chmod(0o644)
        # Create the password with the old version's implementation.
        command([sys.executable,"-I","-B","-c",
                 "import sys;sys.path.insert(0,sys.argv[1]);from vless import web;web.set_password(sys.argv[2],sys.stdin.read())",
                 base/"app",base],input=PASSWORD)
        config.save(base/"config.json",dict(CFG,main=MAIN,backup=BACKUP,ips=["192.0.2.10","192.0.2.20"],
                    mtu=1400,mtu_main=1380,mtu_backup=1450,recover=123,preferred="backup",
                    dns={"router":True,"mode":"doh"},routing={"mode":"geoip","countries":"cn","native_scope":"full"},
                    extra_future_field={"preserve":True}))
        if MULTI_PROFILE:
            # Validate every TUN on both rails, including an extra standby that
            # never participates in the primary pair's ordinary checks.
            secondary = dict(rail="wgclt1", table=178, mark="0x21640000/0x3ffe0000", wan="eth3",
                             enabled=True, main=MAIN, backup=BACKUP, ips=["192.0.2.10","192.0.2.20"],
                             mtu=1400, recover=60, standbys=[dict(ip="192.0.2.30", mtu=1390,
                             link=MAIN.replace("192.0.2.10", "192.0.2.30"))])
            config.save(base / profiles.REGISTRY, {"1": secondary})
        shutil.copyfile(base/"config.json",base/"previous.json")
        config.save(base/"web.json",dict(bind="192.168.84.1",port=4444))
        command(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                 "-subj","/CN=test","-keyout",base/"web.key","-out",base/"web.crt"])
        (base/"rail.conf").write_bytes(b"old rail\n")
        (base/"ssh").mkdir(mode=0o700)
        (base/"ssh"/"known_hosts").write_bytes(b"old known hosts\n")
        (base/"ssh"/"id_ed25519").write_bytes(b"old test key\n")
        config.save(base/"route-lists.json",{"key":"test","nets":["1.1.1.0/24"]})
        config.refresh_lists(base)
        (base/"custom.conf").write_text("keep")
        before=upgrade.signature(base)
        password_login(base/"app",base)
        session = verify_browser_session(base/"app", base) if (OLD / "vless/web_sessions.py").is_file() else None
        manifest=(ROOT/"SHA256SUMS").read_text()
        for line in manifest.splitlines():
            _,name=line.split("  ",1)
            target=kit/name
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(ROOT/name,target)
        shutil.copy2(ROOT/"SHA256SUMS",kit/"SHA256SUMS")
        # Only the test copy of the installer uses temporary paths and
        # bypasses root/hardware checks. The production script never does.
        script=(ROOT/"install.sh").read_text()
        script=script.replace("BASE=/data/udr-vless","BASE="+str(base),1)
        script=script.replace("UNITS=/etc/systemd/system","UNITS="+str(units),1)
        script=script.replace("export PATH=","export PATH="+str(binpath)+":",1)
        script=script.replace('[[ $EUID == 0 ]] || die "Запустите по SSH от root на UDR."','true')
        script=script.replace('[[ -d /data && -d /run/systemd/system && -c /dev/net/tun ]] || die "Нужны UniFi OS с /data, systemd и /dev/net/tun."','true')
        (kit/"install.sh").write_text(script)
        # Fake services maintain active state, log calls, and can inject a
        # failure specifically when the new panel is started.
        mock=binpath/"systemctl"
        mock.write_text("#!"+sys.executable+"\n"+r'''
import json,os,sys
from pathlib import Path
p=Path(os.environ["MOCK_SYSTEMD"])
s=json.loads(p.read_text())
a=sys.argv[1:]; action,name=a[0],a[-1]
with p.with_suffix(".log").open("a") as f:f.write(" ".join(a)+"\n")
if action=="show":
    unit=name.removesuffix(".service")
    if "--property=LoadState,FragmentPath,DropInPaths" in a:
        path=p.parent/"units"/name
        print("LoadState="+("loaded" if path.is_file() else "not-found"))
        print("FragmentPath="+(str(path) if path.is_file() else ""))
        print("DropInPaths=")
        sys.exit(0)
    print("LoadState="+("loaded" if unit in s else "not-found"))
    print("ActiveState="+("active" if s.get(unit,False) else "inactive"))
    sys.exit(0)
if action=="is-enabled":
    print("enabled" if name in s else "disabled")
    sys.exit(0)
if action=="enable":s.setdefault(name,False)
elif action=="stop":s[name]=False
elif action=="start":
    if os.environ.get("FAIL_NEW") and name=="udr-vless-web" and (Path(os.environ["MOCK_BASE"])/"app"/"VERSION").read_text().strip()==os.environ["MOCK_NEW_VERSION"]:
        sys.exit(1)
    s[name]=True
elif action!="daemon-reload":sys.exit(2)
p.write_text(json.dumps(s))
''')
        mock.chmod(0o700)
        state=tmp/"systemd.json"
        state.write_text(json.dumps({"udr-vless":True,"udr-vless-web":True}))
        env=dict(os.environ,XRAY_ZIP=str(ZIP),MOCK_SYSTEMD=str(state),MOCK_BASE=str(base),MOCK_NEW_VERSION=NEW_VERSION)
        def verify_units(source):
            for expected in (source / "systemd").glob("*.service"):
                assert (units / expected.name).read_bytes() == expected.read_bytes(), expected.name

        # Deliberately fail first, then execute a normal upgrade. Both
        # transactions must retain the exact old password and settings.
        fail=subprocess.run(["bash",str(kit/"install.sh"),"--update"],
                            env=dict(env,FAIL_NEW="1"),capture_output=True,text=True,timeout=120)
        assert fail.returncode!=0,fail.stdout
        assert "start udr-vless-web" in state.with_suffix(".log").read_text().splitlines(), fail.stderr
        assert (base/"app"/"VERSION").read_text().strip()==OLD_VERSION,fail.stderr
        verify_units(OLD)
        assert upgrade.signature(base)==before
        password_login(base/"app",base)
        result=command(["bash",kit/"install.sh","--update"],env=env)
        assert (base/"app"/"VERSION").read_text().strip()==NEW_VERSION,result.stdout
        verify_units(ROOT)
        assert upgrade.signature(base)==before
        assert (base/"custom.conf").read_text()=="keep"
        assert json.loads(state.read_text())=={"udr-vless":True,"udr-vless-web":True}
        password_login(base/"app",base)
        if session:
            verify_browser_session(base/"app", base, session)
            print("Prior login, same IP and CSRF verified across upgrade")
        backups=list((base/"backups").glob("pre-update-*"))
        assert len(backups)==2
        assert all(upgrade.signature(p/"state")==before for p in backups)
        # A mistaken repeat of the original fresh-install command cannot
        # silently replace the existing config or enter a password wizard.
        repeat=subprocess.run(["bash",str(kit/"install.sh"),"--web","192.168.84.1","--port","4444"],
                              env=env,capture_output=True,text=True,timeout=20)
        assert repeat.returncode!=0
        assert upgrade.signature(base)==before
        # No download and no replacement of the operator's selected client.
        selection=dict(core.current(base),managed=True)
        config.save(base/core.SELECTED,selection)
        unavailable=dict(env,XRAY_ZIP=str(tmp/"unavailable.zip"))
        command(["bash",kit/"install.sh","--update"],env=unavailable)
        assert core.current(base)==selection
        assert upgrade.signature(base)==before
        password_login(base/"app",base)
        log=state.with_suffix(".log")
        operations=log.read_bytes()
        for name,value in ((core.PENDING,{}),(core.SELECTED,dict(selection,sha256="0"*64))):
            config.save(base/name,value)
            invalid=subprocess.run(["bash",str(kit/"install.sh"),"--update"],
                                   env=env,capture_output=True,text=True,timeout=30)
            assert invalid.returncode!=0
            assert log.read_bytes()==operations
            assert upgrade.signature(base)==before
            (base/name).unlink()
        if MULTI_PROFILE:
            # Refuse a table collision before either service is stopped.
            path = base / profiles.REGISTRY
            original = path.read_bytes()
            config.save(path, {"1": dict(secondary, table=CFG["table"])})
            snapshot = upgrade.signature(base)
            prefix = len(log.read_bytes())
            conflict = subprocess.run(["bash",kit/"install.sh","--update"], env=env, capture_output=True, timeout=60)
            assert conflict.returncode and "уже заняты" in conflict.stderr.decode(), conflict.stderr
            assert b"stop " not in log.read_bytes()[prefix:]
            assert upgrade.signature(base) == snapshot
            path.write_bytes(original)
            assert upgrade.signature(base) == before
            print("Two profiles, extra standby and refusal of a conflicting PBR table verified")
        if MULTI_PROFILE or OLD_VERSION in ("1.6.0-rc.29", "1.6.0-rc.39", "1.6.0-rc.55"):
            # Use only the temporary service executable, including during local
            # rollback. No host systemd or external downloads are needed.
            from unittest.mock import patch
            def service(*args,check=True):
                return subprocess.run([mock,*args],env=env,capture_output=True,check=check,timeout=10)
            if OLD_VERSION in ("1.6.0-rc.69", "1.6.0-rc.70", "1.6.0-rc.71"):
                # Simulate the complete loss of /etc registrations and PATH,
                # with the real kit, client, TLS and both PBR profiles in /data.
                from vless import firmware, selftest
                # The invalid-hash case above explicitly removed this file.
                config.save(base/core.SELECTED, selection)
                assert core.current(base) == selection
                link = tmp / "bin/udr-vless"
                runtime = tmp / "run"
                runtime.mkdir()
                old_os = dict(os="6.1.7", network="11.1.61-1")
                new_os = dict(old_os, os="6.1.8")
                health = {"ok": True, "panel_active": True, "profiles": {
                    n: {"enabled": True, "active": "main", "diagnosis": {
                        "causes": [], "channels": {"main": {"status": "up"}}}} for n in ("primary", "1")}}
                with patch.object(upgrade, "service", side_effect=service), \
                        patch.object(selftest, "report", return_value=health), \
                        patch.object(firmware, "versions", return_value=new_os), \
                        patch.object(firmware, "SETTLE", 0):
                    link.symlink_to(base / "udr-vless")
                    assert firmware.check(base, runtime, units, link, observed=old_os)["confirmed"] == old_os
                    link.unlink()
                    for name in upgrade.SERVICES:
                        (units / (name + ".service")).unlink()
                    state.write_text("{}")
                    result = firmware.recover(base, runtime, units, link)
                    assert result["phase"] == "ready" and result["confirmed"] == new_os, result
                    assert link.resolve() == base / "udr-vless"
                    verify_units(ROOT)
                    assert json.loads(state.read_text()) == dict.fromkeys(upgrade.SERVICES, True)
                    assert upgrade.signature(base) == before
                    assert core.current(base) == selection
                    committed = log.stat().st_size
                    assert firmware.recover(base, runtime, units, link)["phase"] == "ready"
                    calls = log.read_bytes()[committed:].decode().splitlines()
                    assert not any(line.startswith(("start", "restart", "enable", "daemon-reload")) for line in calls)
                    if session:
                        verify_browser_session(base/"app", base, session)
                    password_login(base/"app",base)
                    print("UniFi OS change, lost units and CLI, both profiles, idempotent SSH recovery verified")
            state.write_text(json.dumps({"udr-vless":False,"udr-vless-web":False}))
            old=updates.status(base)["previous"]
            assert old["version"]==OLD_VERSION
            with patch.object(upgrade,"service",side_effect=service), \
                    patch("vless.core_release.download",side_effect=AssertionError):
                if OLD_VERSION == "1.6.0-rc.55":
                    path = base / "config.json"
                    raw = path.read_bytes()
                    data = config.read(path)
                    data["routing"]["extra_subnets"] = "10.8.0.0/24@wgsrv1"
                    config.save(path, data)
                    protected = upgrade.signature(base)
                    try:
                        updates.run("rollback", sha256=old["sha256"], base=base, units=units)
                    except ValueError as exc:
                        assert "VPN" in str(exc), exc
                    else:
                        raise AssertionError("Incompatible VPN subnet binding ignored")
                    assert log.read_bytes() == operations
                    assert upgrade.signature(base) == protected
                    assert (base / "app/VERSION").read_text().strip() == NEW_VERSION
                    path.write_bytes(raw)
                    print("Incompatible binding stopped rollback before any service call")
                restored=updates.run("rollback",sha256=old["sha256"],base=base,units=units)
            assert restored["version"]==OLD_VERSION
            verify_units(OLD)
            assert upgrade.signature(base)==before
            assert json.loads(state.read_text())=={"udr-vless":False,"udr-vless-web":False}
            password_login(base/"app",base)
            if session:
                verify_browser_session(base/"app", base, session)
                print("Prior login verified across rollback")
        print(f"Full installer {OLD_VERSION} -> {NEW_VERSION}: rollback, exact state, same admin password, reinstall guard OK")


if __name__=="__main__":
    run()
