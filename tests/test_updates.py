"""Release selection, verified download, application upgrade and offline rollback."""
import errno
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from vless import app_jobs, app_release, app_restore, boot, config, core, core_release, package, storage, updates, upgrade

PREVIOUS = "1.6.0-rc.29"
CURRENT = "1.6.0-rc.30"
FUTURE = "1.6.0-rc.100"
STABLE = "1.5.3"
HEAD = "a" * 40


def refs(*versions):
    return [{"ref": app_release.REF + version, "object": {"type": "commit", "sha": HEAD}} for version in versions]


def runs(version=CURRENT, **changes):
    repo = {"full_name": app_release.REPO}
    job = dict(head_sha=HEAD, head_branch="release-" + version, path=".github/workflows/checks.yml",
               event="push", repository=repo, head_repository=repo, status="completed", conclusion="success")
    return {"workflow_runs": [dict(job, **changes)]}


def files(version):
    data = {n: b"content" for n in package.REQUIRED}
    data.update({"VERSION": (version + "\n").encode(), "vless/static/app.js": b"// panel"})
    sums = "".join(package.digest(blob) + "  " + name + "\n" for name, blob in data.items()).encode()
    arch = core_release.architecture()
    pin = core_release.PIN
    checksum = core_release.PINNED[pin][arch]
    script = ("#!/bin/bash\nVERSION=" + version + "\nMANIFEST=" + package.digest(sums)
              + "\n# file=" + core_release.FILES[arch] + "; hash=" + checksum + " ;;\n"
              + "# XTLS/Xray-core/releases/download/v" + pin + "/$file\n"
              + "cat <<'CMD'\n#!/bin/bash\nBASE=/data/udr-vless\nexit 1\nCMD\nexit 1\n").encode()
    data.update({"SHA256SUMS": sums, "install.sh": script})
    return data


def write_kit(base, version):
    for name, blob in files(version).items():
        path = base / "app" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
    (base / "udr-vless").write_text("old cli")
    (base / "xray").write_bytes(b"test-binary")


def bundle(data, *, extra=None, prefix=None):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as archive:
        root = prefix or "UDR-VLESS-" + HEAD
        for name, contents in data.items():
            entry = tarfile.TarInfo(root + "/" + name)
            entry.size = len(contents)
            archive.addfile(entry, io.BytesIO(contents))
        if extra:
            extra.name = root + "/" + extra.name
            archive.addfile(extra)
    return raw.getvalue()


class Selection(unittest.TestCase):
    def test_only_confirmed_missing_latest_allows_release_branch_fallback(self):
        for result, response, missing in ((22,b"404",True), (22,b"403",False), (28,b"000",False),
                                          (22,b"503",False), (0,b"404",False)):
            with self.subTest(response=response), tempfile.TemporaryDirectory() as root, \
                    patch.object(core_release.subprocess, "run",
                                 return_value=subprocess.CompletedProcess([],result,response)) as curl:
                if missing:
                    self.assertIsNone(app_release.published(Path(root), ["vlmain"]))
                else:
                    with self.assertRaises(ValueError):
                        app_release.published(Path(root), ["vlmain"])
                self.assertEqual(curl.call_args.args[0][-1], app_release.API + "releases/latest")

    def test_stable_tags_are_resolved_by_commit_and_bound_to_upstream(self):
        tag = "v1.6.0"
        release = dict(draft=False, prerelease=False, tag_name=tag,
                       html_url="https://github.com/" + app_release.REPO + "/releases/tag/" + tag)
        obj = dict(type="commit", sha=HEAD)
        ref = dict(ref="refs/tags/" + tag, object=obj)
        annotated = dict(ref, object=dict(type="tag", sha="d"*40))
        target = dict(sha="d"*40, tag=tag, object=obj)
        def resolve(*responses, version=None):
            with patch.object(app_release, "_json", side_effect=responses):
                return app_release.published(Path("/unused"), ["vlmain"], version)
        self.assertEqual(resolve(release, ref), ("1.6.0", HEAD, tag))
        self.assertEqual(resolve(release, annotated, target), ("1.6.0", HEAD, tag))
        self.assertIsNone(resolve(release, version=STABLE))
        with self.assertRaises(ValueError):
            resolve(release, version="1.7.0")
        for bad in (dict(release, draft=True), dict(release, prerelease=True), dict(release, tag_name="../other"),
                    dict(release, tag_name="v"+CURRENT, html_url=release["html_url"].replace(tag,"v"+CURRENT)),
                    dict(release, html_url="https://example.net/release"), {}, []):
            with self.assertRaises(ValueError):
                resolve(bad)
        for bad in (dict(ref, ref="refs/heads/main"), dict(ref, object=dict(type="tree",sha=HEAD)),
                    dict(ref, object=dict(type="commit", sha="a"*39))):
            with self.assertRaises(ValueError):
                resolve(release, bad)
        for bad in (dict(target, tag="v1.6.1"), dict(target, sha="a"*40), dict(target, object=annotated["object"])):
            with self.assertRaises(ValueError):
                resolve(release, annotated, bad)
        for branch in ("main", "release-1.6.0", tag):
            self.assertEqual(app_release.conclusion(runs(head_branch=branch), "1.6.0", HEAD, tag=tag), "success")
        for args in (dict(head_branch="dev"), dict(head_branch="main", event="pull_request"),
                     dict(head_branch=tag, head_repository={"full_name": "untrusted/fork"})):
            self.assertEqual(app_release.conclusion(runs(**args), "1.6.0", HEAD, tag=tag), "unknown")

    def test_explicit_project_branches_and_checks(self):
        self.assertEqual(app_release.source("beta"), "main")
        self.assertEqual(app_release.source("branch", "feature/compat-2.0"), "feature/compat-2.0")
        for channel, branch in (("beta", "other"), ("candidate", "foo"), ("branch", ""), ("branch", []),
                                *(("branch", x) for x in ("..", "a/.x", "a//b", "foo.lock", "foo..bar", "/root",
                                                           "a?ref=x", "https://example", "a%2fb", "-x", "a"*97))):
            with self.assertRaises(ValueError):
                app_release.source(channel, branch)
        data = runs(head_branch="dev/test", event="workflow_dispatch")
        self.assertEqual(app_release.conclusion(data, None, HEAD, branch="dev/test"), "success")
        self.assertEqual(app_release.conclusion(data, None, HEAD, branch="dev/other"), "unknown")
        self.assertEqual(app_release.conclusion(runs(head_branch="main", event="pull_request"), None, HEAD, branch="main"), "unknown")

    def test_download_write_error_never_tries_another_interface(self):
        with tempfile.TemporaryDirectory() as root:
            for failure in (subprocess.CompletedProcess([], 23, b"000"), OSError(errno.ENOSPC, "private")):
                with patch.object(core_release.subprocess, "run", side_effect=[failure]) as curl:
                    with self.assertRaises(storage.LocalError) as error:
                        app_release._json(Path(root), "test.json", app_release.API + "meta", ["vlmain", None])
                    self.assertIn(str(error.exception), (storage.WRITE, storage.LOW))
                    self.assertEqual(curl.call_count, 1)
            with patch.object(core_release.subprocess, "run", return_value=subprocess.CompletedProcess([], 7, b"000")) as curl:
                with self.assertRaisesRegex(ValueError, "сведения о выпуске"):
                    app_release._json(Path(root), "test.json", app_release.API + "meta", ["vlmain", None])
                self.assertEqual(curl.call_count, 2)

    def test_select_latest_numeric_and_stable(self):
        rows = refs(FUTURE, CURRENT, STABLE, PREVIOUS)
        self.assertEqual(app_release.select(rows, "stable"), (STABLE, HEAD))
        self.assertEqual(app_release.select(rows, "candidate"), (FUTURE, HEAD))
        self.assertEqual(app_release.select(rows, "candidate", CURRENT), (CURRENT, HEAD))
        with self.assertRaises(ValueError):
            app_release.select(rows, "stable", CURRENT)
        with self.assertRaises(ValueError):
            app_release.select(rows + refs(CURRENT), "candidate")
        self.assertEqual(app_release.select(refs("1.6.0", FUTURE), "candidate")[0], "1.6.0")

    def test_ci_is_bound_to_commit_branch_and_upstream(self):
        self.assertEqual(app_release.conclusion(runs(), CURRENT, HEAD), "success")
        self.assertEqual(app_release.conclusion(runs(status="in_progress"), CURRENT, HEAD), "pending")
        self.assertEqual(app_release.conclusion(runs(conclusion="cancelled"), CURRENT, HEAD), "failed")
        for change in (dict(event="pull_request"), dict(head_branch="development"), dict(head_sha="b" * 40),
                       dict(path="other.yml"), dict(head_repository={"full_name": "fork/name"})):
            self.assertEqual(app_release.conclusion(runs(**change), CURRENT, HEAD), "unknown")


class Upgrade(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.base, self.units = self.root / "install", self.root / "systemd"
        self.units.mkdir()
        write_kit(self.base, PREVIOUS)
        for path in (self.base / "app/systemd").iterdir():
            (self.units / path.name).write_bytes(path.read_bytes())
        config.save(self.base / "config.json", {"private": "keep"})
        self.payload = files(CURRENT)
        self.sum = package.digest(self.payload["install.sh"])
        self.desired = {"version": CURRENT, "sha256": self.sum, "commit": HEAD,
                        "manifest": package.digest(self.payload["SHA256SUMS"]), "ci": "success"}
        self.ci = runs()
        self.blob = bundle(self.payload)
        self.calls = []
        self.states = {"udr-vless": "inactive", "udr-vless-web": "inactive"}
        binary = dict(version=core_release.PIN, sha256=package.digest(b"test-binary"), managed=False)
        for mock in (patch.object(boot, "validate_binary", return_value=binary),
                     patch.object(upgrade, "validate"),
                     patch.object(upgrade, "service", side_effect=self.service),
                     patch.object(upgrade, "service_state", side_effect=lambda n: self.states[n]),
                     patch.object(core_release, "read_version", return_value=core_release.PIN),
                     patch.object(core_release, "download", side_effect=self.download),
                     patch.object(core_release, "interfaces", return_value=["vlbackup"])):
            mock.start()
            self.addCleanup(mock.stop)

    def download(self, url, path, limit, devices, origins, project):
        self.assertEqual(devices, ["vlbackup"])
        self.assertEqual(project, "UDR-VLESS")
        if path.name == "latest.json" and not getattr(self, "published", None):
            raise core_release.MissingRelease()
        data = {"releases.json": json.dumps(getattr(self, "refs", refs(CURRENT))).encode(),
                "latest.json": json.dumps(getattr(self, "published", {})).encode(),
                "tag-ref.json": json.dumps(dict(ref="refs/tags/v1.6.0",
                        object=dict(type="commit", sha=getattr(self,"tag_head",HEAD)))).encode(),
                "notes.md": ("## " + CURRENT + "0\nWrong\n## " + CURRENT + " · Title\nCurrent notes\n## 0.1.0\nOld").encode(),
                "branch.json": json.dumps({"ref":"refs/heads/" + getattr(self, "branch", "main"),
                                           "object":{"type":"commit", "sha":getattr(self, "head", HEAD)}}).encode(),
                "ci.json": json.dumps(self.ci).encode(),
                "installer.sh": self.payload["install.sh"], "kit.tar.gz": self.blob}
        self.assertTrue(url.startswith(origins))
        self.assertLessEqual(len(data[path.name]), limit)
        path.write_bytes(data[path.name])

    def service(self, action, name=None, **kw):
        self.calls.append((action, name))
        if action in ("stop", "start"):
            self.states[name] = "active" if action == "start" else "inactive"
        return subprocess.CompletedProcess([action], 0)

    def command(self, action="status", **kw):
        return updates.run(action, base=self.base, units=self.units, runtime=self.root, **kw)

    def test_insufficient_space_before_staging_or_after_download_keeps_services(self):
        empty = SimpleNamespace(free=0)
        enough = SimpleNamespace(free=storage.STAGE)
        with patch("vless.storage.shutil.disk_usage", return_value=empty):
            self.assertEqual(self.command()["current"], PREVIOUS)
            for op in ("check", "verify", "apply", "rollback"):
                with self.assertRaises(storage.LocalError):
                    self.command(op, sha256=self.sum)
            core_release.download.assert_not_called()
        with patch("vless.storage.shutil.disk_usage", side_effect=[enough, SimpleNamespace(free=storage.MIB)]):
            with self.assertRaisesRegex(storage.LocalError, "резервной копии"):
                self.command("apply", sha256=self.sum)
        self.assertTrue(core_release.download.called)
        self.assertFalse((self.base / "backups").exists())
        self.assertFalse(list(self.base.glob(".release-*")))
        self.assertFalse(self.calls)
        self.assertEqual(self.command()["current"], PREVIOUS)

    def test_panel_storage_failure_keeps_a_specific_safe_message(self):
        query = dict(operation="check", version=None, sha256=None, expected=self.command()["installed"], channel="candidate")
        with patch.object(app_jobs.subprocess, "run") as process:
            with patch("vless.storage.shutil.disk_usage", return_value=SimpleNamespace(free=0)):
                with self.assertRaises(storage.LocalError):
                    app_jobs.launch(query, self.base)
                process.assert_not_called()
                self.assertIsNone(app_jobs.last(self.base))
            app_jobs.launch(query, self.base)
            args = process.call_args[0][0][-6:]
        with patch.object(updates, "run", side_effect=OSError(errno.ENOSPC, "private")):
            self.assertEqual(app_jobs.worker(*args, base=self.base), 1)
        self.assertEqual(app_jobs.last(self.base)["message"], storage.LOW)
        self.assertIsNone(storage.message(ValueError("private")))
        self.assertEqual(storage.message(OSError(errno.EROFS, "private")), storage.WRITE)

    def test_stable_checks_published_release_and_does_not_change_source_or_commit_on_verify(self):
        self.payload = files("1.6.0")
        self.blob = bundle(self.payload)
        self.ci = runs(head_branch="main")
        self.published = dict(tag_name="v1.6.0", draft=False, prerelease=False, body="Notes\u202e\n" + "a"*5000,
                              html_url="https://github.com/" + app_release.REPO + "/releases/tag/v1.6.0")
        info = self.command("check", selected="stable")["release"]
        self.assertEqual((info["version"], info["commit"], info["ci"], info["ref"]),
                         ("1.6.0", HEAD, "success", "refs/tags/v1.6.0"))
        self.assertTrue(info["notes"].startswith("Notes\n"))
        self.assertLessEqual(len(info["notes"]), 3000)
        pin = dict(selected="stable", version="1.6.0", sha256=info["sha256"], commit=HEAD, expected_ref=info["ref"])
        self.assertTrue(self.command("verify", **pin)["validated"])
        self.tag_head = "b"*40
        with self.assertRaisesRegex(ValueError, "коммит"):
            self.command("apply", **pin)
        self.published = None
        self.ci = runs("1.6.0")
        self.refs = refs("1.6.0")
        with self.assertRaisesRegex(ValueError, "Источник"):
            self.command("apply", **pin)
        fallback = self.command("check", selected="stable")["release"]
        self.assertEqual(fallback["ref"], "refs/heads/release-1.6.0")
        self.assertEqual(fallback["notes"], "")
        self.assertFalse(self.calls)

    def test_checks_then_roundtrip_using_same_settings(self):
        before = upgrade.signature(self.base)
        self.assertEqual(self.command()["channel"], "candidate")
        info = self.command("check")["release"]
        self.assertTrue(info["newer"])
        self.assertEqual(info["notes"], CURRENT + " · Title\nCurrent notes")
        self.assertEqual(info["sha256"], self.sum)
        self.assertTrue(self.command("verify", sha256=self.sum)["validated"])
        self.assertFalse(self.calls)
        result = self.command("apply", sha256=self.sum)
        self.assertEqual(result["version"], CURRENT)
        self.assertTrue(upgrade.events.recent(1, self.base)[0]["ok"])
        self.assertEqual(upgrade.events.recent(1, self.base)[0]["origin"], "installer")
        self.assertTrue((self.base / "backups" / result["backup"] / "kit/install.sh").exists())
        self.assertEqual(upgrade.signature(self.base), before)
        old = self.command()["previous"]
        self.assertEqual(old["version"], PREVIOUS)
        with patch.object(core_release, "download", side_effect=AssertionError):
            restored = self.command("rollback", sha256=old["sha256"])
        self.assertEqual(restored["version"], PREVIOUS)
        self.assertEqual(self.command()["previous"]["version"], CURRENT)
        self.assertEqual(upgrade.signature(self.base), before)
        log = updates.update_log.text(self.base)
        for event in ("check target " + CURRENT, "verify package", "apply snapshot", "apply replace",
                      "apply remember", "apply ok", "rollback target " + PREVIOUS, "rollback ok"):
            self.assertIn("app " + event, log)

    def test_app_health_uses_installed_rules_even_when_the_imported_validator_disagrees(self):
        module = self.base / "app/vless/selftest.py"
        (self.base / "app/vless/__init__.py").write_bytes(b"")
        for version in (PREVIOUS, CURRENT, PREVIOUS):
            (self.base / "app/VERSION").write_text(version + "\n")
            module.write_text("def report(base, runtime):\n"
                              "    assert runtime == base / 'run'\n"
                              f"    return dict(ok=True, version={version!r}, profiles={{}})\n")
            with patch.object(core.selftest, "report", side_effect=AssertionError):
                view = upgrade.installed_report(self.base, self.base / "run")
            self.assertEqual(view["version"], version)
        (self.base / "app/VERSION").write_text(CURRENT + "\n")
        with self.assertRaises(RuntimeError):
            upgrade.installed_report(self.base, self.base / "run")
        module.write_text("raise RuntimeError('private-diagnostic')\n")
        with self.assertRaises(RuntimeError) as error:
            upgrade.installed_report(self.base, self.base / "run")
        self.assertNotIn("private-diagnostic", str(error.exception))

    def test_healthy_update_compares_all_roles_with_installed_health_report(self):
        self.states["udr-vless"] = "active"
        view = dict(enabled=True, active="main", effective_route=True, diagnosis={
                    "channels":{"main":{"status":"up"},"backup":{"status":"up"}}})
        report = {"ok":True,"profiles":{"primary":view}}
        with patch.object(core.selftest, "report", return_value=report) as baseline, \
                patch.object(upgrade, "installed_report", return_value=report) as installed, \
                patch.object(upgrade.time, "sleep"):
            self.assertTrue(self.command("apply", sha256=self.sum)["applied"])
            self.assertTrue(self.command("rollback", sha256=self.command()["previous"]["sha256"])["applied"])
        self.assertEqual(baseline.call_count, 2)
        self.assertEqual(installed.call_count, 2)

    def test_nonrelease_branch_follows_exact_head_and_keeps_same_version_rollback(self):
        self.branch = "feature/compat"
        self.ci = runs(head_branch=self.branch)
        write_kit(self.base, CURRENT)
        before = self.command()["installed"]
        self.payload["install.sh"] += b"\n# test branch build\n"
        self.blob = bundle(self.payload)
        selected = dict(selected="branch", branch=self.branch)
        info = self.command("check", **selected)["release"]
        self.assertTrue(info["newer"])
        self.assertEqual(info["branch"], self.branch)
        pin = dict(sha256=info["sha256"], commit=HEAD)
        with self.assertRaises(ValueError):
            self.command("apply", **selected, sha256=info["sha256"])
        self.assertTrue(self.command("verify", **selected, **pin)["validated"])
        self.head = "c"*40
        with self.assertRaisesRegex(ValueError, "Ветка изменилась"):
            self.command("apply", **selected, **pin)
        self.assertFalse(self.calls)
        self.head = HEAD
        self.assertTrue(self.command("apply", **selected, **pin)["applied"])
        self.assertEqual(self.command()["previous"], dict(version=CURRENT, sha256=before))
        self.assertFalse(self.command("check", **selected)["release"]["newer"])
        self.assertTrue(self.command("rollback", sha256=before)["applied"])
        self.assertEqual(self.command()["installed"], before)

    def test_explicit_branch_and_beta_persistence_and_validation(self):
        self.ci = runs(head_branch="main")
        self.command("channel", selected="beta")
        self.assertEqual(self.command("check")["release"]["branch"], "main")
        self.command("channel", selected="branch", branch="dev/testing")
        self.assertEqual(self.command()["branch"], "dev/testing")
        with self.assertRaisesRegex(ValueError, "коммит"):
            self.command("check")
        self.command("channel", selected="candidate")
        self.assertNotIn("branch", self.command())

    def test_job_verification_requires_the_reviewed_branch_and_commit(self):
        self.branch = "feat/a"
        self.ci = runs(head_branch=self.branch)
        query = dict(operation="check", channel="branch", branch=self.branch, version=None, sha256=None,
                     expected=self.command()["installed"])
        def launch(fields):
            with patch.object(app_jobs.subprocess, "run") as process:
                app_jobs.launch(fields, self.base)
            return process.call_args.args[0][-8:]
        self.assertEqual(app_jobs.worker(*launch(query), base=self.base), 0)
        verification = dict(query, operation="verify", version=CURRENT, sha256=self.sum, commit=HEAD)
        for invalid in (dict(branch="other"), dict(commit="0"*40), dict(commit=None)):
            with self.assertRaises(ValueError):
                launch(dict(verification, **invalid))
        self.assertEqual(app_jobs.worker(*launch(verification), base=self.base), 0)
        self.assertEqual(app_jobs.last(self.base)["branch"], self.branch)

    def test_not_newer_and_channel_selection(self):
        self.assertEqual(self.command("channel", selected="stable")["channel"], "stable")
        self.assertEqual(self.command()["channel"], "stable")
        with self.assertRaises(ValueError):
            self.command("check")
        with self.assertRaises(ValueError):
            self.command("channel", selected="dev/path")
        self.command("channel", selected="candidate")
        write_kit(self.base, CURRENT)
        with self.assertRaisesRegex(ValueError, "более новой"):
            self.command("apply", sha256=self.sum)
        self.assertFalse(self.calls)

    def test_stale_review_and_failed_ci_never_change_services(self):
        for options in (dict(sha256=None), dict(sha256="0" * 64), dict(sha256=self.sum, expected="b" * 64)):
            with self.assertRaises(ValueError):
                self.command("apply", **options)
        self.ci = runs(conclusion="failure")
        with self.assertRaisesRegex(ValueError, "GitHub Actions"):
            self.command("apply", sha256=self.sum)
        self.assertFalse(self.calls)

    def test_corruption_and_unsafe_tar_members_fail_before_execution(self):
        for name in ("SHA256SUMS", "ctl.py", "install.sh"):
            self.blob = bundle(dict(self.payload, **{name: b"corrupted"}))
            with self.assertRaises(ValueError):
                self.command("verify")
        for name in ("../escape", "x/../../unsafe", "ctl.py", "vless/core.py"):
            entry = tarfile.TarInfo(name)
            if name == "vless/core.py":
                entry.type = tarfile.SYMTYPE
                entry.linkname = "/outside"
            self.blob = bundle(self.payload, extra=entry)
            with self.assertRaises(ValueError):
                self.command("apply", sha256=self.sum)
        self.assertFalse(self.calls)
        self.assertFalse((self.root / "escape").exists())

    def test_health_failure_restores_prior_app_and_active_state(self):
        self.states["udr-vless"] = "active"
        inspection = {"ok": True, "profiles": {"primary": dict(enabled=True, diagnosis={"channels": {}})}}
        with patch.object(core.selftest, "report", return_value=inspection), \
                patch.object(upgrade, "installed_report", side_effect=RuntimeError("kernel")), \
                patch.object(upgrade.time, "sleep"), \
                self.assertRaisesRegex(RuntimeError, "kernel"):
            self.command("apply", sha256=self.sum)
        self.assertEqual(self.command()["current"], PREVIOUS)
        self.assertEqual(self.states, {"udr-vless": "active", "udr-vless-web": "inactive"})
        self.assertIsNone(self.command()["previous"])
        log = updates.update_log.text(self.base)
        self.assertIn("app apply restored", log)
        self.assertIn("app apply failed", log)
        self.assertNotIn("kernel", log)

    def test_web_app_job_rechecks_release_and_requires_verification(self):
        state = self.command()
        query = dict(operation="check", version=None, sha256=None, expected=state["installed"], channel="candidate")
        change = dict(query, operation="apply", version=CURRENT, sha256=self.sum)

        def launch(fields):
            with patch.object(app_jobs.subprocess, "run") as process:
                app_jobs.launch(fields, self.base)
                argv = process.call_args[0][0]
            self.assertTrue(app_jobs.status(self.base)["job"]["running"])
            self.assertEqual(argv[-5], fields["operation"])
            with self.assertRaises(ValueError):
                app_jobs.launch(fields, self.base)
            return argv[-6:]

        with self.assertRaises(ValueError):
            launch(change)
        args = launch(query)
        self.assertEqual(app_jobs.worker("bad-key", *args[1:], base=self.base), 1)
        self.assertEqual(app_jobs.worker(*args, base=self.base), 0)
        self.assertTrue(app_jobs.last(self.base)["ready"])
        with self.assertRaises(ValueError):
            launch(change)
        args = launch(dict(change, operation="verify"))
        self.assertEqual(app_jobs.worker(*args, base=self.base), 0)
        with self.assertRaises(ValueError):
            launch(dict(change, sha256="0" * 64))
        args = launch(change)
        with patch.object(updates, "run", return_value={"version": CURRENT}) as operation:
            self.assertEqual(app_jobs.worker(*args, base=self.base), 0)
            operation.assert_called_once_with("apply", selected="candidate", version=CURRENT,
                                              expected=state["installed"], sha256=self.sum,
                                              via="tunnel", base=self.base, commit=HEAD, expected_ref=app_release.REF + CURRENT)
        self.assertTrue(app_jobs.last(self.base)["ok"])

    def test_panel_rollback_reports_only_fixed_compatibility_advice_before_stopping_services(self):
        from vless import localization
        self.command("apply", sha256=self.sum)
        self.calls.clear()
        state = self.command()
        query = dict(operation="rollback", expected=state["installed"], channel="candidate", **state["previous"])
        config.save(self.base / "config.json", {"private":"not for the panel", "dns":{"doh_backoff":True}})

        def launch():
            with patch.object(app_jobs.subprocess, "run") as process:
                app_jobs.launch(query, self.base)
            return process.call_args[0][0][-6:]

        self.assertEqual(app_jobs.worker(*launch(), base=self.base), 1)
        result = app_jobs.last(self.base)
        self.assertFalse(result["running"] or result["ok"])
        self.assertEqual(result["message"], "Перед откатом выключите временный переход на резервный DoH в настройках DNS.")
        self.assertIn("backup DoH", localization.response(result)["message"])
        task = launch()
        with patch.object(updates, "run", side_effect=ValueError("not for the panel")):
            self.assertEqual(app_jobs.worker(*task, base=self.base), 1)
        self.assertNotIn("not for the panel", str(app_jobs.last(self.base)))
        self.assertFalse(self.calls)
        self.assertEqual(self.command()["installed"], state["installed"])

    def test_rollback_checks_interface_binding_compatibility_before_any_restart(self):
        path = self.base / "config.json"
        config.save(path, {"routing": {"extra_subnets": "10.8.0.0/24"}})
        app_restore.compatible(self.base, "1.6.0-rc.56")
        config.save(path, {"routing": {"extra_subnets": "10.8.0.0/24@wgsrv1"}})
        with self.assertRaisesRegex(ValueError, "VPN"):
            app_restore.compatible(self.base, "1.6.0-rc.56")
        app_restore.compatible(self.base, "1.6.0-rc.57")
        app_restore.compatible(self.base, "1.6.0")

    def test_modified_previous_kit_blocks_rollback(self):
        self.command("apply", sha256=self.sum)
        previous = app_restore.previous(self.base)
        kit = self.base / "backups" / previous["folder"] / "kit"
        (kit / "ctl.py").write_text("modified")
        self.calls.clear()
        with self.assertRaises(ValueError):
            self.command("rollback", sha256=previous["sha256"])
        self.assertFalse(self.calls)
        self.assertEqual(self.command()["current"], CURRENT)
