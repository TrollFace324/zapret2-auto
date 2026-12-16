"""Exercise the actual installer, CLI and healthcheck with a synthetic Linux host."""

import hashlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
TOOLS = """awk bash cat chmod cmp cp cut dirname flock grep gzip install ln mkdir
           mktemp mv readlink rm rmdir sed sh sha256sum sleep sort stat tar touch
           tr""".split()
CONFIG = 'MODE_FILTER=none\nNFQWS2_OPT="base"\nNFQWS2_ENABLE=1\nFWTYPE=nftables\n'
USER_SETTING = "LOCAL_OPTION=preserve-me\n"
SYSTEMCTL = r"""
cd "$HOST"
echo "$*" >> calls
name=${!#}
name=${name%.service}
unit=etc/systemd/system/$name.service
case "$1" in
    show) if [[ -f $unit ]]; then echo loaded; else echo not-found; fi ;;
    is-active) if [[ -f $name.active ]]; then echo active; else echo inactive; exit 3; fi ;;
    is-enabled) if [[ -f $name.enabled ]]; then echo enabled; else echo disabled; exit 1; fi ;;
    enable) test -f "$unit"; touch "$name.enabled" ;;
    disable) rm -f "$name.enabled"; if [[ $* == *--now* ]]; then rm -f "$name.active"; fi ;;
    stop)
        rm -f "$name.active"
        if [[ $name == zapret2 ]]; then
            rm -f run/nfqws2_1.pid run/zapret2-race.ready proc/net/netfilter/nfnetlink_queue
        fi ;;
    start|restart)
        test -f "$unit"
        if [[ -f $name.fail ]]; then rm -f "$name.fail" "$name.active"; exit 42; fi
        if [[ $name == zapret2 ]]; then
            echo 42 > run/nfqws2_1.pid
            echo nfqws2 > proc/42/comm
            echo "300 42" > proc/net/netfilter/nfnetlink_queue
            tr ' \n' '\0' < opt/zapret2/config > proc/42/cmdline
            opt/zapret2/healthcheck
        elif [[ $name == zapret2-transparent ]]; then
            test -s opt/zapret2/transparent.py
            test -f zapret2-race.active
        else
            test -s opt/zapret2/race.py
        fi
        touch "$name.active" ;;
    daemon-reload|reset-failed) ;;
    *) echo "Unexpected systemctl arguments $*" >&2; exit 64 ;;
esac
"""
CURL = r"""
case "$*" in
    *.tar.gz*) src=release.tar.gz ;;
    *race.py*) src=race.py ;;
    *transparent.py*) src=transparent.py ;;
    *) exit 5 ;;
esac
echo "download $src" >> "$HOST/calls"
while [[ $1 != -o ]]; do shift; done
cp "$HOST/downloads/$src" "$2"
"""
PROBE = r"""
echo "probe $*" >> "$HOST/calls"
case "$*" in
    *AmbientCapabilities=CAP_NET_RAW*CapabilityBoundingSet=CAP_NET_RAW*) which=raw ;;
    *AmbientCapabilities=CAP_NET_ADMIN*CapabilityBoundingSet=CAP_NET_ADMIN*) which=admin ;;
    *) exit 99 ;;
esac
if [[ -f $HOST/$which.error ]]; then exit "$(cat "$HOST/$which.error")"; fi
"""


def executable(path, commands):
    path.write_text("#!/bin/bash\nset -eu\n" + commands + "\n")
    path.chmod(0o755)


@unittest.skipUnless(sys.platform == "linux", "requires Linux and Bash")
class UpgradeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(tmp.cleanup)
        self.host = h = Path(tmp.name)
        self.app = h / "opt/zapret2"
        self.ctl = h / "usr/local/sbin/zapret2"
        self.config = self.app / "config"
        self.unit = h / "etc/systemd/system/zapret2.service"
        for folder in ("run/systemd/system", "proc/42", "proc/net/netfilter", "etc/systemd/system",
                       "usr/local/sbin", "bin", "downloads", "opt"):
            (h / folder).mkdir(parents=True)

        # Installer scripts see only the allowlisted tools and local stubs.
        tools = h / "bin"
        for name in TOOLS:
            (tools / name).symlink_to(shutil.which(name, path="/usr/bin:/bin"))
        executable(tools / "systemctl", SYSTEMCTL)
        executable(tools / "systemd-run", PROBE)
        executable(tools / "uname", 'if [[ $1 == -r ]]; then cat "$HOST/kernel"; else echo Linux; fi')
        (h / "kernel").write_text("6.6.0\n")
        executable(tools / "curl", CURL)
        executable(tools / "nft", 'if [[ $* == *"list table inet"* ]]; then echo "tcp dport 443 queue num 300 bypass"; fi')
        executable(tools / "journalctl", "echo 'relay start error from journal'")
        executable(tools / "ip", "exit 0")

        # Exercise the real checksum, extraction and template logic without a network.
        tree = h / "zapret2-v1.0.9"
        (tree / "nfq2").mkdir(parents=True)
        (tree / "init.d/systemd").mkdir(parents=True)
        executable(tree / "install_bin.sh", "exit 0")
        executable(tree / "nfq2/nfqws2", "echo 'nfqws2 v1.0.9'")
        (tree / "config.default").write_text(
            'MODE_FILTER=none\nNFQWS2_OPT="base"\nNFQWS2_ENABLE=0\n#FWTYPE=iptables\nDISABLE_IPV6=1\n')
        (tree / "init.d/systemd/zapret2.service").write_text(
            "[Unit]\n[Service]\nType=forking\nExecStart=/bin/true\nExecStop=/bin/true\n")
        release = h / "downloads/release.tar.gz"
        with tarfile.open(release, "w:gz") as archive:
            archive.add(tree, arcname=tree.name)
        shutil.copyfile(REPO / "race.py", h / "downloads/race.py")
        shutil.copyfile(REPO / "transparent.py", h / "downloads/transparent.py")
        digest = hashlib.sha256(release.read_bytes()).hexdigest()
        script = (REPO / "install.sh").read_text()
        script = re.sub(r"(?m)^readonly digest=.*$", f"readonly digest={digest}", script)
        script = re.sub(r"(?m)^export PATH=.*$", f"export PATH={tools}", script)
        script = re.sub(r"/(?:opt|usr/local/sbin|etc/systemd|etc/init\.d|run|proc)\b",
                        lambda match: str(h) + match.group(), script)
        (h / "install.sh").write_text(script.replace("EUID", "0"))

    def install(self, success=True):
        result = subprocess.run(
            ["/bin/bash", "-c", "bash <(cat install.sh)"], cwd=self.host,
            env={"PATH": str(self.host / "bin"), "HOST": str(self.host)},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def old_client(self, version, enabled=True):
        shutil.copytree(self.host / "zapret2-v1.0.9", self.app)
        (self.app / ".zapret2-auto").write_text(version + "\n")
        (self.app / "ipset").mkdir()
        (self.app / "ipset/custom.txt").write_text("local.example\n")
        (self.app / "init.d/sysv/custom.d").mkdir(parents=True)
        (self.app / "init.d/sysv/custom.d/custom.sh").write_text("# local hook\n")
        executable(self.app / "nfq2/nfqws2", "echo " + version)
        executable(self.app / "healthcheck", "exit 0")
        executable(self.ctl, "# YouTube\nexit 0")
        self.unit.write_text("[Unit]\nDescription=zapret2 (nfqws2)\n")
        profile = ""
        if enabled:
            profile = "# BEGIN zapret2-auto youtube\n# old profile\n# END zapret2-auto youtube\n"
            for state in ("active", "enabled"):
                (self.host / ("zapret2." + state)).touch()
        self.config.write_text(CONFIG + profile + USER_SETTING)

    def check_active(self, expected_relay=None):
        self.assertEqual((self.app / ".zapret2-auto").read_text().strip(), "v1.0.9")
        if expected_relay is None:
            expected_relay = (REPO / "race.py").read_bytes()
        self.assertEqual((self.app / "race.py").read_bytes(), expected_relay)
        self.assertEqual((self.app / "transparent.py").read_bytes(), (REPO / "transparent.py").read_bytes())
        self.assertTrue((self.host / "zapret2-transparent.active").is_file())
        self.assertIn("Wants=zapret2-transparent.service", self.unit.with_name("zapret2-race.service").read_text())
        self.assertEqual(self.config.read_text().count("--filter-mark="), 3)
        self.assertTrue((self.host / "run/zapret2-race.ready").exists())
        for name in ("zapret2", "zapret2-race"):
            for state in ("active", "enabled"):
                self.assertTrue((self.host / f"{name}.{state}").exists())

    def test_one_command_and_repeat(self):
        self.install()
        self.check_active()
        previous = self.config.read_bytes()
        (self.host / "calls").write_text("")
        self.install()
        self.check_active()
        self.assertEqual(self.config.read_bytes(), previous)
        calls = (self.host / "calls").read_text()
        self.assertNotIn("download ", calls)
        self.assertNotRegex(calls, r"(?m)^(start|restart|stop|disable|enable) ")

    def test_running_relay_update_only_restarts_relay_once(self):
        self.install()
        self.assertFalse((self.app / ".race-first-reply").exists())
        self.assertFalse((self.app / ".race-reuse").exists())
        self.assertFalse((self.app / ".race-preconnect").exists())
        self.assertFalse((self.app / ".race-startup").exists())
        (self.app / ".race-first-reply").touch()
        previous = self.config.read_bytes()
        (self.app / "race.py").write_text("# previous relay\n")
        calls = self.host / "calls"
        calls.write_text("")
        self.install()
        self.check_active()
        self.assertEqual(self.config.read_bytes(), previous)
        self.assertTrue((self.app / ".race-first-reply").is_file())
        actions = re.findall(r"(?m)^(?:download|start|restart|stop|disable|enable) .*", calls.read_text())
        self.assertEqual(actions, ["download race.py", "restart zapret2-race.service"])
        calls.write_text("")
        self.install()
        self.check_active()
        self.assertNotRegex(calls.read_text(), r"(?m)^(download|start|restart|stop|disable|enable) ")

    def test_preconnect_update_does_not_opt_in_to_startup(self):
        self.install()
        flags = (".race-first-reply", ".race-reuse", ".race-preconnect")
        for flag in flags:
            (self.app / flag).touch()
        (self.app / "race.py").write_text("# previous version with preconnect\n")
        self.install()
        self.check_active()
        self.assertTrue(all((self.app / flag).is_file() for flag in flags))
        self.assertFalse((self.app / ".race-startup").exists())

    def test_failed_upgrade_keeps_startup_setting_and_previous_relay(self):
        self.install()
        flags = (".race-first-reply", ".race-reuse", ".race-preconnect", ".race-startup")
        for flag in flags:
            (self.app / flag).touch()
        relay = self.app / "race.py"
        previous = b"# existing local version with startup\n"
        relay.write_bytes(previous)
        (self.host / "zapret2-race.fail").touch()
        self.install(success=False)
        self.assertTrue(all((self.app / flag).is_file() for flag in flags))
        self.check_active(expected_relay=previous)

    def test_ubuntu_515_needs_net_admin(self):
        self.old_client("v1.0.9")
        (self.host / "kernel").write_text("5.15.0-138-generic\n")
        (self.host / "raw.error").write_text("77")
        self.install()
        self.check_active()
        unit = self.unit.with_name("zapret2-race.service").read_text()
        self.assertIn("AmbientCapabilities=CAP_NET_ADMIN\n", unit)
        self.assertIn("CapabilityBoundingSet=CAP_NET_ADMIN\n", unit)
        self.assertNotIn("CAP_NET_RAW", unit)
        self.assertIn("DynamicUser=yes", unit)

    def test_backport_keeps_net_raw(self):
        (self.host / "kernel").write_text("5.15.0-custom\n")
        self.install()
        unit = self.unit.with_name("zapret2-race.service").read_text()
        self.assertIn("AmbientCapabilities=CAP_NET_RAW\n", unit)
        self.assertNotIn("CAP_NET_ADMIN", unit)

    def test_probe_failure_leaves_services_untouched(self):
        self.old_client("v1.0.9")
        original = self.config.read_bytes()
        for kernel, code, try_admin in [("5.15.0", "77", True), ("5.15.0", "1", False),
                                        ("5.17.0", "77", False), ("6.6.0", "77", False)]:
            with self.subTest(kernel=kernel, code=code):
                (self.host / "calls").write_text("")
                (self.host / "kernel").write_text(kernel)
                (self.host / "raw.error").write_text(code)
                (self.host / "admin.error").write_text("77")
                result = self.install(success=False)
                calls = (self.host / "calls").read_text()
                self.assertIn("SO_MARK", result.stderr)
                self.assertEqual("CAP_NET_ADMIN" in calls, try_admin)
                self.assertNotRegex(calls, r"(?m)^(start|restart|stop|disable|enable) ")
                self.assertEqual(self.config.read_bytes(), original)
                self.assertFalse((self.app / "race.py").exists())

    def test_existing_relay_preferences(self):
        self.install()
        (self.app / ".race-paused").touch()
        (self.host / "zapret2-race.active").unlink()
        (self.host / "zapret2-race.enabled").unlink()
        (self.host / "zapret2-transparent.active").unlink()
        (self.app / "race.py").write_text("# previous relay\n")
        self.install()
        self.assertEqual((self.app / "race.py").read_bytes(), (REPO / "race.py").read_bytes())
        self.assertTrue((self.app / ".race-paused").exists())
        self.assertFalse((self.host / "zapret2-race.active").exists())
        self.assertFalse((self.host / "zapret2-race.enabled").exists())
        self.assertFalse((self.host / "zapret2-transparent.active").exists())

    def test_existing_socks_only_update_then_repeat(self):
        self.install()
        (self.app / "transparent.py").unlink()
        self.unit.with_name("zapret2-transparent.service").unlink()
        (self.host / "zapret2-transparent.active").unlink()
        relay = self.unit.with_name("zapret2-race.service")
        relay.write_text(relay.read_text().replace("Wants=zapret2-transparent.service\n", ""))
        (self.app / ".race-first-reply").touch()
        (self.app / "race.py").write_text("# previous SOCKS relay\n")
        previous = self.config.read_bytes()
        calls = self.host / "calls"
        calls.write_text("")
        self.install()
        self.check_active()
        self.assertEqual(previous, self.config.read_bytes())
        self.assertTrue((self.app / ".race-first-reply").is_file())
        self.assertNotIn("restart zapret2.service", calls.read_text())
        self.assertNotIn("download release.tar.gz", calls.read_text())
        (self.app / ".transparent-off").touch()
        calls.write_text("")
        self.install()
        self.check_active()
        self.assertTrue((self.app / ".transparent-off").is_file())
        self.assertNotRegex(calls.read_text(), r"(?m)^(download|start|restart|stop|disable|enable) ")

    def test_preserve_unmanaged_capture_service(self):
        self.old_client("v1.0.9")
        other = self.unit.with_name("zapret2-transparent.service")
        other.write_text("custom unit\n")
        self.install(success=False)
        self.assertEqual(other.read_text(), "custom unit\n")
        self.assertFalse((self.app / "transparent.py").exists())
        self.assertNotIn("download ", (self.host / "calls").read_text())

    def test_capture_upgrade_failure_preserves_working_relay(self):
        self.install()
        (self.app / "transparent.py").write_text("# old capture\n")
        calls = self.host / "calls"
        calls.write_text("")
        (self.host / "zapret2-transparent.fail").touch()
        self.install(success=False)
        self.assertEqual((self.app / "transparent.py").read_text(), "# old capture\n")
        self.assertTrue((self.host / "zapret2-transparent.active").is_file())
        self.assertNotRegex(calls.read_text(), r"(?m)^(start|restart|stop) zapret2(-race)?\.service")

    def test_inbound_node_untouched(self):
        self.old_client("v1.0.9")
        self.config.write_text("ZAPRET2_NODE=1\nZAPRET2_NODE_PORT=443\n")
        original = self.config.read_bytes()
        self.install()
        self.assertEqual(self.config.read_bytes(), original)
        self.assertFalse((self.host / "calls").exists())

    def test_newer_core_untouched(self):
        self.old_client("v1.0.10")
        self.install(success=False)
        self.assertEqual((self.app / ".zapret2-auto").read_text().strip(), "v1.0.10")
        self.assertFalse((self.host / "calls").exists())

    def test_failed_fresh_relay_start_can_retry(self):
        (self.host / "zapret2-race.fail").touch()
        result = self.install(success=False)
        self.assertLess(result.stderr.index("relay start error from journal"),
                        result.stderr.index("Установка прервана"))
        self.assertFalse(self.app.exists())
        self.assertFalse(self.ctl.exists())
        self.assertFalse(self.unit.exists())
        self.assertFalse(self.unit.with_name("zapret2-race.service").exists())
        self.install()
        self.check_active()

    def check_upgrade(self, version):
        self.old_client(version)
        self.install()
        self.check_active()
        self.assertIn(USER_SETTING, self.config.read_text())
        self.assertNotIn("# old profile", self.config.read_text())

    def test_upgrade_older_core(self):
        self.check_upgrade("v1.0.8")
        self.assertIn("nfqws2 v1.0.9", (self.app / "nfq2/nfqws2").read_text())
        backup, = (self.host / "opt").glob(".zapret2-backup.*/previous")
        self.assertEqual((backup / ".zapret2-auto").read_text().strip(), "v1.0.8")
        self.assertIn("# old profile", (backup / "config").read_text())
        for root in (self.app, backup):
            self.assertEqual((root / "ipset/custom.txt").read_text(), "local.example\n")
            self.assertEqual((root / "init.d/sysv/custom.d/custom.sh").read_text(), "# local hook\n")

    def test_keep_first_reply_preference_across_core_upgrade(self):
        self.old_client("v1.0.8")
        (self.app / ".race-first-reply").touch()
        (self.app / ".race-reuse").touch()
        (self.app / ".race-preconnect").touch()
        (self.app / ".race-startup").touch()
        (self.app / ".transparent-off").touch()
        self.install()
        self.check_active()
        self.assertTrue((self.app / ".race-first-reply").is_file())
        self.assertTrue((self.app / ".race-reuse").is_file())
        self.assertTrue((self.app / ".race-preconnect").is_file())
        self.assertTrue((self.app / ".race-startup").is_file())
        self.assertTrue((self.app / ".transparent-off").is_file())

    def test_upgrade_older_installer(self):
        self.check_upgrade("v1.0.9")
        self.assertNotIn("download release.tar.gz", (self.host / "calls").read_text())

    def test_before_youtube_was_supported(self):
        self.old_client("v1.0.9")
        executable(self.ctl, "exit 0")
        self.config.write_text(CONFIG + USER_SETTING)
        self.install()
        self.check_active()
        self.assertIn(USER_SETTING, self.config.read_text())

    def test_keep_disabled(self):
        self.old_client("v1.0.9", enabled=False)
        original = self.config.read_bytes()
        self.install()
        self.assertEqual(self.config.read_bytes(), original)
        self.assertFalse((self.host / "zapret2.active").exists())
        self.assertFalse((self.host / "zapret2.enabled").exists())
        self.assertFalse((self.host / "zapret2-race.active").exists())
        self.assertFalse((self.host / "zapret2-race.enabled").exists())

    def check_rollback(self, version, failure):
        self.old_client(version)
        files = [self.app / ".zapret2-auto", self.config, self.app / "healthcheck",
                 self.app / "nfq2/nfqws2", self.ctl, self.unit]
        original = [path.read_bytes() for path in files]
        (self.host / failure).touch()
        self.install(success=False)
        self.assertFalse((self.host / failure).exists())
        self.assertEqual([path.read_bytes() for path in files], original)
        self.assertTrue((self.host / "zapret2.active").exists())
        self.assertTrue((self.host / "zapret2.enabled").exists())
        self.assertFalse((self.host / "zapret2-race.active").exists())
        self.assertFalse((self.host / "zapret2-race.enabled").exists())

    def test_failed_core_start(self):
        self.check_rollback("v1.0.8", "zapret2.fail")

    def test_failed_relay_start(self):
        self.check_rollback("v1.0.9", "zapret2-race.fail")

    def test_failed_capture_start(self):
        self.check_rollback("v1.0.9", "zapret2-transparent.fail")
        self.assertFalse(self.unit.with_name("zapret2-transparent.service").exists())
        self.assertFalse((self.app / "transparent.py").exists())

    def check_bad_download(self, name):
        self.old_client("v1.0.8")
        original = self.config.read_bytes()
        (self.host / "downloads" / name).write_bytes(b"bad")
        self.install(success=False)
        calls = (self.host / "calls").read_text()
        self.assertIn("download " + name, calls)
        self.assertNotRegex(calls, r"(?m)^(start|restart|stop|disable|enable) ")
        self.assertEqual(self.config.read_bytes(), original)
        self.assertEqual((self.app / ".zapret2-auto").read_text().strip(), "v1.0.8")
        self.assertTrue((self.host / "zapret2.active").exists())

    def test_bad_release_digest(self):
        self.check_bad_download("release.tar.gz")

    def test_bad_relay_digest(self):
        self.check_bad_download("race.py")

    def test_bad_capture_digest(self):
        self.check_bad_download("transparent.py")


if __name__ == "__main__":
    unittest.main()
