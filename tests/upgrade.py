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
           tr uname""".split()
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
    *) exit 5 ;;
esac
echo "download $src" >> "$HOST/calls"
while [[ $1 != -o ]]; do shift; done
cp "$HOST/downloads/$src" "$2"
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
        executable(tools / "curl", CURL)
        executable(tools / "nft", 'if [[ $* == *"list table inet"* ]]; then echo "tcp dport 443 queue num 300 bypass"; fi')
        for cmd in ("journalctl", "ip"):
            executable(tools / cmd, "exit 0")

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

    def check_active(self):
        self.assertEqual((self.app / ".zapret2-auto").read_text().strip(), "v1.0.9")
        self.assertEqual((self.app / "race.py").read_bytes(), (REPO / "race.py").read_bytes())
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

    def test_existing_relay_preferences(self):
        self.install()
        (self.app / ".race-paused").touch()
        (self.host / "zapret2-race.active").unlink()
        (self.host / "zapret2-race.enabled").unlink()
        (self.app / "race.py").write_text("# previous relay\n")
        self.install()
        self.assertEqual((self.app / "race.py").read_bytes(), (REPO / "race.py").read_bytes())
        self.assertTrue((self.app / ".race-paused").exists())
        self.assertFalse((self.host / "zapret2-race.active").exists())
        self.assertFalse((self.host / "zapret2-race.enabled").exists())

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
        self.install(success=False)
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


if __name__ == "__main__":
    unittest.main()
