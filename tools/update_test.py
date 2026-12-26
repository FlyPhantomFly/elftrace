#!/usr/bin/env python3
"""Install the last release, leave work in it, update to the new APK, and
check that the work is still there.

    tools/update_test.py OLD.apk NEW.apk [--json update_test.json] [--allow-replace]

A clean install, which the other device checks start from, cannot show that an
update loses the user's work, as one once deleted the plugins. This test:

1. installs OLD and starts it once, so it creates its workspace database;
2. writes, as root, a pinned file with a user's name for it, a renamed
   function, a bookmark and a patch into that database, and a plugin into the
   app's plugin folder, the way the app stores them;
3. installs NEW over it, starts it, and waits for the database to reach the
   newest schema in app/schemas/;
4. checks that every row and the plugin survived.

It needs root (an emulator, or a rooted phone) and refuses to run where the
app is already installed, unless --allow-replace is given, which uninstalls it
and so deletes its data: use that only on an emulator. A device that had no
ELFTrace before has none afterwards. When the two APKs have different signers
(a CI build without the signing secrets), both are re-signed with a throwaway
key so that Android accepts the update; the data path is what is tested.
"""

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from hashlib import sha256
from pathlib import Path

PACKAGE = "io.elftrace.app"
DATA = f"/data/data/{PACKAGE}"
DB = f"{DATA}/databases/elftrace_workspace.db"
PLUGINS = f"{DATA}/files/plugins"
SCHEMAS = Path(__file__).resolve().parent.parent / "app/schemas/io.elftrace.app.core.db.WorkspaceDatabase"

KEY = "f" * 64
PLUGIN_ID = "update-test-plugin"
PLUGIN = json.dumps({
    "id": PLUGIN_ID,
    "name": "Update test plugin",
    "version": "1.0",
    "description": "Written by tools/update_test.py; safe to delete.",
    "rules": [{"name": "update test", "type": "symbol", "pattern": "update_test", "severity": "INFO",
               "description": "Matches nothing; only its file matters."}],
})


def adb(*args, check=True, binary=False):
    out = subprocess.run(["adb", *args], capture_output=True, check=False)
    if check and out.returncode != 0:
        raise RuntimeError(f"adb {' '.join(args)}: {out.stderr.decode(errors='replace').strip()}")
    return out.stdout if binary else out.stdout.decode(errors="replace")


ROOT_SHELL = None


def root(command, binary=False):
    """Runs `command` as root: adbd as root on an emulator, su on a phone."""
    global ROOT_SHELL
    if ROOT_SHELL is None:
        ROOT_SHELL = adb("shell", "id", "-u").strip() == "0"
    if ROOT_SHELL:
        return adb("exec-out", command, binary=binary)
    return adb("exec-out", f"su -c '{command}'", binary=binary)


def installed():
    return PACKAGE in adb("shell", "pm", "list", "packages", PACKAGE, check=False)


def version_name():
    for line in adb("shell", "dumpsys", "package", PACKAGE).splitlines():
        if "versionName=" in line:
            return line.split("versionName=", 1)[1].strip()
    return "?"


def apksigner():
    found = os.environ.get("APKSIGNER") or shutil.which("apksigner")
    if found:
        return found
    home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or str(Path.home() / "Android/Sdk")
    tools = sorted(Path(home, "build-tools").glob("*/apksigner"))
    if not tools:
        raise RuntimeError("apksigner not found: set APKSIGNER or ANDROID_HOME")
    return str(tools[-1])


def signer(apk):
    out = subprocess.run([apksigner(), "verify", "--print-certs", apk], capture_output=True, text=True, check=True)
    for line in out.stdout.splitlines():
        if "certificate SHA-256 digest" in line:
            return line.split(":", 1)[1].strip()
    raise RuntimeError(f"{apk} has no signer")


def resign(apks, folder):
    """Copies of `apks` signed with one throwaway key."""
    store = Path(folder, "throwaway.jks")
    subprocess.run(
        ["keytool", "-genkeypair", "-keystore", str(store), "-storepass", "android", "-keypass", "android",
         "-alias", "test", "-keyalg", "RSA", "-keysize", "2048", "-validity", "2", "-dname", "CN=update test"],
        capture_output=True, check=True,
    )
    out = []
    for apk in apks:
        copy = Path(folder, "signed-" + Path(apk).name)
        subprocess.run(
            [apksigner(), "sign", "--ks", str(store), "--ks-pass", "pass:android", "--ks-key-alias", "test",
             "--out", str(copy), apk],
            capture_output=True, check=True,
        )
        out.append(str(copy))
    return out


def start():
    adb("shell", "monkey", "-p", PACKAGE, "-c", "android.intent.category.LAUNCHER", "1")


def stop():
    adb("shell", "am", "force-stop", PACKAGE)


def pull_db(folder):
    """The database and its write-ahead log, so a reader sees every commit."""
    local = Path(folder, "workspace.db")
    for suffix in ("", "-wal", "-shm"):
        target = Path(str(local) + suffix)
        target.unlink(missing_ok=True)
        if root(f"[ -f {DB}{suffix} ] && echo yes || true").strip() == "yes":
            target.write_bytes(root(f"cat {DB}{suffix}", binary=True))
    return local if local.exists() else None


def push_db(local):
    owner = root(f"stat -c %u:%g {DATA}/databases").strip()
    adb("push", str(local), "/data/local/tmp/elftrace-update-test.db")
    root(f"cp /data/local/tmp/elftrace-update-test.db {DB} && rm -f {DB}-wal {DB}-shm "
         f"/data/local/tmp/elftrace-update-test.db && chown {owner} {DB} && chmod 660 {DB} && "
         f"(restorecon {DB} 2>/dev/null || true)")


def wait_for(what, check, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        found = check()
        if found:
            return found
        time.sleep(2)
    raise RuntimeError(f"timed out waiting for {what}")


def user_version(local):
    with sqlite3.connect(local) as db:
        return db.execute("PRAGMA user_version").fetchone()[0]


def columns(db, table):
    return [row[1] for row in db.execute(f"PRAGMA table_info(`{table}`)")]


def leave_work(local):
    """The rows a user's work leaves, written with the columns this version has."""
    now = int(time.time() * 1000)
    with sqlite3.connect(local) as db:
        session = {
            "fileKey": KEY, "path": "/storage/emulated/0/Download/libupdate.so", "displayName": "libupdate.so",
            "lastOpened": now, "lastAddress": 0x1000, "lastName": "check_licence",
            "pinned": 1, "label": "kept by the update test",
        }
        have = columns(db, "sessions")
        kept = {k: v for k, v in session.items() if k in have}
        db.execute(f"INSERT OR REPLACE INTO sessions ({','.join(kept)}) VALUES ({','.join('?' * len(kept))})",
                   list(kept.values()))
        db.execute("INSERT OR REPLACE INTO renames (fileKey, address, name) VALUES (?, ?, ?)",
                   (KEY, 0x1000, "check_licence"))
        db.execute("INSERT INTO bookmarks (fileKey, address, name, note, created) VALUES (?, ?, ?, ?, ?)",
                   (KEY, 0x1040, "check_licence", "the branch to flip", now))
        db.execute("INSERT INTO journal (fileKey, address, kind, original, patched, created) VALUES (?, ?, ?, ?, ?, ?)",
                   (KEY, 0x1044, "assemble", bytes([0x60, 0x00, 0x00, 0x54]), bytes([0x1f, 0x20, 0x03, 0xd5]), now))
        db.commit()
        # One file, no log: the copy pushed back is the whole database.
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return kept


def plugin_file():
    return f"{PLUGINS}/{sha256(PLUGIN_ID.encode()).hexdigest()[:24]}.json"


def leave_plugin(folder):
    owner = root(f"stat -c %u:%g {DATA}").strip()
    local = Path(folder, "plugin.json")
    local.write_text(PLUGIN)
    adb("push", str(local), "/data/local/tmp/elftrace-update-plugin.json")
    root(f"mkdir -p {PLUGINS} && cp /data/local/tmp/elftrace-update-plugin.json {plugin_file()} && "
         f"rm -f /data/local/tmp/elftrace-update-plugin.json && chown -R {owner} {DATA}/files && "
         f"chmod 600 {plugin_file()} && (restorecon -R {DATA}/files 2>/dev/null || true)")


def newest_schema():
    return max(int(p.stem) for p in SCHEMAS.glob("*.json"))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("old")
    parser.add_argument("new")
    parser.add_argument("--json", default="update_test.json")
    parser.add_argument("--allow-replace", action="store_true",
                        help="uninstall an installed ELFTrace first, deleting its data (emulators only)")
    args = parser.parse_args()

    checks = []

    def check(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        print(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail else ""))

    result = {"old": Path(args.old).name, "new": Path(args.new).name, "checks": checks}
    had_app = installed()
    if had_app and not args.allow_replace:
        print(f"ERROR: {PACKAGE} is installed here; its data would be lost. "
              "Use an emulator, or --allow-replace on one.", file=sys.stderr)
        return 2
    folder = tempfile.mkdtemp(prefix="elftrace-update-")
    ours = False
    try:
        old, new = args.old, args.new
        result["resigned"] = signer(old) != signer(new)
        if result["resigned"]:
            old, new = resign([old, new], folder)
        if had_app:
            adb("uninstall", PACKAGE)
        adb("install", old)
        ours = True
        result["old_version"] = version_name()
        start()
        wait_for("the old version's database", lambda: root(f"ls {DB} 2>/dev/null").strip())
        time.sleep(3)
        stop()
        local = wait_for("a copy of the database", lambda: pull_db(folder), 20)
        result["old_schema"] = user_version(local)
        session = leave_work(local)
        push_db(local)
        leave_plugin(folder)
        plugin_before = root(f"cat {plugin_file()}")
        if PLUGIN_ID not in plugin_before:
            raise RuntimeError("the plugin could not be written into the old version")

        adb("install", "-r", new)
        result["new_version"] = version_name()
        target = newest_schema()
        start()

        def migrated():
            stop_copy = pull_db(folder)
            return stop_copy if stop_copy and user_version(stop_copy) == target else None

        local = wait_for(f"the database to reach schema {target}", migrated)
        time.sleep(2)
        stop()
        local = pull_db(folder)
        result["new_schema"] = user_version(local)
        check("database upgraded", result["new_schema"] == target, f"{result['old_schema']} -> {result['new_schema']}")
        with sqlite3.connect(local) as db:
            row = db.execute("SELECT * FROM sessions WHERE fileKey = ?", (KEY,)).fetchone()
            names = columns(db, "sessions")
            row = dict(zip(names, row)) if row else {}
            check("recent file kept", row.get("displayName") == "libupdate.so")
            check("pin kept", row.get("pinned") == 1)
            if "label" in session:
                check("file's name kept", row.get("label") == session["label"])
            check("position kept", row.get("lastAddress") == 0x1000 and row.get("lastName") == "check_licence")
            check("rename kept", db.execute("SELECT name FROM renames WHERE fileKey = ?", (KEY,)).fetchall()
                  == [("check_licence",)])
            check("bookmark kept", db.execute("SELECT note FROM bookmarks WHERE fileKey = ?", (KEY,)).fetchall()
                  == [("the branch to flip",)])
            patch = db.execute("SELECT original, patched FROM journal WHERE fileKey = ?", (KEY,)).fetchall()
            check("patch kept", patch == [(bytes([0x60, 0, 0, 0x54]), bytes([0x1f, 0x20, 0x03, 0xd5]))])
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            check("new tables made", {"variables", "runs"} <= tables, ", ".join(sorted(tables)))
        check("plugin kept", root(f"cat {plugin_file()} 2>/dev/null") == plugin_before)
    except (RuntimeError, subprocess.CalledProcessError, sqlite3.Error) as error:
        check("update test ran", False, str(error))
    finally:
        if ours and not had_app:
            adb("uninstall", PACKAGE, check=False)
        shutil.rmtree(folder, ignore_errors=True)
    result["passed"] = bool(checks) and all(c["ok"] for c in checks)
    Path(args.json).write_text(json.dumps(result, indent=2) + "\n")
    print("update test " + ("passed" if result["passed"] else "FAILED"))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
