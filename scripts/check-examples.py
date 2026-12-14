"""Exercise the documented role demos, exported files and exact CLI results offline."""

import base64
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import zipfile

CLI = Path(sys.argv[1]).resolve()
CATALOG = json.loads(Path(sys.argv[2]).read_text())
ENV = {"PATH": os.environ["PATH"]}
EXITS = dict(devops=4, aws=2, azure=2, gcp=3, kubernetes=3, sre=4, security=2,
             qa=4, data=4, backup=4, agents=4, release=4, audit=1, api=4)


def run(folder, *args, env=ENV, code=0):
    task = subprocess.run([CLI, *args], cwd=folder, capture_output=True,
                          env=env, text=True, timeout=15)
    if task.returncode != code:
        raise RuntimeError(f"dv {args}: expected {code}, got {task.returncode}\n"
                           f"{task.stdout}\n{task.stderr}")
    return task.stdout + task.stderr


def verify_pair(folder, kind):
    # Use a fixed set of invocations. Never execute strings from the website.
    if kind == "plan":
        return [({}, ["gate", "--plan", name + ".json", "--receipts", "-"])
                for name in ("proposed", "revised")]
    if kind == "manifests":
        return [({}, ["gate", "--manifests", name + ".yaml", "--live", "live.yaml", "--receipts", "-"])
                for name in ("proposed", "revised")]
    if kind == "contract":
        return [({}, ["diff", "--pin", "/total", "before.json", name + ".json"])
                for name in ("broken", "fixed")]
    if kind == "receipt":
        public = (folder / "public.txt").read_text().strip()
        return [({}, ["receipt", "verify", "--public-key", public, name + ".json"])
                for name in ("edited", "original")]
    assert kind == "file"
    return [({"EVIDENCE_FILE": name + ".json"}, ["verify", "--checks", "checks.yaml", "--receipts", "-"])
            for name in ("before", "after")]


def own_project(folder, item, readme):
    """Exercise the separate instructions with safe local stand-ins for user files."""
    kind = item["kind"]
    env = dict(ENV)
    if kind == "plan":
        copies = {"plan.json": "revised.json"}
        command = "dv gate --plan plan.json --receipts -"
    elif kind == "manifests":
        copies = {"rendered.yaml": "revised.yaml", "current.yaml": "live.yaml"}
        command = "dv gate --manifests rendered.yaml --live current.yaml --receipts -"
    elif kind == "file":
        copies = {"report.json": "after.json"}
        env["EVIDENCE_FILE"] = "report.json"
        command = "EVIDENCE_FILE=report.json dv verify --checks checks.yaml --receipts -"
    elif kind == "contract":
        copies = {"expected.json": "before.json", "candidate.json": "fixed.json"}
        command = "dv diff --pin /total expected.json candidate.json"
    else:
        assert kind == "receipt"
        copies = {"receipt.json": "original.json"}
        env["DEPLOYVOUCH_PUBLIC_KEY"] = (folder / "public.txt").read_text().strip()
        command = 'dv receipt verify --public-key "$DEPLOYVOUCH_PUBLIC_KEY" receipt.json'
    assert item["project"] == command and command in readme
    for dest, source in copies.items():
        (folder / dest).write_bytes((folder / source).read_bytes())
    args = shlex.split(command.split("dv ", 1)[1])
    run(folder, *(env["DEPLOYVOUCH_PUBLIC_KEY"] if x == "$DEPLOYVOUCH_PUBLIC_KEY" else x for x in args), env=env)


def check(root, item):
    role = item["id"]
    folder = root / role
    assert role in EXITS
    assert item["title"] in run(root, "demo", role, "--out", role)
    assert "dv demo " + role in run(root, "help", role)
    assert "dv demo " + role in run(root, "demo", role, "--help")
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(item["zip"], validate=True))) as archive:
        names = {role + "/" + file.name for file in folder.iterdir()}
        assert names == set(archive.namelist())
        for file in folder.iterdir():
            assert file.read_bytes() == archive.read(role + "/" + file.name)
    readme = (folder / "README.md").read_text()
    steps = [(item["first"], EXITS[role]), (item["second"], 0)]
    for (env, args), (step, expected) in zip(verify_pair(folder, item["kind"]), steps):
        command = step["command"]
        assert command in readme
        if item["kind"] == "receipt":
            command = command.replace("$(cat public.txt)", args[3])
        assert shlex.split(command) == [*(f"{k}={v}" for k,v in env.items()), "dv", *args]
        assert step["code"] == expected
        result = run(folder, *args, env={**ENV, **env}, code=expected)
        if role == "audit" and expected == 0:
            assert "signature valid" in result and "silent_failure" in result
        if item["kind"] in ("plan", "manifests") and expected:
            assert step["detail"].split()[0] in result
    own_project(folder, item, readme)
    run(root, "demo", role, "--out", role, code=1)
    assert (folder / "README.md").read_text() == readme
    print(f"PASS {role}: CLI, help, ZIP, project command, overwrite refusal and exits {EXITS[role]} → 0")


with tempfile.TemporaryDirectory(prefix="dv-roles-") as scratch:
    work = Path(scratch)
    assert len(CATALOG) == len(EXITS) and {r["id"] for r in CATALOG} == EXITS.keys()
    for row in CATALOG:
        check(work, row)
    cloud = run(work, "demo", "cloud")
    for provider in ("AWS", "Google Cloud", "Azure"):
        assert provider in cloud
    run(work, "demo", "cloud", "--out", "all", code=1)
    run(work, "demo", "unknown", code=1)
    assert not (work / "all").exists()
    assert not (work / ".deployvouch").exists()
    print("PASS cloud overview, input validation and no implicit receipts")
