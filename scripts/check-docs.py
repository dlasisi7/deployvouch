"""Check repository links, CLI help and local workflows with a freshly built dv."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
CLI = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "bin/dv"
# The examples need no caller credentials, CI context, or configured signing keys.
ENV = {"PATH": os.environ["PATH"]}


def dv(*args, code=0, cwd=ROOT):
    run = subprocess.run([CLI, *args], cwd=cwd, env=ENV, capture_output=True,
                         timeout=20, text=True)
    if run.returncode != code:
        raise RuntimeError(f"dv {args} returned {run.returncode}, wanted {code}\n"
                           f"{run.stdout}\n{run.stderr}")
    return run.stdout, run.stderr


def headings(path):
    markdown = re.sub(r"(?ms)^```.*?^```\s*$", "", path.read_text())
    return {re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-")
            for title in re.findall(r"(?m)^#+ (.+)$", markdown)}


def links():
    sources = [ROOT / "README.md", ROOT / "CONTRIBUTING.md",
               *sorted((ROOT / "docs").glob("*.md")),
               *sorted((ROOT / "examples").glob("*/README.md"))]
    count = 0
    for page in sources:
        body = re.sub(r"(?ms)^```.*?^```\s*$", "", page.read_text())
        for value in re.findall(r"\]\(([^ )]+)\)", body):
            link = urlsplit(value)
            if link.scheme or link.netloc:
                continue
            target = (page.parent / unquote(link.path)).resolve() if link.path else page
            if (not target.is_relative_to(ROOT) or not target.exists() or
                    (link.fragment and unquote(link.fragment) not in headings(target))):
                raise ValueError(f"broken link in {page.relative_to(ROOT)}: {value}")
            count += 1
    print(f"PASS  {count} relative links and anchors across {len(sources)} guides")


def commands():
    manual = (ROOT / "docs/cli.md").read_text()
    topics = set(re.findall(r"(?m)^### dv (.+)$", manual))
    # Check against the actual dispatcher, including commands omitted from usage.
    main = (ROOT / "cmd/deployvouch/main.go").read_text().split("switch os.Args[1] {", 1)[1]
    cases = re.findall(r"(?m)^\tcase ([^:]+):", main.split("\n\t}", 1)[0])
    public = set(re.findall(r'"([a-z][\w-]*)"', " ".join(cases)))
    expected = (public - {"receipt"}) | {"receipt show", "receipt verify"}
    if topics != expected:
        raise ValueError(f"command headings out of sync: {topics ^ expected}")
    flags = 0
    for topic in sorted(topics):
        args = topic.split()
        help_text, _ = dv("help", *args)
        if not help_text.startswith("dv " + topic + "\n"):
            raise ValueError(f"missing examples for dv {topic}")
        normal, diagnostic = dv(*args, "--help")
        if "DEPLOYVOUCH_SIGNING_KEY=" in normal + diagnostic:
            raise ValueError("a help request generated a key")
        for flag in re.findall(r"(?m)^  -([\w-]+)\b", normal + diagnostic):
            if not re.search(r"--" + re.escape(flag) + r"\b", help_text):
                raise ValueError(f"dv {topic} --{flag} missing from docs/cli.md")
            flags += 1
    print(f"PASS  {len(topics)} command topics and {flags} command flags")


def workflows(work):
    # Exercise reviewed inputs only. Never execute text from Markdown or send a notification.
    fixtures = ROOT / "examples/api"
    good, bad, fixed = [fixtures / f"{name}.json" for name in ("before", "broken", "fixed")]
    dv("demo", "api")
    for name, expected in [(bad, 4), (fixed, 0)]:
        result, _ = dv("diff", "--pin", "/total", good, name, code=expected)
        if result.strip() not in (ROOT / "docs/quickstart.md").read_text():
            raise ValueError(f"update the quickstart for {name.name}: {result}")
    dv("diff", good, work / "missing.json", code=1)
    target = work / "response.json"
    target.write_bytes(good.read_bytes())
    config = work / "api.yaml"
    dv("capture", "--pin", "/total", "--out", config, target)
    dv("doctor", "--checks", config)
    dv("run", "--checks", config, "--receipts", "-", "--", "false", code=5)
    files = []
    for name, code in [(bad, 4), (fixed, 0)]:
        target.write_bytes(name.read_bytes())
        receipts = work / name.stem
        dv("verify", "--checks", config, "--receipts", receipts, code=code)
        receipt, = receipts.glob("verify-*.json")
        files.append(receipt)
    summary, _ = dv("compare", *files)
    if "recovered" not in summary:
        raise ValueError(summary)
    for command in ("history", "dashboard", "export", "notify"):
        output, _ = dv(command, *files)
        if not output.strip():
            raise ValueError(f"empty dv {command} report")
        if command in ("notify", "export"):
            json.loads(output)
    dv("agent-check", "--dir", work, "--command", "terraform apply", code=2)
    for name, code in [("risky", 2), ("unknown", 3)]:
        dv("gate", "--plan", f"testdata/{name}-plan.json", "--receipts", "-", code=code)
    dv("gate", "--manifests", "site/public/example-k8s.yaml", "--live",
       "site/public/example-k8s-live.yaml", "--receipts", "-", code=3)
    print("PASS  checkout, receipts, reports, infrastructure decisions and exit codes 0–5")


if __name__ == "__main__":
    links()
    commands()
    with tempfile.TemporaryDirectory(prefix="dv-docs-") as directory:
        workflows(Path(directory))
