#!/usr/bin/env python3
"""Write the notices of the Rust build of wafio-host-agent: section C of NOTICES.txt.

    scripts/gen-notices.py                      print the section (scripts/gen-notices.sh appends it)
    scripts/gen-notices.py --check NOTICES.txt  fail unless the file ends with the section

The crates are the normal dependencies of the wafio-host-agent package for the release target (`cargo tree`, proc-macro
crates included), with the licence fields and source directories of `cargo metadata`. Build and test dependencies and
the crates of the workspace are left out. For each crate it copies the licence and notice files of the published source;
identical texts are printed once. It fails when a linked crate has no licence file.
Needs cargo and Python 3.11 or newer.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import textwrap

PACKAGE = "wafio-host-agent"
TARGET = "x86_64-unknown-linux-musl"  # the release binary is static, so musl is inside it
LICENCE_NAME = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicen[cs]e|patents)([-_. ].*)?$", re.I)
SKIP_DIRS = {"tests", "test", "benches", "examples", "docs", "doc", "target", ".git", "node_modules"}
CODE_SUFFIXES = (".rs", ".c", ".h", ".cc", ".cpp", ".py", ".js", ".ts", ".json", ".toml", ".sh", ".in")
MAX_DEPTH = 3  # vendored C sources keep their licence a few directories down
# A crate published without a licence file -> the crate of the same project whose files stand for it.
SIBLING = {"tonic-prost": "tonic"}
BAR = "═" * 79
RULE = "─" * 79

INTRO = f"""\
{BAR}
SECTION C: RUST STANDARD LIBRARY, MUSL AND CRATES COMPILED INTO {PACKAGE} (Rust)
{BAR}

{RULE}
The Rust standard library (core, alloc, std)
https://github.com/rust-lang/rust
Copyright (c) The Rust Project Developers
Licence: Apache-2.0 OR MIT, used under MIT
It holds code of other authors, listed in COPYRIGHT-library.html of the Rust
distribution. The Unicode tables in core are Copyright (c) 1991-2024 Unicode,
Inc., under the Unicode License v3 (https://www.unicode.org/license.txt).

{RULE}
musl libc
https://musl.libc.org
Copyright (c) 2005-2020 Rich Felker, et al.
Licence: MIT

{RULE}
The MIT licence of the two entries above:

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

{RULE}
Crates (name, version, licence expression declared in Cargo.toml)
"""


def cargo(*args):
    return subprocess.run(["cargo", *args], check=True, capture_output=True, text=True).stdout


def linked_crates():
    """The crates from outside the workspace that PACKAGE links for TARGET, as `cargo metadata` describes them.

    `cargo tree` resolves the features of the one package; `cargo metadata` unifies those of every workspace member,
    so it is used only for the licence fields and the source directories.
    """
    tree = cargo("tree", "--locked", "-p", PACKAGE, "-e", "normal", "--target", TARGET, "--prefix", "none", "--format", "{p}")
    wanted = {m.groups() for m in (re.match(r"(\S+) v(\S+)", line) for line in tree.splitlines()) if m}
    meta = json.loads(cargo("metadata", "--format-version", "1", "--locked", "--filter-platform", TARGET))
    known = {(p["name"], p["version"]): p for p in meta["packages"]}
    absent = sorted(wanted - known.keys())
    if absent:
        sys.exit(f"gen-notices: cargo tree lists crates that cargo metadata does not: {absent}")
    return [known[k] for k in sorted(wanted) if known[k]["source"] is not None]


def licence_files(crate):
    """Paths of the licence and notice files in the crate source, relative to its directory."""
    base = os.path.dirname(crate["manifest_path"])
    found = set()
    if crate.get("license_file") and os.path.isfile(os.path.join(base, crate["license_file"])):
        found.add(os.path.normpath(crate["license_file"]))
    for dirpath, dirnames, filenames in os.walk(base):
        depth = 0 if dirpath == base else os.path.relpath(dirpath, base).count(os.sep) + 1
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in SKIP_DIRS) if depth < MAX_DEPTH else []
        in_licence_dir = os.path.basename(dirpath).lower() in ("licenses", "licences")
        for name in filenames:
            if in_licence_dir or (LICENCE_NAME.match(name) and not name.lower().endswith(CODE_SUFFIXES)):
                found.add(os.path.relpath(os.path.join(dirpath, name), base))
    return sorted(found)


def render(crates, sibling=SIBLING):
    """Section C and the crates that have no licence text."""
    by_name = {c["name"]: c for c in crates}
    texts = {}  # text -> labels of the crates that carry it
    missing = []
    for crate in crates:
        source = crate
        files = licence_files(crate)
        if not files and sibling.get(crate["name"]) in by_name:
            source = by_name[sibling[crate["name"]]]
            files = licence_files(source)
        if not files:
            missing.append(crate)
        base = os.path.dirname(source["manifest_path"])
        for rel in files:
            with open(os.path.join(base, rel), encoding="utf-8", errors="replace") as f:
                text = f.read().strip("\n")
            via = "" if source is crate else f"text of {source['name']}, "
            texts.setdefault(text, []).append(f"{crate['name']} {crate['version']} ({via}{rel})")

    out = INTRO + "".join(f"{c['name']} {c['version']}  {c.get('license') or 'no licence expression'}\n" for c in crates)
    for text, users in sorted(texts.items(), key=lambda e: e[1]):
        used_by = textwrap.fill("Used by: " + "; ".join(users), 79, break_long_words=False, break_on_hyphens=False)
        out += f"\n{RULE}\n{used_by}\n{RULE}\n{text}\n"
    return out, missing


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", metavar="FILE", help="fail unless FILE ends with the section")
    args = ap.parse_args()
    section, missing = render(linked_crates())
    for c in missing:
        print(f"gen-notices: {c['name']} {c['version']} ({c.get('license') or 'no licence expression'}) has no "
              "licence file: add it to SIBLING or add its text by hand", file=sys.stderr)
    if missing:
        sys.exit(1)
    if not args.check:
        sys.stdout.write(section)
        return
    with open(args.check, encoding="utf-8") as f:
        if not f.read().endswith(section):
            sys.exit(f"gen-notices: {args.check} is out of date: run scripts/gen-notices.sh")
    print(f"gen-notices: {args.check} matches the linked crates")


if __name__ == "__main__":
    main()
