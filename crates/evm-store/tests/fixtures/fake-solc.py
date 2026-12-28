#!/usr/bin/env python3
"""Stand-in for solc: prints the content of the first source file as its output.

With the content "hang in child:<file>" it behaves like the official Vyper binaries: a child process
does the work, and only gets the signals that this one can pass on. Its ID is written to the file.
Some other contents make it use too much of something, see below.

"<digest>" in the content becomes the SHA-256 of the content, like the digest in real metadata.

A JSON object as content can have two more keys, for tests that compile several sources at once: "create"
names a file that gets another line, and "wait for" one that has to exist before the output is printed.
"signal" is a pair of a signal and a file: it ends itself with that signal while the file exists.

It fails if a file "import <name>" is given without the one that it names.

With --combined-json it prints its input, like a solc before 0.4.11 that reads the source from stdin.
"""

import hashlib
import json
import os
import signal
import subprocess
import sys
import time

if sys.argv[1:] == ["--version"]:
    # A test can put a file with the answer next to the link that it calls.
    file = os.path.join(os.path.dirname(sys.argv[0]), "version")
    answer = open(file).read() if os.path.exists(file) else "stand-in"
    sys.exit("does not start" if answer == "broken" else print(answer))
if sys.argv[1:] != ["--standard-json"] and sys.argv[1] != "--combined-json":
    sys.exit("unrecognised option")
if os.listdir("."):
    sys.exit("working directory is not empty")


def with_digest(content):
    return content.replace("<digest>", hashlib.sha256(content.encode()).hexdigest())


if sys.argv[1] == "--combined-json":
    print(with_digest(sys.stdin.read()))
    sys.exit()
sources = json.load(sys.stdin)["sources"]
content = next(iter(sources.values()))["content"]
for source in sources.values():
    # solc compiles every file, also one that no other imports.
    if source["content"].startswith("import ") and source["content"][7:] not in sources:
        sys.exit(f"cannot {source['content']}")
if content == "hang":
    time.sleep(60)
while content == "compute without end":
    pass
if content.startswith("hang in child:"):
    child = subprocess.Popen(["sleep", "60"])
    signal.signal(signal.SIGTERM, lambda *_: child.terminate())
    with open(content.split(":", 1)[1], "w") as f:
        f.write(f"{child.pid}\n")
    sys.exit(child.wait())
if content.startswith("allocate MiB:"):
    # Not touched, so this takes address space but no memory.
    content = str(len(bytearray(int(content.split(":", 1)[1]) << 20)))
if content == "print without end":
    while True:
        print("x" * 65536)
if content.startswith("fail with message of length:"):
    sys.exit("é" * int(content.split(":", 1)[1]))
if content.startswith("{"):
    asked = json.loads(content)
    if "create" in asked:
        with open(asked["create"], "a") as f:
            f.write("compiled\n")
    number, file = asked.get("signal", (0, ""))
    if os.path.exists(file):
        os.kill(os.getpid(), number)
    deadline = time.monotonic() + 30
    while "wait for" in asked and not os.path.exists(asked["wait for"]):
        if time.monotonic() > deadline:
            sys.exit("nobody created the file")
        time.sleep(0.01)
print(with_digest(content))
