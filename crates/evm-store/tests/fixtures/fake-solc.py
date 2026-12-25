#!/usr/bin/env python3
"""Stand-in for solc: prints the content of the first source file as its output.

With the content "hang in child:<file>" it behaves like the official Vyper binaries: a child process
does the work, and only gets the signals that this one can pass on. Its ID is written to the file.
"""

import json
import os
import signal
import subprocess
import sys
import time

if sys.argv[1:] != ["--standard-json"]:
    sys.exit("unrecognised option")
if os.listdir("."):
    sys.exit("working directory is not empty")
content = next(iter(json.load(sys.stdin)["sources"].values()))["content"]
if content == "hang":
    time.sleep(60)
if content.startswith("hang in child:"):
    child = subprocess.Popen(["sleep", "60"])
    signal.signal(signal.SIGTERM, lambda *_: child.terminate())
    with open(content.split(":", 1)[1], "w") as f:
        f.write(f"{child.pid}\n")
    sys.exit(child.wait())
print(content)
