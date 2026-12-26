#!/usr/bin/env python3
"""Stand-in for vyper: prints the content of the source file it is asked to compile.

If the content is a list, prints one element of it, chosen by the size of the environment. That is
how the order of functions varies in Vyper 0.3.4 to 0.3.7. The element "hang" never finishes.
"""

import json
import os
import sys
import time

if sys.argv[1:] != ["--standard-json"]:
    sys.exit("unrecognised option")
if os.listdir("."):
    sys.exit("working directory is not empty")
added = [name for name in os.environ if name.startswith("ORDER_")]
if "CARGO_MANIFEST_DIR" in os.environ:
    sys.exit("environment of the caller is visible")
request = json.loads(sys.stdin.buffer.read().decode("ascii"))
(target,) = request["settings"]["outputSelection"]
output = json.loads(request["sources"][target]["content"])
if isinstance(output, list):
    output = output[min(len(added), len(output) - 1)]
if output == "hang":
    time.sleep(600)
print(json.dumps(output))
