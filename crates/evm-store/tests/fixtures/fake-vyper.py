#!/usr/bin/env python3
"""Stand-in for vyper: prints the content of the source file it is asked to compile.

If the content is a list, prints one element of it, chosen by the size of the environment. That is
how the order of functions varies in Vyper 0.3.4 to 0.3.7. The element "hang" never finishes.
"imports" are files that it needs, and it fails without one of them.

"<digest>" in the content becomes the SHA-256 of the content, as Vyper 0.4.1 and later do with the source,
followed by the content of the files that "digest_covers" names.
"""

import hashlib
import json
import os
import sys
import time

if sys.argv[1:] == ["--version"]:
    # A test can put a file with the answer next to the link that it calls.
    file = os.path.join(os.path.dirname(sys.argv[0]), "version")
    answer = open(file).read() if os.path.exists(file) else "stand-in"
    sys.exit("does not start" if answer == "broken" else print(answer))
if sys.argv[1:] != ["--standard-json"]:
    sys.exit("unrecognised option")
if os.listdir("."):
    sys.exit("working directory is not empty")
added = [name for name in os.environ if name.startswith("ORDER_")]
if "CARGO_MANIFEST_DIR" in os.environ:
    sys.exit("environment of the caller is visible")
request = json.loads(sys.stdin.buffer.read().decode("ascii"))
(target,) = request["settings"]["outputSelection"]
content = request["sources"][target]["content"]
output = json.loads(content)
if isinstance(output, list):
    output = output[min(len(added), len(output) - 1)]
if output == "hang":
    time.sleep(600)
given = {**request["sources"], **request.get("interfaces", {})}
missing = [name for name in output.get("imports", []) if name not in given]
if missing:
    sys.exit(f"cannot import {missing}")
covered = [content, *(given[name]["content"] for name in output.get("digest_covers", []))]
digest = hashlib.sha256("".join(covered).encode()).hexdigest()
print(json.dumps(output).replace("<digest>", digest))
