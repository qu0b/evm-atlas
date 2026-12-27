#!/usr/bin/env python3
"""Stand-in for solc: prints the content of the first source file as its output."""

import json
import os
import sys
import time

if sys.argv[1:] != ["--standard-json"]:
    sys.exit("unrecognised option")
if os.listdir("."):
    sys.exit("working directory is not empty")
content = next(iter(json.load(sys.stdin)["sources"].values()))["content"]
if content == "hang":
    time.sleep(60)
print(content)
