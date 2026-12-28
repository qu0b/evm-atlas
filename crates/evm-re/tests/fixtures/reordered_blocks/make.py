"""Writes matrix.txt: `python3 make.py SOLC > matrix.txt`, with solc 0.8.28.

solc can export its assembly, where jump targets have names, and assemble it again. In between, the blocks change
places. A block that ran on into the next one gets a jump to it, and dead code comes in front of each block.
"""

import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

SOURCE = Path(__file__).with_name("reordered.sol")
ENDS = {"JUMP", "STOP", "RETURN", "REVERT", "INVALID", "SELFDESTRUCT"}
BUILDS = {
    "legacy": {},
    "optimized": {"optimizer": {"enabled": True}},
    "via-ir": {"optimizer": {"enabled": True}, "viaIR": True},
}


def code(text):
    """`PUSH 1` or `DUP1`, separated by commas."""
    items = [item.split() for item in text.split(",")]
    return [{"begin": 0, "end": 0, "source": -1, "name": i[0], **({"value": i[1]} if i[1:] else {})} for i in items]


def dead(rng):
    """Looks like a function, an event, an error, a variable, a proxy, or a selfdestruct."""
    word = lambda size: f"{rng.randrange(1 << (8 * size - 1), 1 << (8 * size)):x}"
    forms = [
        f"PUSH 0,CALLDATALOAD,PUSH E0,SHR,DUP1,PUSH {word(4)},EQ,PUSH 0,JUMPI,STOP",
        f"PUSH {word(32)},PUSH 0,PUSH 0,LOG1,STOP",
        f"PUSH {word(4)},PUSH E0,SHL,PUSH 0,MSTORE,PUSH 4,PUSH 0,REVERT",
        f"PUSH 1,PUSH {rng.randrange(200, 250):x},SSTORE,STOP",
        f"PUSH 0,PUSH 0,PUSH 0,PUSH 0,PUSH {word(20)},GAS,DELEGATECALL,STOP",
        "CALLER,SELFDESTRUCT",
    ]
    return code(rng.choice(forms))


def reordered(items, rng):
    blocks = [[]]
    for item in items:
        if item["name"] == "tag":
            blocks.append([])
        blocks[-1].append(item)
    for block, following in zip(blocks, blocks[1:]):
        if block[-1]["name"] not in ENDS:
            target = {**code("JUMP")[0], "name": "PUSH [tag]", "value": following[0]["value"]}
            block += [target, *code("JUMP")]
    first, *others = blocks
    rng.shuffle(others)
    return first + [item for block in others for item in dead(rng) + block] + dead(rng)


def assemble(solc, assembly):
    with tempfile.NamedTemporaryFile("w", suffix=".json") as file:
        json.dump(assembly, file)
        file.flush()
        command = [solc, "--import-asm-json", file.name, "--bin-runtime"]
        return subprocess.run(command, capture_output=True, text=True, check=True).stdout.split()[-1]


def main(solc):
    print("# Runtime bytecode of `Reordered` in reordered.sol, compiled by solc 0.8.28 and written by make.py.")
    print("# Columns: mode, as solc wrote it, with its blocks in another order and dead code between them.")
    for mode, settings in BUILDS.items():
        outputs = {"*": {"*": ["evm.legacyAssembly"]}}
        settings = {**settings, "metadata": {"bytecodeHash": "none"}, "outputSelection": outputs}
        source = {SOURCE.name: {"content": SOURCE.read_text()}}
        request = {"language": "Solidity", "sources": source, "settings": settings}
        command = [solc, "--standard-json"]
        answer = subprocess.run(command, input=json.dumps(request), capture_output=True, text=True, check=True)
        contract = json.loads(answer.stdout)["contracts"][SOURCE.name]["Reordered"]
        assembly = {"sourceList": [SOURCE.name], **contract["evm"]["legacyAssembly"]}
        original = assemble(solc, assembly)
        runtime = assembly[".data"]["0"]
        runtime[".code"] = reordered(runtime[".code"], random.Random(1))
        print(mode, original, assemble(solc, assembly))


main(sys.argv[1])
