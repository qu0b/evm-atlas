"""Offline tests for formulas over the calldata, which a tracer writes down and `solved` turns around."""

from __future__ import annotations

import json
import random
import shutil
import subprocess

import pytest
from test_abi_calls import OWNER, run_driver, together
from test_flow_truth import A
from test_stand_ins import run_stand_in

from evm_atlas import behavior_truth
from evm_atlas import formulas as module
from evm_atlas.arguments import LONGEST, Arguments, encode
from evm_atlas.behavior_truth import (
    Execution,
    Outcome,
    judge,
    replay_steered,
    replay_unused_bits,
)
from evm_atlas.call_truth import shape
from evm_atlas.formulas import _RESULTS, State, _operands, answered_at, parse
from evm_atlas.stand_ins import Answer, saying, words_said
from evm_atlas.steering import comparison_tracer, stored_length

HERE, OTHER = "0x" + "ab" * 20, "0x" + "cd" * 20
WORD = 1 << 256
SELECTOR = bytes.fromhex("11223344")
needs_node = pytest.mark.skipif(not shutil.which("node"), reason="needs node")

TWO = (
    "ADD",
    "SUB",
    "MUL",
    "DIV",
    "MOD",
    "AND",
    "OR",
    "XOR",
    "SHL",
    "SHR",
    "LT",
    "GT",
    "SLT",
    "SGT",
    "EQ",
)


def value_of(formula, data, **storage):
    return module.value_of(formula, State(data, **storage))


def solutions(formula, wanted, members, data):
    """Those that change nothing but the calldata."""
    return [state.data for state in module.solutions(formula, wanted, members, State(data))]


def solved(items, members, datas, most=99):
    found, _ = module.solved(items, members, [State(data) for data in datas], most)
    return {state.data: how for state, how in found.items()}


class Machine:
    """Runs a list of instructions like a node, and notes the steps that it shows to a tracer.

    The place of an instruction in the list is its program counter. A number is pushed. Whoever is
    called says what `answer` returns for the address and the calldata.
    """

    def __init__(self, storage=None, answer=None) -> None:
        self.steps: list[list[object]] = []
        self.storage, self.answer = storage or {}, answer

    def run(self, code, data, *, account=HERE, depth=1, called=None):
        stack: list[int] = []
        memory, pc, returned = bytearray(4096), 0, b""
        while True:
            item = code[pc] if pc < len(code) else "STOP"
            name = f"PUSH{max(1, (item.bit_length() + 7) // 8)}" if isinstance(item, int) else item
            shown = [hex(word) for word in reversed(stack)]
            seen = memory[:512].hex() if name in ("CALL", "STATICCALL") else ""
            self.steps.append([pc, name, depth, account, "0x" + data.hex(), shown, seen])
            if name == "STOP":
                return stack
            pc += 1
            if isinstance(item, int):
                stack.append(item)
            elif name.startswith("DUP"):
                stack.append(stack[-int(name[3:])])
            elif name.startswith("SWAP"):
                other = -1 - int(name[4:])
                stack[-1], stack[other] = stack[other], stack[-1]
            elif name == "JUMPDEST":
                pass
            elif name == "POP":
                stack.pop()
            elif name == "CALLER":
                stack.append(0x5E4DE2)
            elif name == "CALLDATASIZE":
                stack.append(len(data))
            elif name == "CALLDATALOAD":
                stack.append(loaded(data, stack.pop()))
            elif name == "CALLDATACOPY":
                to, start, size = (stack.pop() for _ in range(3))
                memory[to : to + size] = data[start : start + size].ljust(size, b"\0")
            elif name == "MSTORE":
                to, word = stack.pop(), stack.pop()
                memory[to : to + 32] = word.to_bytes(32, "big")
            elif name == "MLOAD":
                stack.append(loaded(memory, stack.pop()))
            elif name == "SLOAD":
                stack.append(self.storage.get(stack.pop(), 0))
            elif name == "BYTE":  # one that no formula has
                at, word = stack.pop(), stack.pop()
                stack.append(word.to_bytes(32, "big")[at] if at < 32 else 0)
            elif name == "JUMP":
                pc = stack.pop()
            elif name == "JUMPI":
                to, condition = stack.pop(), stack.pop()
                pc = to if condition else pc
            elif name in ("CALL", "STATICCALL"):
                _, address, *_, start, size, to, room = (
                    stack.pop() for _ in range(7 if name == "CALL" else 6)
                )
                asked = bytes(memory[start : start + size])
                done, returned = self.answer(f"0x{address:040x}", asked)
                memory[to : to + min(room, len(returned))] = returned[:room]
                stack.append(int(done))
            elif name == "RETURNDATASIZE":
                stack.append(len(returned))
            elif name == "RETURNDATACOPY":
                to, start, size = (stack.pop() for _ in range(3))
                assert start + size <= len(returned), "the EVM fails here"
                memory[to : to + size] = returned[start : start + size]
            elif name == "DELEGATECALL":
                stack = stack[:-6]
                returned = called(self, depth + 1) or b""
                stack.append(1)
            else:
                operands = [stack.pop() for _ in range(1 if name in ("ISZERO", "NOT") else 2)]
                stack.append(int(_RESULTS[name](*operands)) % WORD)

    def traced(self):
        """The formulas that the tracer returns for all of these steps."""
        return self.result()["formulas"]

    def result(self):
        script = f"""
          function toHex(data) {{ return data; }}
          var tracer = {comparison_tracer(HERE)};
          JSON.parse(require('fs').readFileSync(0)).forEach(function(step) {{
            tracer.step({{
              op: {{ toString: function() {{ return step[1]; }} }},
              getPC: function() {{ return step[0]; }},
              getDepth: function() {{ return step[2]; }},
              contract: {{
                getAddress: function() {{ return step[3]; }}, getInput: function() {{ return step[4]; }}
              }},
              stack: {{
                peek: function(at) {{ return BigInt(step[5][at]); }},
                length: function() {{ return step[5].length; }}
              }},
              memory: {{ slice: function(from, to) {{ return '0x' + step[6].slice(2 * from, 2 * to); }} }},
            }}, null);
          }});
          console.log(JSON.stringify(tracer.result(null, null)));"""
        steps = json.dumps(self.steps)
        done = subprocess.run(
            ["node", "-e", script], input=steps, capture_output=True, text=True, check=True
        )
        return json.loads(done.stdout)


def loaded(data, at):
    return int.from_bytes(bytes(data[at : at + 32]).ljust(32, b"\0"), "big")


def formulas(code, *datas):
    machine = Machine()
    for data in datas:
        machine.run(code, data)
    return machine.traced()


def shapes(*types):
    return [shape({"type": kind}) for kind in types]


def calldata(types, *values, offsets=None, behind=b""):
    return SELECTOR + encode(shapes(*types), values, offsets) + behind


def answers(found, *datas):
    """Check that each formula gives the values that the code compared, and return its sides."""
    for call, _, _, _, left, right, *values in found:
        got = [value_of(parse(side), datas[call]) for side in (left, right)]
        assert got == [int(value, 16) for value in values], (left, right)
    return [(name, left, right) for _, _, _, name, left, right, *_ in found]


@needs_node
def test_a_formula_says_how_the_code_gets_what_it_compares():
    data = calldata(["address", "bytes"], 0x77, b"abc")
    # calldatasize() - (36 + offset + length) == 28, as `sub` takes the top of the stack first
    code = [28, 36, "CALLDATALOAD", 4, "ADD", "CALLDATALOAD", 36, "ADD", 36, "CALLDATALOAD", "ADD"]
    code += ["CALLDATASIZE", "SUB", "EQ", 16, "JUMPI", "JUMPDEST"]
    found = formulas(code, data)
    end = "ADD(C(24),ADD(24,C(ADD(4,C(24)))))"
    compared = f"EQ(SUB(S(),{end}),1c)"
    assert answers(found, data) == [
        ("EQ", f"SUB(S(),{end})", "1c"),
        ("JUMPI", compared, "0"),
    ]
    assert found[0][:3] == [0, 13, 1]


@needs_node
def test_the_calldata_is_followed_through_the_stack_and_the_memory():
    data = calldata(["uint256", "uint256"], 5, 9)
    code = [4, "CALLDATALOAD", "DUP1", 128, "MSTORE", 7, "SWAP1", "LT", "POP"]
    code += [128, "MLOAD", 36, "CALLDATALOAD", "GT", "ISZERO", "POP"]
    # Both arguments at 256, and the second one read from there
    code += [64, 4, 256, "CALLDATACOPY", 288, "MLOAD", 9, "EQ", "POP"]
    code += ["CALLER", 128, "MSTORE", 128, "MLOAD", 1, "EQ", "POP"]  # who calls is no part of it
    code += [1, 4, "CALLDATALOAD", "BYTE", 0, "EQ", "POP"]  # nobody says how to turn this around
    assert answers(formulas(code, data), data) == [
        ("LT", "C(4)", "7"),
        ("GT", "C(24)", "C(4)"),
        ("ISZERO", "GT(C(24),C(4))", "0"),
        ("EQ", "9", "C(ADD(4,20))"),
    ]


@needs_node
def test_each_call_and_each_visit_has_its_own_formulas():
    datas = [calldata(["uint256"], value) for value in (3, 1)]
    # A loop that counts the argument down
    loop = [4, "CALLDATALOAD", "JUMPDEST", 1, "SWAP1", "SUB", "DUP1", 2, "JUMPI"]
    found = formulas(loop, *datas)
    assert [item[:4] for item in found] == [[0, 8, visit, "JUMPI"] for visit in (1, 2, 3)] + [
        [1, 8, 1, "JUMPI"]
    ]
    assert answers(found, *datas)[2] == ("JUMPI", "SUB(SUB(SUB(C(4),1),1),1)", "0")
    long = formulas(loop, calldata(["uint256"], 90))
    assert [item[2] for item in long] == [1, 2, 3, 4]  # a long loop says nothing new


@needs_node
def test_code_that_a_proxy_borrows_reads_the_same_calldata():
    data = calldata(["uint256"], 5)
    code = [4, "CALLDATALOAD", 5, "EQ", "POP"]

    def follow(**where):
        machine = Machine()
        front = [*[0] * 6, "DELEGATECALL", 7, "CALLDATASIZE", "LT", "POP"]
        machine.run(front, data, called=lambda who, depth: who.run(code, depth=depth, **where))
        return [item[:4] for item in machine.traced()]

    behind = [0, 9, 1, "LT"]
    assert follow(data=data) == [[0, 3, 1, "EQ"], behind]
    assert follow(data=calldata(["uint256"], 6)) == [behind]  # a library has its own
    assert follow(data=data, account=OTHER) == [behind]


OPERATIONS = [*TWO, "ISZERO", "NOT", "BYTE"]


def made_up(rng, size):
    """Return code without a jump back that computes something from its calldata, and compares it."""
    code, height = [], 0
    for _ in range(size):
        ways = ["push", "word", "size", "load", "copy"]
        ways += ["one", "keep", "branch"] if height else []
        ways += ["two"] * 5 + ["swap"] if height > 1 else []
        way = rng.choice(ways)
        if way == "push":
            code.append(rng.choice([0, 1, 4, 31, 32, 36, 255, rng.getrandbits(256)]))
        elif way == "word":
            code += [rng.choice([0, 4, 36, 68, 100, 700]), "CALLDATALOAD"]
        elif way == "size":
            code.append("CALLDATASIZE")
        elif way == "load":
            code += [32 * rng.randrange(8), "MLOAD"]
        elif way == "copy":
            code += [
                32 * rng.randrange(1, 4),
                rng.randrange(80),
                32 * rng.randrange(5),
                "CALLDATACOPY",
            ]
        elif way == "one":
            code.append(rng.choice(["ISZERO", "NOT", "CALLDATALOAD"]))
        elif way == "keep":
            code += [f"DUP{rng.randint(1, min(height, 16))}", 32 * rng.randrange(8), "MSTORE"]
        elif way == "branch":
            code += ["DUP1", len(code) + 3, "JUMPI", "JUMPDEST"]
        elif way == "two":
            code.append(rng.choice([*TWO, "BYTE"]))
        else:
            code.append(f"SWAP{rng.randint(1, min(height - 1, 16))}")
        height += {"push": 1, "word": 1, "size": 1, "load": 1, "two": -1}.get(way, 0)
    return code


@needs_node
def test_random_code_compares_what_its_formulas_say():
    rng, machine, datas = random.Random(71), Machine(), []
    for _ in range(150):
        data = rng.randbytes(rng.choice([4, 36, 68, 101, 164]))
        machine.run(made_up(rng, 60), data)
        datas.append(data)
    found = machine.traced()
    names = {name for _, _, _, name, *_ in found}
    assert len(answers(found, *datas)) > 900 and names == {
        "LT",
        "GT",
        "SLT",
        "SGT",
        "EQ",
        "ISZERO",
        "JUMPI",
    }


def test_a_formula_is_read_however_deep_it_is():
    assert parse("5") == 5 and parse("S()") == ("S",)
    assert parse("SUB(S(),ADD(24,C(4)))") == ("SUB", ("S",), ("ADD", 0x24, ("C", 4)))
    deep = parse("NOT(" * 98 + "S()" + ")" * 98)  # the tracer gives up at 500 characters
    assert value_of(deep, bytes(9)) == 9


def test_what_is_behind_the_calldata_is_zero():
    assert value_of(parse("C(3)"), bytes([1, 2, 3, 4, 5])) == 0x0405 << 240
    assert value_of(parse("C(5)"), bytes(5)) == value_of(parse(f"C({WORD - 1:x})"), b"abc") == 0


@pytest.mark.parametrize("name", [*TWO, "ISZERO", "NOT"])
def test_each_operation_is_turned_around(name):
    """If some value of an operand gives the result, one is found that gives it."""
    rng, small = random.Random(name), [0, 1, 2, 3, 5, 31, 32, 36, 255, 256]
    some = [*small, *(WORD - 1 - number for number in small), 1 << 255, (1 << 255) - 1]
    tried = 0
    for _ in range(3000):
        values = [
            rng.choice([*some, rng.getrandbits(256)])
            for _ in range(1 if name in ("ISZERO", "NOT") else 2)
        ]
        at = rng.randrange(len(values))
        if name in ("SHL", "SHR") and at == 0:
            continue  # by how much code shifts does not come from calldata
        other = [*values]
        other[at] = rng.choice([*some, rng.getrandbits(256)])
        wanted = int(_RESULTS[name](*other)) % WORD
        if int(_RESULTS[name](*values)) % WORD == wanted:
            continue  # nobody asks for that
        found = []
        for new in _operands(name, values, at, wanted):
            other[at] = new
            if 0 <= new < WORD:
                found.append(int(_RESULTS[name](*other)) % WORD == wanted)
        assert any(found), (values, at, wanted)
        tried += 1
    assert tried > 200


END = "ADD(ADD(24,C(4)),C(ADD(4,C(4))))"
"""Where a text ends that is the first argument."""


@pytest.mark.parametrize(
    ("types", "formula", "wanted"),
    [
        (["bytes"], f"SUB(S(),{END})", 28),
        # As solc's optimizer writes it
        (["bytes"], f"ADD(SUB(S(),ADD(C(ADD(C(4),4)),C(4))),{WORD - 36:x})", 59),
        (["bytes"], f"C({END})", 0x1234 << 240),  # what is behind the text
        (["bytes"], "C(4)", 97),  # not a multiple of 32
        (["uint256[]"], "ADD(ADD(C(4),24),SHL(5,C(ADD(4,C(4)))))", 0x204),
        (["uint256[]", "address"], "ADD(MUL(20,C(ADD(4,C(4)))),ADD(C(4),24))", 0x85),  # both change
        (["bytes", "bytes"], "SUB(C(24),C(4))", 32),
        (["bytes", "bytes"], "SUB(C(4),C(24))", 32),  # the second one stands in front
        (["bytes", "bytes"], "EQ(C(24),C(4))", 1),
        (["bytes"], "XOR(S(),C(4))", 0xFF),
        (["bytes"], "SHR(5,S())", 9),
        (["uint256", "bytes"], "AND(C(4),SHL(a0,ffff))", 0x1234 << 160),
        # Two conditions on parts of one word
        (["uint256"], "AND(EQ(AND(C(4),ff),7),EQ(AND(C(4),ff00),900))", 1),
        (["uint256"], "AND(EQ(AND(C(4),ff00),900),EQ(AND(ff,C(4)),7))", 1),
        # The first change is not enough, as it moves or resizes what the formula reads.
        (["uint256", "bytes"], "MUL(S(),DIV(C(24),5))", 0xE8C),
        (["bytes"], "ADD(C(ADD(4,C(4))),OR(3,S()))", 0xC8),
        (["bytes"], "MOD(S(),21)", 5),
        (["bytes"], "DIV(SUB(S(),44),7)", 11),
        (["uint256[]"], "AND(EQ(C(ADD(4,C(4))),3),EQ(SUB(S(),44),c4))", 1),
    ],
)
def test_calldata_is_found_that_no_guess_would_be(types, formula, wanted):
    formula, members = parse(formula), shapes(*types)
    start = calldata(types, *(plain[kind] for kind in types))
    assert value_of(formula, start) != wanted
    found = list(solutions(formula, wanted, members, start))
    assert found and len(set(found)) == len(found) <= module._MAX_FOUND
    for data in found:
        assert value_of(formula, data) == wanted
        assert Arguments(members, start)._is_valid(data)


plain = {"bytes": b"abc", "uint256[]": [7, 8], "uint256": 5, "address": 0x77}


def test_no_calldata_is_made_that_a_decoder_refuses():
    def found(types, formula, wanted):
        start = calldata(types, *(plain[kind] for kind in types))
        return list(solutions(parse(formula), wanted, shapes(*types), start))

    assert found(["address"], "C(4)", 0x1234)
    assert not found(["address"], "C(4)", 1 << 160)  # bits that the type does not have
    assert not found(["bytes"], "C(4)", 1 << 200)  # a text far behind the end
    assert not found(["bytes"], "S()", 35)  # the arguments need more than that
    assert not found(["bytes"], "S()", LONGEST["bytes"] + 1)
    assert not found(["bytes"], "S()", WORD - 1)
    assert not found(["uint256"], "SUB(7,7)", 1)  # no argument has a part in it
    assert not found(["uint256"], "MUL(C(4),2)", 7)  # no number is half of seven
    assert not found(["uint256"], "SHL(100,C(4))", 7)


@pytest.mark.parametrize("seed", range(3))
def test_random_formulas_get_the_value_that_they_have_for_another_call(seed):
    """The wanted value comes from a call whose texts stand elsewhere, so that a solution exists."""
    rng, tried, solved_ones = random.Random(seed), 0, 0
    kinds = ["bytes", "bytes", "uint256[]", "uint256", "address"]

    def call(types, is_usual):
        values, offsets, at = [], {}, 32 * len(types)
        for number, kind in enumerate(types):
            if kind == "bytes":
                values.append(rng.randbytes(rng.randrange(200) if is_usual else rng.randrange(70)))
            elif kind == "uint256[]":
                values.append([rng.getrandbits(256) for _ in range(rng.randrange(4))])
            else:
                values.append(rng.getrandbits(160 if kind == "address" else 256))
            if kind in ("bytes", "uint256[]"):
                offsets[number,] = at + rng.choice([0, 0, 32, 64, 1, 31, 7])
                at = offsets[number,] + 160
        behind = rng.randbytes(rng.choice([0, 0, 1, 28, 32]))
        usual = calldata(types, *values)
        return usual if is_usual else calldata(types, *values, offsets=offsets, behind=behind)

    def quantity(types):
        at = rng.choice([n for n, kind in enumerate(types) if kind in ("bytes", "uint256[]")])
        offset = f"C({4 + 32 * at:x})"
        length = f"C(ADD(4,{offset}))"
        size = length if types[at] == "bytes" else f"SHL(5,{length})"
        end = rng.choice([f"ADD(ADD(24,{offset}),{size})", f"ADD({size},ADD({offset},24))"])
        behind = f"ADD(SUB(S(),ADD({offset},{size})),{WORD - 36:x})"
        word = f"C({rng.choice([4, 5, 20, 36, 68]):x})"
        return rng.choice(
            [offset, length, "S()", f"SUB(S(),{end})", behind, f"C({end})", word, end]
        )

    while tried < 400:
        types = [rng.choice(kinds) for _ in range(rng.randint(1, 3))]
        if not {"bytes", "uint256[]"} & {*types}:
            continue
        text = quantity(types)
        if rng.random() < 0.6:
            name = rng.choice(["ADD", "SUB", "XOR", "AND", "OR", "MOD", "MUL", "DIV"])
            other = rng.choice([*("3,5,7,20,21,40,ff,ffff".split(",")), quantity(types)])
            text = f"{name}({text},{other})"
        formula, start = parse(text), call(types, is_usual=True)
        wanted = value_of(formula, call(types, is_usual=False))
        if value_of(formula, start) == wanted:
            continue
        found = list(solutions(formula, wanted, shapes(*types), start))
        for data in found:
            assert value_of(formula, data) == wanted
            assert Arguments(shapes(*types), start)._is_valid(data)
        tried += 1
        solved_ones += bool(found)
    assert solved_ones > 0.93 * tried


def item(left, right, data, name="EQ", *, call=0, at=(7, 1)):
    """What the tracer notes about a comparison in code that got this calldata."""
    values = [f"{value_of(parse(side), data):x}" for side in (left, right)]
    return [call, *at, name, left, right, *values]


def test_a_comparison_is_turned_and_led_to_its_limits():
    data = calldata(["uint256"], 5)
    found = solved([item("C(4)", "7", data, "LT")], shapes("uint256"), [data])
    words = [(Arguments(shapes("uint256"), new).values[0], seen) for new, seen in found.items()]
    # Seven is the first that is not below seven. The next one tells `<` from `<=` as well.
    assert words == [(7, {(7, 1)}), (8, {(7, 1)}), (6, set())]
    # An answer is turned to the other one, and then no limit is left.
    for name in ("ISZERO", "JUMPI"):
        found = solved([item("C(4)", "0", data, name)], shapes("uint256"), [data])
        assert [(new[4:], seen) for new, seen in found.items()] == [(bytes(32), {(7, 1)})]


def test_each_place_is_turned_once_before_any_is_turned_again():
    data, members = calldata(["uint256"], 5), shapes("uint256")
    asked = [item("C(4)", f"{at:x}", data, "LT", at=(at, 1)) for at in (20, 40, 60)]
    found = [int.from_bytes(new[4:], "big") for new in solved(asked, members, [data])]
    assert found[:6] == [20, 40, 60, 21, 41, 61] and {*found[6:]} == {19, 39, 59}
    assert len(solved(asked, members, [data], most=2)) == 2


def test_what_nothing_turns_has_no_limits():
    """Most checks of a decoder are like that. Calls at their limits would fill each round again."""
    data, members = calldata(["uint256"], 5), shapes("uint256")
    assert solved([item("C(4)", "0", data, "LT")], members, [data]) == {}, "never below zero"
    assert solved([item("S()", "4", data, "LT")], members, [data]) == {}, (
        "too short for the argument"
    )
    assert len(solved([item("C(4)", "1", data, "LT")], members, [data])) == 3, "zero, one, and two"


def test_a_formula_that_is_not_true_is_no_guide():
    """Nobody follows all ways to write into memory."""
    data, members = calldata(["uint256"], 5), shapes("uint256")
    right = item("C(4)", "7", data)
    assert solved([right], members, [data])
    for side in (6, 7):
        assert not solved([[*right[:side], "9", *right[side + 1 :]]], members, [data])
    # More calls than were asked for: somebody made another one.
    assert not solved([[1, *right[1:]]], members, [data])


def test_another_call_helps_if_the_first_one_cannot_be_changed():
    kinds = ["uint256", "uint256"]
    datas = [calldata(kinds, *words) for words in ((2, 4), (3, 4), (7, 9))]
    asked = [item("MUL(C(4),C(24))", "15", data, call=at) for at, data in enumerate(datas)]
    found = solved(asked, shapes(*kinds), datas)
    turned = [new for new, places in found.items() if places]
    assert turned == [calldata(kinds, 3, 7)], "neither 2 nor 4 divides 21, and one call is enough"


def test_each_place_gets_its_own_calldata():
    datas, members = [calldata(["uint256"], word) for word in (5, 6, 7, 8)], shapes("uint256")
    asked = [item("C(4)", "9", data, call=at) for at, data in enumerate(datas)]
    asked += [item("C(4)", "9", datas[0], at=(20, 1)), item("C(4)", "3", datas[0], at=(20, 2))]
    found = solved(asked, members, datas)
    # The same calldata turns both, whichever call it is made from, and none is asked for twice.
    assert found == {
        calldata(["uint256"], 9): {(7, 1), (20, 1)},
        calldata(["uint256"], 3): {(20, 2)},
    }
    assert not solved([item("C(4)", "6", datas[0])], members, datas), "one of them has it"


class Running:
    """A node that runs the `Machine`: `0x01` is the original code, and `0x02` a skeleton.

    It only tells what is compared if it `lists` that, so that nothing is found by guessing.
    """

    def __init__(self, original, skeleton, slots=(), *, lists=False):
        self.codes, self.datas, self.slots = {"0x01": original, "0x02": skeleton}, [], slots
        self.lists = lists

    def call_batch(self, requests):
        return [self.run(*params) for _, params in requests]

    def run(self, message, _, options):
        overrides = options["stateOverrides"]
        changes = {int(slot, 16): int(new, 16) for slot, new in overrides[A]["stateDiff"].items()}
        if options["tracer"] == "prestateTracer":
            words = {slot: changes.get(slot, 0) for slot in self.slots}
            return {A: {"storage": {f"0x{at:064x}": f"0x{new:064x}" for at, new in words.items()}}}
        made = run_driver(bytes.fromhex(overrides[message["to"]]["code"][2:]), 1, 1)

        def answer(address, data):
            """What the stand-in there says. Without one, the call reaches nobody."""
            code = overrides.get(address, {}).get("code")
            return run_stand_in(bytes.fromhex(code[2:]), data) if code else (True, b"")

        machine, code = Machine(changes, answer), overrides[A]["code"]
        results = [machine.run(self.codes[code], data)[-1] for *_, data in made]
        if options["tracer"].startswith("{"):
            assert code == "0x01", "the skeleton must not choose its own tests"
            found = machine.result()
            return found if self.lists else {**found, "compared": [], "asked": [], "texts": []}
        self.datas += [data for *_, data in made]
        return together(*((f"0x{word:064x}", {}) for word in results))


def behind_the_text(size):
    """`calldatasize() - (36 + offset + length) == size` as solc writes it."""
    code = [size, WORD - 36, 4, "CALLDATALOAD", "DUP1", 4, "ADD", "CALLDATALOAD", "ADD"]
    return [*code, "CALLDATASIZE", "SUB", "ADD", "EQ"]


@needs_node
@pytest.mark.parametrize("size", [28, 59, 100])
def test_a_body_without_a_condition_on_computed_numbers_is_noticed(size):
    calls = [
        Execution(9, A, OWNER, 0, calldata(["bytes"], text)) for text in (b"abc", b"", b"x" * 40)
    ]
    members = shapes("bytes")

    def verdict(original, skeleton):
        node = Running(original, skeleton)
        pairs = replay_steered(node, calls, members, b"\x01", b"\x02")
        return judge(pair for _, pair in pairs), node.datas

    assert verdict(behind_the_text(size), behind_the_text(size))[0] == "same"
    found, datas = verdict(behind_the_text(size), [0])
    assert found == "wrong" and all(Arguments(members, data) for data in datas)
    # One condition behind the other
    where = len(first := [4, "CALLDATALOAD", 97, "EQ", "ISZERO"]) + 2
    second = behind_the_text(size)
    both = [*first, where + len(second) + 2, "JUMPI", *second, where + len(second) + 4, "JUMP"]
    both += ["JUMPDEST", 0, "JUMPDEST"]
    assert verdict(both, both)[0] == "same" and verdict(both, [0])[0] == "wrong"


@needs_node
def test_a_condition_behind_many_others_gets_its_turn():
    """There is only room for some of the calls that a round finds. The others are not done with."""
    code = []
    for number in range(40):
        code += [1000 + number, 4, "CALLDATALOAD", "EQ", "POP"]
    calls = [Execution(9, A, OWNER, 0, calldata(["uint256"], word)) for word in (5, 6)]
    node = Running(code[:-1], [0])
    pairs = replay_steered(node, calls, shapes("uint256"), b"\x01", b"\x02")
    assert judge(pair for _, pair in pairs) == "wrong"


@needs_node
def test_unused_bits_that_the_code_computes_with_are_found():
    address = [(1 << 160) - 1, 4, "CALLDATALOAD", "AND"]
    # (word >> 160) * 3 + 7 == 0x3691
    asks = [0x3691, 7, 3, 4, "CALLDATALOAD", 160, "SHR", "MUL", "ADD", "EQ", "ADD"]
    call = Execution(9, A, OWNER, 0, calldata(["address"], 0x77))
    outcome = Outcome(True, "0x" + "77".zfill(64), [], {})
    for original, verdict in ([*address, *asks], "wrong"), (address, "same"):
        node = Running(original, address)
        usual = [(call, [outcome, outcome])]
        found = replay_unused_bits(node, usual, shapes("address"), b"\x01", lambda: b"\x02")
        assert judge(pair for _, pair in found) == verdict


@needs_node
def test_the_tracer_gives_up_on_long_formulas_and_lists():
    data = calldata(["uint256"], 5)

    def doubled(times):
        return [4, "CALLDATALOAD", *["DUP1", "ADD"] * times, 5, "EQ"]

    assert len(formulas(doubled(5), data)) == 1  # 314 characters
    assert formulas(doubled(6), data) == []
    # A loop is over after four visits, and code without one can be long.
    assert len(formulas([4, "CALLDATALOAD", *["DUP1", 7, "EQ", "POP"] * 1500], data)) == 1001


def test_solving_ends_however_many_ways_there_are():
    """Each operation has several solutions, and a formula has room for 60 of them."""
    text = "C(4)"
    for _ in range(45):
        text = f"OR({text},1)"
    counted = []

    class Counting(module._Solver):
        def find(self, *asked):
            counted.append(asked)
            return super().find(*asked)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(module, "_Solver", Counting)
        start = calldata(["uint256"], 5)
        assert list(solutions(parse(text), 8, shapes("uint256"), start)) == []
    assert module._MAX_STEPS <= len(counted) < 4 * module._MAX_STEPS


@needs_node
def test_words_from_storage_are_followed_as_well():
    storage = {7: 0x1122 << 160 | 0x77, WORD - 9: 5}
    machine = Machine(storage)
    code = [7, "SLOAD", 160, "SHR", 255, "AND", 0x22, "EQ", "POP"]
    code += [WORD - 9, "SLOAD", 86400, "ADD", 1_700_000_000, "LT", "POP", 1, "SLOAD", "JUMPDEST"]
    machine.run([*code, len(code) + 2, "JUMPI", "JUMPDEST"], b"")
    found = machine.traced()
    assert [item[3:6] for item in found] == [
        ["EQ", "22", "AND(ff,SHR(a0,L(7)))"],
        ["LT", "6553f100", f"ADD(15180,L({WORD - 9:x}))"],
        ["JUMPI", "L(1)", "0"],
    ]
    state = State(b"", tuple(storage.items()))
    for _, _, _, _, left, right, *values in found:
        sides = [module.value_of(parse(side), state) for side in (left, right)]
        assert sides == [int(value, 16) for value in values]


def test_a_slot_gets_what_the_code_asks_for():
    """Whatever else is packed into it stays there."""
    state = State(b"", ((7, 0x1122 << 160 | 0x77), (8, 5)))

    def found(text, wanted):
        assert list(module.solutions(parse(text), wanted, [], state)) == [], "unless it is allowed"
        made = list(module.solutions(parse(text), wanted, [], state, stores=True))
        assert all(module.value_of(parse(text), new) == wanted for new in made)
        assert all(new.data == b"" for new in made)
        return [dict(new.storage) for new in made]

    assert found("ADD(L(8),15180)", 1_700_000_000) == [{7: 0x1122 << 160 | 0x77, 8: 1_699_913_600}]
    assert found("AND(SHR(a0,L(7)),ff)", 1)[0] == {7: 0x1101 << 160 | 0x77, 8: 5}
    assert found("L(9)", 3) == [{7: 0x1122 << 160 | 0x77, 8: 5, 9: 3}], "one that was empty"
    both = found("EQ(L(8),AND(L(7),ff))", 1)
    assert {8: 5, 7: 0x1122 << 160 | 5} in both and {8: 0x77, 7: 0x1122 << 160 | 0x77} in both
    assert found("EQ(L(8),5)", 0)[0][8] == 0, "valid for each type, unlike four or six"


def test_a_slot_only_changes_if_nothing_else_helps():
    """Each change of storage needs a run of its own, and six calls with other arguments share one."""
    data, words = calldata(["uint256"], 5), ((7, 6),)
    given = State(data, words)

    def found(text, value, storages):
        asked = [item(text, "64", data, "LT")[:6] + [f"{value:x}", "64"]]
        made, anyway = module.solved(asked, shapes("uint256"), [given], 9, storages)
        assert anyway | set().union(*made.values()) == ({(7, 1)} if storages is not None else set())
        assert not (anyway and made)
        return {(new.data != data, new.storage != words) for new in made}

    # slot < 100, and slot + argument < 100
    assert found("L(7)", 6, []) == {(False, True)}
    assert found("ADD(L(7),C(4))", 11, []) == {(True, False)}
    # Somebody tries another word there anyway. It helps, or it does not.
    assert found("L(7)", 6, [((7, 100),)]) == set()
    assert found("L(7)", 6, [((7, 99),), ((8, 100),)]) == {(False, True)}
    assert found("L(7)", 6, None) == set(), "storage stays as it is"


@needs_node
def test_solved_storage_takes_no_round_from_anything_else(monkeypatch):
    """The usual rounds are as before, and then come some for numbers that code computes from storage."""
    # Three sums of a slot with a day, and twelve slots, each compared with a number of its own.
    code = []
    for number in range(3):
        code += [86400, number, "SLOAD", "ADD", 1_700_000_000 + number, "LT", "POP"]
    for number in range(12):
        code += [number, "SLOAD", 1000 + 7 * number, "EQ", "POP"]
    slots = range(12)
    call = Execution(9, A, OWNER, 0, bytes(4))

    def states(most):
        monkeypatch.setattr(behavior_truth, "_MAX_SOLVED", most)
        node = Running([*code, 1], [1], slots=slots, lists=True)
        pairs = replay_steered(node, [call], [], b"\x01", b"\x02")
        return list(dict.fromkeys(call.stored for call, _ in pairs))

    def is_near(state):
        """Whether one of the three sums is next to what the code compares it with."""
        words = {int(slot, 16): int(word, 16) for slot, word in state}
        return any(abs(words.get(n, 0) + 86400 - 1_700_000_000 - n) < 2 for n in range(3))

    most = behavior_truth._MAX_SOLVED
    usual, more = states(0), states(most)
    assert len(usual) == behavior_truth._MAX_STATES and not any(map(is_near, usual))
    assert more[: len(usual)] == usual and len(more) == len(usual) + most > len(usual)
    assert all(map(is_near, more[len(usual) :]))


@needs_node
def test_a_solved_slot_leads_to_the_next_condition():
    """Also if no other state waits: the last one can be the first that reaches a condition."""
    code = []
    for number in range(2, 14):  # which take all of the usual rounds
        code += [number, "SLOAD", 1000 + 7 * number, "EQ", "POP"]
    code += [3, 0, "SLOAD", "MUL", 3_000_003, "EQ"]
    code += [len(code) + 4, "JUMPI", 0, "STOP", "JUMPDEST", 5, 1, "SLOAD", "MUL", 5_000_005, "EQ"]
    # No slot is empty, so there is only one state for the solution. Their words differ, so that guesses
    # are enough for all the others.
    stored = tuple((f"0x{slot:064x}", f"0x{100 + slot:064x}") for slot in range(14))
    call = Execution(9, A, OWNER, 0, bytes(4), stored)

    def verdict(skeleton):
        node = Running(code, skeleton, slots=range(14), lists=True)
        pairs = replay_steered(node, [call], [], b"\x01", b"\x02")
        return judge(pair for _, pair in pairs)

    assert verdict(code) == "same" and verdict([0]) == "wrong"


@needs_node
def test_the_words_of_a_stored_text_are_left_to_the_guesses(monkeypatch):
    """Half of 64 is no length of a short text. Old code returns 32 bytes then, and new code panics."""
    monkeypatch.setattr(behavior_truth, "other_storage", lambda *_: [])  # as if they were cut off

    def stored(*reads):
        """The words that the slot gets where its half is compared with 31."""
        code = [7, "SLOAD", *reads, 1, "SHR", 31, "LT"]
        node = Running(code, code, slots=(7,), lists=True)
        pairs = replay_steered(node, [Execution(9, A, OWNER, 0, bytes(4))], [], b"\x01", b"\x02")
        return {int(word, 16) for call, _ in pairs for _, word in call.stored}

    assert 64 in stored(), "a number"
    is_long = ["DUP1", 1, "AND", "POP"]
    assert all(stored_length(word) is not None for word in stored(*is_long))


@needs_node
@pytest.mark.parametrize("wait", [86400, 7])
def test_a_body_that_forgets_to_wait_is_noticed(wait):
    """`require(NOW >= last + wait)`, where the sum is nowhere in storage."""
    now = 1_700_000_000
    calls = [Execution(9, A, OWNER, 0, bytes(4), ((f"0x{7:064x}", f"0x{now - 5:064x}"),))]
    waits = [wait, 7, "SLOAD", "ADD", now, "LT", "ISZERO"]

    def verdict(skeleton):
        node = Running(waits, skeleton, slots=(7,))
        pairs = replay_steered(node, calls, [], b"\x01", b"\x02")
        return judge(pair for _, pair in pairs)

    assert verdict(waits) == "same"
    assert verdict([0]) == "wrong", "never"
    assert verdict([wait + 1, *waits[1:]]) == "wrong", "one second too late"


ASKED, TOLD = 0x5E1EC7ED, 0x5E1EC7AA
TOKEN = 0x70 * ((1 << 160) // 255) & (1 << 160) - 1


def ask(selector, *, kind="STATICCALL", to=64, room=64):
    """Call the token with the selector at 0, and let what it answers be written at `to`."""
    value = [0] if kind == "CALL" else []
    return [selector << 224, 0, "MSTORE", room, to, 4, 0, *value, TOKEN, 99_999, kind, "POP"]


def said(question, at):
    """The word at a place in an answer, as a formula has it."""
    return f"L({answered_at(question, at):x})"


@needs_node
@pytest.mark.parametrize("kind", ["CALL", "STATICCALL"])
def test_what_others_answer_is_followed_into_the_memory(kind):
    """Code asks one thing after the other, reads the answers, and compares what it makes of them."""
    prices, reserves = range(0x100, 0x108), range(0x200, 0x208)
    by_selector = {ASKED: prices, TOLD: reserves}

    def answer(address, data):
        assert int(address, 16) == TOKEN
        words = by_selector[int.from_bytes(data[:4], "big")]
        return True, b"".join(word.to_bytes(32, "big") for word in words)

    machine = Machine(answer=answer)
    code = [*ask(ASKED, kind=kind), 96, "MLOAD", 7, "MUL", 0x707, "EQ", "POP"]
    code += [*ask(TOLD, kind=kind, room=0), 96, 32, 128, "RETURNDATACOPY"]
    code += [192, "MLOAD", 64, "MLOAD", "ADD", 5, "LT", "POP"]
    # The same question again is the same answer.
    code += [*ask(ASKED, kind=kind, to=256, room=32), 256, "MLOAD", 6, "GT", "POP"]
    # What it does not write there is not from there.
    code += [288, "MLOAD", 6, "GT", "POP"]
    machine.run(code, b"")
    found = machine.result()
    token = f"0x{TOKEN:040x}"
    assert found["asked"] == [[token, f"0x{ASKED:x}"], [token, f"0x{TOLD:x}"]]
    assert [item[3:6] for item in found["formulas"]] == [
        ["EQ", "707", f"MUL(7,{said(1, 32)})"],
        ["LT", "5", f"ADD({said(1, 0)},{said(2, 96)})"],
        ["GT", "6", said(1, 0)],
    ]
    words = {answered_at(1, 32 * at): word for at, word in enumerate(prices)}
    words |= {answered_at(2, 32 * at): word for at, word in enumerate(reserves)}
    state = State(b"", tuple(sorted(words.items())))
    for *_, left, right, value, other in found["formulas"]:
        sides = [module.value_of(parse(side), state) for side in (left, right)]
        assert sides == [int(value, 16), int(other, 16)]


@needs_node
def test_only_an_answer_that_a_stand_in_gives_is_followed():
    """A library answers as well, and nobody can choose what it says."""
    copies = [32, 0, 64, "RETURNDATACOPY", 64, "MLOAD", 5, "LT", "POP"]
    word = (3).to_bytes(32, "big")
    machine = Machine(answer=lambda *_: (True, word))
    borrows = [0] * 6 + ["DELEGATECALL", "POP"]
    machine.run([*ask(ASKED, room=0), *borrows, *copies], b"", called=lambda *_: word)
    assert machine.traced() == []
    machine = Machine(answer=lambda *_: (True, word))
    machine.run([*borrows, *ask(ASKED, room=0), *copies], b"", called=lambda *_: word)
    assert [item[3:6] for item in machine.traced()] == [["LT", "5", said(1, 0)]]


def test_the_words_of_an_answer_have_numbers_like_slots():
    """Behind all slots, so that somebody who solves for a slot can solve for an answer as well."""
    ask_for, send = "0x70a08231", "0xa9059cbb"
    price, sent = Answer(HERE, ask_for, (5, 6)), Answer(OTHER, send, (1,))
    refused = Answer(OTHER, ask_for, None)
    asked = [[OTHER, send], [OTHER, ask_for], [HERE, ask_for], [HERE, send]]
    first, third = 1 << 256, 3 << 256
    answers = (price, sent, refused)
    assert words_said(asked, answers) == {first: 1, third: 5, third + 32: 6}
    assert saying(asked, answers, {}) == answers
    # A slot, and what nobody has answered, change nothing.
    assert saying(asked, answers, {7: 9, (2 << 256) + 32: 9, (4 << 256): 9}) == answers
    assert saying(asked, answers, {third + 32: 9, first: 0}) == (
        Answer(HERE, ask_for, (5, 9)),
        Answer(OTHER, send, (0,)),
        refused,
    )


def test_only_words_that_somebody_says_can_be_others():
    price, amount = answered_at(1, 0), answered_at(2, 32)
    state = State(b"", ((7, 1000), (price, 3)))

    def found(text, wanted):
        made = module.solutions(parse(text), wanted, [], state, stores=True)
        return [dict(new.storage) for new in made]

    assert found(f"DIV(MUL(L(7),L({price:x})),64)", 300) == [
        {7: 10_000, price: 3},
        {7: 1000, price: 30},
    ]
    assert found(f"L({price:x})", 9) == [{7: 1000, price: 9}]
    assert found(f"L({amount:x})", 9) == [], "nobody has answered that"
    assert found("L(8)", 9) == [{7: 1000, 8: 9, price: 3}], "a slot can be empty"


@needs_node
@pytest.mark.parametrize("room", [32, 0])
def test_a_body_that_forgets_what_a_price_has_to_be_is_noticed(room):
    """`require(price * 50 / 1000 > 123456)`, where nobody says the product, and no argument helps."""
    copy = ["RETURNDATASIZE", 0, 64, "RETURNDATACOPY"] if not room else []
    price = [*ask(ASKED, room=room), *copy, 64, "MLOAD"]
    condition = [123_456, 1000, *price, 50, "MUL", "DIV", "GT"]
    call = Execution(9, A, OWNER, 0, bytes(4))

    def verdict(skeleton):
        node = Running(condition, skeleton, lists=True)
        pairs = replay_steered(node, [call], [], b"\x01", b"\x02")
        return judge(pair for _, pair in pairs)

    assert verdict(condition) == "same"
    assert verdict([*price, "POP", 0]) == "wrong", "never"
    assert verdict([123_457, *condition[1:]]) == "wrong", "one more is not enough"


@needs_node
def test_an_answer_that_is_compared_as_it_is_needs_no_solution():
    """Guesses find it. A solution would be one more state of the same kind, and take rounds from others."""
    price = [*ask(ASKED, room=32), 64, "MLOAD"]

    def near(*condition):
        """Prices close to the limit that the stand-in says in one of the rounds."""
        call = Execution(9, A, OWNER, 0, bytes(4))
        node = Running(condition, condition, lists=True)
        pairs = replay_steered(node, [call], [], b"\x01", b"\x02")
        words = {answer.words[0] for call, _ in pairs for answer in call.answers if answer.words}
        return sorted(word for word in words if 100_000 < word < 200_000)

    assert near(123_456, *price, "GT") == [123_455, 123_456, 123_457]
    assert near(123_456, 7, *price, "ADD", "GT") == [123_448, 123_449, 123_450, 123_451]
