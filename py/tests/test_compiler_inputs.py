"""Compiler inputs from a stand-in for Sourcify's export, and its queries against local Parquet files."""

import json
import sqlite3
from hashlib import sha256
from pathlib import Path

import httpx
import pytest

from evm_atlas import cli, sampling, sourcify
from evm_atlas.compiler_inputs import Compilation, fetch_sources, read_input
from evm_atlas.split import catalog_split, mark_split

A, B, C, D = (f"0x{digit * 40}" for digit in "abcd")
SHARED, OWN = "library L {}", "contract Main {} // \N{SNOWMAN}"


def digest(text):
    return sha256(text.encode()).digest()


def compiled(number, **changes):
    fields = {
        "id": f"c{number}",
        "compiler": "solc",
        "version": "0.8.20+commit.a1b79de6",
        "language": "solidity",
        "name": "Main",
        "full_name": "src/Main.sol:Main",
        "settings": {"viaIR": True},
    }
    return Compilation(**fields | changes)


class Export:
    """Has compilations by address, their files, and the texts of these files."""

    def __init__(self, compilations, files):
        self.found, self.files = compilations, files
        self.contents = {digest(t): t for texts in files.values() for t in texts.values()}
        self.asked, self.read = [], []

    def compilations(self, wanted):
        self.asked.append(dict(wanted))
        return {address: c for address, c in self.found.items() if address in wanted}

    def paths(self, compilations):
        return {
            i: {path: digest(text) for path, text in self.files[i].items()}
            for i in compilations
            if i in self.files
        }

    def texts(self, hashes):
        for source in sorted(hashes):  # one at a time: a batch may hold any part of them
            self.read.append(source)
            yield [(source, self.contents[source])] if source in self.contents else []


def catalog(path, contracts, split="dev"):
    """`contracts` maps a codehash to its addresses and to what `sources_json` has."""
    mark_split(path, split)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE addresses (codehash TEXT, address TEXT)")
    conn.execute(
        "CREATE TABLE verified_ground_truth (codehash TEXT, contract_name TEXT, "
        "compiler_version TEXT, sources_json TEXT)"
    )
    for codehash, (addresses, sources) in contracts.items():
        conn.executemany("INSERT INTO addresses VALUES (?, ?)", [(codehash, a) for a in addresses])
        conn.execute(
            "INSERT INTO verified_ground_truth VALUES (?, 'Main', '0.8.20', ?)",
            (codehash, json.dumps(sources)),
        )
    conn.commit()
    conn.close()
    return path


def test_an_input_looks_like_an_answer_of_the_api(tmp_path):
    db = catalog(tmp_path / "dev.db", {"one": ([A], {}), "two": ([B], {}), "gone": ([C], {})})
    export = Export(
        {A: compiled(1), B: compiled(2, language="vyper", compiler="vyper")},
        {"c1": {"src/Main.sol": OWN, "src/L.sol": SHARED}, "c2": {"b.vy": SHARED}},
    )
    archive = tmp_path / "inputs.db"
    report = fetch_sources(db, archive, export)
    assert report == {
        "contracts": 3,
        "with_sources": 2,
        "added": 2,
        "incomplete": 0,
        "not_in_export": 1,
    }
    assert export.asked == [{a: ("Main", "0.8.20") for a in (A, B, C)}]
    answer = read_input(archive, A.upper().replace("0X", "0x"))
    sources = {"src/Main.sol": {"content": OWN}, "src/L.sol": {"content": SHARED}}
    assert answer["stdJsonInput"] == {
        "language": "Solidity",
        "sources": sources,
        "settings": {"viaIR": True},
    }
    assert answer["sources"] == sources
    assert answer["compilation"] == {
        "language": "Solidity",
        "compiler": "solc",
        "compilerVersion": "0.8.20+commit.a1b79de6",
        "compilerSettings": {"viaIR": True},
        "name": "Main",
        "fullyQualifiedName": "src/Main.sol:Main",
    }
    assert sourcify.compiler_input(answer) == (answer["stdJsonInput"], answer["compilation"])
    assert read_input(archive, B)["stdJsonInput"]["language"] == "Vyper"
    assert read_input(archive, C) is None
    # Both contracts have the shared file, and it was read and stored once.
    assert sorted(export.read) == sorted([digest(OWN), digest(SHARED)])
    assert sqlite3.connect(archive).execute("SELECT count(*) FROM sources").fetchone() == (2,)


def test_a_second_run_reads_only_what_is_new(tmp_path):
    archive = tmp_path / "inputs.db"
    files = {"c1": {"a.sol": SHARED}, "c2": {"a.sol": SHARED, "b.sol": OWN}}
    first = Export({A: compiled(1)}, files)
    fetch_sources(catalog(tmp_path / "1.db", {"one": ([A], {})}), archive, first)
    second = Export({A: compiled(1), B: compiled(2)}, files)
    both = catalog(tmp_path / "2.db", {"one": ([A], {}), "two": ([B], {})})
    report = fetch_sources(both, archive, second)
    assert (report["with_sources"], report["added"]) == (2, 1)
    assert ([*second.asked[0]], second.read) == ([B], [digest(OWN)])
    again = Export({}, {})
    assert fetch_sources(both, archive, again)["with_sources"] == 2
    assert again.asked == []


@pytest.mark.parametrize("fault", ["a source is missing", "a source is damaged", "no files"])
def test_an_input_without_all_of_its_sources_is_not_stored(tmp_path, fault):
    db = catalog(tmp_path / "dev.db", {"one": ([A], {}), "two": ([B], {})})
    files = {"c1": {"a.sol": SHARED, "b.sol": OWN}, "c2": {"a.sol": SHARED}}
    broken, whole = Export({A: compiled(1), B: compiled(2)}, files), tmp_path / "inputs.db"
    if fault == "a source is missing":
        del broken.contents[digest(OWN)]
    elif fault == "a source is damaged":
        broken.contents[digest(OWN)] = OWN.replace("Main", "Mein")
    else:
        broken.files = {"c2": files["c2"]}
    report = fetch_sources(db, whole, broken)
    assert (report["with_sources"], report["added"], report["incomplete"]) == (1, 1, 1)
    assert read_input(whole, A) is None and read_input(whole, B) is not None
    # The next run looks for it again.
    report = fetch_sources(db, whole, Export({A: compiled(1), B: compiled(2)}, files))
    assert (report["with_sources"], report["added"], report["incomplete"]) == (2, 1, 0)
    assert read_input(whole, A)["sources"]["b.sol"] == {"content": OWN}


def test_a_contract_is_looked_for_where_the_commands_look(tmp_path):
    many = [f"0x{n:040x}" for n in range(9, 0, -1)]
    contracts = {"many": (many, {}), "recompiled": ([B], {"sourcesOf": D}), "list": ([C], [])}
    db = catalog(tmp_path / "dev.db", contracts)
    export = Export({many[-2]: compiled(1), D: compiled(1)}, {"c1": {"a.sol": OWN}})
    report = fetch_sources(db, tmp_path / "inputs.db", export)
    assert sorted(export.asked[0]) == sorted([*many[-3:], C, D])
    # One address of the three is enough.
    assert (report["contracts"], report["with_sources"], report["not_in_export"]) == (3, 2, 3)


def test_the_file_has_the_split_of_its_catalog(tmp_path):
    dev = catalog(tmp_path / "dev.db", {"one": ([A], {})})
    blind = catalog(tmp_path / "blind.db", {"two": ([B], {})}, "holdout")
    archive, export = tmp_path / "inputs.db", Export({B: compiled(2)}, {"c2": {"a.sol": OWN}})
    fetch_sources(blind, archive, export)
    assert catalog_split(sqlite3.connect(archive)) == "holdout"
    with pytest.raises(ValueError, match="relabel"):
        fetch_sources(dev, archive, export)
    assert len(export.asked) == 1


def test_the_commands_take_the_file_and_leave_the_api_alone(tmp_path, monkeypatch, capsys):
    archive = tmp_path / "inputs.db"
    db = catalog(tmp_path / "dev.db", {"one": ([A], {})})
    fetch_sources(db, archive, Export({A: compiled(1)}, {"c1": {"a.sol": OWN}}))
    monkeypatch.setattr(sourcify, "fetch_sourcify_contract", lambda *_, **__: pytest.fail("API"))
    monkeypatch.setattr(cli, "load_compiler", lambda *_: None)
    monkeypatch.setattr(cli, "load_releases", lambda _: {})
    answers = []

    def command(*_, fetch=None, **__):
        answers.append(fetch(A)["sources"])
        return {}

    monkeypatch.setattr(cli, "refine_layouts", command)
    monkeypatch.setattr(cli, "recompile_catalog", command)
    monkeypatch.setattr(cli, "evaluate_sources", lambda _, fetch: command(fetch=fetch))
    monkeypatch.setattr(
        cli, "evaluate_mutability", lambda _, __, fetch, **___: command(fetch=fetch)
    )
    given = ["--db", str(db), "--sources", str(archive)]
    recompile = ["--origin", str(db), "--seed", "1", "--solc", "solc"]
    for argv in (
        ["refine-layouts", *given, "--solc", "solc"],
        ["recompile-catalog", *given, *recompile],
        ["source-eval", *given],
        ["mutability-eval", *given, "--solc", "solc"],
    ):
        assert cli.main(argv) == 0
    assert answers == [{"a.sol": {"content": OWN}}] * 4
    with pytest.raises(SystemExit):
        cli.main(["source-eval", "--db", str(db), "--sources", str(tmp_path / "none.db")])
    assert "there is no file" in capsys.readouterr().err


def test_the_api_is_asked_for_a_few_contracts_only():
    asked = []

    def answer(request):
        asked.append(str(request.url))
        return httpx.Response(200, json={"sources": {}})

    with httpx.Client(transport=httpx.MockTransport(answer)) as client:
        get = sourcify.lookups(client, sourcify.MOST_LOOKUPS, "sources")
        assert get(A) == {"sources": {}}
        with pytest.raises(ValueError, match="fetch-sources"):
            sourcify.lookups(client, sourcify.MOST_LOOKUPS + 1, "sources")
    assert asked == [f"https://sourcify.dev/server/v2/contract/1/{A}?fields=sources"]


def test_fetch_sources_cli(tmp_path, monkeypatch, capsys):
    db = catalog(tmp_path / "blind.db", {"one": ([A], {})}, "holdout")
    export = Export({A: compiled(1)}, {"c1": {"a.sol": OWN}})
    monkeypatch.setattr(cli, "SourcifyExport", lambda: export)
    archive = tmp_path / "inputs.db"
    assert cli.main(["fetch-sources", "--db", str(db), "--to", str(archive)]) == 0
    printed = capsys.readouterr()
    assert json.loads(printed.out)["with_sources"] == 1
    # Totals only, on both streams: this also runs for a holdout.
    assert not any(text in printed.out + printed.err for text in (A, "Main", "one", "c1"))


@pytest.fixture
def parquet(tmp_path):
    """Runs with `uv run --with duckdb pytest`; DuckDB is not a locked dependency."""
    duckdb = pytest.importorskip("duckdb")
    db = duckdb.connect()

    def write(table, name, query, **values):
        (tmp_path / table).mkdir(exist_ok=True)
        path = tmp_path / table / f"{table}_{name}.parquet"
        db.execute(f"COPY ({query}) TO '{path}'", values)

    a, b, c = (f"from_hex('{address[2:]}')" for address in (A, B, C))
    write(
        "contract_deployments",
        "0_10",
        f"""SELECT * FROM (VALUES
            ('d1', 1, {a}), ('d2', 10, {a}), ('d3', 1, {b}), ('d4', 1, {c}), ('d5', 1, {a})
        ) t(id, chain_id, address)""",
    )
    # The rows of one deployment do not have to be in the file with the same range.
    write(
        "verified_contracts",
        "0_4",
        """SELECT * FROM (VALUES
            ('d1', 'partial', true, false), ('d1', 'exact', true, true), ('d2', 'L2', true, true),
            ('d4', 'creation only', false, false), ('d1', 'an earlier id', false, true)
        ) t(deployment_id, compilation_id, runtime_match, runtime_metadata_match)""",
    )
    write(
        "verified_contracts",
        "4_8",
        """SELECT * FROM (VALUES ('d3', 'b', true, NULL), ('d5', 'known', true, false))
           t(deployment_id, compilation_id, runtime_match, runtime_metadata_match)""",
    )
    write(
        "compiled_contracts",
        "0_10",
        """SELECT id, 'solc' AS compiler, version, 'solidity' AS language, name,
                  'a.sol:' || name AS fully_qualified_name, settings AS compiler_settings
           FROM (VALUES
            ('partial', '0.8.1', 'Main', '{"viaIR": true}'), ('exact', '0.8.2', 'Main', '{}'),
            ('known', '0.8.3', 'Main', NULL), ('L2', '0.8.4', 'Main', '{}'),
            ('creation only', '0.8.5', 'Main', '{}'), ('b', '0.8.6', 'Bee', '{"evmVersion": "paris"}'),
            ('an earlier id', '0.8.7', 'Main', '{}')
        ) t(id, version, name, settings)""",
    )
    for name, first in (("0_2", 0), ("2_4", 2)):
        write(
            "compiled_contracts_sources",
            name,
            """SELECT compilation_id, path, source_hash FROM (VALUES
                (0, 'exact', 'a.sol', $own::BLOB), (1, 'b', 'a.sol', $shared::BLOB),
                (2, 'exact', 'lib/l.sol', $shared::BLOB), (3, 'known', 'a.sol', $own::BLOB)
            ) t(n, compilation_id, path, source_hash) WHERE n BETWEEN $first AND $first + 1""",
            own=digest(OWN),
            shared=digest(SHARED),
            first=first,
        )
    for name, text in (("0_1", OWN), ("1_2", SHARED), ("2_3", "contract Unasked {}")):
        write(
            "sources",
            name,
            "SELECT $hash::BLOB AS source_hash, $text AS content",
            hash=digest(text),
            text=text,
        )
    return sampling.SourcifyExport(str(tmp_path))


def test_export_prefers_the_compilation_that_the_catalog_has(parquet):
    def chosen(name, version):
        found = parquet.compilations({address: (name, version) for address in (A, B, C, D)})
        assert found.keys() == {A, B, C}
        assert found[C].id == "creation only"
        assert found[B] == Compilation(
            "b", "solc", "0.8.6", "solidity", "Bee", "a.sol:Bee", {"evmVersion": "paris"}
        )
        return found[A]

    assert chosen("Main", "0.8.3") == Compilation(
        "known", "solc", "0.8.3", "solidity", "Main", "a.sol:Main", {}
    )
    assert chosen("Main", "0.8.1").settings == {"viaIR": True}
    assert chosen("Main", "0.8.7").id == "an earlier id"
    assert chosen("Main", "0.8.4").id == "exact"  # that one is at the same address of another chain
    # Neither another name with that version nor an unknown version says which one it is.
    assert chosen("Other", "0.8.1").id == chosen("Main", None).id == "exact"


def test_export_reads_paths_and_texts(parquet, monkeypatch):
    own, shared = digest(OWN), digest(SHARED)
    assert parquet.paths(["exact", "b", "no such"]) == {
        "exact": {"a.sol": own, "lib/l.sol": shared},
        "b": {"a.sol": shared},
    }
    monkeypatch.setattr(sampling, "FILES_AT_ONCE", 1)
    assert [*parquet.texts({own, shared, digest("nowhere")})] == [[(own, OWN)], [(shared, SHARED)]]
    assert [*parquet.texts({digest("nowhere")})] == []


def test_export_spills_into_a_directory_of_its_own(parquet):
    query = "SELECT value FROM duckdb_settings() WHERE name = 'temp_directory'"
    (place,) = parquet._db.execute(query).fetchone()
    assert Path(place).is_dir() and not Path(place).is_relative_to(Path.cwd())
    spilled = Path(place)
    del parquet._spill
    assert not spilled.exists()


def test_fetch_sources_from_parquet(tmp_path, parquet):
    contracts = {"one": ([A], {}), "two": ([B], {}), "no files": ([C], {}), "unknown": ([D], {})}
    report = fetch_sources(catalog(tmp_path / "dev.db", contracts), tmp_path / "inputs.db", parquet)
    assert (report["with_sources"], report["incomplete"], report["not_in_export"]) == (2, 1, 1)
    assert read_input(tmp_path / "inputs.db", A)["sources"] == {
        "a.sol": {"content": OWN},
        "lib/l.sol": {"content": SHARED},
    }


@pytest.mark.parametrize("language", ["Solidity", "Vyper", "Yul", "Fe", "Huff"])
def test_languages_have_the_names_that_compilers_take(tmp_path, language):
    db, archive = catalog(tmp_path / "dev.db", {"one": ([A], {})}), tmp_path / "inputs.db"
    given = language if language == "Huff" else language.lower()  # an unknown one stays as it is
    fetch_sources(db, archive, Export({A: compiled(1, language=given)}, {"c1": {"a": OWN}}))
    answer = read_input(archive, A)
    assert answer["stdJsonInput"]["language"] == answer["compilation"]["language"] == language
