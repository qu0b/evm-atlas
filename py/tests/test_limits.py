"""Answers that are too large, too slow, or packed in an unexpected way. All offline."""

from __future__ import annotations

import asyncio
import gzip
import json
from collections.abc import AsyncIterator, Callable, Iterator

import httpx
import pytest

from evm_atlas import limits, llm, mutability_truth, source_truth, sourcify
from evm_atlas.limits import ASYNC_LIMITS, LIMITS, AnswerError
from evm_atlas.rpc import ArchiveRpcClient, RpcError

ADDRESS = "0x" + "11" * 20
MAX = 10_000


class Body(httpx.SyncByteStream, httpx.AsyncByteStream):
    """Sends `piece` up to `times` times, and remembers how often it was asked."""

    def __init__(self, piece: bytes, times: int = 1, before: Callable[[], None] = lambda: None):
        self.piece, self.times, self.before = piece, times, before
        self.sent = 0
        self.is_closed = False

    def __iter__(self) -> Iterator[bytes]:
        for _ in range(self.times):
            self.before()
            self.sent += 1
            yield self.piece

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for piece in self:
            yield piece

    def close(self) -> None:
        self.is_closed = True

    async def aclose(self) -> None:
        self.is_closed = True


@pytest.fixture(autouse=True)
def small_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(limits, "MAX_ANSWER_BYTES", MAX)


def answering(body: Body, **headers: str) -> httpx.MockTransport:
    named = {name.replace("_", "-"): value for name, value in headers.items()}
    return httpx.MockTransport(lambda _: httpx.Response(200, headers=named, stream=body))


def read(body: Body, **headers: str) -> bytes:
    """Read `body` with both kinds of client, which have to agree."""

    async def read_async() -> bytes:
        transport = answering(body, **headers)
        async with httpx.AsyncClient(transport=transport, **ASYNC_LIMITS) as client:
            return (await client.get("http://node.example")).content

    outcomes: list[bytes | str] = []
    for attempt in (read_sync, lambda *_, **__: asyncio.run(read_async())):
        body.sent, body.is_closed = 0, False
        try:
            outcomes.append(attempt(body, **headers))
        except AnswerError as exc:
            outcomes.append(str(exc))
        assert body.is_closed
    assert outcomes[0] == outcomes[1]
    if isinstance(outcomes[0], str):
        raise AnswerError(outcomes[0])
    return outcomes[0]


def read_sync(body: Body, **headers: str) -> bytes:
    with httpx.Client(transport=answering(body, **headers), **LIMITS) as client:
        return client.get("http://node.example").content


def test_the_largest_answer_is_read_and_one_byte_more_is_not() -> None:
    assert read(Body(b"x" * 100, MAX // 100)) == b"x" * MAX
    with pytest.raises(AnswerError, match=f"larger than {MAX} bytes"):
        read(Body(b"x" * (MAX + 1)))


def test_reading_stops_at_the_limit() -> None:
    body = Body(b"x" * 1000, 1_000_000)
    with pytest.raises(AnswerError, match="larger"):
        read(body)
    assert body.sent == MAX // 1000 + 1


def test_compressed_answers_are_measured_expanded() -> None:
    assert read(Body(gzip.compress(b"x" * MAX)), content_encoding="gzip") == b"x" * MAX
    assert read(Body(gzip.compress(b"abc")), content_encoding=" GZIP") == b"abc"
    with pytest.raises(AnswerError, match="larger"):
        read(Body(gzip.compress(b"x" * (MAX + 1))), content_encoding="gzip")


def test_a_small_answer_cannot_expand_in_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = []
    real = limits.zlib.decompressobj

    class Spy:
        def __init__(self, bits: int) -> None:
            self.inner = real(bits)

        def decompress(self, data: bytes, most: int) -> bytes:
            asked.append(most)
            found = self.inner.decompress(data, most)
            assert len(found) <= MAX + 1
            return found

    monkeypatch.setattr(limits.zlib, "decompressobj", Spy)
    packed = gzip.compress(b"x" * 1000 * MAX)
    assert len(packed) < 2 * MAX
    with pytest.raises(AnswerError, match="larger"):
        read(Body(packed[:9000]), content_encoding="gzip")
    # Zero would mean no limit at all.
    assert asked and min(asked) > 0


def test_bytes_behind_the_compressed_ones_count_too() -> None:
    packed = gzip.compress(b"abc")
    assert read(Body(packed + b"z" * 100), content_encoding="gzip") == b"abc"
    with pytest.raises(AnswerError, match="larger"):
        read(Body(packed + b"z" * 1000, 1_000), content_encoding="gzip")


@pytest.mark.parametrize("encoding", ["zstd", "br", "deflate", "gzip, gzip", ""])
def test_only_gzip_is_expanded(encoding: str) -> None:
    with pytest.raises(AnswerError, match="not asked for"):
        read_sync(Body(b"abc"), content_encoding=encoding)


def test_broken_gzip_is_refused() -> None:
    with pytest.raises(AnswerError, match="not valid gzip"):
        read(Body(b"abc"), content_encoding="gzip")


def test_only_gzip_is_asked_for() -> None:
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["accept-encoding"])
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(handler), **LIMITS) as client:
        client.get("http://node.example")
    assert seen == ["gzip"]


def test_the_time_counts_as_a_whole(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [0.0]

    def wait() -> None:
        now[0] += 50

    monkeypatch.setattr(limits.time, "monotonic", lambda: now[0])
    assert read(Body(b"x", 12, wait)) == b"x" * 12
    with pytest.raises(AnswerError, match="longer than 600 seconds"):
        read(Body(b"x", 13, wait))


def test_an_answer_that_redirects_is_limited_too() -> None:
    body = Body(b"x" * 1000, 1_000_000)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(307, headers={"location": "/moved"}, stream=body)
        return httpx.Response(200, content=b"{}")

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport, follow_redirects=True, **LIMITS) as client:
        with pytest.raises(AnswerError, match="larger"):
            client.get("http://node.example/")
    assert body.sent == MAX // 1000 + 1


def test_the_node_is_asked_once_and_the_method_is_named() -> None:
    tries = []

    def handler(request: httpx.Request) -> httpx.Response:
        tries.append(json.loads(request.content))
        return httpx.Response(200, stream=Body(b" " * 1000, 1_000))

    with ArchiveRpcClient("http://node.example", transport=httpx.MockTransport(handler)) as rpc:
        with pytest.raises(RpcError, match="eth_chainId: the answer is larger") as caught:
            rpc.chain_id()
        assert caught.value.method == "eth_chainId"
        with pytest.raises(RpcError, match="batch: the answer is larger"):
            rpc.get_codes_batch([ADDRESS])
    assert len(tries) == 2


def test_nested_lists_are_an_error_of_the_node(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(limits, "MAX_ANSWER_BYTES", 1 << 20)
    deep = httpx.MockTransport(lambda _: httpx.Response(200, content=b"[" * 200_000))
    with ArchiveRpcClient("http://node.example", transport=deep) as rpc:
        for request in (rpc.chain_id, lambda: rpc.get_codes_batch([ADDRESS])):
            with pytest.raises(RpcError, match="invalid JSON response"):
                request()
    with httpx.Client(transport=deep, **LIMITS) as http:
        with pytest.raises(AnswerError, match="did not answer with JSON"):
            sourcify.fetch_sourcify_contract(ADDRESS, http)


def test_sourcify_is_asked_once() -> None:
    tries = []

    def handler(request: httpx.Request) -> httpx.Response:
        tries.append(request.url)
        return httpx.Response(200, stream=Body(b" " * 1000, 1_000))

    with httpx.Client(transport=httpx.MockTransport(handler), **LIMITS) as http:
        with pytest.raises(httpx.HTTPError, match="larger"):
            sourcify.fetch_sourcify_contract(ADDRESS, http)
    assert len(tries) == 1


def test_a_model_is_asked_once() -> None:
    tries = []

    def handler(request: httpx.Request) -> httpx.Response:
        tries.append(request.url)
        return httpx.Response(200, stream=Body(b" " * 1000, 1_000))

    async def ask() -> None:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport, **ASYNC_LIMITS) as client:
            await llm._post_with_retry(
                client, "http://llm.example", provider="openai", api_key=None, payload={}
            )

    with pytest.raises(llm.LlmProviderError, match="larger") as caught:
        asyncio.run(ask())
    assert not caught.value.retriable and len(tries) == 1


@pytest.mark.parametrize("module", [llm, mutability_truth, source_truth, sourcify])
def test_every_client_has_the_limits(module: object) -> None:
    """All clients that this package creates, by reading the code: a new one has no test yet."""
    with open(module.__file__, encoding="utf-8") as file:
        parts = file.read().split("Client(")
    calls = [
        after.split(") as ")[0]
        for before, after in zip(parts, parts[1:], strict=False)
        if before.endswith(("httpx.", "httpx.Async"))
    ]
    assert calls and all("LIMITS" in call for call in calls)
