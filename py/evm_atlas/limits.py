"""Limits for HTTP answers: how large one can get, and how long it can take as a whole.

`httpx` keeps an answer of any size in memory, and its timeout starts again with every piece. So a
server can fill the memory, also with a few kilobytes that expand, or keep a client busy forever by
sending a byte now and then. Pass `**LIMITS` to `httpx.Client` or `**ASYNC_LIMITS` to
`httpx.AsyncClient` to read every answer of that client, redirects included, through `_Limited`.

The time counts from the end of the headers. Until then only the client's own timeout applies.
"""

from __future__ import annotations

import time
import zlib
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx

# The largest known answers are the accounts of a whole block with their code: 22 MB in 14 blocks.
MAX_ANSWER_BYTES = 128 << 20
# Some LLM servers send blanks while the model still thinks.
MAX_ANSWER_SECONDS = 600.0


class AnswerError(httpx.HTTPError):
    """An answer that cannot be used. Asking again would give the same one, so do not retry."""


class _Limited(httpx.SyncByteStream, httpx.AsyncByteStream):
    """The body of an answer, decompressed."""

    def __init__(self, stream: Any, encoding: str) -> None:
        self._stream = stream
        self._unzip = zlib.decompressobj(zlib.MAX_WBITS | 16) if encoding == "gzip" else None
        self._received = self._returned = 0
        self._deadline = time.monotonic() + MAX_ANSWER_SECONDS

    def _take(self, piece: bytes) -> bytes:
        # Whatever follows the end of the compressed data is kept in memory, but never returned.
        self._received += len(piece)
        if self._unzip is not None:
            try:
                piece = self._unzip.decompress(piece, MAX_ANSWER_BYTES - self._returned + 1)
            except zlib.error:
                raise AnswerError("the answer is not valid gzip") from None
        self._returned += len(piece)
        if max(self._received, self._returned) > MAX_ANSWER_BYTES:
            raise AnswerError(f"the answer is larger than {MAX_ANSWER_BYTES} bytes")
        if time.monotonic() > self._deadline:
            raise AnswerError(f"the answer takes longer than {MAX_ANSWER_SECONDS:.0f} seconds")
        return piece

    def __iter__(self) -> Iterator[bytes]:
        for piece in self._stream:
            yield self._take(piece)

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for piece in self._stream:
            yield self._take(piece)

    def close(self) -> None:
        self._stream.close()

    async def aclose(self) -> None:
        await self._stream.aclose()


def _limit(answer: httpx.Response) -> None:
    encoding = answer.headers.pop("content-encoding", "identity").strip().lower()
    if encoding not in ("identity", "gzip"):
        # `httpx` would expand it in one step, and nobody asked for it.
        raise AnswerError("the answer has an encoding that was not asked for")
    answer.stream = _Limited(answer.stream, encoding)


async def _limit_async(answer: httpx.Response) -> None:
    _limit(answer)


_HEADERS = {"Accept-Encoding": "gzip"}
LIMITS: dict[str, Any] = {"headers": _HEADERS, "event_hooks": {"response": [_limit]}}
ASYNC_LIMITS: dict[str, Any] = {"headers": _HEADERS, "event_hooks": {"response": [_limit_async]}}
