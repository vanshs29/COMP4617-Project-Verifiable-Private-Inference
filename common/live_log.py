"""A per-process, human-readable live log, pushed to any connected browser
tab via Server-Sent Events. Each process (Data Holder, Model Owner,
Querier) owns exactly one of these.

Every entry carries two phrasings -- `simple` (plain language, shown by
default) and `technical` (hashes, proof/log terminology) -- so the GUI can
default to something a non-specialist can follow while still letting
someone toggle to the detailed view."""
import asyncio
import datetime
import json


class LiveLog:
    def __init__(self):
        self.history: list[dict] = []
        self._subscribers: list[asyncio.Queue] = []

    def emit(self, simple: str, technical: str | None = None, level: str = "info"):
        entry = {
            "type": "log",
            "time": datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "level": level,
            "simple": simple,
            "technical": technical or simple,
        }
        self.history.append(entry)
        for q in list(self._subscribers):
            q.put_nowait(entry)
        return entry

    def clear(self):
        self.history = []
        event = {"type": "clear"}
        for q in list(self._subscribers):
            q.put_nowait(event)

    def subscribe(self) -> asyncio.Queue:
        q = asyncio.Queue()
        self._subscribers.append(q)
        return q

    def unsubscribe(self, q: asyncio.Queue):
        if q in self._subscribers:
            self._subscribers.remove(q)

    async def sse_stream(self, request):
        q = self.subscribe()
        try:
            for entry in self.history[-50:]:
                yield f"data: {json.dumps(entry)}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    entry = await asyncio.wait_for(q.get(), timeout=15)
                    yield f"data: {json.dumps(entry)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
        finally:
            self.unsubscribe(q)
