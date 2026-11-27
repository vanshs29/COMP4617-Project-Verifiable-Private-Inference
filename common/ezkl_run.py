"""ezkl's Rust/PyO3 bridge captures 'the current event loop' at call time for some
functions (e.g. get_srs) but returns a plain value directly for others (e.g.
gen_settings). Route every call through one persistent background loop, awaiting
only when the result is actually awaitable -- confirmed necessary and sufficient
by the feasibility spike in prototype/spike/."""
import asyncio
import inspect
import threading


class _Loop:
    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()

    def run(self, fn, *args, **kwargs):
        async def _call():
            result = fn(*args, **kwargs)
            if inspect.isawaitable(result):
                result = await result
            return result

        return asyncio.run_coroutine_threadsafe(_call(), self.loop).result()


_loop = _Loop()


def run_ezkl(fn, *args, **kwargs):
    return _loop.run(fn, *args, **kwargs)
