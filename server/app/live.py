"""In-process live notification hub for lightweight SSE dashboard updates."""
from collections import defaultdict
from threading import Lock


class LiveHub:
    """Thread-safe pub/sub wakeup hub keyed by child_id."""

    def __init__(self):
        self._lock = Lock()
        self._closed = False
        self._versions: dict[str, int] = defaultdict(int)
        self._waiters: dict[str, set[tuple]] = defaultdict(set)

    def version(self, child_id: str) -> int:
        with self._lock:
            return self._versions.get(child_id, 0)

    def subscribe(self, child_id: str, loop, event) -> bool:
        with self._lock:
            if self._closed:
                return False
            self._waiters[child_id].add((loop, event))
            return True

    def unsubscribe(self, child_id: str, loop, event) -> None:
        with self._lock:
            waiters = self._waiters.get(child_id)
            if not waiters:
                return
            waiters.discard((loop, event))
            if not waiters:
                del self._waiters[child_id]

    def publish(self, child_id: str) -> None:
        with self._lock:
            self._versions[child_id] += 1
            targets = list(self._waiters.get(child_id, ()))
        for loop, event in targets:
            try:
                loop.call_soon_threadsafe(event.set)
            except RuntimeError:
                pass

    def close(self) -> None:
        with self._lock:
            self._closed = True
            targets = [item for group in self._waiters.values() for item in group]
            self._waiters.clear()
        for loop, event in targets:
            try:
                loop.call_soon_threadsafe(event.set)
            except RuntimeError:
                pass


def publish_live(request, child_id: str | None) -> None:
    """Notify active SSE subscribers for child_id after a committed state change."""
    if not child_id:
        return
    hub = getattr(request.app.state, "live", None)
    if hub is not None:
        hub.publish(str(child_id))
