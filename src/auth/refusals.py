"""Short memory of subjects that EspoCRM did not admit.

EspoCRM blocks a client address after more than ten refused sign-ins within
60 seconds. Every call of this server signs in at EspoCRM with the caller's
token, and all calls come from this server's address, so a single unknown user
who keeps calling would lock out everybody. The server therefore remembers,
for a short time, each subject that EspoCRM answered 401 for and refuses it
itself during that time.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable

DEFAULT_TTL_SECONDS = 60.0
# Upper bound of remembered subjects; the oldest entry goes first.
MAX_ENTRIES = 10_000


class RefusalCache:
    def __init__(
        self,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        *,
        max_entries: int = MAX_ENTRIES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl = ttl_seconds
        self._max = max_entries
        self._clock = clock
        self._lock = threading.Lock()
        self._until: OrderedDict[str, float] = OrderedDict()

    def remember(self, sub: str) -> None:
        """Refuse ``sub`` for the next ``ttl_seconds``."""
        with self._lock:
            self._until.pop(sub, None)
            self._until[sub] = self._clock() + self._ttl
            while len(self._until) > self._max:
                self._until.popitem(last=False)

    def refused(self, sub: str) -> bool:
        """True while ``sub`` is remembered."""
        with self._lock:
            until = self._until.get(sub)
            if until is None:
                return False
            if self._clock() >= until:
                del self._until[sub]
                return False
            return True
