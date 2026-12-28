"""Bounded loss ledger. Only collector-attested intervals establish recovery."""


class Continuity:
    def __init__(self, limit: int):
        self.limit = limit
        self.gaps: dict[str, int] = {}
        self.observed: dict[str, tuple[int, int]] = {}
        self.unknown_since: int | None = None

    def lose(self, root: str, now: int):
        self.observed.pop(root, None)
        self.gaps[root] = now
        if len(self.gaps) > self.limit:
            key = next(iter(self.gaps))
            self.unknown_since = max(self.unknown_since or 0, self.gaps.pop(key))
            self.observed.pop(key, None)

    def attest(self, root: str, start: int, end: int):
        if not 0 <= start <= end:
            raise ValueError("Invalid monitoring interval")
        previous = self.observed.get(root)
        if previous and previous[0] <= start <= previous[1] <= end:
            start = previous[0]
        self.observed[root] = (start, end)
        if len(self.observed) > self.limit:
            self.observed.pop(next(iter(self.observed)))

    def incomplete(self, root: str, now: int, duration: float):
        loss = self.gaps.get(root, self.unknown_since)
        if loss is None:
            return False
        start, end = self.observed.get(root, (now, now))
        return end < now or max(loss, start) > now - int(duration * 1e9)

    def clear(self):
        self.gaps.clear()
        self.observed.clear()
        self.unknown_since = None
