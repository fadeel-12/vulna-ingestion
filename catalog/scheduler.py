"""Scheduler helpers: decide which sources are due to run."""

from datetime import datetime


def due_sources(
    last_run: dict[str, datetime | None],
    intervals: dict[str, int],
    now: datetime,
) -> list[str]:
    """Return the sources whose interval has passed since their last run, in intervals order."""
    due = []
    for source, seconds in intervals.items():
        last = last_run.get(source)
        if last is None or (now - last).total_seconds() >= seconds:
            due.append(source)
    return due