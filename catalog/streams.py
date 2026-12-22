"""Creates or updates the JetStream stream the relay publishes to."""

from nats.js.api import StreamConfig
from nats.js.errors import NotFoundError

STREAM_NAME = "VULN_INGESTION"
SUBJECTS = ["vuln.>"]
DUPLICATE_WINDOW_SECONDS = 3600  # NATS drops a repeated Nats-Msg-Id within 1 hour


def stream_config() -> StreamConfig:
    return StreamConfig(
        name=STREAM_NAME,
        subjects=SUBJECTS,
        duplicate_window=DUPLICATE_WINDOW_SECONDS,
    )


async def ensure_stream(js) -> str:
    """Create the stream if missing, otherwise update it. Safe to run many times."""
    config = stream_config()
    try:
        await js.stream_info(STREAM_NAME)
    except NotFoundError:
        await js.add_stream(config)
        return "created"
    await js.update_stream(config)
    return "updated"