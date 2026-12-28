"""Build trusted test observations only inside fixture producers."""

from kuyebiko.models.events import EventSource, FileEvent, sign_rename


def fixture_event(**kwargs):
    marker = kwargs.pop("correlation_provenance", None)
    if marker == "simulator:fixture":
        kwargs["source"] = EventSource.SIMULATOR
    event = FileEvent(**kwargs, correlation_provenance=marker)
    if marker in ("phase3_correlator:fixture", "simulator:fixture"):
        event.correlation_provenance = sign_rename(event)
    return event
