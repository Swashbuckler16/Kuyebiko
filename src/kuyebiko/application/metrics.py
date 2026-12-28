"""Use one decision rule for both classes in a labelled evaluation."""

from kuyebiko.detection.models import DetectionOutcome as Outcome


def confusion(benign, suspicious, include_suspicious: bool):
    positives = {Outcome.DETECTION}
    if include_suspicious:
        positives.add(Outcome.SUSPICIOUS_ACTIVITY)
    for result in [*benign, *suspicious]:
        if result.outcome not in {
            Outcome.DETECTION,
            Outcome.SUSPICIOUS_ACTIVITY,
            Outcome.NO_DETECTION,
        }:
            raise ValueError("Unscorable observation in labelled corpus")
    tp = sum(r.outcome in positives for r in suspicious)
    fp = sum(r.outcome in positives for r in benign)
    return dict(
        tp=tp,
        fp=fp,
        tn=len(benign) - fp,
        fn=len(suspicious) - tp,
        precision=tp / (tp + fp) if tp + fp else None,
        recall=tp / len(suspicious) if suspicious else None,
        fpr=fp / len(benign) if benign else None,
    )
