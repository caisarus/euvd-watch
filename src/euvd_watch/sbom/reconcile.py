from __future__ import annotations

from collections import Counter

from euvd_watch.errors import SbomMismatchError
from euvd_watch.sbom.models import Component


def reconcile(handrolled: list[Component], library: list[Component]) -> None:
    """Raise SbomMismatchError unless the two component sets match as multisets of identity keys.

    Both lists MUST already be normalized (so identity_key() uses canonical PURLs on both sides).
    """
    hk = Counter(c.identity_key() for c in handrolled)
    lk = Counter(c.identity_key() for c in library)
    if hk == lk:
        return
    only_handrolled = sorted((hk - lk).keys())
    only_library = sorted((lk - hk).keys())
    count_diffs = {
        key: (hk[key], lk[key]) for key in set(hk) & set(lk) if hk[key] != lk[key]
    }
    raise SbomMismatchError(only_handrolled, only_library, count_diffs)
