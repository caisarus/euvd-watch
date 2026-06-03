"""[M2] Match SBOM components to EUVD entries.

Multi-strategy matching (PURL -> CPE -> vendor/product heuristics) with a
confidence score, because EUVD beta metadata is uneven. Low-confidence matches
are flagged for human review rather than silently trusted.
"""
