"""[M3] Generate OpenVEX statements.

Conservative by design: only emits `not_affected` with an explainable, auditable
justification. Anything uncertain stays `under_investigation` to avoid hiding risk.
"""
