"""[M2] Minimal client for ENISA's European Vulnerability Database (EUVD).

The EUVD is operated by ENISA and exposes a public search API. It is still in
beta, so this client stays conservative: short timeouts, optional caching, and
graceful degradation are added in later milestones.

API base (beta):  https://euvdservices.enisa.europa.eu/api
"""
from __future__ import annotations

import httpx

EUVD_API_BASE = "https://euvdservices.enisa.europa.eu/api"


class EuvdClient:
    def __init__(self, base_url: str = EUVD_API_BASE, timeout: float = 15.0) -> None:
        self._client = httpx.Client(base_url=base_url, timeout=timeout)

    def search(
        self,
        text: str | None = None,
        exploited: bool | None = None,
        page: int = 0,
        size: int = 20,
    ) -> dict:
        """Search the EUVD. `exploited=True` restricts to actively-exploited entries.

        Note: parameter names follow the EUVD beta API and may change.
        """
        params: dict[str, str | int] = {"page": page, "size": size}
        if text is not None:
            params["text"] = text
        if exploited is not None:
            params["exploited"] = str(exploited).lower()
        resp = self._client.get("/search", params=params)
        resp.raise_for_status()
        return resp.json()

    def close(self) -> None:
        self._client.close()
