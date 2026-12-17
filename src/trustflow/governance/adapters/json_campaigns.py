"""CampaignRepository over one JSON file per campaign (Postgres later, ADR 0002)."""
from __future__ import annotations

import os
import re
from pathlib import Path

from trustflow.contracts.campaign import Campaign

_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,80}$")


class JsonCampaignRepository:
    def __init__(self, folder: str | Path):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)

    def _path(self, campaign_id: str) -> Path:
        if not _ID.match(campaign_id):          # ids come from URLs: never let one become a path
            raise ValueError(f"invalid campaign id {campaign_id!r}")
        return self.folder / f"{campaign_id}.json"

    def get(self, campaign_id: str) -> Campaign | None:
        try:
            p = self._path(campaign_id)
        except ValueError:
            return None
        return Campaign.model_validate_json(p.read_text(encoding="utf-8")) if p.exists() else None

    def list(self) -> list[Campaign]:
        return [Campaign.model_validate_json(p.read_text(encoding="utf-8")) for p in sorted(self.folder.glob("*.json"))]

    def save(self, campaign: Campaign) -> None:
        p = self._path(campaign.id)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(campaign.model_dump_json(by_alias=True, indent=2), encoding="utf-8")
        os.replace(tmp, p)                      # atomic: a reader never sees half a campaign
