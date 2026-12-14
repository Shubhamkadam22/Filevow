"""The built dashboard is served so that an updated app never shows a cached old version."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from filevow.api.app import create_app
from filevow.services.context import AppContext


def test_dashboard_pages_are_always_revalidated(ctx: AppContext, tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text('<script src="/assets/index-abc.js"></script>', encoding="utf-8")
    (dist / "logo.svg").write_text("<svg/>", encoding="utf-8")
    ctx.settings.frontend_dist = dist

    with TestClient(create_app(ctx)) as client:
        for url in ("/", "/review/12", "/logo.svg"):
            response = client.get(url)
            assert response.status_code == 200, url
            assert response.headers["cache-control"] == "no-cache", url
