"""Unprotecting a folder: confirmed by the user, removes FileVow's records and backups, never the files."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from filevow.api.app import create_app
from filevow.services.context import AppContext
from tests.test_workspaces import ALICE, API, BOB, make_site, new_client, set_up_workspace, sign_up


@pytest.fixture
def app(ctx: AppContext) -> Iterator[TestClient]:
    ctx.settings.cookie_secure = False
    with TestClient(create_app(ctx)) as client:
        yield client


def vault_files(ctx: AppContext) -> set[Path]:
    return {p for p in ctx.settings.vault_dir.rglob("*") if p.is_file()}


def test_unprotect_needs_confirmation_and_keeps_the_real_files(
    app: TestClient, ctx: AppContext, tmp_path: Path
) -> None:
    sign_up(app, *ALICE)
    folder = make_site(tmp_path / "docs")
    path_id = set_up_workspace(app, ALICE[1], folder)
    (folder / "notes.txt").write_text("changed", encoding="utf-8")
    assert app.post(f"{API}/runs").status_code == 202
    assert len(app.get(f"{API}/changes").json()) == 1
    backups_before = vault_files(ctx)
    assert backups_before

    wrong = app.post(f"{API}/paths/{path_id}/unprotect", json={"password": "not my password"})
    assert wrong.status_code == 401
    assert len(app.get(f"{API}/paths").json()) == 1

    done = app.post(f"{API}/paths/{path_id}/unprotect", json={"password": ALICE[1]})
    assert done.status_code == 200, done.text
    summary = done.json() | {"path": None}
    assert summary == {"path": None, "files": 2, "closed_changes": 1, "deleted_backups": 2}

    assert app.get(f"{API}/paths").json() == []
    assert app.get(f"{API}/files").json() == []
    assert app.get(f"{API}/changes").json() == []  # the open change was closed
    # Both backup copies are gone; only the evidence copy of the tampered content is kept.
    evidence = hashlib.sha256(b"changed").hexdigest()
    assert {p.name for p in vault_files(ctx)} == {evidence}
    assert (folder / "notes.txt").read_text(encoding="utf-8") == "changed"  # real files untouched
    assert (folder / "budget.csv").exists()
    removed = [e for e in app.get(f"{API}/audit").json() if e["action"] == "PATH_REMOVED"]
    assert len(removed) == 1

    # Nothing is reported for the folder any more, and it can be protected again.
    assert app.post(f"{API}/runs").status_code == 202
    assert app.get(f"{API}/changes").json() == []
    again = app.post(f"{API}/paths", json={"password": ALICE[1], "path": str(folder)})
    assert again.status_code == 201


def test_backup_shared_with_another_folder_is_kept(app: TestClient, ctx: AppContext, tmp_path: Path) -> None:
    sign_up(app, *ALICE)
    first = make_site(tmp_path / "first")
    second = make_site(tmp_path / "second")  # identical contents: the vault stores each copy once
    first_id = set_up_workspace(app, ALICE[1], first)
    key = {"password": ALICE[1], "key_passphrase": "my signing key passphrase"}
    second_id = app.post(f"{API}/paths", json={"password": ALICE[1], "path": str(second)}).json()["id"]
    assert app.post(f"{API}/paths/{second_id}/baseline", json=key).status_code == 200
    shared = vault_files(ctx)

    result = app.post(f"{API}/paths/{first_id}/unprotect", json={"password": ALICE[1]}).json()

    assert result["files"] == 2 and result["deleted_backups"] == 0
    assert vault_files(ctx) == shared
    assert len(app.get(f"{API}/files").json()) == 2  # the second folder is still fully protected


def test_other_workspaces_cannot_unprotect_your_folder(app: TestClient, tmp_path: Path) -> None:
    alice, bob = app, new_client(app)
    sign_up(alice, *ALICE)
    sign_up(bob, *BOB)
    bob_path = set_up_workspace(bob, BOB[1], make_site(tmp_path / "bob"))

    attempt = alice.post(f"{API}/paths/{bob_path}/unprotect", json={"password": ALICE[1]})

    assert attempt.status_code == 404
    assert len(bob.get(f"{API}/paths").json()) == 1
