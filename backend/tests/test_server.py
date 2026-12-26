"""The dashboard is served next to the API, and the daily run happens once a day."""
import datetime as dt

import pytest

from munshi import scheduler
from munshi.server import add_dashboard

UTC = dt.UTC


def test_dashboard_files(api, tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<html>home</html>")
    (dist / "assets" / "a.js").write_text("js")
    (tmp_path / "secret.txt").write_text("SECRET")
    add_dashboard(api.app, dist)
    assert "home" in api.get("/").text and "home" in api.get("/billing").text
    r = api.get("/assets/a.js")
    assert r.text == "js" and "immutable" in r.headers["cache-control"] and r.headers["x-content-type-options"] == "nosniff"
    assert "SECRET" not in api.get("/..%2fsecret.txt").text and "SECRET" not in api.get("/%2e%2e/secret.txt").text
    assert api.get("/api/nope").status_code == 404 and api.get("/api/health").json() == {"ok": True}


@pytest.mark.parametrize("last,at,expected", [
    ("2026-05-02T01:00", "02:00", True), ("2026-05-02T02:05", "02:00", False), ("2026-05-01T02:01", "09:00", True),
    ("2026-05-01T09:01", "09:00", False), ("2026-04-01T00:00", "off", False)])
def test_due(last, at, expected):
    assert scheduler.due(dt.datetime(2026, 5, 2, 8, 0, tzinfo=UTC), dt.datetime.fromisoformat(last).replace(tzinfo=UTC), at) is expected


def test_daily_run(db, monkeypatch):
    calls = []
    monkeypatch.setattr(scheduler, "dispatch_scan", lambda d, trigger: calls.append(trigger) or 1 / 0)
    monkeypatch.setattr(scheduler, "ingest_all", lambda d: calls.append("costs"))
    day = dt.datetime(2026, 5, 2, 8, 0, tzinfo=UTC)
    assert not scheduler.daily(db, day)  # nothing connected
    db["connections"].insert_one({"_id": "c", "enabled": True})
    assert not scheduler.daily(db, day) and calls == []
    assert scheduler.daily(db, day + dt.timedelta(days=1)) and calls == ["schedule", "costs"]  # a failed scan does not stop the costs
    assert not scheduler.daily(db, day + dt.timedelta(days=1, minutes=1))
