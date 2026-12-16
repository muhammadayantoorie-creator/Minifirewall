"""Desktop app in simulation mode (no window, no Administrator rights)."""
import json
import urllib.error
import urllib.request

import pytest

from minifw.desktop import OUTSIDER, DesktopApp


@pytest.fixture
def app():
    a = DesktopApp(simulate=True)
    yield a
    a.close()


def call(app, path, method="GET"):
    req = urllib.request.Request(app.url + path, method=method)
    with urllib.request.urlopen(req, timeout=15) as r:
        body = r.read().decode()
        return json.loads(body) if "json" in r.headers["Content-Type"] else body


def test_page_has_dashboard_and_demo_buttons(app):
    page = call(app, "")
    assert "app-bar" in page and "MiniFW" in page
    assert call(app, "api/demo")["mode"] == "simulation"


def test_normal_traffic_shows_allowed_and_blocked(app):
    rows = {r["port"]: r["ok"] for r in call(app, "api/demo/traffic", "POST")["rows"]}
    assert rows == {8000: True, 2222: False, 2323: False, 4445: False, 5454: True, None: True}


@pytest.mark.parametrize("kind, alert", [("scan", "PORT_SCAN"), ("flood", "FLOOD")])
def test_attack_is_detected_banned_and_reset(app, kind, alert):
    call(app, f"api/demo/{kind}", "POST")
    assert any(a["kind"] == alert and a["src_ip"] == OUTSIDER for a in app.fw.alerts)
    assert OUTSIDER in app.fw.bans
    assert not any(r["ok"] for r in call(app, "api/demo/traffic", "POST")["rows"])
    call(app, "api/demo/reset", "POST")
    assert call(app, "api/demo/traffic", "POST")["rows"][0]["ok"]


def test_unknown_button_is_404(app):
    with pytest.raises(urllib.error.HTTPError) as e:
        call(app, "api/demo/nope", "POST")
    assert e.value.code == 404
