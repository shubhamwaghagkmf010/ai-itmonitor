import platform

from agent.collectors import metrics

LISTING = (
    "ssh.service loaded active running OpenBSD Secure Shell server\n"
    "cups.service loaded inactive dead CUPS Scheduler\n"
    "ghost.service not-found inactive dead ghost.service\n"
    "cron.service loaded active running Regular background program processing daemon\n"
)


def test_collect_services_lists_running_and_stopped_services(monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(metrics, "_run", lambda *a, **k: LISTING)
    out = metrics.collect_services()
    assert out["running"] == 2 and out["total"] == 3
    names = [i["name"] for i in out["items"]]
    assert names == ["cron.service", "ssh.service", "cups.service"]  # running first, then A-Z; not-found dropped
    assert out["items"][2]["status"] == "stopped"
    assert out["items"][0]["display_name"].startswith("Regular")


def test_collect_services_is_capped(monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    many = "".join(f"s{i}.service loaded active running desc\n" for i in range(metrics.MAX_SERVICES + 50))
    monkeypatch.setattr(metrics, "_run", lambda *a, **k: many)
    out = metrics.collect_services()
    assert len(out["items"]) == metrics.MAX_SERVICES and out["total"] == metrics.MAX_SERVICES + 50
