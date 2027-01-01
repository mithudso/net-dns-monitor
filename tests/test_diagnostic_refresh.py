"""Hidden diagnostics stay live except when the user opts into low power."""

from types import SimpleNamespace

import pytest

from netdnsmonitor.app import NetDnsMonitorApp
from netdnsmonitor.system_log import LogBuffer


class CountingBuffer(LogBuffer):
    scans = 0

    def error_count(self):
        self.scans += 1
        return super().error_count()


@pytest.mark.parametrize("page", ["overview", "history"])
def test_hidden_diagnostics_keep_fresh_totals_without_rescanning(page, tmp_path):
    owner = NetDnsMonitorApp(config_path=str(tmp_path / "missing"))
    stats, logs = [], []
    owner.log_buffer = CountingBuffer()
    owner._dashboard = SimpleNamespace(
        is_visible=lambda: True,
        current_page=page,
        search_query=lambda: "",
        set_stats=stats.append,
        set_graphs=lambda _: None,
        set_log=logs.append,
        set_log_status=lambda _: None,
    )

    def refresh():
        owner._refresh_dashboard()
        owner._refresh_log_pane()

    owner.log_buffer.add([dict(timestamp="1", severity="error", message="First event")])
    refresh()
    assert "1 entries, 1 error/fault" in stats[-1]
    assert "First event" in logs[-1]
    for _ in range(10):
        refresh()
    assert owner.log_buffer.scans == 1

    owner.config["low_power_mode"] = True
    owner.log_buffer.add([dict(timestamp="2", severity="error", message="Second event")])
    refresh()
    assert "Second event" not in logs[-1]
    assert owner.log_buffer.scans == 1
    owner._dashboard.current_page = "diagnostics"
    refresh()
    assert "2 entries, 2 error/fault" in stats[-1]
    assert "Second event" in logs[-1]
    assert owner.log_buffer.scans == 2

    owner.log_buffer.clear()
    refresh()
    assert "nothing captured yet" in stats[-1]
    assert "Second event" not in logs[-1]
    assert owner.log_buffer.scans == 3
