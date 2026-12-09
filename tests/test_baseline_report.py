import json

from phunter import baseline as bl
from phunter.allowlist import Allowlist
from phunter.analyzer import analyze
from phunter.cli import main
from phunter.demo import demo_entries
from phunter.models import Entry
from phunter.report import write_html, write_json


def test_baseline_roundtrip_and_diff(tmp_path):
    entries = demo_entries()
    path = tmp_path / "b.json"
    bl.save(entries[:-1], str(path))
    loaded = bl.load(str(path))
    assert [e.uid for e in loaded] == [e.uid for e in entries[:-1]]

    current = entries[1:]  # removeu o primeiro, adicionou o último
    diff = bl.compare(current, loaded)
    assert diff.new_uids == {entries[-1].uid}
    assert [e.uid for e in diff.removed] == [entries[0].uid]


def test_allowlist_rules_and_uids():
    entries = demo_entries()
    al = Allowlist(uids=[entries[0].uid], rules=[{"source": "^service$", "name": "^VendorAgent$"}])
    kept = al.filter(entries)
    assert entries[0] not in kept
    assert all(e.name != "VendorAgent" for e in kept)
    assert len(kept) == len(entries) - 2


def test_html_escapes_attacker_controlled_text(tmp_path):
    evil = Entry("run_key", "HKCU\\Run", "<script>alert(1)</script>", '"C:\\x\\<img src=x onerror=alert(1)>.exe"')
    out = tmp_path / "r.html"
    write_html(analyze([evil]), [], str(out))
    text = out.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in text
    assert "<img src=x" not in text
    assert "&lt;script&gt;" in text


def test_json_report(tmp_path):
    out = tmp_path / "r.json"
    write_json(analyze(demo_entries()), [], str(out))
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["findings"][0]["severity"] == "critica"
    assert {"uid", "score", "reasons", "mitre"} <= set(data["findings"][0])


def test_cli_demo_exit_code(tmp_path):
    rc = main(["scan", "--demo", "--html", str(tmp_path / "r.html"), "--json", str(tmp_path / "r.json")])
    assert rc == 2  # demo tem achados críticos
    assert (tmp_path / "r.html").exists()


def test_cli_baseline_then_scan(tmp_path):
    b = tmp_path / "b.json"
    assert main(["baseline", "--demo", "-o", str(b)]) == 0
    assert main(["scan", "--demo", "--baseline", str(b)]) == 2
