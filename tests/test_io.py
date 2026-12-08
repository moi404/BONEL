import json

from backend.utils.io import atomic_write_json, atomic_write_text


def test_atomic_write_text_creates_file(tmp_path):
    target = tmp_path / "note.txt"
    atomic_write_text(target, "hello")
    assert target.read_text(encoding="utf-8") == "hello"


def test_atomic_write_text_replaces_and_leaves_no_temp_file(tmp_path):
    target = tmp_path / "note.txt"
    target.write_text("old", encoding="utf-8")

    atomic_write_text(target, "new")

    assert target.read_text(encoding="utf-8") == "new"
    assert list(tmp_path.glob(".note.txt.*.tmp")) == []


def test_atomic_write_json_roundtrip(tmp_path):
    target = tmp_path / "scan.json"
    payload = {"target": "127.0.0.1", "ports": [22, 80]}

    atomic_write_json(target, payload)

    assert json.loads(target.read_text(encoding="utf-8")) == payload
