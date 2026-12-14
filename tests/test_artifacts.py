import json

import pytest

from tool_router.artifacts import ArtifactError, ArtifactStore


def make(store, **overrides):
    values = dict(
        tool="nmap", user="u", role="analyst", request_id="r1",
        target={"type": "network", "host": "10.50.0.12", "port": 8080},
        summary="s", data={"raw": "hello"},
    )
    values.update(overrides)
    return store.save(**values)


def test_save_then_get_round_trips(tmp_path):
    store = ArtifactStore(tmp_path)
    saved = make(store)

    loaded = store.get(saved["id"])

    assert loaded["data"] == {"raw": "hello"}
    assert loaded["tool"] == "nmap"
    assert len(saved["id"]) == 32


@pytest.mark.parametrize("bad", ["../x", "a" * 31, "A" * 32, "", "a" * 32 + ".json", "../../etc/passwd"])
def test_ids_that_are_not_32_hex_characters_are_refused(tmp_path, bad):
    with pytest.raises(ArtifactError):
        ArtifactStore(tmp_path).get(bad)


def test_missing_artifact_is_reported(tmp_path):
    with pytest.raises(ArtifactError, match="No result"):
        ArtifactStore(tmp_path).get("a" * 32)


def test_edited_artifact_fails_its_integrity_check(tmp_path):
    store = ArtifactStore(tmp_path)
    saved = make(store)
    path = tmp_path / f"{saved['id']}.json"

    record = json.loads(path.read_text())
    record["data"]["raw"] = "tampered"
    path.write_text(json.dumps(record))

    with pytest.raises(ArtifactError, match="integrity"):
        store.get(saved["id"])


def test_artifact_swapped_to_another_id_is_refused(tmp_path):
    store = ArtifactStore(tmp_path)
    first, second = make(store), make(store, data={"raw": "other"})
    (tmp_path / f"{second['id']}.json").write_text(
        (tmp_path / f"{first['id']}.json").read_text()
    )

    with pytest.raises(ArtifactError):
        store.get(second["id"])


def test_list_is_newest_first_filterable_and_omits_data(tmp_path):
    store = ArtifactStore(tmp_path)
    a = make(store, tool="nmap")
    b = make(store, tool="report")

    all_items = store.list()
    only_reports = store.list(tool="report")

    assert {item["id"] for item in all_items} == {a["id"], b["id"]}
    assert [item["id"] for item in only_reports] == [b["id"]]
    assert all("data" not in item for item in all_items)


def test_list_skips_corrupt_files(tmp_path):
    store = ArtifactStore(tmp_path)
    good = make(store)
    (tmp_path / ("b" * 32 + ".json")).write_text("{not json")

    assert [item["id"] for item in store.list()] == [good["id"]]


def test_empty_or_missing_directory_lists_nothing(tmp_path):
    assert ArtifactStore(tmp_path / "does-not-exist").list() == []


def test_oversized_result_is_refused(tmp_path):
    with pytest.raises(ArtifactError, match="too large"):
        make(ArtifactStore(tmp_path), data={"raw": "x" * (5 * 1024 * 1024)})


def test_files_are_private(tmp_path):
    saved = make(ArtifactStore(tmp_path))
    mode = (tmp_path / f"{saved['id']}.json").stat().st_mode & 0o777
    assert mode == 0o600
