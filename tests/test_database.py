"""Tests for core.database."""

from core.database import add_scan, clear_all_data, get_scans, init_db


def test_database_insert_and_read(tmp_path):
    db_file = tmp_path / "test_kaval.db"
    init_db(db_path=db_file)
    row_id = add_scan(
        scan_type="url",
        input_preview="https://example.com",
        risk_level="Low",
        score=10,
        reasons=["No issues found"],
        db_path=db_file,
    )
    assert row_id > 0
    rows = get_scans(db_path=db_file)
    assert len(rows) == 1
    assert rows[0]["input_preview"] == "https://example.com"
    clear_all_data(db_path=db_file)
    assert get_scans(db_path=db_file) == []
