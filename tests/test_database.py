"""Tests for core.database schema creation, parameterized CRUD, and clear_all_data."""

from core.database import (
    add_scan_history,
    clear_all_data,
    get_scan_history,
    get_setting,
    init_db,
    set_setting,
)


def test_database_init_insert_and_read(tmp_path):
    db_file = tmp_path / "test_kaval.db"
    init_db(db_file)

    row_id = add_scan_history(
        scan_type="url",
        input_preview="https://example.com",
        risk_level="Low",
        score=10,
        reasons=["No suspicious patterns detected."],
        db_path=db_file,
    )
    assert row_id > 0

    rows = get_scan_history(scan_type="url", db_path=db_file)
    assert len(rows) == 1
    assert rows[0]["input_preview"] == "https://example.com"
    assert rows[0]["reasons"] == ["No suspicious patterns detected."]


def test_settings_and_clear_all_data(tmp_path):
    db_file = tmp_path / "test_kaval.db"
    init_db(db_file)

    set_setting("privacy_consent_accepted", "true", db_path=db_file)
    assert get_setting("privacy_consent_accepted", db_path=db_file) == "true"

    add_scan_history("message", "Test msg", "Medium", 45, ["Test"], db_path=db_file)
    clear_all_data(db_path=db_file)

    assert get_scan_history(db_path=db_file) == []
    assert (
        get_setting("privacy_consent_accepted", default="false", db_path=db_file)
        == "false"
    )


def test_parameterized_queries_prevent_sql_injection(tmp_path):
    db_file = tmp_path / "test_kaval.db"
    init_db(db_file)
    payload = "test'); DROP TABLE scan_history; --"
    add_scan_history("message", payload, "Low", 0, ["Test"], db_path=db_file)
    rows = get_scan_history(db_path=db_file)
    assert len(rows) == 1
    assert rows[0]["input_preview"] == payload
