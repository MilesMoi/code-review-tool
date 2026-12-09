"""Tests for uploading several files at once, using Flask's test client and fake tools."""

# Run from the repo root: python tests\test_upload_many.py
import io
import logging
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # repo root

import config
import pipeline.group_scan as group_scan
import pipeline.runner as runner
from app import create_app

logging.disable(logging.CRITICAL)

with tempfile.TemporaryDirectory() as folder:
    folder = Path(folder)
    config.DB_PATH = folder / "test.db"
    config.UPLOAD_DIR = folder / "uploads"
    config.JULIET_DIR = folder / "juliet"
    conn = sqlite3.connect(config.DB_PATH)
    conn.executescript((config.BASE_DIR / "schema.sql").read_text())
    conn.close()

    A = b"int source(void)\n{\n    return 5;\n}\n"
    B = b"void sink(int i)\n{\n    int a[3];\n    a[i] = 1;\n}\n"

    calls = {"single_cppcheck": [], "group_cppcheck": [], "single_model": [], "group_model": []}

    def finding(tool, path, line):
        return {"source_tool": tool, "file": str(path).replace("\\", "/"), "line": line,
                "cwe": "CWE-121", "severity": "high", "message": f"{tool} says so",
                "suggested_fix": None}

    def single_cppcheck(path, include_dir=None):
        calls["single_cppcheck"].append(Path(path).name)
        return [finding("cppcheck", path, 1)]

    def group_cppcheck(paths, include_dir=None):
        calls["group_cppcheck"].append(sorted(Path(p).name for p in paths))
        # one finding in each file, and one in a file that is not part of the case
        return ([finding("cppcheck", p, 4) for p in paths]
                + [finding("cppcheck", folder / "elsewhere.h", 9)])

    def single_model(path, hide_answers=False):
        calls["single_model"].append(Path(path).name)
        return [finding("llm", path, 1)], {"chunks": 1, "parse_failures": 0, "retries": 0, "dropped": 0}

    def group_model(path, hide_answers=False, siblings=None):
        calls["group_model"].append((Path(path).name, sorted(Path(s).name for s in siblings or [])))
        return [finding("llm", path, 3)], {"chunks": 1, "parse_failures": 0, "retries": 0, "dropped": 0}

    runner.run_cppcheck = single_cppcheck
    runner.run_flawfinder = lambda path: []
    runner.review_file = single_model
    group_scan.run_cppcheck = group_cppcheck
    group_scan.review_file = group_model

    client = create_app().test_client()

    def post(files, **fields):
        data = {name: value for name, value in fields.items()}
        data["source"] = [(io.BytesIO(content), name) for name, content in files]
        return client.post("/scan", data=data, follow_redirects=True,
                           content_type="multipart/form-data")

    def saved(tool=None):
        conn = sqlite3.connect(config.DB_PATH)
        try:
            query = "SELECT input_name, tool FROM scans" + (" WHERE tool = ?" if tool else "")
            return sorted(conn.execute(query, (tool,) if tool else ()).fetchall())
        finally:
            conn.close()

    # The form lets you pick several files and says how many.
    html = client.get("/").get_data(as_text=True)
    assert 'name="source"' in html and " multiple" in html and 'name="together"' in html
    assert f"Up to {config.MAX_FILES} files" in html

    # Two files together: one group run for Cppcheck, one per file for the model.
    html = post([("One.c", A), ("two.c", B)], cppcheck="1", flawfinder="1", llm="1",
                together="1").get_data(as_text=True)
    assert "Uploaded files" in html and "Scanned 2 files together." in html
    assert "one.c" in html and "two.c" in html
    assert "Cppcheck (together)" in html and "Model (together)" in html
    assert calls["group_cppcheck"] == [["one.c", "two.c"]]
    assert calls["single_cppcheck"] == [] and calls["single_model"] == []
    assert calls["group_model"] == [("one.c", ["two.c"]), ("two.c", ["one.c"])]
    assert "Model: 2 chunk(s)" in html                       # the model's numbers add up
    names = {row[0].rsplit("/", 1)[-1] for row in saved("cppcheck_group")}
    assert names == {"one.c", "two.c"}                       # one scan per file, none for elsewhere.h
    assert len(saved("cppcheck_group")) == 2 and len(saved("llm_group")) == 2
    assert len(saved("flawfinder")) == 2                     # always one file at a time
    assert saved("cppcheck") == [] and saved("llm") == []

    # Both files sit in one folder, so they are one case.
    project = list(config.UPLOAD_DIR.glob("*/project"))
    assert len(project) == 1 and sorted(p.name for p in project[0].iterdir()) == ["one.c", "two.c"]

    # A report from that table shows the group columns and links back to the table.
    link = html.split('href="/report?name=')[1].split('"')[0]
    page = client.get("/report?name=" + link).get_data(as_text=True)
    assert "Cppcheck (together)" in page and "cppcheck says so" in page
    assert "Back to the uploaded files" in page
    assert "Back to the repository scan" not in page
    assert client.get("/repo?name=" + link.rsplit("/project/", 1)[0] + "/project").status_code == 200

    # Untick "together": every file is scanned on its own with the ordinary tools.
    for key in calls:
        calls[key].clear()
    html = post([("c.c", A), ("d.c", B)], cppcheck="1", llm="1").get_data(as_text=True)
    assert "Scanned 2 files one at a time." in html and "(together)" not in html
    assert sorted(calls["single_cppcheck"]) == ["c.c", "d.c"] and calls["group_cppcheck"] == []
    assert sorted(calls["single_model"]) == ["c.c", "d.c"] and calls["group_model"] == []

    # One file still takes the old path: no project folder, no group run.
    for key in calls:
        calls[key].clear()
    html = post([("solo.c", A)], cppcheck="1", together="1").get_data(as_text=True)
    assert "Report: solo.c" in html and calls["group_cppcheck"] == []

    # Refusals send you back to the form and save nothing.
    before = list(config.UPLOAD_DIR.glob("*"))
    html = post([("e.c", A), ("notes.txt", b"x")], cppcheck="1").get_data(as_text=True)
    assert "ends in .c" in html
    html = post([("f.c", A), ("F.C", B)], cppcheck="1").get_data(as_text=True)
    assert "same name" in html
    html = post([("g.c", A), ("big.c", b"a" * (config.MAX_UPLOAD_BYTES + 1))],
                cppcheck="1").get_data(as_text=True)
    assert "big.c is too big" in html
    many = [(f"f{i}.c", A) for i in range(config.MAX_FILES + 1)]
    html = post(many, cppcheck="1").get_data(as_text=True)
    assert f"at most {config.MAX_FILES} files" in html
    html = post([("h.c", A), ("i.c", B)]).get_data(as_text=True)
    assert "Pick at least one tool" in html
    assert list(config.UPLOAD_DIR.glob("*")) == before        # nothing was written

    # The biggest allowed upload (every file at the limit) is not refused as a whole.
    filler = b"/* x */\n" * (config.MAX_UPLOAD_BYTES // 8)
    ten = [(f"t{i}.c", filler) for i in range(config.MAX_FILES)]
    html = post(ten, cppcheck="1", together="1").get_data(as_text=True)
    assert f"Scanned {config.MAX_FILES} files together." in html

    # A group tool that fails is named; the others still report.
    def down(path, hide_answers=False, siblings=None):
        raise ConnectionError("Ollama is not running")
    group_scan.review_file = down
    html = post([("j.c", A), ("k.c", B)], cppcheck="1", llm="1", together="1").get_data(as_text=True)
    assert "Model did not run" in html and "Ollama is not running" in html
    assert "Cppcheck (together)" in html and "Scanned 2 files together." in html
    assert not [row for row in saved("llm_group") if "/j.c" in row[0]]   # nothing saved for a failed tool

    # Code and names are escaped, never run.
    group_scan.review_file = group_model
    html = post([("<b>.c", A), ("ok.c", B)], cppcheck="1", together="1").get_data(as_text=True)
    assert "<b>.c" not in html

print("All multi-file upload tests passed")