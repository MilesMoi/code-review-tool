"""The pages: a form, the scan endpoint and the report."""

import sqlite3
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

import config
from pipeline.labels import normalize_path
from pipeline.group_scan import scan_group
from pipeline.report import (GROUP_TOOLS, LABELS, TOOLS, build_repo_summary,
                             build_report, find_reports, read_source)
from pipeline.repo import c_files, clone, parse_github_url
from pipeline.runner import run_scan

bp = Blueprint("routes", __name__)

LIMIT = 30  # most saved reports listed at once

# Folders under uploads/<id>/ that hold several scanned files, and the link text
# the report page shows to get back to their table.
SCAN_FOLDERS = {"repo": "Back to the repository scan",
                "project": "Back to the uploaded files"}
# With "scan together" ticked, these tools read all the files at once.
TOGETHER = {"cppcheck": "cppcheck_group", "llm": "llm_group"}


def open_db():
    return sqlite3.connect(config.DB_PATH)


def upload_problem(upload):
    """Why an uploaded file cannot be scanned, or None when it is fine."""
    name = secure_filename(upload.filename or "").lower()
    if not name.endswith(".c"):
        return "Upload a file that ends in .c."
    upload.stream.seek(0, 2)
    size = upload.stream.tell()
    upload.stream.seek(0)
    if size > config.MAX_UPLOAD_BYTES:
        return f"{name} is too big. The limit is {config.MAX_UPLOAD_BYTES // 1000} KB per file."
    return None


def save_upload(upload):
    """Save an uploaded .c file in a new folder. Return (path, problem)."""
    problem = upload_problem(upload)
    if problem:
        return None, problem
    name = secure_filename(upload.filename).lower()
    folder = Path(config.UPLOAD_DIR) / uuid4().hex
    folder.mkdir(parents=True)
    path = folder / name
    upload.save(path)
    return path, None


def save_uploads(uploads):
    """Save several .c files together in one new folder. Every file is checked
    before anything is written. Return (folder, paths, problem)."""
    if len(uploads) > config.MAX_FILES:
        return None, [], f"Upload at most {config.MAX_FILES} files at once."
    names = []
    for upload in uploads:
        problem = upload_problem(upload)
        if problem:
            return None, [], problem
        names.append(secure_filename(upload.filename).lower())
    if len(set(names)) != len(names):
        return None, [], "Two of the files have the same name. Rename one."
    folder = Path(config.UPLOAD_DIR) / uuid4().hex / "project"
    folder.mkdir(parents=True)
    paths = []
    for upload, name in zip(uploads, names):
        upload.save(folder / name)
        paths.append(folder / name)
    return folder, paths, None


def scan_folder(name):
    """(folder, link text) when a file was scanned as part of a repository or a
    multi-file upload, so its report can link back to the table. Else (None, None)."""
    root = normalize_path(config.UPLOAD_DIR)
    if name.startswith(root + "/"):
        rest = name[len(root):]  # "/<id>/repo/src/a.c"
        for marker, text in SCAN_FOLDERS.items():
            at = rest.find(f"/{marker}/")
            if at != -1:
                return name[:len(root) + at + len(marker) + 1], text
    return None, None


@bp.route("/")
def index():
    return render_template("index.html", tools=[(t, LABELS[t]) for t in TOOLS],
                           max_files=config.MAX_FILES,
                           max_kb=config.MAX_UPLOAD_BYTES // 1000)


@bp.route("/scan", methods=["POST"])
def scan():
    tools = [tool for tool in TOOLS if request.form.get(tool)]
    if not tools:
        flash("Pick at least one tool.")
        return redirect(url_for("routes.index"))

    uploads = [u for u in request.files.getlist("source") if u and u.filename]
    if len(uploads) > 1:
        return scan_files(tools, uploads, bool(request.form.get("together")))
    if uploads:
        path, problem = save_upload(uploads[0])
    elif request.form.get("repo", "").strip():
        return scan_repo(tools, request.form["repo"])
    else:
        path, problem = None, "Choose .c files to upload or give a GitHub address."
    if problem:
        flash(problem)
        return redirect(url_for("routes.index"))

    with closing(open_db()) as conn:
        result = run_scan(conn, path, tools)

    for tool, message in result["errors"].items():
        flash(f"{LABELS[tool]} did not run. {message}")
    stats = result["stats"]
    if stats:
        flash(f"Model: {stats['chunks']} chunk(s), {stats['parse_failures']} unreadable "
              f"replies, {stats['retries']} retries, {stats['dropped']} dropped findings.")
    if not result["ids"]:
        return redirect(url_for("routes.index"))
    return redirect(url_for("routes.report", name=result["name"]))


def scan_files(tools, uploads, together):
    """Scan several uploaded files. Together, Cppcheck reads them all at once and
    the model sees each file's called code from the others, as in the Juliet
    multi-file cases. Flawfinder always reads one file at a time."""
    folder, paths, problem = save_uploads(uploads)
    if problem:
        flash(problem)
        return redirect(url_for("routes.index"))

    errors, stats = {}, {}
    alone = [tool for tool in tools if not (together and tool in TOGETHER)]
    with closing(open_db()) as conn:
        for path in paths:
            result = run_scan(conn, path, alone)
            errors.update(result["errors"])
            for key, value in (result["stats"] or {}).items():
                stats[key] = stats.get(key, 0) + value
        for tool in tools:
            if together and tool in TOGETHER:
                try:
                    _, group_stats = scan_group(conn, paths, TOGETHER[tool])
                except Exception as error:  # tool missing, Ollama stopped
                    errors[tool] = f"{type(error).__name__}: {str(error)[:200]}"
                    continue
                for key, value in group_stats.items():
                    stats[key] = stats.get(key, 0) + value

    for tool, message in errors.items():
        flash(f"{LABELS[tool]} did not run. {message}")
    if stats:
        flash(f"Model: {stats['chunks']} chunk(s), {stats['parse_failures']} unreadable "
              f"replies, {stats['retries']} retries, {stats['dropped']} dropped findings.")
    how = "together" if together else "one at a time"
    flash(f"Scanned {len(paths)} files {how}.")
    return redirect(url_for("routes.repo", name=normalize_path(folder)))


def scan_repo(tools, address):
    """Clone a public GitHub repository and scan its smallest .c files."""
    url = parse_github_url(address)
    if url is None:
        flash("Use an address like https://github.com/owner/name.")
        return redirect(url_for("routes.index"))
    folder = Path(config.UPLOAD_DIR) / uuid4().hex / "repo"
    try:
        clone(url, folder)
    except Exception as error:  # no network, no such repository, a private one
        flash(f"Could not fetch that repository ({type(error).__name__}).")
        return redirect(url_for("routes.index"))
    files = c_files(folder, config.MAX_UPLOAD_BYTES)
    if not files:
        flash("That repository has no .c files within the size limit.")
        return redirect(url_for("routes.index"))

    errors = {}
    with closing(open_db()) as conn:
        for path in files:
            errors.update(run_scan(conn, path, tools)["errors"])
    for tool, message in errors.items():
        flash(f"{LABELS[tool]} did not run. {message}")
    flash(f"Scanned {len(files)} file(s) from {url}.")
    return redirect(url_for("routes.repo", name=normalize_path(folder)))


@bp.route("/repo")
def repo():
    name = request.args.get("name", "")
    with closing(open_db()) as conn:
        files = build_repo_summary(conn, name)
    if not files:
        abort(404)
    seen = {tool for file in files for tool in file["counts"]}
    tools = [(t, LABELS[t]) for t in TOOLS + GROUP_TOOLS if t in TOOLS or t in seen]
    title = "Uploaded files" if name.endswith("/project") else "Repository scan"
    return render_template("repo.html", name=name, files=files, tools=tools, title=title)


@bp.route("/reports")
def reports():
    text = request.args.get("find", "").strip().lower()
    if len(text) < 3:
        flash("Type at least 3 characters of a file name.")
        return redirect(url_for("routes.index"))
    with closing(open_db()) as conn:
        names = find_reports(conn, text, LIMIT)
    return render_template("reports.html", text=text, names=names, limit=LIMIT)


@bp.route("/report")
def report():
    name = request.args.get("name", "")
    with closing(open_db()) as conn:
        data = build_report(conn, name, read_source(name))
    if data is None:
        abort(404)
    repo_name, back_text = scan_folder(name)
    return render_template("report.html", report=data, repo_name=repo_name,
                           back_text=back_text)