# AI-Assisted Secure C Code Review Tool

A small web app that scans C code with three reviewers and shows the results side by side:

- **Cppcheck** (static analyzer)
- **Flawfinder** (static analyzer)
- **A local AI model** (`qwen2.5-coder:7b`, run through Ollama)

The model runs on your own computer, so no code is sent to an outside service. Uploaded code is only read, never compiled or run.

The project also includes batch scripts that score all three tools against the Juliet test suite, which labels every function as flawed or safe. This was built for COMP 424 (CSU Channel Islands).

## Requirements

| Needed for | Software |
| --- | --- |
| Everything | Windows with PowerShell, Python 3, Git |
| Python packages | Listed in `requirements.txt` (installed with pip) |
| Static analysis | Cppcheck 2.22.0 and Flawfinder 2.0.20 (the versions the results were produced with) |
| The AI model | Ollama, with the `qwen2.5-coder:7b` model (5 GB) |
| Scored run only | Juliet C/C++ 1.3 test suite from NIST |

The web app and the automated tests do not need the Juliet files. If Ollama is not running, the app still works: Cppcheck and Flawfinder run, and the model column shows "did not run".

## Installation


1. In the repo clone, create and activate a virtual environment (I use venv) and install the packages:

   ```
   python -m venv venv
   venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. Install Cppcheck and Flawfinder. Download Cppcheck 2.22.0 from https://cppcheck.sourceforge.io and install Flawfinder with pip:

   ```
   pip install flawfinder==2.0.20
   ```

3. Create the database:

   ```
   python init_db.py
   ```

4. Run the automated tests:

   ```
   pip install pytest
   python -m pytest tests
   ```

5. Install Ollama on https://ollama.com and download the model:

   ```
   ollama pull qwen2.5-coder:7b
   ```

   Keep Ollama running whenever you want the model to review code.

## Usage

### Start the web app

```
flask --app app run
```

Open http://127.0.0.1:5000 in a browser.

### Scan code

- Upload files: choose up to 10 `.c` files, each at most 50 KB. Only `.c` files are accepted, and two files with the same name in one upload are refused.
- Or paste a public GitHub repository URL. The app clones the latest commit and scans the 10 smallest `.c` files.
- Scan several files together: Cppcheck reads all the files at once, and the model sees the code each file calls in the other files, so a flaw that spans two files can be found. Flawfinder always reads one file at a time. Untick the box to scan each file on its own.
- Tools: tick or untick Cppcheck, Flawfinder and the model.

Each scan is saved and gets a report page that lines the tools up by line number. Use "Open a saved report" on the home page to find an earlier scan by part of its file name. A tool that fails is shown as "did not run" and nothing is saved for it. Files you upload have no answer key, so their results are shown, not scored.

## Repeating the scored run

This reproduces the results table in the report: 250 Juliet files (50 for each of five weaknesses), scored by function against Juliet's labels. It can take a long time.

1. Download the Juliet C/C++ 1.3 test suite from https://samate.nist.gov/SARD/test-suites/112 and unzip it into a folder (the config reads the files in `C:\Projects\data\juliet`. If you keep it somewhere else, change JULIET_DIR in config.py)
2. Run each tool over the sample, then score them together:

   ```
   python run_batch.py cppcheck
   python run_batch.py flawfinder
   python run_batch.py llm --per-cwe 50
   python score_all.py cppcheck flawfinder llm
   ```

   Each scoring run overwrites the metrics table, so redirect the output to a file if you want to keep a copy:

   ```
   python score_all.py cppcheck flawfinder llm > results.txt
   ```

## Project layout

```
app/                 Flask routes and page templates
pipeline/            Scanner wrappers, model client, file grouping, scoring and storage
tests/               Automated tests
config.py            Settings (Juliet directory, upload size, file limit, weakness numbers, Ollama address)
init_db.py           Creates the database from schema.sql
load_ground_truth.py Loads the Juliet answer key
run_batch.py         Runs a tool over a seeded sample of Juliet files
score_all.py         Scores the tools against the answer key
requirements.txt     Python packages
```