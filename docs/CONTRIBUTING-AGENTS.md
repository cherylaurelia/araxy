# Rules for anyone (or any agent) building a module

- Each module file in `src/araxy/` starts as a stub whose docstrings ARE the contract. Implement
  exactly those signatures. Do not rename, re-order or drop parameters; other modules call them.
- `types.py`, `llm.py` and `agents/base.py` are the foundation and are finished. Do not edit them.
- Runtime code uses the Python standard library only (Python 3.11+). No third-party imports.
- Araxy reads code; it never executes, imports or evals the code under review, and it never
  contacts a system under test. Subprocess use is limited to `git`, always as an argument list
  (never `shell=True`), always with a timeout.
- Everything a model writes and everything in a scanned repo is untrusted input.
- Tests: `tests/test_<module>.py`, pytest, no network, no real model calls (use
  `araxy.llm.ScriptedModel`), no sleeping, temp files only under pytest's `tmp_path`.
- Run tests with `.venv/bin/python -m pytest tests/test_<module>.py`.
