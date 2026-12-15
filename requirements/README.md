# Pinned dependencies

CI, the security checks and the server image install Python packages only from
these files, with `pip install --require-hashes`: every package (including
transitive ones) has an exact version and its SHA-256 hashes, so a compromised
or replaced upload on PyPI fails the install instead of running.

| File | Used by | Source |
|---|---|---|
| `ci.txt` | `ci.yml`, fuzzing in `security.yml` | `pyproject.toml` + extra `dev` |
| `web.txt` | `web.yml` | `pyproject.toml` + extra `web` |
| `audit.txt` | pip-audit in `security.yml` | `pyproject.toml` + extra `web` + `audit.in` |
| `bandit.txt` | Bandit in `security.yml` | `bandit.in` |
| `semgrep.txt` | Semgrep in `security.yml` | `semgrep.in` |
| `server.txt` | `Dockerfile` | `server.in` |
| `release.txt` | binary build in `release-client.yml` | `pyproject.toml` + `release.in` (PyInstaller) |
| `sign.txt` | manifest signing in `release-client.yml` | `sign.in` |
| `fuzz.txt` | Atheris in `security.yml` (Linux x86_64 only) | `fuzz.in` |

The project itself is installed afterwards with `pip install --no-deps -e .`.

To regenerate after changing `pyproject.toml` or an `.in` file (the exact
command is also at the top of each `.txt`):

```bash
uv pip compile --universal --python-version 3.12 --generate-hashes pyproject.toml --extra dev -o requirements/ci.txt
```

`--universal` keeps the platform markers, so the same file works on Linux,
macOS and Windows runners. Dependabot proposes version bumps weekly.

Exceptions to the command above: `release.txt` lists `pyproject.toml` and
`release.in` as inputs with `-c requirements/ci.txt`, so the binaries ship the
exact versions CI tested (regenerate it after `ci.txt`); the release build
makes the project's wheel with `pip wheel --no-build-isolation`, using the
hash-locked setuptools from this file instead of an unhashed download, and
installs that local `.whl` with `--no-deps`; and `fuzz.txt` is compiled for
the CI runner only (`--python-platform x86_64-manylinux_2_28` instead of
`--universal`), because
Atheris publishes Linux x86_64 wheels only. The exact command is at the top of
each file.
