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

The project itself is installed afterwards with `pip install --no-deps -e .`.

To regenerate after changing `pyproject.toml` or an `.in` file (the exact
command is also at the top of each `.txt`):

```bash
uv pip compile --universal --python-version 3.12 --generate-hashes pyproject.toml --extra dev -o requirements/ci.txt
```

`--universal` keeps the platform markers, so the same file works on Linux,
macOS and Windows runners. Dependabot proposes version bumps weekly.

Not covered yet: `release-client.yml` still installs PyInstaller and the
signing dependency without hashes. Changing that workflow republishes the
client release on merge, so it gets its own change.
