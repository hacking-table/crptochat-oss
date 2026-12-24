"""Which merges to main publish the client, and which PRs run the web CI."""

import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")
ROOT = Path(__file__).resolve().parent.parent


def triggers(workflow: str, event: str, changed: list[str]) -> bool:
    """GitHub's `paths` filter: any changed file whose last matching pattern is not a "!" one."""
    config = yaml.safe_load((ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8"))
    patterns = config[True][event]["paths"]             # YAML 1.1 reads the key `on` as True

    def included(name: str) -> bool:
        verdict = False
        for pattern in patterns:
            regex = re.escape(pattern.lstrip("!")).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
            if re.fullmatch(regex, name):
                verdict = not pattern.startswith("!")
        return verdict

    return any(included(name) for name in changed)


@pytest.mark.parametrize("changed", [
    [".github/workflows/release-client.yml", ".github/workflows/web.yml"],      # github-actions
    ["pyproject.toml", "requirements/ci.txt", "requirements/web.txt"],          # pip
    ["web/package.json", "web/package-lock.json"],                              # npm
    ["Dockerfile"],                                                             # docker
])
def test_merging_a_dependabot_pr_does_not_publish_the_client(changed):
    assert not triggers("release-client.yml", "push", changed)


@pytest.mark.parametrize("changed", [
    ["crptochat/client.py"], ["packaging/install.sh"], ["web/src/main.js"], ["web/p2p/crypto.js"],
    ["web/package.json", "web/src/main.js"],                 # a dependency together with code that uses it
])
def test_a_change_to_the_client_does(changed):
    assert triggers("release-client.yml", "push", changed)


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_the_web_ci_runs_when_its_python_dependencies_change(event):
    assert triggers("web.yml", event, ["requirements/web.txt"])
    assert triggers("web.yml", event, ["web/package-lock.json"])
