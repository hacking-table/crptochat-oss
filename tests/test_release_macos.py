"""release-client.yml tries macOS again when GitHub has no machine, and only then."""

import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")
GITHUB = Path(__file__).resolve().parent.parent / ".github"
JOBS = yaml.safe_load((GITHUB / "workflows/release-client.yml").read_text(encoding="utf-8"))["jobs"]
ATTEMPTS = [name for name in JOBS if name.startswith("macos-")]


def runs(job: dict, started: set) -> bool:
    """Whether the job starts when `prepare` worked and nobody cancelled the run, given
    the attempts that got a machine. Anything but the clauses known here is an error."""
    condition = job.get("if")
    if condition is None:
        return True
    clauses = condition.removeprefix("${{").removesuffix("}}").strip().split(" && ")
    assert clauses[:2] == ["!cancelled()", "needs.prepare.result == 'success'"]
    earlier = [re.fullmatch(r"needs\.([\w-]+)\.outputs\.started != 'true'", clause)[1] for clause in clauses[2:]]
    assert {"prepare", *earlier} == set(job["needs"])   # GitHub reads a job not in `needs` as empty
    return not started & set(earlier)


@pytest.mark.parametrize("machine_at", [1, 2, 3, 4, None])
def test_it_tries_until_a_machine_is_found(machine_at):
    tried, started = [], set()
    for number, name in enumerate(ATTEMPTS, 1):
        if runs(JOBS[name], started):
            tried.append(number)
            if number == machine_at:                    # whether that build then works or not
                started.add(name)
    assert tried == list(range(1, (machine_at or 4) + 1))


def test_every_attempt_is_the_same_build_and_the_approval_waits_for_all():
    assert len(ATTEMPTS) == 4
    first = JOBS[ATTEMPTS[0]]
    for name in ATTEMPTS:
        for key in ("runs-on", "continue-on-error", "outputs", "steps"):
            assert JOBS[name][key] == first[key]
    assert first["continue-on-error"] is True
    assert first["outputs"] == {"started": "${{ steps.runner.outputs.started }}"}
    # before anything that can fail
    assert first["steps"][0] == {"id": "runner", "run": 'echo "started=true" >> "$GITHUB_OUTPUT"'}
    assert set(ATTEMPTS) <= set(JOBS["publish"]["needs"])
    assert JOBS["publish"]["environment"] == "release"


def test_the_approval_is_not_asked_for_when_something_mandatory_failed():
    clauses = JOBS["publish"]["if"].removeprefix("${{").removesuffix("}}").strip().split(" && ")
    assert clauses == [
        "!cancelled()",
        "(github.ref == 'refs/heads/main' || github.ref_type == 'tag')",
        "needs.prepare.result == 'success'",
        "needs.build.result != 'failure'",              # "cancelled": Windows, optional, got no machine
        "needs.build-web.result == 'success'",
    ]
    assert {"prepare", "build", "build-web"} <= set(JOBS["publish"]["needs"])


def test_every_platform_uses_the_same_pinned_action():
    artifacts = {entry["artifact"] for entry in JOBS["build"]["strategy"]["matrix"]["include"]}
    assert artifacts == {"crptochat-linux-amd64", "crptochat-linux-arm64", "crptochat-windows-amd64.exe"}
    for name in ["build", *ATTEMPTS]:
        step = JOBS[name]["steps"][-1]
        assert step["uses"] == "./.github/actions/build-client"
        assert set(step["with"]) == {"artifact", "built", "pubkey"}
    action = yaml.safe_load((GITHUB / "actions/build-client/action.yml").read_text(encoding="utf-8"))
    uses = [step["uses"] for step in action["runs"]["steps"] if "uses" in step]
    assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", name) for name in uses)
    assert not any("${{" in step.get("run", "") for step in action["runs"]["steps"])    # values come through env
    dependabot = yaml.safe_load((GITHUB / "dependabot.yml").read_text(encoding="utf-8"))
    actions = next(u for u in dependabot["updates"] if u["package-ecosystem"] == "github-actions")
    assert "/.github/actions/build-client" in actions["directories"]
