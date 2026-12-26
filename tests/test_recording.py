"""Where a voice recording goes, and that no recorder is left running.

Opening the microphone takes a moment (audio.Recorder.start). The window may change
meanwhile, and the person may press F2 again or leave."""

import asyncio
import sys

import pytest
from test_tui_features import home, lines, type_line, until  # noqa: F401
from test_tui_window_race import scenario

from crptochat import audio

RECORDER = f"{sys.executable} -c 'import time; time.sleep(30)' {{out}}"


class Microphone:
    """Stands for the recorder: opens when told to."""

    def __init__(self, app, monkeypatch):
        self.asked, self.ready, self.app = asyncio.Event(), asyncio.Event(), app
        self.proc = None
        app.voice_mask = False
        monkeypatch.setattr(app, "recorder", self)

    active = property(lambda self: self.proc is not None)
    elapsed = 1.0

    async def start(self):
        self.asked.set()
        await self.ready.wait()
        self.proc = object()

    async def stop(self):
        self.proc = None
        return b"OggS" + b"\0" * 100, "ogg", 1.0

    async def cancel(self):
        self.proc = None


def sent_to(app, monkeypatch):
    targets = []

    async def send(target, _data, _seconds):
        targets.append(target)

    async def process(data, _mask):                         # no ffmpeg needed
        return data
    monkeypatch.setattr(app.client, "send_audio", send)
    monkeypatch.setattr(audio, "process", process)
    return targets


@pytest.mark.parametrize("start", ["f2", "/rec"])
def test_it_goes_to_the_window_it_was_started_in(home, monkeypatch, start):   # noqa: F811
    async def steps(pilot, app, bob):
        await type_line(pilot, "/create #outro")
        await until(pilot, lambda: app.current == "#outro")
        app.go("#publico")
        mic, targets = Microphone(app, monkeypatch), sent_to(app, monkeypatch)
        await (pilot.press(start) if start == "f2" else type_line(pilot, start))
        await until(pilot, mic.asked.is_set)
        app.switch("#outro")                                # e.g. an autojoin that finished now
        mic.ready.set()
        await until(pilot, lambda: mic.active)
        await until(pilot, lambda: "→ #publico" in str(app.query_one("#transfer").render()))
        await pilot.press("f2")
        await until(pilot, lambda: targets)
        assert targets == ["#publico"]
    scenario(home, steps)


@pytest.mark.parametrize("choice", ["rec", "clear"])
def test_the_menu_does_not_act_on_a_window_that_came_later(home, monkeypatch, choice):   # noqa: F811
    async def steps(pilot, app, bob):
        await type_line(pilot, "/create #outro")
        await until(pilot, lambda: app.current == "#outro")
        app.go("#publico")
        mic = Microphone(app, monkeypatch)

        async def ask(_dialog):
            app.switch("#outro")
            return choice
        app.ask = ask
        app.run_cmd(app.menu_flow())
        await until(pilot, lambda: any("a janela mudou de #publico para #outro" in x for x in lines(app, "#outro")))
        assert not mic.asked.is_set()
        assert any("você entrou em #outro" in x for x in lines(app, "#outro"))      # not cleared
    scenario(home, steps)


def test_nothing_is_recorded_if_the_window_closes_meanwhile(home, monkeypatch):          # noqa: F811
    async def steps(pilot, app, bob):
        mic = Microphone(app, monkeypatch)
        await pilot.press("f2")
        await until(pilot, mic.asked.is_set)
        app.ev_kicked_from("#publico", "bob", False)
        mic.ready.set()
        await until(pilot, lambda: any("nada foi gravado" in x for x in lines(app)))
        assert not mic.active
    scenario(home, steps)


@pytest.fixture
def recorders(tmp_path, monkeypatch):
    """Real processes: every one that was started, and the directory of their files."""
    monkeypatch.setenv("CRPTOCHAT_REC_CMD", RECORDER)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    started, spawn = [], audio._spawn

    async def spy(argv):
        started.append(await spawn(argv))
        return started[-1]
    monkeypatch.setattr(audio, "_spawn", spy)
    return started, tmp_path


async def all_stopped(started, folder):
    await asyncio.wait_for(asyncio.gather(*(proc.wait() for proc in started)), 5)
    assert started and list(folder.iterdir()) == []


def test_f2_twice_does_not_leave_a_recorder_running(recorders):
    async def main():
        rec = audio.Recorder()
        first, second = await asyncio.gather(rec.start(), rec.start(), return_exceptions=True)
        assert first is None and isinstance(second, audio.AudioError)
        assert len(recorders[0]) == 1 and rec.active
        await rec.cancel()
        await all_stopped(*recorders)
        await rec.start()                                   # and it can record again
        await rec.cancel()
        await all_stopped(*recorders)
    asyncio.run(main())


@pytest.mark.parametrize("how", ["cancel", "task", "cancel while the process is created"])
def test_leaving_while_the_microphone_opens_stops_the_recorder(recorders, how):
    async def main():
        rec = audio.Recorder()
        task = asyncio.create_task(rec.start())
        if how.endswith("created"):
            await asyncio.sleep(0)
            assert not recorders[0]
        else:
            while not recorders[0]:
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.05)
        if how == "task":
            task.cancel()
        else:
            await rec.cancel()
        if how == "cancel":                                 # at once: the program is about to end
            await asyncio.wait_for(recorders[0][0].wait(), 0.3)
        [result] = await asyncio.gather(task, return_exceptions=True)
        assert isinstance(result, asyncio.CancelledError if how == "task" else audio.AudioError)
        assert not rec.active
        await all_stopped(*recorders)
    asyncio.run(main())
