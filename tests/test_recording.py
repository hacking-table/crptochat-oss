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

    active = busy = property(lambda self: self.proc is not None)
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


@pytest.mark.parametrize("how", ["escape", "/rec cancel", "/quit"])
def test_giving_up_while_the_microphone_opens(home, monkeypatch, recorders, how):        # noqa: F811
    started, folder = recorders

    async def steps(pilot, app, bob):
        app.voice_mask = False
        await pilot.press("f2")
        await until(pilot, lambda: started)
        assert app.recorder.busy and not app.recorder.active
        if how == "/quit":
            await app.action_quit()                         # returns with nothing left behind
            assert started[0].returncode is not None and list(folder.iterdir()) == []
            return
        await (pilot.press(how) if how == "escape" else type_line(pilot, how))
        await until(pilot, lambda: any("gravação descartada" in x for x in lines(app)))
        assert not app.recorder.busy and not app.in_dialog
        await all_stopped(started, folder)
    scenario(home, steps)


@pytest.fixture
def recorders(tmp_path, monkeypatch):
    """Real processes: every one that was started, and the directory of their files."""
    folder = tmp_path / "runtime"
    folder.mkdir()
    monkeypatch.setenv("CRPTOCHAT_REC_CMD", RECORDER)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(folder))
    # nothing here is about how long that takes: only the tests that finish opening shorten it
    monkeypatch.setattr(audio, "OPENING", 30)
    started, spawn = [], audio._spawn

    async def spy(argv):
        started.append(await spawn(argv))
        return started[-1]
    monkeypatch.setattr(audio, "_spawn", spy)
    return started, folder


async def all_stopped(started, folder):
    await asyncio.wait_for(asyncio.gather(*(proc.wait() for proc in started)), 5)
    assert started and list(folder.iterdir()) == []


async def wait(condition):
    async def poll():
        while not condition():
            await asyncio.sleep(0.01)
    await asyncio.wait_for(poll(), 8)


async def opening(started, count=1):
    """Until the process is there and start() is waiting for it."""
    await wait(lambda: len(started) >= count)
    await asyncio.sleep(0.01)


def test_f2_twice_does_not_leave_a_recorder_running(recorders, monkeypatch):
    monkeypatch.setattr(audio, "OPENING", 0.2)

    async def main():
        rec = audio.Recorder()
        first, second = await asyncio.gather(rec.start(), rec.start(), return_exceptions=True)
        assert first is None and isinstance(second, audio.AudioError)
        assert len(recorders[0]) == 1 and rec.active
        await rec.cancel()
        await all_stopped(*recorders)
    asyncio.run(main())


@pytest.mark.parametrize("how", ["cancel", "task", "cancel while the process is created"])
def test_leaving_while_the_microphone_opens_stops_the_recorder(recorders, monkeypatch, how):
    started, folder = recorders

    async def main():
        creating, go, spawn = asyncio.Event(), asyncio.Event(), audio._spawn

        async def slow(argv):
            creating.set()
            await go.wait()
            return await spawn(argv)
        monkeypatch.setattr(audio, "_spawn", slow)
        rec = audio.Recorder()
        task = asyncio.create_task(rec.start())
        await creating.wait()
        if how.endswith("created"):
            cancel = asyncio.create_task(rec.cancel())
            await asyncio.sleep(0)
            assert not started
            go.set()
            await cancel
        else:
            go.set()
            await opening(started)
            if how == "cancel":
                await rec.cancel()
            else:
                task.cancel()
        if how != "task":                                   # when cancel() returns, not some time later
            assert started[0].returncode is not None and list(folder.iterdir()) == []
        [result] = await asyncio.gather(task, return_exceptions=True)
        assert isinstance(result, asyncio.CancelledError if how == "task" else audio.RecordingCancelled)
        assert not rec.busy
        await all_stopped(started, folder)

        monkeypatch.setattr(audio, "OPENING", 0.2)
        await rec.start()                                   # and it can record again
        assert rec.active
        await rec.cancel()
        await all_stopped(started, folder)
    asyncio.run(main())


@pytest.mark.parametrize("cancel", [False, True])
def test_the_next_recorder_is_tried_when_one_does_not_work(recorders, monkeypatch, cancel):
    started, folder = recorders
    monkeypatch.delenv("CRPTOCHAT_REC_CMD")
    python = sys.executable
    monkeypatch.setattr(audio.shutil, "which", lambda name: name)
    monkeypatch.setattr(audio, "RECORDERS", [
        ("missing", ["/does/not/exist", "{out}"], "ogg"),
        ("broken", [python, "-c", "pass", "{out}"], "ogg"),
        ("good", [python, "-c", "import time; time.sleep(30)", "{out}"], "wav"),
        ("never", [python, "-c", "import time; time.sleep(30)", "{out}"], "wav")])

    async def main():
        rec = audio.Recorder()
        task = asyncio.create_task(rec.start())
        await opening(started, 2)                           # broken, then good
        if cancel:
            await rec.cancel()
            assert isinstance((await asyncio.gather(task, return_exceptions=True))[0], audio.RecordingCancelled)
        else:
            assert [f.suffix for f in folder.iterdir()] == [".wav"]      # the others' files are gone
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        assert len(started) == 2
        await all_stopped(started, folder)
    asyncio.run(main())


def test_stopping_does_not_touch_a_recording_that_started_meanwhile(recorders, monkeypatch):
    started, folder = recorders
    monkeypatch.setattr(audio, "OPENING", 0.2)

    async def main():
        rec = audio.Recorder()
        for stop in (rec.cancel, rec.stop):
            await rec.start()
            finish, gate = rec._finish, asyncio.Event()

            async def slow(finish=finish, gate=gate):
                await finish()
                await gate.wait()
            rec._finish = slow
            old = asyncio.create_task(stop())
            await wait(lambda: not rec.busy)
            await rec.start()
            path = rec.path
            gate.set()
            await asyncio.gather(old, return_exceptions=True)       # stop: the fake recording is empty
            assert [str(f) for f in folder.iterdir()] == [path]
            rec._finish = finish
            await rec.cancel()
        await all_stopped(started, folder)
    asyncio.run(main())


def test_a_blank_recorder_command_is_as_if_there_was_none(recorders, monkeypatch):
    monkeypatch.setenv("CRPTOCHAT_REC_CMD", "  ")
    monkeypatch.setattr(audio, "RECORDERS", [])
    with pytest.raises(audio.AudioError, match="nenhum gravador"):
        asyncio.run(audio.Recorder().start())
    assert list(recorders[1].iterdir()) == []
