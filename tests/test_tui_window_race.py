"""What is typed while a window is still opening must not reach the old one.

/query, /join and /create only change the window when the server answers. On a slow
link, a private message typed right after "/query bob" used to go to the channel
still on screen."""

import asyncio

import pytest
from test_tui_features import World, home, lines, type_line, until  # noqa: F401

from crptochat.tui import PassScreen


def slow_link(client):
    """Holds the server's answers until the returned event is set."""
    gate, request = asyncio.Event(), client.request

    async def held(*args, **kw):
        try:
            return await request(*args, **kw)
        finally:                                 # refusals are late too
            await gate.wait()
    client.request = held
    return gate


def got(peer, buffer):
    return [d["text"] for k, d in peer.events if k == "message" and not d["mine"] and d["buffer"] == buffer]


def scenario(home, steps):                             # noqa: F811
    async def main():
        world = World(home)
        app = await world.start()
        async with app.run_test(size=(120, 36)) as pilot:
            await until(pilot, lambda: app.client.online)
            bob = await world.peer("bob")
            await bob.create("#publico")
            await type_line(pilot, "/join #publico")
            await until(pilot, lambda: app.current == "#publico")
            await steps(pilot, app, bob)
            await type_line(pilot, "/quit")
        await world.stop()
    asyncio.run(main())


def test_a_message_typed_while_the_query_opens_goes_to_the_person(home):      # noqa: F811
    async def steps(pilot, app, bob):
        gate = slow_link(app.client)
        await type_line(pilot, "/query BOB")
        await type_line(pilot, "segredo um")
        await type_line(pilot, "segredo dois")
        assert app.current == "#publico"                   # still opening
        gate.set()
        await until(pilot, lambda: len(got(bob, "@neo")) == 2)
        assert got(bob, "@neo") == ["segredo um", "segredo dois"] and app.current == "@bob"
        await type_line(pilot, "e a janela segue normal")
        await until(pilot, lambda: len(got(bob, "@neo")) == 3)
        assert got(bob, "#publico") == []
        assert not any("segredo" in line for line in lines(app, "#publico"))
    scenario(home, steps)


def test_if_the_person_does_not_exist_nothing_is_sent_and_the_text_comes_back(home):   # noqa: F811
    async def steps(pilot, app, bob):
        gate = slow_link(app.client)
        await type_line(pilot, "/query ninguem")
        await type_line(pilot, "segredo")
        await type_line(pilot, "/ttl 1h")                  # a command for that window waits too
        gate.set()
        await until(pilot, lambda: app.input.value == "segredo")
        assert app.current == "#publico" and any("não foi enviado" in line for line in lines(app))
        app.input.value = ""
        await type_line(pilot, "oi canal")                 # and the channel works again
        await until(pilot, lambda: got(bob, "#publico"))
        assert got(bob, "#publico") == ["oi canal"] and got(bob, "@neo") == []
    scenario(home, steps)


@pytest.mark.parametrize("command", ["/join #outro", "/create #outro", "/create #outro privado gerar"])
def test_the_same_for_channels(home, command):              # noqa: F811
    async def steps(pilot, app, bob):
        if command.startswith("/join"):
            await bob.create("#outro")
        gate = slow_link(app.client)
        await type_line(pilot, command)
        await type_line(pilot, "só para o outro")
        assert app.current == "#publico"
        gate.set()
        await until(pilot, lambda: app.current == "#outro" and any("só para o outro" in x for x in lines(app)))
        await pilot.pause(0.2)
        assert got(bob, "#publico") == []
    scenario(home, steps)


def test_the_same_after_the_channel_password(home):         # noqa: F811
    async def steps(pilot, app, bob):
        await bob.create("#cofre", "senha-do-cofre")
        await type_line(pilot, "/join #cofre")
        await until(pilot, lambda: isinstance(app.screen, PassScreen))
        gate = slow_link(app.client)
        app.screen.query_one("#p1").value = "senha-do-cofre"
        await pilot.press("enter")
        await until(pilot, lambda: not app.in_dialog)
        await type_line(pilot, "dentro do cofre")
        assert app.current == "#publico"
        gate.set()
        await until(pilot, lambda: got(bob, "#cofre") == ["dentro do cofre"])
        assert got(bob, "#publico") == []
    scenario(home, steps)


def test_a_recording_does_not_start_for_the_old_window(home, monkeypatch):       # noqa: F811
    async def steps(pilot, app, bob):
        async def start():
            raise AssertionError("gravou para a janela antiga")
        monkeypatch.setattr(app.recorder, "start", start)
        gate = slow_link(app.client)
        await type_line(pilot, "/query bob")
        app.voice_mask = False
        app.action_record()
        await until(pilot, lambda: any("espere a conversa abrir" in line for line in lines(app)))
        gate.set()
        await until(pilot, lambda: app.current == "@bob")
    scenario(home, steps)


def test_quit_does_not_wait(home, monkeypatch):             # noqa: F811
    async def steps(pilot, app, bob):
        slow_link(app.client)                               # never answers
        left = []
        monkeypatch.setattr(app, "cmd_quit", lambda _: left.append(True))
        await type_line(pilot, "/query bob")
        await type_line(pilot, "/quit")
        assert left
        monkeypatch.undo()
    scenario(home, steps)
