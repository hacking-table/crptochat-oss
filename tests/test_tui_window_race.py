"""What is typed while a window is still opening must not reach the old one.

/query, /join and /create only change the window when the server answers. On a slow
link, a private message typed right after "/query bob" used to go to the channel
still on screen."""

import asyncio

import pytest
from test_tui_features import World, choose, home, lines, type_line, until  # noqa: F401
from textual.widgets import Input

from crptochat.tui import CONSOLE, ChoiceScreen, FormScreen, PassScreen, SearchScreen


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


def two_people(home, steps):                                # noqa: F811
    """The scenario with a second person, whose window is already open."""
    async def main():
        world = World(home)
        app = await world.start()
        async with app.run_test(size=(120, 36)) as pilot:
            await until(pilot, lambda: app.client.online)
            bob, alice = await world.peer("bob"), await world.peer("alice")
            await bob.create("#publico")
            await type_line(pilot, "/join #publico")
            await until(pilot, lambda: app.current == "#publico")
            await type_line(pilot, "/query alice")
            await until(pilot, lambda: app.current == "@alice")
            app.go("#publico")
            await steps(pilot, app, bob, alice)
            await type_line(pilot, "/quit")
        await world.stop()
    asyncio.run(main())


def test_after_changing_window_a_message_goes_to_the_one_on_screen(home):    # noqa: F811
    async def steps(pilot, app, bob, alice):
        gate = slow_link(app.client)
        await type_line(pilot, "/query bob")
        for _ in app.window_names():                        # the keyboard shortcut, until it is there
            if app.current != "@alice":
                app.action_cycle(1)
        assert app.current == "@alice"
        await type_line(pilot, "só para alice")
        gate.set()
        await until(pilot, lambda: got(alice, "@neo") == ["só para alice"] and "@bob" in app.buffers)
        await pilot.pause(0.2)
        assert got(bob, "@neo") == [] and app.current == "@alice"    # and it does not steal the screen
        assert any("@bob abriu" in line for line in lines(app, "@alice"))
    two_people(home, steps)


def test_what_waited_is_not_sent_to_anyone_after_changing_window(home):      # noqa: F811
    async def steps(pilot, app, bob, alice):
        gate = slow_link(app.client)
        await type_line(pilot, "/query bob")
        await type_line(pilot, "para bob")
        app.go("@alice")
        gate.set()
        await until(pilot, lambda: any("para @bob não foi enviado" in line for line in lines(app, "@alice")))
        await pilot.pause(0.2)
        assert got(bob, "@neo") == got(alice, "@neo") == got(bob, "#publico") == []
        assert app.input.value == "" and "para bob" in app.input.sent        # not one Enter away from alice
    two_people(home, steps)


def test_two_windows_in_a_row(home):                        # noqa: F811
    async def steps(pilot, app, bob, alice):
        gate = slow_link(app.client)
        for line in ("/query bob", "para bob", "/query alice", "para alice"):
            await type_line(pilot, line)
        gate.set()
        await until(pilot, lambda: got(alice, "@neo") and got(bob, "@neo"))
        assert got(bob, "@neo") == ["para bob"] and got(alice, "@neo") == ["para alice"]
    two_people(home, steps)


def test_a_window_switched_by_the_app_does_not_end_the_wait(home):           # noqa: F811
    async def steps(pilot, app, bob):
        gate = slow_link(app.client)
        await type_line(pilot, "/query bob")
        app.switch(CONSOLE)                                 # not the person: e.g. an autojoin that finished
        await type_line(pilot, "segredo")
        gate.set()
        await until(pilot, lambda: got(bob, "@neo") == ["segredo"])
        assert app.current == "@bob"
    scenario(home, steps)


@pytest.mark.parametrize("password", ["senha-do-cofre", None])
def test_typed_before_the_channel_password_is_asked(home, password):         # noqa: F811
    async def steps(pilot, app, bob):
        await bob.create("#cofre", "senha-do-cofre")
        gate = slow_link(app.client)
        for line in ("/join #cofre", "um", "dois"):
            await type_line(pilot, line)
        gate.set()
        await until(pilot, lambda: isinstance(app.screen, PassScreen))
        await pilot.pause(0.1)
        assert not any("não abriu" in line for line in lines(app, "#publico"))
        if password:
            app.screen.query_one("#p1", Input).value = password
            await pilot.press("enter")
            await until(pilot, lambda: got(bob, "#cofre") == ["um", "dois"])
        else:
            await pilot.press("escape")
            await until(pilot, lambda: app.input.value == "um")
            assert app.input.sent[-2:] == ["um", "dois"]
            assert any("a primeira linha está na caixa" in line for line in lines(app, "#publico"))
            assert got(bob, "#cofre") == []
        assert got(bob, "#publico") == []
    scenario(home, steps)


def test_a_channel_whose_window_was_already_there(home):    # noqa: F811
    async def steps(pilot, app, bob):
        await bob.create("#outro")
        app.buffer("#outro")                                # e.g. left behind by a lost connection
        gate = slow_link(app.client)
        await type_line(pilot, "/join #outro")
        await type_line(pilot, "para o outro")
        gate.set()
        await until(pilot, lambda: got(bob, "#outro") == ["para o outro"])
        assert app.current == "#outro" and got(bob, "#publico") == []
    scenario(home, steps)


def test_the_menu_does_not_send_a_file_to_the_old_window(home):              # noqa: F811
    async def steps(pilot, app, bob):
        gate = slow_link(app.client)
        await type_line(pilot, "/query bob")
        app.run_cmd(app.menu_send())
        await until(pilot, lambda: any("antes de enviar o arquivo" in line for line in lines(app)))
        assert not app.in_dialog
        gate.set()
        await until(pilot, lambda: app.current == "@bob")
    scenario(home, steps)


class Slow:
    """Holds the first two answers of one kind of request apart, in the order they were asked."""

    def __init__(self, client, kind):
        self.gates, request = [], client.request

        async def held(msg, *args, **kw):
            if msg["t"] != kind or len(self.gates) == 2:
                return await request(msg, *args, **kw)
            gate = asyncio.Event()
            self.gates.append(gate)
            try:
                return await request(msg, *args, **kw)
            finally:
                await gate.wait()
        client.request = held


@pytest.mark.parametrize("first", [0, 1])
def test_the_same_window_asked_for_twice(home, first):      # noqa: F811
    async def steps(pilot, app, bob, alice):
        slow = Slow(app.client, "whois")
        await type_line(pilot, "/query bob")
        await type_line(pilot, "abandonada")
        app.go("@alice")
        await type_line(pilot, "/query bob")
        await until(pilot, lambda: len(slow.gates) == 2)
        slow.gates[first].set()
        await until(pilot, lambda: app.current == "@bob")
        app.go("@alice")
        slow.gates[1 - first].set()
        await until(pilot, lambda: not app._openings)
        await pilot.pause(0.2)
        assert app.current == "@alice"                      # the first answer does not steal the screen
        await type_line(pilot, "só para alice")
        await until(pilot, lambda: got(alice, "@neo") == ["só para alice"])
        assert got(bob, "@neo") == []
        assert not any("continua nesta janela" in line for line in lines(app, "@bob"))
    two_people(home, steps)


def test_going_back_by_hand_does_not_send_what_was_given_up(home):           # noqa: F811
    async def steps(pilot, app, bob, alice):
        app.buffer("@bob")
        gate = slow_link(app.client)
        await type_line(pilot, "/query bob")
        await type_line(pilot, "abandonada")
        app.go("@alice")
        app.go("@bob")
        gate.set()
        await until(pilot, lambda: any("não foi enviado" in line for line in lines(app, "@bob")))
        await pilot.pause(0.2)
        assert got(bob, "@neo") == [] and "abandonada" in app.input.sent
        assert not any("continua nesta janela" in line for line in lines(app, "@bob"))
    two_people(home, steps)


@pytest.mark.parametrize("menu", ["menu_invite", "menu_mod", "menu_policy", "menu_leave"])
def test_a_channel_menu_does_not_act_on_the_window_being_opened(home, menu):  # noqa: F811
    async def steps(pilot, app, bob):
        await type_line(pilot, "/create #meu")
        await until(pilot, lambda: app.current == "#meu")
        await bob.join("#meu")
        await bob.create("#outro")
        gate = slow_link(app.client)
        await type_line(pilot, "/join #outro")
        app.run_cmd(getattr(app, menu)())
        await until(pilot, lambda: app.in_dialog or app._opening.held
                    or any("espere a conversa abrir" in line for line in lines(app, "#meu")))
        assert not app.in_dialog and not app._opening.held
        gate.set()
        await until(pilot, lambda: app.current == "#outro")
        await pilot.pause(0.2)
        assert app.client.channels["#outro"].joined and app.client.channels["#meu"].joined
    scenario(home, steps)


def test_a_channel_menu_already_open_when_the_window_changes(home):          # noqa: F811
    async def steps(pilot, app, bob):
        await bob.create("#outro")
        asked = []

        async def pick(_title):
            await app.client.join("#outro")                 # e.g. an autojoin that finished now
            await until(pilot, lambda: app.current == "#outro")
            return "bob"
        app.pick_nick = pick
        app.cmd_invite = asked.append
        app.run_cmd(app.menu_invite())
        await until(pilot, lambda: asked or "#outro" in app.buffers and any(
            "a janela mudou" in line for line in lines(app, "#outro")))
        assert asked == []
    scenario(home, steps)


def test_autojoin_of_a_private_channel_holds_what_is_typed(home):            # noqa: F811
    async def steps(pilot, app, bob):
        await bob.create("#cofre", "senha-do-cofre")
        app.run_cmd(app.do_join("#cofre"))                  # as ev_status does
        await until(pilot, lambda: isinstance(app.screen, PassScreen))
        gate = slow_link(app.client)
        app.screen.query_one("#p1", Input).value = "senha-do-cofre"
        await pilot.press("enter")
        await until(pilot, lambda: not app.in_dialog)
        await type_line(pilot, "dentro do cofre")
        assert app.current == "#publico"
        gate.set()
        await until(pilot, lambda: got(bob, "#cofre") == ["dentro do cofre"])
        assert got(bob, "#publico") == []
    scenario(home, steps)


def test_giving_up_the_password_does_not_say_it_opened(home):                # noqa: F811
    async def steps(pilot, app, bob, alice):
        await bob.create("#cofre", "senha-do-cofre")
        app.buffer("#cofre")
        gate = slow_link(app.client)
        await type_line(pilot, "/join #cofre")
        app.go("@alice")
        gate.set()
        await until(pilot, lambda: isinstance(app.screen, PassScreen))
        await pilot.press("escape")
        await until(pilot, lambda: not app._openings)
        await pilot.pause(0.2)
        assert not any("abriu" in line for line in lines(app, "@alice"))
    two_people(home, steps)


def test_changing_window_while_a_channel_opens(home):       # noqa: F811
    async def steps(pilot, app, bob, alice):
        await bob.create("#outro")
        gate = slow_link(app.client)
        await type_line(pilot, "/join #outro")
        await type_line(pilot, "para o outro")
        app.go("@alice")
        await type_line(pilot, "só para alice")
        gate.set()
        await until(pilot, lambda: got(alice, "@neo") == ["só para alice"] and "#outro" in app.buffers)
        await pilot.pause(0.2)
        assert app.current == "@alice" and got(bob, "#outro") == got(bob, "#publico") == []
    two_people(home, steps)


def test_a_wrong_password_gives_back_what_was_typed(home):  # noqa: F811
    async def steps(pilot, app, bob):
        await bob.create("#cofre", "senha-do-cofre")
        gate = slow_link(app.client)
        for line in ("/join #cofre", "um", "dois"):
            await type_line(pilot, line)
        gate.set()
        await until(pilot, lambda: isinstance(app.screen, PassScreen))
        gate.clear()
        app.screen.query_one("#p1", Input).value = "senha-errada"
        await pilot.press("enter")
        await until(pilot, lambda: not app.in_dialog)
        await type_line(pilot, "três")                      # still waiting for the answer
        gate.set()
        await until(pilot, lambda: app.input.value == "um")
        assert app.current == "#publico" and app.input.sent[-3:] == ["um", "dois", "três"]
        assert any("#cofre não abriu" in line for line in lines(app, "#publico"))
        assert not app._openings and app._opening is None
        app.input.value = ""
        await type_line(pilot, "oi canal")                  # and the channel works again
        await until(pilot, lambda: got(bob, "#publico") == ["oi canal"])
        assert got(bob, "#cofre") == []
    scenario(home, steps)


async def click_the_list(pilot, app):
    row = app.query_one("#buffers").rows.index("@alice")
    await pilot.click("#buffers", offset=(4, row + 1))


async def pick_in_the_menu(pilot, app):
    app.run_cmd(app.menu_windows())
    await until(pilot, lambda: isinstance(app.screen, ChoiceScreen))
    await choose(pilot, app, "@alice")


async def open_a_search_result(pilot, app):
    app.note("agulha no palheiro", buffer="@alice")
    app.action_search()
    await until(pilot, lambda: isinstance(app.screen, SearchScreen))
    app.screen.query_one("#query", Input).value = "agulha"
    await until(pilot, lambda: app.screen.found)
    await pilot.press("enter")


@pytest.mark.parametrize("change", [click_the_list, pick_in_the_menu, open_a_search_result])
def test_every_way_of_changing_window_ends_the_wait(home, change):           # noqa: F811
    async def steps(pilot, app, bob, alice):
        gate = slow_link(app.client)
        await type_line(pilot, "/query bob")
        await type_line(pilot, "para bob")
        await change(pilot, app)
        await until(pilot, lambda: app.current == "@alice" and not app.in_dialog)
        await type_line(pilot, "só para alice")
        gate.set()
        await until(pilot, lambda: got(alice, "@neo") == ["só para alice"] and not app._openings)
        await pilot.pause(0.2)
        assert app.current == "@alice" and got(bob, "@neo") == got(bob, "#publico") == []
        assert "para bob" in app.input.sent
    two_people(home, steps)


@pytest.mark.parametrize("menu, choice, screen, answer", [
    ("menu_mod", "bob", ChoiceScreen, "kick"),
    ("menu_policy", "ttl", FormScreen, "1h"),
    ("menu_policy", "slow", FormScreen, "30"),
])
def test_a_window_that_changes_at_the_last_question_of_a_menu(home, menu, choice, screen, answer):   # noqa: F811
    async def steps(pilot, app, bob):
        for name in ("#meu", "#outro"):                     # neo owns both, so either could be changed
            await type_line(pilot, f"/create {name}")
            await until(pilot, lambda name=name: app.current == name)
            await bob.join(name)
        await until(pilot, lambda: all("bob" in app.client.channels[c].members for c in ("#meu", "#outro")))
        app.go("#meu")
        asked, before = [], {c: dict(app.client.channels[c].policy) for c in ("#meu", "#outro")}

        async def ask(dialog):
            asked.append(type(dialog))
            if len(asked) == 1:
                return choice
            app.switch("#outro")                            # e.g. an autojoin that finished now
            return [answer] if isinstance(dialog, FormScreen) else answer
        app.ask = ask
        app.run_cmd(getattr(app, menu)())
        await until(pilot, lambda: len(asked) == 2)
        await pilot.pause(0.3)
        assert asked == [ChoiceScreen, screen]
        assert any("a janela mudou de #meu para #outro" in line for line in lines(app, "#outro"))
        for name in ("#meu", "#outro"):
            assert "bob" in app.client.channels[name].members
            assert app.client.channels[name].policy == before[name]
    scenario(home, steps)


def test_clearing_the_screen_forgets_every_line_that_waits(home):            # noqa: F811
    async def steps(pilot, app, bob, alice):
        gate = slow_link(app.client)
        for window, text in (("#publico", "segredo um"), ("@alice", "segredo dois")):    # asked for twice
            app.go(window)
            await type_line(pilot, "/query bob")
            await type_line(pilot, text)
        assert [op.held for op in app._openings["@bob"]] == [["segredo um"], ["segredo dois"]]
        app.clear_sensitive()
        assert [op.held for op in app._openings["@bob"]] == [[], []]
        gate.set()
        await until(pilot, lambda: not app._openings and app.current == "@bob")
        await pilot.pause(0.2)
        assert got(bob, "@neo") == got(alice, "@neo") == got(bob, "#publico") == []
        assert app.input.value == "" and app.input.sent == []
        assert not any("segredo" in line for name in app.buffers for line in lines(app, name))
    two_people(home, steps)
