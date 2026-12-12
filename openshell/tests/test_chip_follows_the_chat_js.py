"""The status bar's "Sandboxed" chip and the chat on screen (desktop/plugin.js, run in Node through
tests/js/switch_harness.mjs).

Seen with the desktop app: a window that lists several agents, the profile ``work`` sandboxed. A chat of the
profile ``default`` was opened, which is not sandboxed, and the status bar went on reading "Sandboxed" above
that chat. The chip shows the sandbox of the profile the window's backend is routed to
(``host.state.profile``). The desktop names the profile of the chat on screen in a value of its own
(``host.state.focusedSessionProfile``), and the window's route names the profile of the chat it opened
(``#/<chat>?profile=<name>``), also for a chat with no message yet, where the host's value still says the
active profile. The chip is in the bar only while neither names another profile than the active one. The
desktop moves the route without an event a page can hear, so the chip reads the route again on a timer.
"""
from test_desktop_switch_js import run  # noqa: F401  (the Node run, once per module)

EXPIRED = "Sign-in expired. Turn the sandbox off, sign in to Nous Portal, then turn it on."
STATUS_OF_WORK = [["openshell", "work", "status"]]
STATUS_OF_DEFAULT = [["openshell", "default", "status"]]


def _chat(run):  # noqa: F811
    chat = run["chat"]
    assert "error" not in chat, chat.get("error")
    return chat


def test_a_chat_of_the_sandboxed_profile_has_the_chip(run):  # noqa: F811
    own = _chat(run)["own"]
    assert own["shown"] is True and own["tip"] == "Sandbox: Running"
    assert own["asked"] == STATUS_OF_WORK


def test_a_chat_of_another_profile_has_no_chip(run):  # noqa: F811
    other = _chat(run)["other"]
    assert other["shown"] is False
    assert other["asked"] == STATUS_OF_WORK  # it reads the sandbox of the window's profile, as under its own chat


def test_a_named_profiles_chat_has_no_chip_while_the_default_profile_is_the_sandboxed_one(run):  # noqa: F811
    other = _chat(run)["otherOfDefault"]
    assert other["shown"] is False and other["asked"] == STATUS_OF_DEFAULT


def test_a_desktop_that_does_not_name_the_chats_profile_keeps_the_chip(run):  # noqa: F811
    """The desktop's reader of a value takes an atom only: a chip that hands it the missing entry does not draw."""
    without = _chat(run)["hostWithout"]
    assert without["shown"] is True and without["tip"] == "Sandbox: Running"
    assert without["asked"] == STATUS_OF_WORK


def test_an_empty_name_for_the_chats_profile_keeps_the_chip(run):  # noqa: F811
    empty = _chat(run)["empty"]
    assert empty["shown"] is True and empty["tip"] == "Sandbox: Running"


def test_the_default_profile_is_one_profile_under_its_name_and_under_an_empty_name(run):  # noqa: F811
    """The chip reads an empty name of the window's profile as ``default``, the name the desktop gives the
    default profile's chats."""
    unnamed = _chat(run)["defaultUnnamed"]
    assert unnamed["shown"] is True and unnamed["asked"] == STATUS_OF_DEFAULT


def test_a_switch_off_made_elsewhere_is_followed_under_another_profiles_chat(run):  # noqa: F811
    """Following the switch-off belongs to the window's profile: it runs whether the chip is drawn or left out."""
    chat = _chat(run)
    gone = chat["otherOffElsewhere"]
    assert gone["shown"] is False
    assert gone["clears"] == ["work"]  # the route of the sandboxed profile is given back, once
    assert gone["effects"] == chat["own"]["effects"] >= 2


def test_a_sign_in_that_ended_is_said_under_another_profiles_chat(run):  # noqa: F811
    chat = _chat(run)
    told = chat["otherExpired"]
    assert told["shown"] is False
    assert told["notes"] == [EXPIRED]
    assert told["effects"] == chat["own"]["effects"]
    assert chat["own"]["notes"] == [] and chat["other"]["notes"] == []  # nothing to say: nothing said


def test_a_profile_that_is_not_sandboxed_has_no_chip_whatever_chat_is_on_screen(run):  # noqa: F811
    off = _chat(run)["notSandboxed"]
    assert sorted(off) == ["hostWithout", "other", "otherIsSandboxed", "own"]
    for case, chip in off.items():
        assert chip["shown"] is False and chip["clears"] == [] and chip["notes"] == [], case
    # A chat of a sandboxed profile under a window whose own profile is not sandboxed: the chip reads the
    # window's profile and nothing else.
    assert off["otherIsSandboxed"]["asked"] == STATUS_OF_DEFAULT


def _route(run):  # noqa: F811
    route = run["route"]
    assert "error" not in route, route.get("error")
    return route


def test_a_new_chat_of_another_profile_has_no_chip(run):  # noqa: F811
    """The host has no stored chat to name and says the active profile; the route names the chat's own."""
    chip = _route(run)["newChatOfAnother"]
    assert chip["shown"] is False
    assert chip["asked"] == STATUS_OF_WORK  # the status it reads stays the active profile's


def test_a_route_that_names_the_active_profile_keeps_the_chip(run):  # noqa: F811
    own = _route(run)["ownChat"]
    assert own["shown"] is True and own["tip"] == "Sandbox: Running"
    assert _route(run)["ownChatUnnamed"]["shown"] is True  # a chat's route without a profile


def test_a_page_whose_route_names_no_profile_keeps_the_chip(run):  # noqa: F811
    pages = _route(run)["pages"]
    assert sorted(pages) == ["none", "sandbox", "settings"]
    for case, chip in pages.items():
        assert chip["shown"] is True, case  # settings: ``agentProfile`` is a parameter of its own


def test_a_page_reached_from_another_profiles_chat_has_no_chip_while_the_host_names_it(run):  # noqa: F811
    assert _route(run)["pageAfterAnother"]["shown"] is False


def test_the_chip_goes_one_tick_after_the_route_moved_to_a_chat_of_another_profile(run):  # noqa: F811
    """The desktop's router moves the route without an event a page can hear, and here no value of the host
    changes either: the chip's own timer is what reads the route again."""
    move = _route(run)["toAnother"]
    assert move["mounted"] is True
    assert move["timers"] == [250]  # one timer while the chip is in the bar, in milliseconds
    assert move["beforeTick"] is True  # drawn again for another reason before the tick: as it was
    assert move["ran"] == 1 and move["asked"] == 1  # the tick reads another name and asks for one draw
    assert move["afterTick"] is False


def test_the_chip_appears_one_tick_after_the_route_moved_to_a_chat_of_the_active_profile(run):  # noqa: F811
    move = _route(run)["toOwn"]
    assert move["mounted"] is False
    assert move["timers"] == [250]
    assert move["beforeTick"] is False  # as it was
    assert move["ran"] == 1 and move["asked"] == 1
    assert move["afterTick"] is True


def test_a_tick_with_an_unchanged_route_asks_for_no_draw(run):  # noqa: F811
    route = _route(run)
    still = route["still"]
    assert still["ran"] == 1 and still["asked"] == 0
    assert still["mounted"] is True and still["afterTick"] is True
    # the tick after a move was read finds the same name
    assert route["toAnother"]["askedAgain"] == 0 and route["toOwn"]["askedAgain"] == 0


def test_the_timer_is_cleared_when_the_chip_leaves(run):  # noqa: F811
    route = _route(run)
    for case in ("toAnother", "toOwn", "still"):
        assert route[case]["timers"] == [250] and route[case]["left"] == 0, case
    assert route["ownChat"]["left"] == 0 and route["newChatOfAnother"]["left"] == 0


def test_without_a_window_the_chip_is_as_the_host_says_at_mount_and_at_a_tick(run):  # noqa: F811
    none = _route(run)["noWindow"]
    for case, shown in (("own", True), ("other", False)):
        chip = none[case]
        assert chip["mounted"] is shown and chip["beforeTick"] is shown and chip["afterTick"] is shown, case
        assert chip["timers"] == [250] and chip["ran"] == 1 and chip["asked"] == 0 and chip["left"] == 0, case


def test_a_desktop_that_does_not_name_the_chats_profile_keeps_the_chip_at_its_own_route(run):  # noqa: F811
    assert _route(run)["hostWithout"]["shown"] is True


def test_a_route_that_cannot_be_read_leaves_the_chip_as_the_host_says(run):  # noqa: F811
    cases = _route(run)["unreadable"]
    assert sorted(cases) == ["noHash", "noLocation", "throws", "throwsOther"]
    for case in ("throws", "noHash", "noLocation"):
        assert cases[case]["shown"] is True, case
    assert cases["throwsOther"]["shown"] is False  # the host names another profile


def test_the_routes_profile_with_space_around_it_or_percent_encoded_is_the_same_profile(run):  # noqa: F811
    spelled = _route(run)["spelled"]
    assert sorted(spelled) == ["blank", "empty", "encoded", "plus", "spaced"]
    for case in ("spaced", "plus", "encoded"):
        assert spelled[case]["shown"] is True, case
    for case in ("empty", "blank"):  # a name that is empty, or blank, names no profile
        assert spelled[case]["shown"] is True, case


def test_a_switch_off_made_elsewhere_is_followed_under_a_route_that_names_another_profile(run):  # noqa: F811
    route = _route(run)
    gone = route["offElsewhere"]
    assert gone["shown"] is False
    assert gone["clears"] == ["work"]  # the route of the sandboxed profile is given back, once
    assert gone["effects"] == route["ownChat"]["effects"] >= 2
