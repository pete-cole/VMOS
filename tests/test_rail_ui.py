"""The menu on the left of the console, in a real browser: when the window is shorter than the menu, the menu scrolls so every entry can be reached and the name Yado One stays at its top;
when the window is tall enough nothing scrolls. (Run against a preview-mode copy of the program, see tools/demosite.py.)"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import Site                                               # noqa: E402
from test_dev_ui import browser, open_console                            # noqa: E402,F401


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


MEASURE = """() => {
  const r = document.querySelector('.rail'), nav = [...r.querySelectorAll('.nav')], last = nav[nav.length - 1].getBoundingClientRect(), b = r.querySelector('.brand').getBoundingClientRect();
  return {over: getComputedStyle(r).overflowY, scroll: r.scrollHeight, client: r.clientHeight, top: r.scrollTop, lastTop: last.top, lastBottom: last.bottom, brandTop: b.top, brandBottom: b.bottom, win: innerHeight};
}"""
TO_END = "() => { document.querySelector('.rail').scrollTop = 1e6; }"


def rail(browser, site, width, height):
    pg = open_console(browser, site, width=width, height=height, route="home")
    pg.wait_for_selector(".rail .nav")
    pg.wait_for_timeout(300)
    return pg


@pytest.mark.parametrize("width", [1200, 1000])                          # the full menu, and the narrow one with only pictures
def test_a_short_window_lets_the_menu_scroll_to_its_last_entry(browser, site, width):
    pg = rail(browser, site, width, 440)
    m = pg.evaluate(MEASURE)
    assert m["over"] in ("auto", "scroll")
    assert m["scroll"] > m["client"], m                                  # the menu really is taller than the window
    assert m["lastBottom"] > m["win"], m                                 # and its last entry starts out out of reach
    pg.evaluate(TO_END)
    m = pg.evaluate(MEASURE)
    assert m["top"] > 0
    assert m["lastBottom"] <= m["win"] + 1 and m["lastTop"] >= m["brandBottom"], m   # now the last entry is in view, under the name
    assert -1 <= m["brandTop"] <= 1 and m["brandBottom"] > 40, m        # the name did not scroll away
    assert not pg.errors


def test_a_tall_window_shows_the_whole_menu_with_nothing_to_scroll(browser, site):
    pg = rail(browser, site, 1200, 1400)
    m = pg.evaluate(MEASURE)
    assert m["scroll"] <= m["client"] + 1, m
    assert m["lastBottom"] <= m["win"], m
    assert not pg.errors


@pytest.mark.parametrize("height", [768, 700, 650])                      # the window of a laptop: the menu is tighter, so the whole of it, Help and the version too, is in view without scrolling
def test_a_laptop_window_shows_the_whole_menu(browser, site, height):
    pg = rail(browser, site, 1366, height)
    m = pg.evaluate(MEASURE)
    assert m["scroll"] <= m["client"] + 1 and m["lastBottom"] <= m["win"], m
    assert not pg.errors
