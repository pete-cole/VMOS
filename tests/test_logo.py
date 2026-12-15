"""The logo moves: the lit square hops between the nine squares, and the letters slowly pulse from white to yellow. Both stand still for people who ask their system for less motion."""
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "vmos" / "static"


def test_the_lit_square_hops_at_random_and_only_for_people_who_have_not_asked_for_less_motion():
    dom = (STATIC / "js" / "dom.js").read_text()
    assert 'prefers-reduced-motion: reduce' in dom and "function hop(" in dom and "Math.random()" in dom and "} while (n === at)" in dom       # always a different square
    assert "isConnected" in dom and "clearInterval" in dom and "document.hidden" in dom                                                       # stops when the logo is gone or the tab is hidden
    assert 'class="mark"' in dom and 'fill="var(--line)"' in dom


def test_the_letters_slowly_pulse_from_white_to_yellow_and_back_while_the_squares_keep_hopping():
    css = (STATIC / "css" / "app.css").read_text()
    assert ".brand span{--b:#fff;display:inline-block;color:var(--b);animation:vpulse 6s ease-in-out infinite}" in css
    assert "@keyframes vpulse{0%,100%{color:var(--b)}50%{color:var(--lit)}}" in css                    # white, yellow in the middle, white again, over and over: the colour only, no glow
    import re
    assert "text-shadow" not in re.search(r"@keyframes vpulse\{.*?\}\}", css).group(0) and "text-shadow" not in re.search(r"\.brand span\{[^}]*\}", css).group(0)
    assert "glide" not in css and '.brand span::after' not in css                                       # the glow that passed over the letters is gone
    assert "[data-theme=light] .brand span{--b:var(--text)}" in css                                      # on the light theme the letters start dark instead of white
    assert ".mark rect.on{fill:var(--lit)" in css and "prefers-reduced-motion:reduce" in css
