"""The logo moves: the lit square hops between the nine squares, and a yellow glow passes over the letters. Both stand still for people who ask their system for less motion."""
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "vmos" / "static"


def test_the_lit_square_hops_at_random_and_only_for_people_who_have_not_asked_for_less_motion():
    dom = (STATIC / "js" / "dom.js").read_text()
    assert 'prefers-reduced-motion: reduce' in dom and "function hop(" in dom and "Math.random()" in dom and "} while (n === at)" in dom       # always a different square
    assert "isConnected" in dom and "clearInterval" in dom and "document.hidden" in dom                                                       # stops when the logo is gone or the tab is hidden
    assert 'class="mark"' in dom and 'fill="var(--line)"' in dom


def test_a_yellow_glow_flows_slowly_left_to_right_over_the_white_letters():
    css = (STATIC / "css" / "app.css").read_text()
    assert '.brand span::after{content:"VMOS"' in css and "animation:glide 5s linear infinite" in css and "@keyframes glide" in css
    assert ".mark rect.on{fill:var(--lit)" in css and "prefers-reduced-motion:reduce" in css

