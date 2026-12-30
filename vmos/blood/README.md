# Yado One in Blood

The pages at `/blood`: a small part of Yado One written in [Blood](https://blood-lang.org), to compare with the Python.

| File | What it is |
|---|---|
| `conntrack.blood` | reads the firewall's connection list, field for field like `parse_conntrack` in `vmos/fw/store.py`, with its tests |
| `page.blood` | the page and its script |
| `main.blood` | the web server (127.0.0.1 only) and Blood's half of the race |
| `bin/` | the built program, so the server needs no Blood compiler |

`vmos/bloodsite.py` starts the program, stands in front of it and runs the Python half.

After a change here, with Blood 0.0.27:

    blood test
    ./build.sh                                      # not a plain `blood build`: that program does not start on Ubuntu 22.04
    python3 -m pytest tests/test_bloodsite.py      # from the top folder
