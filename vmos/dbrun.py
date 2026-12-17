"""The database service: the always-on process that runs the database server (the appliance with PostgreSQL, MariaDB and Redis). It is the directory service's runner (dirrun.py) with the
database server's own names, files and key, so everything that keeps the directory up through a locked vault, an update and a restart of VMOS keeps the databases up too.

Run as `python -m vmos.dbrun`, as the systemd unit vmos-database does."""
from __future__ import annotations

import re
from pathlib import Path

from . import dbmodel
from .dirrun import Profile, Runner, RunnerClient, RunnerError, Server, main as _main

PROFILE = Profile(name="db", vid=dbmodel.DB_VID, serial="vmosdb", subdir="database", image_re=re.compile(r"^vmos-db-[0-9]{8}-[0-9]{6}\.iso$"),
                  run_dir=lambda cfg: Path(cfg.db_run_dir), images_dir=lambda cfg: Path(cfg.db_dir) / "images", chan="org.vmos.database",
                  label="database server", svc="database service", unit="vmos-database", poss="database server's", thread="db")

__all__ = ["PROFILE", "Runner", "RunnerClient", "RunnerError", "Server", "main"]


def main(argv=None) -> int:
    return _main(argv, PROFILE)


if __name__ == "__main__":
    raise SystemExit(main())
