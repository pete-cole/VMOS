"""Entry point of the root helper:  python -m vmos.fwapply   (started by vmos-fw.service)."""
from .fw.apply import main

if __name__ == "__main__":
    main()
