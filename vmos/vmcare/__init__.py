"""VM Care: agentless health monitoring, alerting and (later) auto-repair for the Linux and Windows machines Yado One runs.

Nothing in here runs inside a guest. Every signal comes from outside the machine - the hypervisor's view (run state, crashes, memory), the
offline disk read the vulnerability scanner already does, SmartSecurity's behaviour view, and the patch findings. This package is built in slices:

  * catalog.py  - the catalogue of health conditions (both OSes), each with a plain-language recommended fix and, for later, whether an
                  agentless auto-fix exists.
  * engine.py   - evaluate(obs) -> [Alert]: a pure function that turns one machine's agentless observations into alerts. No I/O, fully testable.

Still to come (later slices): the collector that fills an `obs` from the live sources, the alert surface + e-mail, the page with the on/off
switch, and then the auto-repair actions (restore-point-first, in a maintenance window, reversible).
"""
from .engine import evaluate, Alert, worst_severity
from .catalog import CONDITIONS, condition

__all__ = ["evaluate", "Alert", "worst_severity", "CONDITIONS", "condition"]
