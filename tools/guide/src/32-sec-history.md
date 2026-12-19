title: Security: Alerts & history
group: Security and Vulnerabilities
lead: The messages Yado One sent, the checks it ran, and what each patch did.

![Alerts & history](shot:58-vuln-history)

Three lists, newest first.

## Alerts

When a check finds something that was not known before, the message the administrator receives is kept here, with the time and whether the **e-mail** or **web hook** was sent or failed (and why). Alerts always appear here and as a badge on the menu. Choose what else you get on [Sources & alerts](topic:sec-sources).

## Checks

Each check shows what it did: how many machines were read, failed, skipped or asleep, and what it found, including how many weaknesses are waiting for a restart. The first check runs a minute and a half after Yado One starts, then every day. A **Quiet check of the open machine** reads only the awake machine and freezes nothing.

## Patches

When you patch a machine Yado One records what it installed and what the second reading confirmed: the weaknesses fixed, the machines restarted, the restore point made and who approved it.

Use this page to answer "did the patch really work?" and "when did this machine last get updated?".
