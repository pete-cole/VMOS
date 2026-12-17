# VMOS: how changes reach the live site

VMOS has a **Developers** page (admin password) and a **Hot Staging Zone**: a second copy of the program, on its own port with PREVIEW across every page, that runs the changes waiting for the administrator's approval. The point is that the administrator tries a change before it is live, reports bugs, and only then publishes it. Rolling back is on the same page (the last four versions, each with its date, what it changed and a picture). So is **Reject these changes**, which throws a preview away without publishing it.

## The rule

**Never push to `main`.** The administrator publishes with the **Push to GitHub** button on the Developers page, which pushes the exact commit they reviewed to `main` and then runs the update command on the server by itself.

At the end of a piece of work:

1. Run the tests that cover it (the relevant `tests/test_*.py`; `python3 -m pyflakes` on what changed; `node --check` on changed JS).
2. Commit with explicit paths (never `git add -A`). Every commit message ends with the two trailer lines from the session's attribution reminder.
3. Preview it:

       python3 tools/stage.py --title "Short name" --summary "What is different for the person using VMOS." \
           --change "One thing added or changed" --change "Another" --page home:"Home" --page machines:"Machines"

   This takes a picture of each `--page` from a real copy of the program on made-up data, writes `deploy/change.json`, commits it, and pushes to the **`staging`** branch only (the tool refuses anything else). `--no-push` and `--dry-run` let you look first. Use plain words in `--title`, `--summary` and `--change`: the administrator reads them on the page, and they are what the Rollback list shows later.
4. Tell the administrator, briefly, to press **Refresh** and then **Update the Hot Staging Zone** on the Developers page, so the preview applies, then to look at it in the Hot Staging Zone (Developers page, **Open the Hot Staging Zone**) and press **Push to GitHub** when satisfied. The button only exists once the live site has a version that has it; until then, or when its progress card says the preview needs more than the button can do (new Python packages, or changes to the installer's own files), tell them to run

       cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan

   instead.
5. If they come back with a bug: fix it, commit, and run `tools/stage.py` again. Only `staging` moves; it is replaced with the corrected preview (built on the same live `main`).
6. If they press **Reject these changes** on the Developers page, the `staging` branch is deleted on GitHub and the Hot Staging Zone goes back to a copy of the live site. Do not send that work again unless they ask; when they do, run `tools/stage.py` again (it fetches with `--prune`, so the deleted branch is not a problem).

If `git fetch` shows `origin/main` has moved (they published, or rolled back), bring your work up to date with `git merge origin/main` before the next preview. `tools/stage.py` stops and says so if it is needed.

## What not to do

* Do not push to `main`, merge `staging` into `main`, force-push anything, or cut a GitHub release unless the administrator asks for that specifically (for example when the Developers page itself is broken or not installed yet, so it cannot publish).
* Do not put ISO files, passwords, keys or tokens in the repository. The GitHub key the Developers page uses is made inside VMOS and kept in the encrypted vault; nothing here ever needs a GitHub password or token.
* Do not describe a change as tested on a real Windows, systemd or GitHub setup unless it was. The sandbox has none of them; say what was and was not exercised.

## Where things are

| Part | Files |
|---|---|
| The page | `vmos/static/js/views/developers.js`, `vmos/dev.py` (logic), `vmos/devapi.py` (web API) |
| Backup / Restore Config (the setup as one file, for a new server) | `vmos/configbak.py` (file), `vmos/dev.py` + `vmos/devapi.py` (buttons), `deploy/devops.py` (`config-read`, `config-write`: the certificate and the restart) |
| The Hot Staging Zone | `vmos/stagemode.py` (PREVIEW layer, copy of the live site), `deploy/vmos-staging.service`, `deploy/staging.sh` |
| The root helper (applies approved changes) | `deploy/devops.py`, `deploy/vmos-devops.service`, `deploy/vmos-devops.path` |
| Update button and terminal (live site only; key in the vault as `devterm:key`; needs `asyncssh`) | `vmos/devterm.py`, `vmos/devapi.py`, `vmos/static/vendor/xterm/` (xterm.js, MIT) |
| Share & network **Start here** wizard (guided, scenario based; replaces the old landing) | `vmos/fw/wizard.py` (the catalog of scenarios and the builders that turn answers into zones, rules, forwards and VPN settings), `vmos/fw/wizrun.py` (`WizardMixin` on `Firewall`: plan, apply, set-ups, actions), `vmos/fw/outside.py` (outside computers reaching the directory: rules and per-OS instructions), `vmos/fw/model.py` (`setups` in the policy), `vmos/fwapi.py` (`/api/fw/wizard`, `/api/fw/setups`, `/api/fw/outside`), `vmos/static/js/views/netwiz.js` (landing and wizard), `netsetups.js` (My set-ups and change-my-firewall), `netoutside.js` (Outside computers), `network.js` (tabs) |
| Health check and **Seclusion** for computers outside VMOS (check-in program, one-time codes, automatic cut-off, Begin Remediation) | `vmos/health.py` (the state in the vault index `oh:state`, enrolling, check-ins, verdicts, directives, `Health` is made before the firewall), `vmos/healthapi.py` (`/api/health/...` for the administrator, open `/agent/script|enrol|checkin` for the computers), `vmos/fw/posture.py` (the rules: severe cuts off at once, lesser problems get days), `vmos/fw/seclude.py` (nft table `vmos_outside`, built by the root helper from addresses only, no admin password), `vmos/fw/store.py` (`_secluded_plan`), `vmos/fw/apply.py` (`secluded`), `vmos/vuln/service.py` (`outside_ingest`, `outside_exposure`: these computers are kept as `oc-<id>` machines), `vmos/agent/` (`__init__.py` fills in and pins; `windows.ps1.tpl`, `linux.py.tpl`, `mac.sh.tpl` run on the computers), `vmos/static/js/views/netseclusion.js`, `netoutside.js`, `vmachines.js` |
| Windows machines (a Windows disc is recognised and the machine is built for it; fixed processor, one socket, Hyper-V timer help; slow-emulation notice; the Windows drivers disc, drivers added during setup, improved display; the "needs internet?" question and offline machines) | `vmos/fetcher.py` (`is_windows_disc`), `vmos/core.py` (`create_vm` adjusts and reports `adjusted`; `_machine_extras`, `update_vm`), `vmos/runtime.py` (`cpu_plan`, `kvm_usable`, `accel_note`, `build_cmd`: drivers CD on `ide.3`, `virtio-vga`, offline), `vmos/drivers.py` (the virtio-win disc: one-time download, check, kept in `images/drivers/`), `vmos/unattend.py` (setup disc: skips the Windows 11 checks and, in the specialize step, runs `vmos-drivers.ps1` which adds the signed drivers with `pnputil`), `deploy/install.sh` (KVM `ignore_msrs`), `vmos/static/js/actions.js` (new-machine question, machine settings, notices), `vmos/static/js/views/machines.js` (card: drivers bar, improved display) |
| Preview tooling | `tools/stage.py`, `tools/demosite.py` |
| Directory (your own Active Directory, Samba in an isolated appliance VM; always on, independent of vault locks and VMOS restarts) | `vmos/directory.py` (manager, jobs, watch loop), `vmos/dirrun.py` (the runner: the machine, its key, its disk; runs as the separate `vmos-directory` service), `vmos/dirstate.py` (the key wrapped by the vault, the encrypted records), `deploy/vmos-directory.service`, `vmos/static/js/dirtour.js` (the animated tour, also loaded by the Guide page `directory.html`), `vmos/dirapi.py` (web API), `vmos/dirmodel.py` (names, policy, join steps), `vmos/dirchan.py` (host-guest channel), `vmos/dirsec.py` (update/CVE and audit watching), `vmos/aptnet.py` + identical copy `tools/directory/aptnet.py` (which Ubuntu mirror and proxy the server can reach, and why not), `vmos/static/js/views/directory.js`, `vmos/fw/` (`ad` service, service machine `d1ec7000ad`), `tools/directory/` (guest image: `build.sh`, `manifest.py`, `overlay/` incl. the guest agent), `deploy/devops.py` (`dir-build`) |
| Tests | `tests/test_dev.py`, `test_devops.py`, `test_staging.py`, `test_install_staging.py`, `test_dev_ui.py`, `test_stage_tool.py`, `test_devterm.py`, `test_devterm_ui.py`, `test_configbak.py`, `test_config_ui.py`, `test_dirmodel.py`, `test_dirchan.py`, `test_dirrun.py`, `test_dir_survive.py`, `test_dirsec.py`, `test_directory.py`, `test_dir_api.py`, `test_devops_dirbuild.py`, `test_dir_ui.py`, `test_aptnet.py`, `test_fw_wizard.py`, `test_net_wizard_ui.py`, `test_health.py`, `test_seclusion_ui.py`, `test_windows_vm.py`, `test_windows_drivers.py`, `test_machine_choices_ui.py`, `test_fw_reload.py`, `test_focus_ui.py` |
| Guide page | `tools/guide/src/*-developers.md` (rebuild with `python3 tools/build_guide.py`) |
