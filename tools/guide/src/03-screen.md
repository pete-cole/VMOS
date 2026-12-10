title: Screen
group: Everyday
lead: See and use the awake machine, right in your browser.

![The Screen page](shot:06-screen)

The Screen shows the display of the machine that is awake. Click inside it and use it like any computer.

## Wake a machine and use it

1. Open **Screen** from the menu.
2. If nothing is awake, pick a machine from the list and press **Start** (or **Resume** for a frozen one). Its screen appears here.
3. Click in the picture. Your mouse and keyboard now go to the machine.

## The buttons above the picture

| Button | What it does |
|---|---|
| **Ctrl+Alt+Del** | Sends that key combination to the machine (your own computer would otherwise catch it). |
| **Fit to window** | Scales the picture to the space available. |
| **Full screen** | Fills your whole screen. Press Esc to leave. |
| **Paste text** | Types text onto the machine's clipboard. Then press Ctrl+V inside the machine. Use this to move a password or a command in. |
| **Suspend** | Freezes the machine exactly as it is. |
| **Shut down** | Presses the machine's power button, so it closes its programs and turns off cleanly. |
| **Force off** | Pulls the plug. Use it only if the machine has not responded to **Shut down** within 45 seconds: anything unsaved inside is lost. |
| **Reconnect** | Re-opens the link to the display if it dropped. |

The pill above the screen shows **Helper not installed** until you install the small helper program in the machine. Install it once: it lets VMOS write files you edit while the machine is off, pass files between machines, and read which software is installed (for [Security and Vulnerabilities](topic:sec-vulns)).

## Install the helper

1. Start the machine and open a terminal (Linux) or PowerShell as Administrator (Windows) inside it.
2. Click the **Helper not installed** pill above the screen (or press **How do I install the helper?** in [Find files](topic:find-files)). A box shows the steps for Linux and for Windows.
3. Follow the steps. Wait a few seconds. The pill changes to **Helper connected**.

!!! warning "Windows"
    The Windows helper is included but has not been tested on a real Windows machine yet. Report what happens.

## If the screen does not show

* **"The screen connection dropped".** The machine may have been suspended or shut down. Press **Reconnect**. If it is no longer running, start it from [Machines](topic:machines).
* **"This machine is private".** A machine that belongs to a person is shown only to them, at the portal. You can still freeze or shut it down from here.
