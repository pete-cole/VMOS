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
| **Keyboard** | On a phone or tablet: opens the phone's own keyboard so you can type into the machine, and a thin strip of keys above the picture that phone keyboards lack (Esc, Tab, Ctrl, Alt, Win, Shift, the arrows, Home, End, Page Up and Down, Delete, Enter and F1 to F12). Tap Ctrl, Alt, Shift or Win once for the next key only (Ctrl and C for copy), twice to keep it held, a third time to let go. Tap Win twice for the Windows key on its own. The **Paste** key types what is on the phone's clipboard into the machine (hold it for a box to paste into), and Ctrl then V does the same. The **×** at the left of the strip hides it. Not shown on a computer. |
| **Full screen** | Fills your whole screen. Press Esc to leave. Where the browser cannot do that (the phone app, for example), the machine fills the whole window instead, with an **Exit full screen** button at the top right; the phone's back button leaves it too. |
| **Suspend** | Freezes the machine exactly as it is. |
| **Shut down** | Presses the machine's power button, so it closes its programs and turns off cleanly. |
| **Force off** | Pulls the plug. Use it only if the machine has not responded to **Shut down** within 45 seconds: anything unsaved inside is lost. |
| **Reconnect** | Re-opens the link to the display if it dropped. |

## Pasting from your computer

Copy something on your own computer, click the machine's screen and press **Ctrl+V** (⌘V on a Mac). VMOS **types** the text into the machine, key by key. That works in any machine, in any program, and even at a login screen, and nothing has to be installed in the machine. There is no button for it on a computer.

* **Copying inside the machine still works.** If you press Ctrl+C (or Ctrl+X) inside the machine, the next Ctrl+V goes to the machine, so pasting there works as on a real computer. Coming back to this page from another window puts Ctrl+V back to pasting from your computer.
* **Nothing to type?** If your computer's clipboard holds no text or file (a picture, say), Ctrl+V goes to the machine. If it holds files, they are sent into the machine instead (see below).
* **Choosing for yourself.** **Ctrl+Shift+V** (or Shift+Insert) always types your computer's clipboard. **Ctrl+Alt+V** always sends a real Ctrl+V to the machine.
* **It is typing.** The machine sees keystrokes, so it needs to be ready for text (a text box has the cursor in it). A small box over the screen shows the progress, with **Stop** (or press **Esc**).
* **Long text.** More than 3,000 characters asks you to confirm first; more than 100,000 is refused.
* **Speed.** Normal is fast. If a program drops letters, press **Ctrl+Alt+Shift+V**: it opens a box to paste or type into, where you can choose **Slow**.
* **Keyboard layout.** VMOS assumes the machine uses a US keyboard layout. Curly quotes and long dashes are typed as plain ones. Letters that are not on a US keyboard are sent as Unicode where the machine understands it, and VMOS tells you how many there were.
* **On a phone** there is no Ctrl+V key: open **Keyboard** and use the **Paste** key in the strip, or tap Ctrl and then V. The box opens by itself if the phone will not hand over its clipboard.
* **Caps Lock** is handled for you.

## Sending files into the machine

**Drag files from your computer onto the machine's screen**, or **copy files** in File Explorer or Finder and press **Ctrl+V** (⌘V on a Mac) over the screen. Nothing has to be installed in the machine.

* **Where they appear.** VMOS puts the files on a small disc and plugs it into the running machine as a **CD drive called VMOS_DROP**. In Windows, open File Explorer and look for the DVD drive. In Linux, the drive usually appears in the Files program by itself; if it does not, mount it (`sudo mount /dev/sr0 /mnt`). Copy the files out of it where you want them. File names are kept as they are, except that characters Windows does not allow are replaced with an underscore.
* **It is a drop, not a shared folder.** The drive is read-only. A new drop replaces the previous one. The drive disappears when the machine is frozen, locked or shut down, so copy out what you need first.
* **Limits.** Up to 200 files and 512 MB in all for each drop. Folders are left out (send a folder as a zip file). The files are held in the server's memory until the machine stops, which is why the total is limited.
* **Who can do it.** The machine has to be awake and its screen showing. An administrator cannot send files into a private machine; its owner can.
* **Audit log.** Every drop is recorded: who sent it, to which machine, and each file's name, size and a fingerprint.
* **On a phone** there is no drag and drop, and the phone app cannot pick files for this. Use a computer to send files in.
* If a drop is refused you are told why (the machine is not awake, too big, the screen is not connected) and nothing is left behind.

## The optional helper

A green **Helper connected** pill appears above the screen only if you have put the optional helper program in the machine. You do not need it for anything above, for file editing, for checking or for updating Linux. It adds two things: installing Windows updates from VMOS, and sending files out of a machine while it is running. Help has the steps (**About the optional helper**).

## If the screen does not show

* **"The screen connection dropped".** The machine may have been suspended or shut down. Press **Reconnect**. If it is no longer running, start it from [Machines](topic:machines).
* **"This machine is private".** A machine that belongs to a person is shown only to them, at the portal. You can still freeze or shut it down from here.
