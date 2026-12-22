title: The person's portal
group: System and help
lead: What a person sees after signing in: waking their machine, using its screen, and what to do when it is busy.

![A person's machine in the portal](shot:26-portal-machine)

Everything here is for people who use a machine of their own. Administrators use the [console](topic:home).

## Open your machine

1. Sign in (see [Sign in and unlock](topic:signin)).
2. Your machine appears as a card with its size (CPUs and memory). Press **Start** (or **Resume** if it was frozen).
3. Its screen appears right on the page. Click in it and use it as a computer.

If you see **Your machine is being prepared**, it is being copied from your role's template. Leave the page open: the screen appears when it is ready.

## When the system is busy

Several people's machines can be awake at the same time while the server has room for them. If it has not, you see *Waiting for room on the server* (or *Waiting for the next free slot*, when the administrator has limited Yado One to one awake machine). Your machine wakes by itself the moment there is room, and the page shows where you are in the queue. You can leave the page open. A person who has been away for a while gives up their machine to make room for you.

## Buttons above the screen

| Button | What it does |
|---|---|
| **Ctrl+Alt+Del** | Sends that key combination to your machine. |
| **Keyboard** | On a phone or tablet: opens the phone's own keyboard so you can type into your machine, and a thin strip of keys above the picture that phone keyboards lack (Esc, Tab, Ctrl, Alt, Win, Shift, the arrows, Home, End, Page Up and Down, Delete, Enter and F1 to F12). Tap Ctrl, Alt, Shift or Win once for the next key only (Ctrl and C for copy), twice to keep it held, a third time to let go. Tap Win twice for the Windows key on its own. The **Paste** key types what is on the phone's clipboard into the machine (hold it for a box to paste into), and Ctrl then V does the same. The **×** at the left of the strip hides it. Not shown on a computer. |
| **Full screen** | Fills your whole screen. Press Esc to leave. Where the browser cannot do that (the phone app, for example), the machine fills the whole window instead, with an **Exit full screen** button at the top right; the phone's back button leaves it too. |
| **Lock** | Freezes your machine and locks the page. |
| **Shut down** | Switches it off. If it does not respond, you are asked to force it off. |

*Browser only* roles get a locked-down browser with bookmarks and nothing else.

## Sending files into your machine

**Drag files from your computer onto the screen**, or copy files in File Explorer or Finder and press **Ctrl+V** (⌘V on a Mac) over the screen. They appear on a read-only **CD drive called VMOS_DROP**: open it and copy the files out (a new drop replaces the previous one, and the drive goes away when your machine is frozen or shut down, so copy out what you need first). Up to 200 files and 512 MB at a time; folders have to be zipped first. It does not work from a phone.

## If the screen drops

*The screen connection dropped* means your machine may have been frozen or the link was lost. Press **Try again**.

## Auditors

If your role is **Auditor** you land on the activity log instead: every sign-in, lock, machine start, grant and change, in order. You cannot open any machine. See [Activity log](topic:sec-log).

## Administrators

When an administrator signs in at the portal, Yado One takes them straight to the admin console: people, roles, templates, machines and the audit log. Sensitive actions ask for your admin password. The button **My machines** at the top of the console takes you back to the portal.

## The Public Preview sign-in

If the person who runs Yado One has turned on the **Public Preview**, you can join it with your own e-mail address from the Public Preview page and choose your own password there — there is no shared password to be given. Sign in at the portal as usual with that address. The top of the page says *Welcome to Yado One Public Preview*, and the button **Leave Comments / Recommend Improvements** opens a window on the same page where you can write a comment or an idea and send it. The person who runs Yado One reads them. The person who runs Yado One keeps a log of each sign-in and each comment, with the time, your IP address and the place it is in as far as it can be told. This sign-in cannot change its password here. Your landing page lists the one machine every visitor shares, which the person who runs Yado One gave to the Public Preview, and a card, **The admin page, with some parts locked**, opens the admin page: there you can try most of the pages, but you cannot make a machine of your own. Settings for the whole site can be looked at but not changed, other people's machines are hidden, and the Developers page is not available. Anything you change can be set back by the person who runs Yado One, at any time.

## The Yado One app for your computer

Under the sign-in form there may be a card, **Yado One for your computer**: a **Windows** download and an **Ubuntu** install command. The app opens straight to the sign-in page (or to the administrator console, from its **Yado One** menu), with the same sign-in, your machine, and phone approval, in a window of its own instead of a browser tab.

It is made by your own server, for your server. It only ever talks to that one server, trusts only that server's certificate authority (not your computer's whole list), opens no other website in its window, and keeps nothing between runs: closing it signs you out. When your administrator updates the server, the app offers to update itself; the update is signed by the server and checked before it is installed.

- **Install as an app (Edge or Chrome)**: the first button on the card, with nothing to download. In Microsoft Edge open the **...** menu, choose **Apps**, then **Install this site as an app**; in Google Chrome open the **three dots** menu, choose **Cast, save and share**, then **Install page as app**. Yado One opens in a window of its own with an icon in the Start menu, and you remove it in **Settings, Apps**. It is your browser in its own window, so it follows your browser's certificate rules instead of pinning your server's, and it works on Windows computers where Smart App Control is on (see the next point).
- **Windows**: download and run the installer. It installs for you only, needs no administrator rights, and appears in **Settings, Apps** to remove. No company has signed it, because your own server made it. On a computer where Windows 11's **Smart App Control** is on, Windows blocks it with the message "Smart App Control blocked an app that may be unsafe" and offers no way to allow one program: use **Install as an app** instead. Where Smart App Control is off, Windows may show "Windows protected your PC"; choose **More info**, then **Run anyway**. Making the installer pass Smart App Control needs a code-signing certificate from a company Windows trusts, which Yado One does not have.
- **Ubuntu**: paste the command into a terminal. It downloads the package from your server, checks it, and installs it with apt. Remove it with `sudo apt remove yado`.

If the card is not there, the server has not made the apps yet (this takes a few minutes after an update, once, and needs the server to use HTTPS), or you are already inside the app.
