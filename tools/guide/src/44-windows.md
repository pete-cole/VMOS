title: Admin and lock windows
group: System and help
lead: Stop typing the admin password for every change, or keep this console unlocked longer, for 15 minutes up to 24 hours. Back to normal in one press.

![The top bar while an admin window is open](shot:60-window-open)

Two small timers, both started with the **key button** at the top right of every screen. The button says **Admin** when everything is normal. While a window is open it says how long is left, for example *Admin open · 14:58*.

| Window | While it is open | Normal |
|---|---|---|
| **Admin window** | Admin changes from this console do not ask for the admin password. | Every admin change asks. |
| **Lock window** | This console is not locked when you stop using it. | It locks after 15 minutes. |

The lengths are **15 minutes**, **30 minutes**, **1 hour** and **24 hours**.

## Open the admin window

1. Press the **key button** at the top right.
2. In *Admin changes*, choose how long.
3. Press **Open admin window** and type the **admin password**.

The button turns purple and counts down. Any admin change (a firewall rule, a new person, saving a file edit) now goes straight through.

!!! tip "A shortcut"
    Every time Yado One asks for the admin password it also offers **After this, stop asking for**. Choose a length there, press **Approve**, and the window opens as part of the same step.

![The password question with the length to choose](shot:62-window-prompt)

### Approve with your phone instead

If a Yado One VPN phone has [fingerprint approval](topic:phone-app) switched on, each card in the key button's box also has **Approve on my phone**. Choose the length, press it, tap the two-digit number on the phone and touch the fingerprint sensor: the window opens without the admin password. The question that asks for the admin password has the same button, **Approve on my phone instead**. A window that was opened this way is logged as opened *via phone*.

![The key button's box with the phone buttons](shot:85-phone-admin-window)

## Keep this console unlocked longer

1. Press the **key button**.
2. In *Keep this console unlocked*, choose how long.
3. Press **Keep unlocked** and type the admin password (not needed if the admin window is open).

Without it, this console locks after 15 minutes. The unlock screen then needs the **volume password**. With the lock window open it stays unlocked for the time you chose, even if you walk away.

![Both windows in one box](shot:61-window-dialog)

## Back to normal

Press the key button, then **Back to normal** on the window you want to close. This never needs a password. On the firewall screens you can also press **Back to normal** in the purple chip near the top.

## What ends a window by itself

* The time runs out.
* The system is locked (padlock or **Lock vault now**), or you sign out.
* The server restarts. Nothing is kept on disk.
* The admin window also ends if this console locks first.

## What a window does not do

* **It covers only this browser sign-in.** Another browser, or another person, is still asked.
* **Changing a password always asks**, even in a window: the volume password and the admin password.
* **Opening a window always needs the typed password**, never another window.
* **Everything is still written to the activity log.** Entries made without typing the password are marked as *window*, and opening and ending a window are logged too.

!!! warning "While a window is open, this screen can make admin changes"
    Anyone at this signed-in browser can change the firewall, add or remove people and delete machines without the password. Choose the shortest length that gets the job done, and press **Back to normal** when you finish. The 24-hour length is for a test server that nobody else can reach.

The server keeps only the admin key in memory while a window is open, never the password, and forgets it the moment the window ends.
