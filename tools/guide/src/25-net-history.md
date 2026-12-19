title: Share & network: History
group: Share & network
lead: Every firewall change is kept. Go back to any of the last 30 versions.

![History](shot:45-history)

Each time you change zones, rules, publishing, objects, limits, filtering, threat blocking or VPN settings, Yado One keeps the previous version. The list shows each change with the time and what it was.

## Go back

1. Open **History**.
2. Find the line for the **change that you want to be the latest**. Going back to it returns the firewall to how it was right after that change.
3. Press **Go back to this** and confirm. Type the admin password.
4. Everything done after that point is undone. **It stays in the list**, so you can come forward again: going back is itself a change, shown as *Went back to an earlier version*.

!!! tip "Undo my last change"
    Press **Go back to this** on the line **below** your last change.

## Good to know

* Only the last **30** versions are kept.
* Going back restores the firewall's settings: zones, rules, objects, filtering, limits, threat blocking and VPN settings. It does not change machines or people.
* If a version cannot be applied (for example a machine is in a zone that no longer exists), the firewall keeps running its previous settings and the page says why, with a **Try again** button.
