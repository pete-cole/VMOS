title: Developers
group: System and help
lead: Try out changes in a safe preview before they go live, publish them with one click or reject them, go back to an earlier version, update the server without logging in to it, and open a terminal on it inside the page.

The **DEV** button at the top right, next to **APP**, opens this page. It is for administrators only, and it asks for the **admin password** every time you open it (it stays open for 20 minutes after you last used it, and **Lock this page** closes it at once).

If you have set up [fingerprint approval](topic:phone-app) on your phone (Yado One VPN app 1.3 or later), the password box has an **Approve on my phone** button under it. Press it, match the two-digit number on your phone and give your fingerprint, and the page opens without the password. The password always still works. Things on this page that are risky in themselves, such as switching the terminal on, still ask for the admin password.

## How a change reaches your site

1. Changes to Yado One are **never made live by themselves**. When there is something new, it is put on GitHub as a **preview**, not as the live version.
2. You press **Update the Hot Staging Zone** on this page. It brings the preview onto the **Hot Staging Zone**: a second copy of Yado One with the word **PREVIEW** written across every page, so nobody can mistake it for the real thing.
3. You try the changes there. If you find a problem, you report it, and a corrected preview replaces the old one.
4. When you are happy, you press **Publish Live** on this page. The preview becomes the live version, and the server updates itself.
5. If you are **not** happy and do not want the changes at all, you press **Reject these changes**. The preview is thrown away, and the Hot Staging Zone goes back to being a copy of the live site. Nothing live changes.
6. If a problem shows up later, you **go back** to one of the last four versions.

![The Developers page](shot:37-developers)

## Look at the preview

When Claude has sent a preview, open the **Developers** page and press **Refresh**. **Waiting for your approval** shows the preview. A note says *These changes are not in the Hot Staging Zone yet*: press **Update the Hot Staging Zone** (the same button is in the **Hot Staging Zone** card).

The button asks the update helper to get what is waiting on GitHub, build it into the Hot Staging Zone and restart the Hot Staging Zone. It takes a short while, a progress card shows each step, and the page checks GitHub again when it is done. **The live site is not touched**, and it does not matter if a machine is awake.

Two kinds of preview need more than the button, and the progress card says so when it is the case: a preview that needs **different Python packages** than the live site, and a preview that changes the **installer's own files**. For those, run the update command on the server once (it is also under **Or run the update command on the server** on this page, and you need it the very first time, before the helper exists):

```
cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan
```

When the preview is in the Hot Staging Zone, the note goes away.

**Waiting for your approval** describes the preview in plain words: what it is called, what was added or changed, how many files it touches, and a picture of each page it changed. Press a picture to see it larger.

### The Hot Staging Zone

1. The first time, press **Copy the live site into it**. This gives the preview a copy of your people, roles, settings and the list of machines, so the screens look like yours. It takes a few seconds.
2. Press **Open the Hot Staging Zone**. It opens in a new tab on its own address (port 8444 on the same computer). If you opened this page through a public name such as `yado.one`, that name does not carry port 8444: give the Hot Staging Zone a name of its own (next section), or the link goes to the server's address on your home network instead, which works from there. Your browser warns about the certificate, exactly as it does for the live site: choose **Advanced**, then **Continue**.
3. Unlock it with the **same volume password** as the live site.
4. Use it. **PREVIEW** is written diagonally over every page in a see-through red, so you can read everything underneath, and a small label in the corner says *Hot Staging Zone · Preview*. Clicks go straight through it.

!!! note "What the Hot Staging Zone is, and is not"
    * **Machines start empty.** The list of machines is copied, but never what is inside them. Each one gets a new, blank disk of the same size. Machines that belong to a person (private ones) are left out, because only their owner can open those.
    * **Nothing you do there reaches the live site.** It has its own folders, its own port, its own cookies and no connection to the machine network or the phone app. You can create, delete and break things.
    * **It has no GitHub key** and cannot publish. Publishing only works from the live site.
    * Press **Copy the live site into it again** whenever you want a fresh copy.


### A name of its own for the Hot Staging Zone (for example staging.yado.one)

If you reach Yado One through a Cloudflare tunnel, give the Hot Staging Zone a second route of the same tunnel. It then opens from anywhere you can open the live site, with no port number and no certificate warning.

1. In Cloudflare open **Networking → Tunnels**, choose your tunnel, then **Routes → Add route → Published application**.
2. **Subdomain** `staging`, **Domain** your domain, **Service URL** `https://localhost:8444`.
3. Under **Additional application settings → TLS** switch on **Disable TLS certificate verification** (the Hot Staging Zone uses Yado One's own certificate, exactly like the route of the live site), then **Add route**. Cloudflare makes the DNS entry by itself.
4. On the **Developers** page, in the **Hot Staging Zone** card, type the name under **Hot Staging address**, press **Save**, then **Check it**. The check asks the name from this server and says in plain words what is wrong: the name does not exist yet, it reaches the live site by mistake, Cloudflare cannot reach the zone, or the certificate is not ready yet.

From then on **Open the Hot Staging Zone** and every *Open this page in the Hot Staging Zone* link use that name. The zone starts sealed: unlock it with the volume password, as you do for the live site.

!!! note "Who can reach it"
    The Hot Staging Zone starts with a copy of your live people and settings, and anyone who knows its name can reach its sign-in page, as with the live site. Its vault stays sealed until it is unlocked with the volume password. For one more lock, put **Cloudflare Access** (an email code, for example) in front of the name; the check then says the name is behind Access.

## Publish

1. On the live site, open **Developers** and check the preview under **Waiting for your approval**.
2. Press **Publish Live**. A window explains what will happen.
3. Tick **Do you approve of and agree to publish all changes**. **Publish Live** stays grey until you do.
4. Press **Publish Live** in the window.

![The Publish window](shot:37-publish)

The exact preview you reviewed is sent to GitHub, then the server installs it, as if you had run the command yourself. A list of steps shows the progress. At the end **the site restarts**: everyone is signed out and the vault locks, so you unlock it again with the volume password. The page reloads by itself.

!!! warning "Before you publish"
    * **Shut down any machine that is awake.** Restarting the site would switch it off with no warning, so the page will not publish until you do. The note at the top lists them and has a **Shut down** button that asks each one to shut down, as the Machines page does. This includes the machines the Public Preview keeps awake for its visitors. Frozen machines are fine.
    * **Publishing waits** while a machine is being handed to a person, files are being written into a machine, or patches are being installed.
    * The preview must be the one you looked at. If a newer preview arrived after you opened the page, or the live site is not on the newest version, the page says so and sends nothing. Press **Refresh** and look again.
    * Nothing is ever forced. If GitHub's main branch changed in the meantime, the push is refused.

## Reject

If you tried a preview and do not want it, you do not have to publish it and you do not have to leave it sitting there. **Reject** throws it away.

1. On the live site, open **Developers**. Under **Waiting for your approval**, press **Reject these changes**.
2. A window shows which changes you are about to throw away, and what will happen.
3. Tick **I do not approve of these changes and want them thrown away**. **Reject and delete the preview** stays grey until you do.
4. Press **Reject and delete the preview**. A short list of steps shows the progress, and then **Waiting for your approval** says nothing is waiting.

![The Reject window](shot:37-reject)

What it does: the preview is **deleted from GitHub** (the branch called *staging*), and the **Hot Staging Zone is rebuilt as a plain copy of the live version**, so the rejected changes are gone from it. Only the Hot Staging Zone restarts.

What it does **not** do: it never touches the live site, GitHub's *main* branch, your machines, your people or your settings, so you can reject while a machine is awake. You are not signed out.

!!! warning "Rejecting cannot be undone from this page"
    The preview is deleted from GitHub. If you change your mind, Claude has to prepare the changes again. If a corrected preview arrives while the Reject window is open, the page refuses and keeps the new one: it only ever deletes the exact preview you were looking at.

If the preview was built on an older version of the live site, the page says so and offers **Remove this old preview** instead. It does the same thing.

Rejecting needs the same GitHub key as publishing (see **Connect GitHub**), because deleting the preview is a change on GitHub. The Hot Staging Zone itself cannot reject: it has no GitHub key.

## Go back

Under **Versions you can go back to** is the version that is live now, and the four before it. Each one shows **when it went live**, what it called itself, **what it added or changed**, and a **small picture of the page it changed**.

1. Press **Go back to this** on the version you want.
2. The window lists what **will be undone** (every version newer than the one you chose).
3. Tick the box, then press **Go back to this version**.

The program is put back exactly as it was in that version, and the site restarts as above. **Nothing is deleted**: going back adds a new version on top, so the versions you went back from stay in the list, and you can return to them. Your machines, people and settings are **not** changed by going back; only the program is.

### Delete a version you will not need

Each earlier version also has a **Delete** button. It takes that version out of the list, with its picture, so you can no longer go back to it. It asks you to tick a box first.

Only the entry in the list goes. The live site, GitHub and your machines stay exactly as they are, and the live version itself cannot be deleted. Yado One keeps one older version in reserve, so after a delete that one takes its place in the list. Deleting is done by the update helper on the server, so the first time you use it, run `cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan` once (the **Publish Live** button does the same for you).

!!! note "The starting point is not offered"
    The list begins with the version that was installed before the Developers page existed. It is shown but cannot be chosen, because going back to it would remove the Developers page itself.

## Connect GitHub

To publish, the server needs permission to write to your Yado One repository on GitHub. You never type a GitHub password or token into Yado One.

1. Under **GitHub connection**, press **Make the GitHub key**. Yado One makes a key that works for this one repository only, and keeps it sealed in your vault. Only the public half is ever shown.
2. Open the GitHub link shown under the key. It is GitHub's *Add deploy key* page for your repository.
3. Give it a title such as *Yado One Hot Staging*, paste the key, tick **Allow write access** and press **Add key**.
4. Back here, press **Check the connection**. A green message means Yado One can read your repository, and GitHub accepts a write from this key.

**Remove the key** forgets it. Delete it on GitHub too if you no longer want it to work.

## Update the server from this page

The **Update Yado One on this server** card does what the update command does, without logging in to the server. It gets the latest version from GitHub and installs it. Use it when a change is on GitHub and the server has not caught up (for example after a preview was published from another place, or after a fix you were told about).

![The Update card](shot:37-update)

1. Press **Update Yado One now**.
2. Read the window, tick **I want to update this server now** and press **Update now**.
3. A list of steps shows the progress. At the end **the site restarts**: everyone is signed out and the vault locks, so you unlock it again with the volume password.

The card shows the exact command it runs: `cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan`. It is run by the same helper that publishes and goes back, and **not** by typing it into the terminal below, because the update restarts Yado One and would cut the terminal off halfway.

The same cautions as for publishing apply: **shut down any machine that is awake first** (frozen ones are fine), and the page waits while a machine is being handed to a person, files are being written or patches are being installed. If the button is grey, the line next to it says why. It only works on the live site, not in the Hot Staging Zone.

## Public Preview: a shared sign-in for visitors

The card **Public Preview** lets you show Yado One to other people without giving them their own account. Turn it on and a person called **Preview** exists at the portal, with a password that **you** choose. Anyone you give that password to can sign in at the portal and try Yado One, and they can leave you notes.

- **Make it.** Type a password or press **Make one**, and press **Create the Previewer account and turn it on**. That is all: Preview is an ordinary person with no machine yet. To change the password later, type a new one and press **Set password**.
- **Give it a machine.** On the [Machines](topic:machines) page, open the menu of any machine of yours and choose **Assign to Preview**, then type your admin password. Visitors who sign in as Preview find that machine at the portal, start it and use it. Unlike assigning a machine to a person, this does **not** lock the machine away: it stays yours, so you can still open it, back it up and roll it back, and visitors can use it but cannot delete it, give it away or remove its restore points. The card shows it under **Its machines**, and the machine shows a **Given to Preview** label. To end it, choose **Take back from Preview** in the same menu: whoever is signed in as Preview is signed out, and nothing inside the machine changes. A machine that already belongs to a person, a template and a domain computer cannot be given.
- **A given machine resets itself.** The moment you give a machine, Yado One takes and protects a restore point of it exactly as it stood. From then on, that machine goes back to that restore point on its own, about every 24 hours (stopping it first if it is awake), whether or not anyone has visited since. This is fixed and not a setting: it is what keeps the Public Preview from slowly filling up with whatever visitors leave behind, and it means everyone who tries the machine finds it roughly as you left it, not as the last visitor left it. The card says so under **Its machines** whenever a given machine is listed. **Take back from Preview** stops the resets for that machine (the restore point itself is kept, like any other); giving it again later starts a fresh 24-hour cycle from a new restore point taken at that moment.
- **Switch it on and off.** **Turn off** signs every visitor out at once and stops anyone signing in. The account and its machines are kept, so **Turn on** brings it back. While it is on, the Home page shows *Welcome to Yado One Public Preview* next to the greeting, with a **Leave Comments / Recommend Improvements** button beneath it.
- **It is hidden, and its console is a limited one.** Preview does not appear in [Directory Services](topic:directory) or in the lists of people, and you cannot edit or delete it from there. After it signs in at the portal, its landing page has a link to the admin page, and that page works for it with parts locked. Everything it is not meant to touch answers **This Action is Not Allowed**, and the attempt is written to the [activity log](topic:sec-log) (once for each page every few minutes, so one curious visitor does not fill the log). Preview never gets this Developers page, the Databases page, or the lock and admin-window buttons, and it cannot change its own password: it is a shared sign-in.
- **What it can see and use.** It sees and uses **only its own machines**: the ones you gave it, and up to **three** more it makes itself on the Machines page (no larger than 16 GB of disk, 2 GB of memory and 2 processors, and no Windows). It can start them, use the screen, take and roll back restore points, find files in them and put files in. For the machines it made itself it can also delete them and give one to itself so it shows on its portal page; for a machine you gave it, it cannot. It needs no admin password for those, and every one is written to the activity log. Other people, their machines, the activity log and the phones you have paired are hidden from it. Pages about the whole site (Roles, Templates, Share and network, Security, Directory Services, System and so on) open and show the real settings, but any attempt to change one is refused. It cannot make people, roles or administrator accounts, and it is not offered a recovery code.
- **Its own phone.** If you have switched on phone access, Preview can pair its own Yado-app phone from the Phone app page (two at most) and remove it again. It never sees, changes or removes your phones, and it cannot use the VPN app or change the phone settings.
- **Revert all Previewer changes.** Signs Preview out and throws away the machines it made itself and any phones it paired. Use it after visitors have made a mess. A machine you gave it is **not** touched (it is yours: roll it back from its Restore points if visitors changed it), nor is a machine that someone else also holds, and the visitors' notes are kept. You are asked to tick a box first.
- **Set a new password.** Type one and press **Set password**. It signs everyone out and starts Preview afresh, like a revert (the old password is not stored, so the account is made again). A machine you gave it stays its machine. If you sign in as Preview in the same browser as your own console, that browser becomes Preview's console until you sign out: use another browser or a private window.

**Visitors** is the log of who signed in as Preview. It counts the **unique visitors** (the different IP addresses), the sign-ins in all and the latest one, and lists each sign-in, newest first, with the **date and time**, the **IP address** and the **place** (city, region and country). A wrong password is not a visit. Press **Download** to save the whole log as a spreadsheet file (CSV, opens in Excel, Numbers or LibreOffice; times are in UTC). Press **Delete the log** (with a tick) to clear it, or the bin on one line to remove just that one. A unique visitor is one IP address: people on the same network share one, a phone that changes network counts again, and your own test sign-ins count too. The log is kept when you revert or set a new password, it holds the newest 5,000 sign-ins, and it is yours alone: Preview never sees it.

**Where the place comes from.** Through the Cloudflare tunnel, Cloudflare tells Yado One the visitor's real address and country. For the **city and region** as well, switch on **Add visitor location headers** in Cloudflare (Rules, Settings, Managed Transforms); until then you see the country only (as long as Cloudflare's **IP Geolocation** setting is on, which it normally is). Nothing is sent to any other company. An address Cloudflare gives no place for shows as *Unknown*, one on your own network as *Local network*, one from Tailscale as *Tailscale network*, and one from the server itself as *This server*. Yado One only believes these headers on a request that arrives from the server itself (which is how the tunnel arrives), so nobody can write their own.

**Comments from visitors** are listed under the visitor log, newest first, with who sent them, the **date and time**, the **IP address** and **place** they were sent from, and whether it was a *comment* or an *improvement idea*. Press **Download** to save them all as a spreadsheet file, **Delete** to remove one, or **Delete all** (with a tick) to clear the list. Visitors write them in a window that opens on the page itself, from the Home page or from their portal page. A visitor can send a few notes an hour, up to 2,000 characters each.

This card works on the live site only. In the Hot Staging Zone you can look but not change.

## Letting visitors join the Public Preview with their own e-mail address

Sharing one password works for a handful of people. For more than that, the card **Join the Public Preview by e-mail** (below the Public Preview card) lets a visitor get in with an address of their own, no password from you needed.

- **How a visitor joins.** On the Public Preview page, a visitor types their e-mail address and is sent a link. It works **once**, and only for **15 minutes**; opening it lets them choose their own password. Nothing secret is ever e-mailed, and the page says the same thing whether or not the address has been seen before, so it cannot be used to find out who has already joined. An address that already belongs to a visitor is sent a link to set a **new** password instead (their old one stops working the moment the new one is set). The Public Preview page itself tells every visitor, plainly, that they share one demo machine that resets itself on its own and that their own e-mail access lasts the hours set below — it never claims visitors are kept apart from each other's changes, because on the one shared machine they are not.
- **A way in from the sign-in page.** When sign-up by e-mail is available, the ordinary sign-in page (`/portal`) shows a **Create a Public Preview Account** button under the **Sign in** button, so a visitor who lands there first does not need to be told the separate address. It only appears once sign-up is actually working; see the chip below.
- **What it needs.** The chip beside the card's title says **Working** or **Not working yet**. For it to work: the Public Preview itself must be on, the **Let visitors join by e-mail** switch on this card must be on, **this site's public address** must be saved below (the plain `https://` address visitors reach you at, used in the e-mailed link — never guessed from the request that happens to arrive), and a **mail account** that can send must be saved and working. Use **Send a test message** after saving the mail settings to make sure it really goes out; if nothing arrives, check the mail account's own settings with whoever runs it before assuming Yado One is at fault.
- **Allow the shared Preview password.** Switched on by default. Turn it off to stop anyone signing in with the one password everyone knows, leaving only visitors with their own e-mail address; anyone still signed in that way is signed out at once. With it off, the **Set password** field on the Public Preview card above has nothing to do — it says so there instead of offering the field, since the password it would set could no longer let anyone in.
- **Access lasts.** How long a visitor's own password keeps working once they join or last set a new one — **24 hours** by default. Past it, they are signed out and their account is quietly removed, the same as if you had pressed **Remove** yourself; getting back in needs a fresh link from the e-mail page (the "known address" path above, not a new sign-up). Set it to **0** to turn this off and let a visitor's access last indefinitely, as it always used to.
- **Visitors who joined.** Lists everyone who has joined this way, newest first, with their e-mail address and when. **Remove** deletes that one visitor's account on the spot; they can join again with a new link at any time.
- **The portal sign-in page.** A separate switch, above this card: while it is **on**, `/portal` shows the ordinary sign-in form for everyone with an account (and, when e-mail sign-up is working, the button above). Turn it **off** and `/portal` and the main address go to the Public Preview page instead, with the ordinary sign-in form reachable only by administrators at `/admin`; every ordinary account is signed out when you do this, though Public Preview visitors (the shared password and anyone who joined by e-mail) are not affected.

!!! note "If it was working and stops"
    Nothing about this needs touching when you add other features to the site, so if it stops working, the chip above the card is the fastest way to see why: the Public Preview switched off, the e-mail switch itself off, the public address cleared, or the mail account no longer able to send (check it with **Send a test message**). None of these can change by themselves; something on this page, or the mail account outside Yado One, was changed.

## Move this setup to another server

The card **Move this setup to another server** saves everything that makes this server *this* server in **one small file** on your own computer, and puts it back on a new server, so the new one is a copy and the old one can be thrown away.

**What the file holds:** the people and their passwords, the roles, the volume and admin passwords, every paired phone (so your phone still unlocks the new server with a fingerprint), the cloud hub, the VPN and the firewall settings, the GitHub key and the terminal key, the activity log, the phone app's signing key, the vulnerability settings and the server's HTTPS certificate with its authority.

**What it leaves out:** machines, templates, backups and restore points (anything large), and what only describes those machines. A role that built people's machines from a template keeps its other settings but has no template any more: pick one again on the Roles screen after you have made a new template.

### Save it

1. Press **Backup Current Config**.
2. A file called `vmos-config-<date>.vmosconf` is downloaded to your computer. The card says what went into it, and whether the certificate is in it.
3. Keep the file safe. It is locked with this server's volume password: nobody can open it without that password, but anyone who has both can become this server.

### Put it on a new server

1. Install the new server as usual ([First steps](topic:first-steps)) and make its vault with any two passwords. They are only there to get in, and they are replaced.
2. Sign in, open **Developers**, type the admin password.
3. Press **Restore Config from Backup**, choose the file and type the volume password **of the old server**. Yado One opens the file and tells you what is in it. Nothing has changed yet.
4. Tick the box and press **Replace the configuration**. The new server's own files are kept in the vault folder (`config-before-restore-…`), the certificate is installed, and Yado One restarts.
5. Unlock it with the **old** volume password (or approve on your phone). The old admin password is now the admin password here too.

!!! warning "Only one of the two at a time"
    The new server uses the old server's keys and its place on the cloud hub, so a paired phone talks to whichever of the two answers. Switch the old one off before the new one is used.

!!! note "What to know"
    * Restoring only works on a server that has **no machines yet**. It would otherwise replace the list of machines and leave their disks behind.
    * If the new server has a different address from the old one, the certificate still names the old address: a browser may warn about the name. Phones check the certificate itself, so they carry on. Run the installer with `--new-cert` if you want a certificate for the new address (phones will have to be paired again).
    * Not tried on two real servers: this was written from the program and its tests.

## A terminal on the server, inside the page

The **Terminal on this server** card opens a black box with light blue text **inside this page** (not in a new window or tab), connected to the Ubuntu server Yado One runs on. Use it to run commands, look at logs or fix something without a separate SSH program.

![The terminal inside the Developers page](shot:37-terminal)

It is **off until you switch it on**, and it takes four steps, once:

1. **Add the key to your Ubuntu login.** Press **Make the terminal key**. Yado One makes a key and keeps it sealed in the encrypted vault. The private half is never shown, not even to you. Copy the command that appears and run it on the server, signed in as the login you want to use. It adds one line to that login's `~/.ssh/authorized_keys`.
2. **Say which login, and the SSH port.** The login is your own Ubuntu login (the one that owns Yado One). The port is usually 22. Press **Save**. *root* is not allowed.
3. **Check the connection.** Yado One signs in once to see that everything is right, and shows *Connected as … on …* in green. If not, it says what is wrong in plain words.
4. **Switch the terminal on.** It asks for the admin password once. After that, **Open the terminal** opens the box.

Inside the terminal you are signed in already; nothing asks for a password. Commands that need `sudo` ask for **your Ubuntu password**, which you type yourself. Yado One never sees it.

!!! note "How it is kept safe"
    * **Off until you switch it on**, and switching it on needs the admin password and a connection check that works.
    * The key line begins with `restrict,pty,from="127.0.0.1,::1"`: the server only accepts it **from the server itself** (Yado One opens the connection), it can **only open a terminal**, and it **cannot forward ports**. Nobody can use the key from another computer, even if it leaked.
    * Yado One checks that it is talking to **your own server's** SSH key before it sends anything.
    * **One terminal at a time.** Opening a new one closes the old one.
    * It **closes by itself after 15 minutes** without typing, when you press **Lock this page**, when you sign out of the console, or when you switch it off.
    * The **Activity log** gets a line each time a terminal is opened or closed, with who, from where and for how long. What you type and what appears on screen is **not recorded**, so do not type secrets into it that you would not want on your screen.
    * It works from **anywhere you can sign in as the administrator** (the home network, Tailscale or the VPN), the same as the rest of this page.
    * It is **never available in the Hot Staging Zone**: a preview must not be able to open a shell on the server. You can only try it on the live site.

**Switch the terminal off** closes any open terminal at once and needs no password. **Remove the key** forgets the key. Delete the line from `~/.ssh/authorized_keys` on the server too if you no longer want it to work. Changing the login, the port or the key switches the terminal off, and you check and switch it on again.

!!! note "Needs one extra program"
    The terminal uses a small SSH program library (*asyncssh*). The update command installs it by itself.

## If something goes wrong

| What you see | What it means |
|---|---|
| *The update helper is not installed on this server yet* | Run the update command (above) on the server once. The helper is installed by it. The **Update the Hot Staging Zone** button stays grey until then. |
| *Make the GitHub key first…* | Do the steps under **Connect GitHub**. Publishing and rejecting both need it. |
| *The preview on GitHub is not the one you were looking at* (when rejecting) | A newer preview arrived, or someone already removed it. Press **Refresh** and look at what is waiting now. Nothing was deleted. |
| *GitHub would not let the key delete the preview branch* | The branch called *staging* is protected on GitHub. Delete it there yourself, then press **Refresh**. |
| After **Reject**, the Hot Staging Zone still shows the old changes | The rebuild did not finish (the progress card says why). Run the command above on the server: it rebuilds the Hot Staging Zone from the live version. |
| *The Hot Staging Zone is not showing these changes* | Press **Update the Hot Staging Zone**, and look at the preview before you publish. If the progress card says the preview needs more (packages or installer files), run the update command on the server instead. |
| *The live site is not on the latest version of GitHub's main branch* | Run the command on the server, then publish. |
| *The update helper did not start* | On the server: `systemctl status vmos-devops.path`. |
| An update **did not finish** | Press **Show the details** for the log. The site keeps running its old version until the installer succeeds. |
| The Hot Staging Zone does not open | It only runs once the live site has been copied into it. Press **Copy the live site into it**. |
| The Hot Staging Zone does not open from `yado.one` | The public name only carries the main port. Give the zone a name of its own (see *A name of its own for the Hot Staging Zone*), or use the link on the page, which then goes to the server's address on your network, or open `https://<the server's address>:8444/admin` from a computer on that network. |
| **Publish Live** is grey | The line next to it says why. Most often a machine is awake (see the note at the top, with its **Shut down** button), or the Hot Staging Zone is not showing the waiting changes yet. |
| The **Update Yado One now** button is grey | The line next to it says why: a machine is awake, the helper is not installed, or an update is already running. |
| *Make the terminal key first.* | Start at step 1 under **A terminal on the server**. |
| *This server did not accept the terminal key for …* | The line from step 1 is not in that login's `~/.ssh/authorized_keys` on the server, or the login is spelled differently. Run the command from step 1 again, signed in as that login, then check again. |
| *What answered is not this server* | The SSH identity Yado One found does not match the one in `/etc/ssh` on this server. Nothing was sent. Do not go on unless you know why. |
| *Nothing is listening for SSH on port …* | The SSH server is not installed or not running: `sudo apt install openssh-server`. Or the port number is not the one it uses. |
| *The SSH library Yado One needs for this is not installed yet* | Press **Update Yado One now** (or run the update command) once. It installs it. |
| The terminal does not open in the Hot Staging Zone | By design. Open the Developers page on the live site. |
| The terminal closed by itself | Read the grey line under it: usually 15 minutes without typing, or the page was locked. Press **Open a new terminal**. |

!!! note "Not tested against real GitHub or a real SSH server"
    The steps above were tested with a stand-in for GitHub and for the helper, and the terminal with a stand-in SSH server. The first publish, the first update from the button and the first terminal on your server are the first real ones: try each with something small (for example, in the terminal, `whoami`).
