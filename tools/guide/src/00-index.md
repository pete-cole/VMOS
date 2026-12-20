title: Start here
group: Start
lead: What Yado One is, how to sign in, and how to use this guide.

Yado One runs several computers ("machines") on one server. Every machine is stored as an encrypted file. **Several machines can be awake at once**, as long as the server has the memory and processors for them (there is a switch to allow only one at a time); the rest are sealed and use no memory. You work with all of it from a web browser.

## How to use this guide

* **Every screen in Yado One has a "How to use this page" link at the top right.** It opens the page of this guide for exactly the screen you are on, in a new tab. On *Share & network* and *Security and Vulnerabilities* it follows the tab you are looking at (Zones, VPN, Web filtering and so on).
* **The "Guide" button next to it downloads this whole guide as one PDF**, to read offline or print.
* The pages are written as short numbered steps. Pictures show what you should see. Orange or red notes at the top of a picture appear only when something on the server is not set up (for example WireGuard is not installed); they are not something you did wrong.

!!! tip "Setting up a new server?"
    Follow [New server: first steps](topic:first-steps). It goes from the first page to your own administrator, the cloud hub and your phone.

## Sign in

1. In a browser, open `https://<server-ip>:8443/portal` (replace `<server-ip>` with the server's address).
2. Your browser warns that the certificate is not trusted. That is expected: Yado One made its own certificate. Choose **Advanced**, then **Continue**. (To stop that warning for good on a Windows PC, see [Stop the browser warning](topic:signin).)
3. Type your user name and password.

![The sign-in page](shot:22-portal-signin)

Everyone signs in at the same address. People land on their own machine. Administrators land on the console. Auditors land on the activity log. See [Sign in and unlock](topic:signin).

!!! note "After the server restarts"
    The vault is sealed again after every restart. Until it is unlocked, nobody can sign in at the portal. The person who runs Yado One opens `https://<server-ip>:8443/` and types the **volume password**.

![The unlock screen](shot:21-unlock)

## Two passwords

| Password | What it does | Where you type it |
|---|---|---|
| **Volume password** | Unlocks all the data when Yado One starts. | The unlock screen, and when you change it. |
| **Admin password** | Approves anything with consequences: deleting, saving edits, firewall changes, sending files between machines. | A small box that appears when you press an orange **key** button. To stop being asked for a while, open an [admin window](topic:windows). |

They must be different. Neither can be recovered if lost, because the data is encrypted with a key made from them. Keep them somewhere safe.

## Find your way round

The menu is on the left (along the bottom on a phone).

![The top bar and menu](shot:19-topbar)

| Menu item | What it is for | Guide page |
|---|---|---|
| Home | Status, and what to do next | [Home](topic:home) |
| Machines | Create, start, freeze and delete machines | [Machines](topic:machines) |
| Directory Services | Your Active Directory, domain users and local accounts, and the machine each person is given | [Users and groups](topic:people) |
| Roles | What each kind of person gets | [Roles](topic:roles) |
| Templates | Copy a machine into a template, then make named machines from it | [Templates](topic:templates) |
| Screen | The awake machine's display | [Screen](topic:screen) |
| Find files | Search inside every machine, even switched-off ones | [Find files](topic:find-files) |
| Restore points | Rewind a machine's disk | [Restore points](topic:restore-points) |
| Share & network | The firewall, web filtering, threat blocking and VPN | [Start here](topic:net-start) |
| Databases | One protected database server for your programs, set up by a wizard | [Databases](topic:databases) |
| Storage | Drives, RAID pools, encrypted volumes for machines, shared folders, a NAS and cloud storage | [Storage](topic:storage) |
| Security and Vulnerabilities | Daily checks and one-click patching | [Vulnerabilities](topic:sec-vulns) |
| Performance | Which cores are busy, and what is using the memory | [Performance](topic:performance) |
| System | Is the server ready? Self-test | [System](topic:system) |
| DEV (top bar, next to APP) | Try changes in a preview, publish them, go back to an earlier version | [Developers](topic:developers) |
| APP (top bar, next to Guide) | Use Yado One on your Android phone, over Tailscale or with the Yado One VPN app | [Phone app](topic:phone-app) |
| Help | Answers to common questions | [Help](topic:help) |

The **✦** button in the top bar starts a guided tour: *Welcome* (2 minutes), *Share & network* (3 minutes) and *Security and Vulnerabilities* (3 minutes). The **moon** button switches between light and dark. The **padlock** locks the console. The **key** opens the [admin and lock windows](topic:windows).

## On a phone or tablet

The layout adapts and the screen works with touch. Use the HTTPS address. On a phone the menu moves to the bottom of the screen.

![Machines on a phone](shot:70-mobile-machines)

## If you are testing Yado One

Go to [Test plan](topic:testing) for a list of things to try and what to report, and to [Known limits](topic:limits) for what is not built yet, so you are not surprised.
