title: Test plan
group: Testing
lead: A checklist of things to try, and exactly what to report.

Do these in order. Tick each when it works. If it does not, note the **page**, what you did, what you expected and what happened (**a screenshot helps**).

## 1. Start

* [ ] Open the portal address and get past the certificate warning. ([Start here](topic:index))
* [ ] Unlock with the volume password after a restart. ([Sign in and unlock](topic:signin))
* [ ] System shows no red lines. Run the **self-test**: it says everything works. ([System](topic:system))
* [ ] The **Guide** and **How to use this page** links at the top right open this guide.

## 2. Machines

* [ ] Create a Linux machine from a downloaded system. Install it, press **Installation finished…**, start it. ([Machines](topic:machines))
* [ ] Use the screen, paste text and use full screen. ([Screen](topic:screen))
* [ ] Check the machine for weaknesses with **Check now** (nothing is installed in it), edit a file in a switched-off machine and start it to see the change, and paste text from your computer into the screen.
* [ ] Suspend and resume. Shut down and start.
* [ ] Make a restore point, change something, restore, and see it come back. ([Restore points](topic:restore-points))
* [ ] Search for a file in a switched-off machine, preview it, edit it and send it to another machine. ([Find files](topic:find-files))

## 3. People

* [ ] Copy a machine into a template, make a machine from it, then make a role and a person. Sign in as that person at the portal, choose a password and open their machine. ([Templates](topic:templates), [Roles](topic:roles), [People](topic:people))
* [ ] Make a Browser-only (kiosk) role and sign in as that person, if the kiosk disc is built.
* [ ] Sign out and in again: the machine continues where it was.

## 4. Firewall

* [ ] Work through **Try the firewall**. ([Overview](topic:net-overview))
* [ ] Add a rule, use **Test**, go back with **History**. ([Access rules](topic:net-rules), [Test](topic:net-test), [History](topic:net-history))
* [ ] Publish a service and reach it. ([Publish](topic:net-publish))
* [ ] Put a speed limit on a machine and measure it. ([Speed limits](topic:net-limits))
* [ ] Block a category of websites for a machine and try to open one. ([Web filtering](topic:net-filter))
* [ ] Turn on a known-attackers list and **Check an address**. ([Threat blocking](topic:net-threat))
* [ ] Switch on the VPN, add a device, connect a phone with the WireGuard app and open the machine. ([VPN](topic:net-vpn))

## 5. Security and Vulnerabilities

* [ ] Press **Check now**. Open a weakness. ([Vulnerabilities](topic:sec-vulns))
* [ ] Patch one machine with one click. After the second reading it shows the proof.
* [ ] Set a weakness aside and bring it back.
* [ ] Send a test alert e-mail or message. ([Sources & alerts](topic:sec-sources))
* [ ] Make a backup, change the volume password and unlock with the new one. ([Passwords & backups](topic:sec-account))
* [ ] Open the activity log and check it is intact. ([Activity log](topic:sec-log))

## 6. Phone

* [ ] Open the portal on a phone. Sign in, start the machine and use its screen with touch.
* [ ] Every page has the how-to links visible and nothing runs off the side of the screen.

## 7. Storage

Use a drive or folder that holds nothing important.

* [ ] **Search for new drives** finds a drive you just plugged in. ([Storage](topic:storage))
* [ ] Make a pool from it with **Add storage**. Read **Show the exact commands** first.
* [ ] Make a **volume** on it, give it to a switched-off machine, start the machine and format and mount the volume with the steps from **How to use it inside a machine**.
* [ ] Make a **share**, open it from a Windows, a Mac or a Linux computer with the steps from **How to open it on a computer**, and write a file.
* [ ] Connect a real **NAS** or a cloud service with **Test it first**, and give it to a machine or share it from the server.

## What to report

1. The **page** (look at the title, or the address after `#/`).
2. What you **did**, step by step.
3. What you **expected**, and what **happened** (the exact message if there was one).
4. A **screenshot**. On System, **Copy diagnostics** adds the server details (no passwords).
5. Whether you can make it happen **again**.
