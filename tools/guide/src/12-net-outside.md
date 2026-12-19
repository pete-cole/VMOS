title: Share & network: Outside computers
group: Share & network
lead: Computers that are not inside Yado One but need to sign in to your Active Directory: which ones may, and exactly what to type on each.

![Outside computers: who can reach the directory, and what to type](shot:59-net-outside)

Your [directory](topic:directory) lives in a zone of its own, behind the Yado One server, so a Windows, Linux or Mac computer on your local network cannot reach it until you let it. Three things must be true for a computer to join and sign in:

1. **The firewall lets it in.** The guided set-up makes this rule: only the computers you list (recommended), or any computer on your local network, and/or the people connected through the [VPN](topic:net-vpn). Nothing else outside Yado One can reach the directory, and the directory itself cannot reach the Internet.
2. **It knows the way.** The directory's network is behind the Yado One server, so the computer needs a **route** to it through the Yado One server's address. You can add it on each computer, or once on your router.
3. **It asks the directory for the domain's names.** The directory answers only for its own domain (it is deliberately not an open resolver), so each computer sends **only** names that end in your domain to it, and keeps its normal name service for everything else. A router that can forward one domain to another server can do this for every computer at once.

Then the computer joins with the same steps as any other: see [Directory](topic:directory).

## The guided set-up

On **Start here** choose **Computers outside Yado One need to reach Active Directory**. It asks:

* **Who needs to reach it**: computers on your local network, and/or people on the VPN (if it is switched on).
* **Which computers**: only the ones you list (name, address and kind), or any computer on your local network. Listing is safer.
* **The list**: one line for each computer. Reserve each one's address in your router, because the rule is by address.
* **Only enrolled, healthy computers** (recommended): a listed computer reaches the directory only after you [enrol](topic:net-seclusion) it, and is cut off by itself if it is not kept up to date and protected.

The review shows the rules, and the checks it will run: a listed computer **can** reach the directory, a computer that is not listed **cannot**, and the directory server cannot reach the Internet. If you have no directory yet, the card says so and points to the Directory page.

## What to type on each computer

The **Outside computers** tab shows, with your real addresses filled in and a Copy button on every box, the steps for **Windows** (a route, a name rule, a check, then `Add-Computer`), **Linux** (a route that survives a restart, a name rule for systemd-resolved, a check, then the join script), **Mac** (a route kept by the network settings, a resolver file for the domain, a check, then `dsconfigad`) and **your router** (one route and one forwarded domain for everybody). The list of computers has a **What to type** button for each, and **Add a computer** adds one (admin password) without running the wizard again.

## Good to know

* **Same address every time.** The rule is by address, so a computer whose address changes loses access. Reserve addresses in your router.
* **The way back.** If a computer is on a different network from the Yado One server, the router between them must also know the way to the directory's network, because the directory answers through the Yado One server.
* **Spoofing.** On a local network, a computer that takes another's address can use its access. Treat the list as a way to keep the rest of the network out, not as a proof of who is who.
* **Looked into only if you enrol them.** Yado One lets in exactly the computers you list. To also keep out the ones that are not kept up to date and protected, enrol each one on the [Seclusion](topic:net-seclusion) tab.
* **Untested here.** The rules are tested in this version. The steps for each kind of computer are written to the commands each system documents; try them on one computer of each kind first.
