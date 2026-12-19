title: Share & network: Access rules
group: Share & network
lead: Allow or block traffic from one zone to another, for one kind of traffic, at certain times.

![Access rules](shot:33-rules)

The **grid** at the top shows what each zone may reach. Click a square to see only the rules for that pair of zones. Below it are the rule lists:

* **Your rules**, read from the top. **The first rule that matches decides.**
* **From roles**: made automatically from each role's network settings. They carry a padlock: change the role instead.
* **Built in**: Yado One's starting rules and the rules behind your port forwards. The port-forward rules carry a padlock (change the port forward instead). Yado One's own starting rules can be edited or removed, but if you remove one, the traffic it allowed is blocked.
* Anything no rule allows is dropped.

## Add a rule

1. Press **Add rule**.
2. Give it a **Name** that says what it does, for example *Accounts can use the file server*.
3. Choose the **From zone** and **To zone**. Leave **From address** and **To address** on *any*, or pick a saved address (a machine, a range, a network or a web name made on [Objects](topic:net-objects)).
4. Choose the **Service**: the kind of traffic (web, file sharing, remote desktop, or a service of your own).
5. Under **What happens** choose:
    * **Allow** lets it through.
    * **Block** refuses it and tells the sender.
    * **Drop silently** says nothing, which slows scanners down.
6. Under **When**, keep *Always* or choose a schedule such as office hours. Outside it the rule does nothing.
7. Under **Where it goes**, keep *At the end of my rules* or choose *At the top*. Rules are read from the top and the first match wins.
8. A plain sentence under the form says what the rule will do. Check it, then press **Add rule** and type the admin password.

![The new-rule box](shot:34-rule-new)

## Change the rules

* In *Your rules*, use the **up and down arrows** to change a rule's priority. The search box above the list finds a rule by name.
* **Edit** changes it. The **bin** icon removes it (you are asked to confirm).
* Switch a rule **on or off** with its toggle. A rule that is off is kept but does nothing.
* Tick **Write matches to the server's kernel log** in the rule box to record each match. The rule then shows a *logged* tag, and a *matched* counter shows how many packets matched since the last change.
* Any change, including a removal, can be undone from [History](topic:net-history).

!!! note "What rules cannot control"
    Traffic between the Internet and your local network does not pass through Yado One, so a rule cannot control it. Who reaches the Yado One server from outside is decided by the server's own firewall (for example `ufw`).

Use [Test](topic:net-test) to check a rule does what you meant.
