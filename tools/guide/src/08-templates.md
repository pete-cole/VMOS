title: Templates
group: People and access
lead: Copy a finished machine into a template once, then make as many new, named machines from it as you need.

![Templates](shot:16-templates)

A template is a sealed copy of a finished, switched-off machine: the system installed and the software ready. You copy a machine into a template here. From a template you make new machines, each with its own name and its own full copy of the disk. The machine you copied is not changed, and machines made later are not changed when you make another template.

## From a machine to a person

1. In [Machines](topic:machines) create a new machine (**New OS machine** on this page does the same), pick the system and install it.
2. Install the software and settings everyone should start with. **Remove anything personal**: the whole disk goes into the template and into every machine made from it, including saved passwords and browser history.
3. Shut the machine down from inside. It must be switched off.
4. Press **Installation finished** if the install disc is still attached.
5. On this page press **Copy a machine into a template**, choose the machine, name the template (for example *Mint 22 with browser and office suite*) and press **Copy into a template**. A progress bar shows while the disk is copied.
6. On the template card press **Make a machine**, type the new machine's **name** (for example *Front desk PC*), and optionally change its memory and processors. It is made switched off.
7. The new machine is listed in [Machines](topic:machines), marked *Made from* the template. Press **Assign to a person…** there to give it to someone, or, for a computer of the domain, give it to a domain user under [Directory Services](topic:directory).
8. Optional: in [Roles](topic:roles), choose **A copy of a template** and pick it, so each new person gets their own sealed copy when they first sign in.

!!! warning "The machine must be ready"
    It must be switched off, finished installing, not private and not a computer of the domain (every copy would claim the same place in the domain: copy a machine that has not joined it, and join each new machine after it is made). If none qualifies, the page says so.

!!! note "While it copies"
    Copying a disk can take a few minutes. You can leave the page; the copy goes on. One copy runs at a time, and the vault cannot be locked until it has finished, so nothing is left half done. If something goes wrong, nothing is kept and the page says what happened.

## Changing a template

A template is never started. To update one, make a machine from it, start that machine, install the updates or software, shut it down, then copy it into a **new** template (give it a new name). Point the roles at the new template and remove the old one when nobody needs it.

## Use and remove

* **Used by** shows which roles use a template. A template a role uses cannot be removed.
* **Remove template** needs the admin password. The template copy is deleted. The machine it was copied from, machines made from it, and people who already have a copy keep theirs.
* A template is not listed in Machines and is not scanned on the Security page: what is found in the machines made from it is what counts.
* Templates made with an earlier version of Yado One are machines that were marked as templates. They stay in Machines; **Remove template** only takes the mark off.
