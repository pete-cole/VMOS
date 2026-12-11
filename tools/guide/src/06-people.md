title: People
group: People and access
lead: Add the people who sign in, give them a role, and manage their access.

![People](shot:12-people)

A person has a user name, a role and their own password. The role decides their machine and what they can reach (see [Roles](topic:roles)). A person's machine has its own key that only they can open: you can build it, freeze it or delete it, but you cannot open or watch it.

Everyone signs in at the same address, `https://<server-ip>:8443/portal`. The address is shown at the top of this page, with a copy button.

## Add a person

1. Press **Add a person**.
2. Type a **User name** (3 to 40 letters, digits, dots or dashes; not case sensitive) and, if you like, a **Full name (optional)**.
3. Pick a **Role**. A line under it says what the role gives.
4. If the role is a browser-only (kiosk) role, **Web sites for this person** appears: tick the sites they should get and add more, one per line as `Name | address`.
5. **First password:** leave it empty and VMOS makes one, or type your own. It only gets them as far as choosing their own, and it expires in 7 days.
6. Tick **Also make a recovery code for their machine** if you want one. It is shown once, to you. Without one, a forgotten password means the machine can never be opened again.
7. Press **Add person** and type the admin password.
8. VMOS shows a box (*… is added*) with the address, user name and first password. Press **Copy the message for them** and send it privately: the first password is not shown again. A recovery code, if you made one, is shown here too. Keep it offline and do **not** give it to the person.

![Adding a person](shot:13-add-person)

## What the person does

1. They open the sign-in address and type the user name and the first password.
2. They choose their own password (at least 12 characters, upper and lower case, a digit and a symbol). The machine's key is made from it, so nobody, including you, can reset it for them.
3. Their machine is built from the role's template and appears when ready.

![The person's first sign-in](shot:23-portal-first)

## Manage a person

| Button | What it does |
|---|---|
| **Sites (N)** (browser-only roles) | Change the bookmarks in their browser. It applies the next time they open their machine; if it was frozen, it starts fresh. |
| **Build machine** | Builds their machine from the role's template (if it was not built yet). |
| **New first password** | Makes a new first password. The old one stops working. Needs the admin password. |
| **Sign out** | Signs them out now and freezes their machine. |
| **Turn off** / **Turn on** | Stops them signing in, or allows it again. |
| **Remove** | Deletes the person. VMOS refuses if a machine only they could open would be lost: delete or recover it first. |

The dot beside a name shows who is signed in now and how long they have been idle.

!!! note "A machine you built by hand"
    Besides the machine built from their role's template, you can set up any machine yourself and give it to a person afterwards: **Machines → ⋮ → Assign to a person…** (see [Machines](topic:machines)). A person can hold several machines.

!!! warning "A forgotten password"
    If a person forgets their password, their private machine cannot be opened, because their password makes its key. Only the recovery code (if one was made) can give access again: see **Recover with a code…** in [Machines](topic:machines).
