title: Users and groups
group: People and access
lead: Domain users, local accounts, and which machine each person is given.

Open **Directory Services** in the menu and choose the **Users and groups** tab. It is the one place for everybody who signs in to something Yado One looks after. There are two kinds of person, and they get machines differently:

| | **Domain user** | **Local account** |
|---|---|---|
| Made in | **Domain users and groups** (the directory) | **Local accounts** (this tab) |
| Signs in to the portal with | `CORP\name` (the short domain name, a backslash, the name) and the domain password | the user name and the password Yado One gave them |
| Gets | the **domain computer** you give them | their own **private machine**, sealed with a key only they hold |
| Machine can be | only a machine that is a **computer of the domain** | only a machine that is **not** a computer of the domain |

Everyone signs in at the same address, `https://<server-ip>:8443/portal`. The address is shown at the top of the local accounts, with a copy button. The people who run Yado One use the admin console, which reaches every machine, and use a domain administrator account to sign in to the domain on a domain computer.

## Domain users and their computers

A machine is a **computer of the domain** when it has joined the domain (see [Directory](topic:directory)). Yado One binds it by itself when the machine's name in Yado One is the joined computer's name. If the names differ, open **Computers of the domain**, choose the computer in the machine's row and press **Bind**. **Unbind** takes it back.

Once a machine is a computer of the domain, **only a domain user** can be given it. Giving it to a local account is refused, and so is binding a machine that is already private to a person.

1. Make the person under **Domain users and groups → Add a user**.
2. Under the list, in **Give a user a computer**, choose the user and the computer, and press **Give computer**. Type the admin password.
3. The list now shows the computer next to the person. The small **×** on it takes the computer away, and signs the person out of the portal.

One computer each: giving a person a new one replaces the old. Several people can share one computer. The accounts that run the domain (`Administrator`, `krbtgt`, `Guest`) cannot be given a computer.

**What the person does.** They open the portal and type `CORP\name` and their domain password (just the name works too, unless a local account has the same name). Yado One asks the directory to check the password and never keeps it. The portal then shows **their computer** and starts it. They sign in to the domain on its screen with the same name and password. If their password has expired, they are told to change it first on a computer of the domain.

A wrong domain password counts towards the domain's own lock-out rule, just as at a Windows sign-in screen. If the person is switched off or deleted in the directory, or their computer is taken away, they are signed out at once and their computer is frozen.

!!! note "The directory needs its update once"
    Checking a domain password at the portal needs the directory server's newest system. If the portal says the directory needs its update, press **Build a newer system** and then **Update** in the Directory tab (see [Directory](topic:directory)).

## Local accounts

A local account has a user name, a role and their own password. The role decides their machine and what they can reach (see [Roles](topic:roles)). A person's machine has its own key that only they can open: you can build it, freeze it or delete it, but you cannot open or watch it.

### Add a local account

1. Press **Add a local account**.
2. Type a **User name** (3 to 40 letters, digits, dots or dashes; not case sensitive) and, if you like, a **Full name (optional)**.
3. Pick a **Role**. A line under it says what the role gives.
4. If the role is a browser-only (kiosk) role, **Web sites for this person** appears: tick the sites they should get and add more, one per line as `Name | address`.
5. **First password:** leave it empty and Yado One makes one, or type your own. It only gets them as far as choosing their own, and it expires in 7 days.
6. Tick **Also make a recovery code for their machine** if you want one. It is shown once, to you. Without one, a forgotten password means the machine can never be opened again.
7. Press **Add account** and type the admin password.
8. Yado One shows a box (*… is added*) with the address, user name and first password. Press **Copy the message for them** and send it privately: the first password is not shown again. A recovery code, if you made one, is shown here too. Keep it offline and do **not** give it to the person.

## What the person does

1. They open the sign-in address and type the user name and the first password.
2. They choose their own password (at least 12 characters, upper and lower case, a digit and a symbol). The machine's key is made from it, so nobody, including you, can reset it for them.
3. Their machine is built from the role's template and appears when ready.

![The person's first sign-in](shot:23-portal-first)

### Manage a local account

| Button | What it does |
|---|---|
| **Sites (N)** (browser-only roles) | Change the bookmarks in their browser. It applies the next time they open their machine; if it was frozen, it starts fresh. |
| **Build machine** | Builds their machine from the role's template (if it was not built yet). |
| **Give a machine…** | Gives them a machine you set up yourself, as long as it is not a computer of the domain (the same as **Machines → ⋮ → Assign to a person…**). |
| **New first password** | Makes a new first password. The old one stops working. Needs the admin password. |
| **Sign out** | Signs them out now and freezes their machine. |
| **Turn off** / **Turn on** | Stops them signing in, or allows it again. |
| **Remove** | Deletes the person. Yado One refuses if a machine only they could open would be lost: delete or recover it first. |

The dot beside a name shows who is signed in now and how long they have been idle.

!!! note "A machine you built by hand"
    Besides the machine built from their role's template, you can set up any machine yourself and give it to a person afterwards: **Give a machine…** here, or **Machines → ⋮ → Assign to a person…** (see [Machines](topic:machines)). A person can hold several machines. A machine that is a computer of the domain goes to a domain user instead.

!!! warning "A forgotten password"
    If a person forgets their password, their private machine cannot be opened, because their password makes its key. Only the recovery code (if one was made) can give access again: see **Recover with a code…** in [Machines](topic:machines).
