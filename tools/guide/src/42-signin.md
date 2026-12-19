title: Sign in and unlock
group: System and help
lead: First-time setup, unlocking after a restart, signing in as a person or administrator, and locking.

## First time: set up the vault

When Yado One is new, the first page is the setup. It takes about three minutes.

1. Open `https://<server-ip>:8443/`. The browser warns about the certificate: choose **Advanced**, then **Continue**. (To stop that warning for good on a Windows PC, see [Stop the browser warning](topic:signin).)
2. Yado One checks the server. Fix anything red first (the page shows how). Amber warnings can wait: you can fix them later under [System](topic:system).
3. Type the **setup code** printed in the terminal when Yado One was installed. It stops anyone else on your network from creating the vault first.
4. Choose the **volume password** (opens your data every time Yado One starts) and the **admin password** (approves things with consequences). They must be different and must not contain each other.
5. Tick that you understand **there is no way to recover these passwords**, and press the button to create the vault.
6. Yado One boots a tiny test machine from the new vault, then freezes and resumes it. This is a real run.
7. Press **Show me around** for the short tour, or **Go to my dashboard** to create your first machine yourself.

## After the server restarts: unlock

The vault is sealed again after every restart.

![The unlock screen](shot:21-unlock)

1. Open `https://<server-ip>:8443/`.
2. Type the **volume password** and press **Unlock**. (The admin password will not work here.)
3. People can now sign in at the portal.

If the page shows *Signing in as a person or an administrator?* follow the link to the portal.

**Or unlock with your phone.** If a Yado One VPN phone has [fingerprint approval](topic:phone-app) switched on, the page also shows **Unlock with my phone**. Press it, tap the same two-digit number on the phone and touch the fingerprint sensor. The volume password stays available the whole time: if the prompt does not arrive, press **Cancel** and type it.

![Asking the phone to unlock](shot:84-phone-unlock-code)

## Sign in at the portal

Everyone signs in at `https://<server-ip>:8443/portal`.

![The portal sign-in](shot:22-portal-signin)

1. Type your **user name** and **password** and press **Sign in**.
2. **A person** lands on their own machine. **An administrator** lands on the console. **An auditor** lands on the activity log.
3. If the portal says *This system is sealed*, the person who runs Yado One has to unlock it first.
4. If it says *This connection isn't encrypted*, do not type your password. Ask for an `https://` address.

### The very first time

1. Sign in with the **first password** you were given.
2. Choose your own password: at least **12 characters**, with upper and lower case, a digit and a symbol. It locks your machine's key, so nobody, including your administrator, can reset it for you.
3. Your machine is copied from your role's template and sealed with your key. A progress bar shows. You can leave the page open.

![First sign-in](shot:23-portal-first)

## Stop the browser warning on a Windows PC

The warning appears because Yado One made its own HTTPS certificate on the server, so no browser knows it. You can tell a PC once that it is the right one, and the warning is gone on that PC for good.

1. On the unlock or sign-in page, under the box, press **Trust this server on your PC**. (Or open `https://<server-ip>:8443/trust`.) The page works before anything is set up, and while the vault is sealed.
2. Press **Download vmos-trust.cer**. Compare the fingerprint on the page with the one the installer printed at the end, or run the command the page shows on the server.
3. Open PowerShell and paste the commands the page gives you (press **Copy**). They check the file against the fingerprint, and only then trust it. Windows asks you to confirm: choose **Yes**.
4. Close every browser window and open Yado One again. Chrome and Edge now show the padlock.

The page also shows the same steps with the mouse, how to undo it, and what to do in Firefox, which keeps its own list.

!!! note "What you are trusting"
    The installer makes a small certificate authority for this server, and one server certificate signed by it. The authority's key stays on the server, where only root can read it; the server certificate names this computer, its `.mshome.net` and `.local` names and each of its addresses. If you open Yado One with an address the certificate does not name, the page says so and shows the one command that adds it.

!!! note "A new server certificate"
    `sudo ./deploy/install.sh --lan --new-cert` makes a new server certificate (for example when the server's address changed, or to add a name: `sudo VMOS_CERT_NAMES="vmos.lan" ./deploy/install.sh --lan --new-cert`). PCs that already trust the authority keep trusting it. **Phones paired earlier check the server certificate's fingerprint, so they must be paired again.**

## Lock and sign out

| Button | What it does |
|---|---|
| **Lock** (padlock) | Locks the console or portal. In the portal your machine is frozen exactly as you left it. Type your password to carry on. |
| **Sign out** | Ends your session. Your machine is frozen and its key is forgotten. Next time you sign in it picks up where you left off. |
| **Sign out** (console, top right) | Ends this browser's console session and takes you to the sign-in page. Yado One stays unlocked and machines keep running, so it is not the same as the padlock. An administrator who signed in at the portal is signed out of the portal too. To come back, sign in again or press *Open the admin console* and type the password. |
| **Shut down** (portal) | Switches your machine off like pressing its power button. Anything not saved inside it is lost, and next time it starts from scratch. |
| **Password** | Change your own password. Your machine's key stays yours: nothing is lost. |

Your machine also freezes if you stop typing for a while. The top bar counts down (*Locks in 4:32*). The idle time comes from your role.

The operator console locks by itself after 15 minutes. To stay unlocked longer while you work on the server, open a [lock window](topic:windows) from the key button (15 minutes up to 24 hours; it needs the admin password).

![Locking](shot:20-lock-confirm)

!!! tip "Forgot the volume password"
    It cannot be recovered. If you have a backup you can restore it, but the backup needs the same volume password. See [Passwords & backups](topic:sec-account).
