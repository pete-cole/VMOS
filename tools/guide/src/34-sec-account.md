title: Security: Passwords & backups
group: Security and Vulnerabilities
lead: Change your two passwords, make an encrypted backup, and restore from one.

![Passwords & backups](shot:60-vuln-passwords)

## Lock the vault

Press **Lock vault now** to seal everything at once. The page reloads at the unlock screen and the **volume password** is needed to open it again. Nobody can sign in at the portal while it is locked.

## Change a password

The **volume password** unlocks your data. The **admin password** approves anything that changes policy. They **must be different**. If you lose a password it cannot be recovered, because the data is encrypted with a key made from them. Keep both somewhere safe. To stop being asked for the admin password for a while, see [Admin and lock windows](topic:windows).

1. Press **Change volume password** or **Change admin password**.
2. Type the **current** password, then the **new** one twice.
3. Press the save button (type the admin password where asked). A message says it worked. After a volume password change, use the new one next time you unlock.

## Back up

Only what changed since the last backup is copied, and it is copied **encrypted**. VMOS also does this weekly by itself.

1. Press **Back up now**.
2. When it finishes it says how many changed blocks were backed up, and which machines were **left out because they are private to their owners** (back those up from their own side or keep their recovery code safe).
3. The list shows each backup with its date and size.

!!! warning "A backup is a chain"
    Each backup contains only what changed since the one before. **Keep every set, starting from the first one.** Copy them somewhere else too, such as another disk: a backup on the same server does not survive losing the server.

## Restore from a backup

Restoring replaces the whole vault, so it is done from a terminal on the server, not from the browser.

1. Press **How do I restore from a backup?**
2. The box shows the exact commands for your real backup names, oldest first. They stop VMOS, rebuild the vault into a new folder, swap it in and start VMOS again.
3. Run them on the server. You are asked for your **volume password**. The old vault is kept as `vault-old` until you delete it.
