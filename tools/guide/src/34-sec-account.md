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

Only what changed since the last backup is copied, and it is copied **encrypted**. Yado One also does this by itself **once a week**. If a weekly backup is interrupted (the server restarts in the middle of it, say), Yado One waits six hours before trying again, so restarts cannot pile up one unfinished backup after another. It also refuses to start a backup that would leave the disk almost full, and says so in the Activity log.

1. Press **Back up now**.
2. When it finishes it says how many changed blocks were backed up, and which machines were **left out because they are private to their owners** (back those up from their own side or keep their recovery code safe).
3. The list shows each backup with its date and size. One that says **unfinished** was stopped half way; what it saved is not lost, it is merged into the next backup.

!!! warning "A backup is a chain"
    Each backup contains only what changed since the one before, so the sets are used together, oldest first. Yado One keeps **the last two weeks** by itself: once a set is older than two weeks it is merged into the next one and removed, so the oldest set that stays always holds everything before it. Nothing is lost that way, and the folder stops growing without end. **Keep every set that is in the list.** Copy them somewhere else too, such as another disk: a backup on the same server does not survive losing the server.

## Restore from a backup

Restoring replaces the whole vault, so it is done from a terminal on the server, not from the browser.

1. Press **How do I restore from a backup?**
2. The box shows the exact commands for your real backup names, oldest first. They stop Yado One, rebuild the vault into a new folder, swap it in and start Yado One again.
3. Run them on the server. You are asked for your **volume password**. The old vault is kept as `vault-old` until you delete it.
