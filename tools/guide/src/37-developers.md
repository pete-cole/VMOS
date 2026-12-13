title: Developers
group: System and help
lead: Try out changes in a safe preview before they go live, publish them with one click or reject them, and go back to an earlier version if something goes wrong.

The **DEV** button at the top right, next to **APP**, opens this page. It is for administrators only, and it asks for the **admin password** every time you open it (it stays open for 20 minutes after you last used it, and **Lock this page** closes it at once).

## How a change reaches your site

1. Changes to VMOS are **never made live by themselves**. When there is something new, it is put on GitHub as a **preview**, not as the live version.
2. You are told to run one command on the server. It brings the preview onto the **Hot Staging Zone**: a second copy of VMOS with the word **PREVIEW** written across every page, so nobody can mistake it for the real thing.
3. You try the changes there. If you find a problem, you report it, and a corrected preview replaces the old one.
4. When you are happy, you press **Push to GitHub** on this page. The preview becomes the live version, and the server updates itself.
5. If you are **not** happy and do not want the changes at all, you press **Reject these changes**. The preview is thrown away, and the Hot Staging Zone goes back to being a copy of the live site. Nothing live changes.
6. If a problem shows up later, you **go back** to one of the last four versions.

![The Developers page](shot:37-developers)

## Look at the preview

The command to run on the server is:

```
cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan
```

It is the same command you already use to update VMOS. When it finishes, open the **Developers** page.

**Waiting for your approval** describes the preview in plain words: what it is called, what was added or changed, how many files it touches, and a picture of each page it changed. Press a picture to see it larger.

### The Hot Staging Zone

1. The first time, press **Copy the live site into it**. This gives the preview a copy of your people, roles, settings and the list of machines, so the screens look like yours. It takes a few seconds.
2. Press **Open the Hot Staging Zone**. It opens in a new tab on its own address (port 8444 on the same computer). Your browser warns about the certificate, exactly as it does for the live site: choose **Advanced**, then **Continue**.
3. Unlock it with the **same volume password** as the live site.
4. Use it. **PREVIEW** is written diagonally over every page in a see-through red, so you can read everything underneath, and a small label in the corner says *Hot Staging Zone · Preview*. Clicks go straight through it.

!!! note "What the Hot Staging Zone is, and is not"
    * **Machines start empty.** The list of machines is copied, but never what is inside them. Each one gets a new, blank disk of the same size. Machines that belong to a person (private ones) are left out, because only their owner can open those.
    * **Nothing you do there reaches the live site.** It has its own folders, its own port, its own cookies and no connection to the machine network or the phone app. You can create, delete and break things.
    * **It has no GitHub key** and cannot publish. Publishing only works from the live site.
    * Press **Copy the live site into it again** whenever you want a fresh copy.

## Publish

1. On the live site, open **Developers** and check the preview under **Waiting for your approval**.
2. Press **Push to GitHub**. A window explains what will happen.
3. Tick **Do you approve of and agree to publish all changes**. **Publish** stays grey until you do.
4. Press **Publish**.

![The Publish window](shot:37-publish)

The exact preview you reviewed is sent to GitHub, then the server installs it, as if you had run the command yourself. A list of steps shows the progress. At the end **the site restarts**: everyone is signed out and the vault locks, so you unlock it again with the volume password. The page reloads by itself.

!!! warning "Before you publish"
    * **Shut down any machine that is awake.** Restarting the site would switch it off with no warning, so the page will not publish until you do. Frozen machines are fine.
    * **Publishing waits** while a machine is being handed to a person, files are being written into a machine, or patches are being installed.
    * The preview must be the one you looked at. If a newer preview arrived after you opened the page, or the live site is not on the newest version, the page says so and sends nothing. Press **Refresh** and look again.
    * Nothing is ever forced. If GitHub's main branch changed in the meantime, the push is refused.

## Reject

If you tried a preview and do not want it, you do not have to publish it and you do not have to leave it sitting there. **Reject** throws it away.

1. On the live site, open **Developers**. Under **Waiting for your approval**, press **Reject these changes**.
2. A window shows which changes you are about to throw away, and what will happen.
3. Tick **I do not approve of these changes and want them thrown away**. **Reject and delete the preview** stays grey until you do.
4. Press **Reject and delete the preview**. A short list of steps shows the progress, and then **Waiting for your approval** says nothing is waiting.

![The Reject window](shot:37-reject)

What it does: the preview is **deleted from GitHub** (the branch called *staging*), and the **Hot Staging Zone is rebuilt as a plain copy of the live version**, so the rejected changes are gone from it. Only the Hot Staging Zone restarts.

What it does **not** do: it never touches the live site, GitHub's *main* branch, your machines, your people or your settings, so you can reject while a machine is awake. You are not signed out.

!!! warning "Rejecting cannot be undone from this page"
    The preview is deleted from GitHub. If you change your mind, Claude has to prepare the changes again. If a corrected preview arrives while the Reject window is open, the page refuses and keeps the new one: it only ever deletes the exact preview you were looking at.

If the preview was built on an older version of the live site, the page says so and offers **Remove this old preview** instead. It does the same thing.

Rejecting needs the same GitHub key as publishing (see **Connect GitHub**), because deleting the preview is a change on GitHub. The Hot Staging Zone itself cannot reject: it has no GitHub key.

## Go back

Under **Versions you can go back to** is the version that is live now, and the four before it. Each one shows **when it went live**, what it called itself, **what it added or changed**, and a **small picture of the page it changed**.

1. Press **Go back to this** on the version you want.
2. The window lists what **will be undone** (every version newer than the one you chose).
3. Tick the box, then press **Go back to this version**.

The program is put back exactly as it was in that version, and the site restarts as above. **Nothing is deleted**: going back adds a new version on top, so the versions you went back from stay in the list, and you can return to them. Your machines, people and settings are **not** changed by going back; only the program is.

!!! note "The starting point is not offered"
    The list begins with the version that was installed before the Developers page existed. It is shown but cannot be chosen, because going back to it would remove the Developers page itself.

## Connect GitHub

To publish, the server needs permission to write to your VMOS repository on GitHub. You never type a GitHub password or token into VMOS.

1. Under **GitHub connection**, press **Make the GitHub key**. VMOS makes a key that works for this one repository only, and keeps it sealed in your vault. Only the public half is ever shown.
2. Open the GitHub link shown under the key. It is GitHub's *Add deploy key* page for your repository.
3. Give it a title such as *VMOS Hot Staging*, paste the key, tick **Allow write access** and press **Add key**.
4. Back here, press **Check the connection**. A green message means VMOS can read your repository, and GitHub accepts a write from this key.

**Remove the key** forgets it. Delete it on GitHub too if you no longer want it to work.

## If something goes wrong

| What you see | What it means |
|---|---|
| *The update helper is not installed on this server yet* | Run the command above once. The helper is installed by it. |
| *Make the GitHub key first…* | Do the steps under **Connect GitHub**. Publishing and rejecting both need it. |
| *The preview on GitHub is not the one you were looking at* (when rejecting) | A newer preview arrived, or someone already removed it. Press **Refresh** and look at what is waiting now. Nothing was deleted. |
| *GitHub would not let the key delete the preview branch* | The branch called *staging* is protected on GitHub. Delete it there yourself, then press **Refresh**. |
| After **Reject**, the Hot Staging Zone still shows the old changes | The rebuild did not finish (the progress card says why). Run the command above on the server: it rebuilds the Hot Staging Zone from the live version. |
| *The Hot Staging Zone is not showing these changes* | Run the command on the server, then press **Refresh** and look at the preview before you publish. |
| *The live site is not on the latest version of GitHub's main branch* | Run the command on the server, then publish. |
| *The update helper did not start* | On the server: `systemctl status vmos-devops.path`. |
| An update **did not finish** | Press **Show the details** for the log. The site keeps running its old version until the installer succeeds. |
| The Hot Staging Zone does not open | It only runs once the live site has been copied into it. Press **Copy the live site into it**. |

!!! note "Not tested against real GitHub"
    The steps above were tested with a stand-in for GitHub and for the helper. The first publish on your server is the first real one: try it with a small change.
