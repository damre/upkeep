# Upkeep

A small dashboard that keeps a Debian, Ubuntu or Arch server and its Docker Compose projects up to date.

> [!WARNING]
> **Upkeep has no login of its own, by design, and it runs as root.** Anyone who can open the dashboard can control the server.
>
> Never put it directly on the internet or your local network, for example with port forwarding or a plain reverse proxy. For remote access, use a **Cloudflare Tunnel together with Cloudflare Access**: the tunnel alone does not ask anyone to log in. See [Access](#access).

- **Containers:** finds running Compose services, checks their registries and updates them within the rules you set. It edits the version in the compose file (or `.env`) when needed and leaves the rest of the file alone.
- **System packages:** installs "easy" upgrades automatically: no reboot, no restart of a running service. The rest waits for a button. [Arch](#arch) works differently.
- **Critical security fixes:** a light check every 3 hours that can install them right away, whatever the other rules say.
- **Full upgrade and restart:** upgrades all packages, removes unused ones and reboots. It does not update containers, which have their own page. After the reboot it checks that every container came back.
- **Rollback:** an update that does not start, or fails its health check, is undone.
- **Telegram and ntfy messages** for updates, failures and anything that needs you.
- **History** of every change, with old and new versions.
- **Pause button:** keeps checking, but changes nothing until you resume.

Python, FastAPI and SQLite. No build step and no JavaScript dependencies.

## Install

Needs Debian 12+, Ubuntu 24.04+ or Arch, and Docker with the compose plugin (on Arch: `pacman -Syu python docker docker-compose`). On Debian and Ubuntu the installer adds `needrestart` if it is missing, so that services restart after a library fix.

```bash
git clone git@github.com:damre/upkeep.git && cd upkeep
sudo ./install.sh
```

Run the same two steps (`git pull`, then `sudo ./install.sh`) to update Upkeep. The service runs from `/opt/upkeep`, not from the clone: it runs as root, so its code must not be writable by a normal user. Settings and history are in `/var/lib/upkeep`.

It listens on `127.0.0.1:8787` only. To open it before setting up a tunnel: `ssh -L 8787:127.0.0.1:8787 your-server`, then http://localhost:8787.

## Access

Upkeep has no login and can act as root. It therefore **refuses every tunnelled request until Cloudflare Access is configured**, and then checks the signed Access token on each request.

1. In Cloudflare Zero Trust, create a self-hosted Access application for the hostname and allow only yourself. Do this first.
2. Copy its Application Audience (AUD) tag. Put it and your team name in `/etc/upkeep/upkeep.env`, then `sudo systemctl restart upkeep`.
3. Add the hostname to your tunnel, pointing at `http://localhost:8787`.

Until step 2 is done, any program running on the server itself can reach the dashboard. Afterwards those need a token too.

## Adding projects

Add a folder, which is scanned for compose files up to five levels deep, or a single compose file. You can add as many as you like. Upkeep also lists running Compose projects it does not monitor yet, and you can ignore any project it finds.

- Projects started with several compose files are updated with the same files.
- Only running services are updated. Stopped ones are listed but left alone.
- Images built on the server are not updated.
- If you edit an image in a compose file and have not applied it yet, Upkeep says so and leaves that service alone until you run `docker compose up -d` or undo the edit.
- Private registries work with logins stored by `docker login`, for the owner of the project folder or for root. Credential helpers are not supported.

## Schedule

All schedules use cron format and the server's time zone.

| What | Default |
|---|---|
| Containers and packages | 04:30 every day |
| Critical security fixes | every 3 hours, at a quarter past |
| Full upgrade | off. Sunday at 03:00 once switched on |

System packages can have their own schedule, and so can each folder, project and image. Automatic updates are installed right after the check, and there are separate switches to turn them off for containers, easy packages and critical fixes. With the switch for critical fixes off, the check still runs and sends you a message.

## Pausing

**Pause** in Settings stops every change, automatic or by button: nothing is downloaded, installed, deleted or restarted, **not even critical security fixes**. Checks and messages continue, and you still hear about critical flaws. A container update that is already running is finished first, and so is a package installation. After you resume, automatic updates start with the next scheduled check.

## Rules

Each setting can be global, or set per folder, project or image. The most specific one wins.

| Rule | Installs automatically |
|---|---|
| Notify only | Nothing |
| Rebuilds | The same version, rebuilt |
| Patch | 1.2.3 → 1.2.4 |
| Minor and patch (default) | 1.2.3 → 1.3.0 |
| Everything except major | As above, plus new builds whose version is unknown |
| Always | Everything, including major versions |

A **lock** is a hard limit that applies to the buttons too: stay on this major version, stay on this minor version, or never update. Databases start locked to their major version, and images pinned by digest start fully locked.

Tags such as `latest` have no version, so Upkeep compares the version labels inside the images. If those do not help, it looks for the numbered tag that is the same image. If that fails too, it is a "new build", which only **Everything except major** and **Always** install by themselves. An unknown version could still turn out to be a major one.

There are also a waiting time in days, counted from when Upkeep first sees a version, and a filter for tags. The first check of a new folder only looks; automatic updates start with the next scheduled check.

If an updated container does not stay up, or fails a health check it passed before, Upkeep restores the compose file and the old image, and does not try that version again by itself. Smaller updates that its rules allow are still installed. Copies of the files it edits are kept for 90 days. **A rollback cannot undo changes an app made to its database**, so keep backups. Copies of edited files are in `/var/lib/upkeep/backups`.

The replaced image is deleted as soon as the new version works, unless a container still uses it or it carries another tag. Updates are skipped when free disk space drops below a limit (5 GB by default). **Clean up now** also deletes other untagged images that no container uses. Volumes are never deleted.

## System packages

A package is "easy" when installing it needs no reboot, restarts no running service, and brings in nothing that does. You can list packages that should never count as easy. The dashboard shows why each of the others is waiting.

A full upgrade runs `apt-get dist-upgrade`, removes unused packages, clears the package cache and refreshes snaps if there are any. It shows first what would be removed, and stops if that list grows. Packages that only become unused during the upgrade, such as an old kernel, are kept and listed the next time. Containers are not updated, but upgrading Docker itself may restart them.

## Restarting

Upkeep only restarts the server when you ask for it, or during a [scheduled full upgrade](#scheduled-full-upgrade) if you switch that on. A restart is held, and you get a message, while a listed service is running (such as a backup), packages are being installed, or a program has asked systemd to prevent it. **Restart anyway** overrides that. Open SSH sessions are shown as a warning and do not hold it. No other action can start during a full upgrade or restart.

### Scheduled full upgrade

Off by default. It upgrades all packages like the button does, and then restarts only for a new kernel or when services still use old libraries, unless you choose **Restart every time**. You get a message before the restart, and another once the containers are back.

- If something on the list above is running, such as a backup, it waits up to two hours, both before upgrading and before restarting. After that it skips the upgrade or holds the restart, and tells you.
- It is skipped while Upkeep is paused, and stops if the upgrade would remove a package that is still in use.
- If the server was off at the scheduled time, that run is dropped, so it never restarts at an unexpected hour.
- On Arch it only sends a reminder.

**If the server does not come back, Upkeep cannot tell you.** Choose a time when someone can reach the machine, and let an outside service watch one of your addresses.

## What counts as critical

The installed version is affected, the new one is not, and the flaw is one of:

- rated critical (CVSS 9 or more, or by the distro or vendor)
- on CISA's list of vulnerabilities known to be exploited
- rated high (CVSS 7 or more) on a system in your **exposed** list, such as nginx, SSH, OpenSSL or Docker. A kernel on that list counts whenever it comes from the distro's security archive or fixes one of its advisories.

These installs ignore rules, waiting times and the automatic-update switches. They respect locks, never cross a major version, and **never restart the server themselves**: a kernel fix is installed, and you are told that it is not active until you restart. Other services may restart, and a Docker Engine fix can restart containers.

Limits: container detection relies on advisories the project publishes on GitHub, and on the image saying which version it is. Flaws in an image's base system are not checked. The Rules window of each image shows what is being compared.

**What leaves the server:** package names and versions go to OSV.dev (not on Arch, where the whole tracker and the news are downloaded), project names to GitHub's API, and image names to their registries. The CISA list is a plain download. If you turn on Telegram or ntfy, the messages contain the server's name and what was updated.

## Arch

Containers work the same as elsewhere. Packages do not, because Arch does not support upgrading some packages and not others:

- **Nothing is installed automatically**, including critical fixes. You get a message, and use **Full upgrade and restart**.
- Before the upgrade you see which packages it replaces, and the news from archlinux.org since your last one. Some upgrades need manual steps, so read it.
- Upkeep warns you when the news cannot be read, and when your mirror is more than three days behind. It sees exactly what your own mirrors and repositories in `pacman.conf` offer.
- Checks use a separate copy of the package lists, so they never leave the system half refreshed.
- The upgrade installs the keyring first, then everything else, and trims the package cache if `pacman-contrib` is installed. If pacman has a question that is not safe to answer with its default, it stops.
- Upkeep lists `.pacnew` files to merge and services that still use old libraries. It does not remove orphans or update AUR packages.
- **The list of known flaws is far from complete.** Arch's own security tracker is only partly kept up to date. Upkeep adds the advisories of projects such as Docker, but upgrade regularly whether or not something is marked critical.

Derivatives such as Manjaro are not supported. When an upgrade brings a new Python version, Upkeep rebuilds its own environment the next time it starts, which needs internet access.

## Notifications

Use either or both, and set them up in Settings:

- **Telegram:** create a bot with [@BotFather](https://t.me/BotFather), send it a message, then enter its token and your chat ID.
- **ntfy:** enter a topic, and subscribe to it in the [ntfy](https://ntfy.sh) app. It uses ntfy.sh unless you enter your own server. On ntfy.sh anyone who knows the topic can read the messages, so pick a long random name or protect it with an access token.

### Restart button

Off by default, with a switch for each service. Messages about a needed or held restart get a **Restart now** button. It follows the same rules as the button in Upkeep: it waits for the current job, and is held while a backup or another listed service is running. It works once, only until the server restarts and for one day at most. A newer message replaces it. Upkeep listens only while a button is waiting, and nothing has to be open to the internet.

- **Telegram:** only you can use it, in a private chat with the bot, not in a group. Anyone who can use your Telegram account can press it too. Give each server its own bot, and do not use one that another program reads messages from.
- **ntfy:** it cannot tell who pressed, so **anyone who can read the topic can restart the server**. Use a topic only you can read, or at least a long random name. The button sends to a random topic of its own that starts with `upkeep-`. If your own server needs a login for everything, allow that with `ntfy access everyone "upkeep-*" write-only`, and if Upkeep uses a token, let its user read those topics. Your phone must be able to reach the address you entered in Upkeep.

You get a message when:

- an update is waiting for you, once per version
- containers, easy packages or critical fixes were installed automatically
- an update failed or was rolled back
- a critical fix is held back by a lock or a major version
- the server needs a restart, a restart is held, or a full upgrade has finished
- disk space is low

Ordinary packages waiting for the button and unreachable vulnerability feeds are shown on the dashboard only.

## Activity

Every action is kept with its log, except critical checks that found nothing. **Changes only** shows what was really modified: containers with old and new version, edited compose files, packages (compared before and after, so failed installs are covered too), deleted images, restarts, and changes to rules and settings. **Cleanups** lists the deleted images and how much space each could free. The list shows 50 entries per page, or 25, 100 or 200. The filter, page and page size are in the address, so you can reload or bookmark a view. Checks are kept for 90 days, changes for two years. Changes made outside Upkeep, for example with `apt` in a terminal, are not recorded.

## What it does not update

- Programs installed by hand or built from a git checkout
- Apps with their own updater, such as Sonarr or Radarr in `/opt`
- Containers started with `docker run` instead of Compose
- AUR packages, and distributions other than Debian, Ubuntu and Arch

## Uninstall

```bash
sudo ./uninstall.sh
```

This keeps your settings and history, so installing again picks up where you left off. Add `--purge` to delete those too, including saved tokens and the backups of edited compose files. It stops if an update is running. Containers, compose files, packages and `needrestart` are left alone.

If you set up a tunnel, remove its route and DNS record first, then the Access application, so that the address is never open without a login.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/pytest -n auto
```

Tests use a simulated Docker daemon and registry, plus the real `docker compose config`.
