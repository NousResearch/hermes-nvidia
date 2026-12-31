# Known issues

This page lists the limits and open problems of the beta, with what to do about each.

## Platforms

### macOS

- Only Podman was tested on a Mac. The Docker path has not been run there.
- Intel Macs are not supported.
- When the virtual machine stops, the sandbox ends and does not start again by itself. Start the
  machine, then turn the sandbox off and on.
- When the sandbox is turned on while Hermes has the profile open, Hermes keeps a copy of the chats in
  the profile folder, `state.db.retired-wal-...`. It is not removed by the plugin.
- Voice, wake word and computer use are left out of the sandbox's Hermes: a container has no
  microphone and no screen.

### The default profile can't be switched on

The switch refuses the default profile. Use another profile.

### Smart App Control (Windows)

Hermes itself has open reports of Smart App Control blocking parts of a source install:
[hermes-agent#148950](https://github.com/NousResearch/hermes-agent/issues/148950),
[hermes-agent#154847](https://github.com/NousResearch/hermes-agent/issues/154847) and
[hermes-agent#125601](https://github.com/NousResearch/hermes-agent/issues/125601).

The sandbox's shell, busybox-w32, is not code-signed.

## Switching on and off

### `sandbox on` from a terminal while the desktop shows the profile

The open page follows `hermes -p <profile> sandbox off` from a terminal and offers **Switch back**.
It does not follow `sandbox on` for the profile it shows: the window keeps saying that the sandbox
is stopping and that the backend is offline, until the sandbox is switched off again.

Use the page's own switch to turn the sandbox on.

### `sandbox off` from a terminal, then a restart of the desktop

The desktop keeps the profile's route to the launcher until **Switch back** is pressed on the page.
If the desktop is restarted before that, the profile does not load, and neither does its page: the
desktop waits for a launcher that is gone. Seen with Hermes desktop 1.1.2 on macOS.

Turn the sandbox off with the page's switch, or press **Switch back** before you quit the desktop.

### A switch-on that ended before it finished

If the command or the app that is switching a sandbox on ends before the profile is marked, the
launcher stops the sandbox and removes its login service. The sandbox's changes to the settings
and files that run on this computer are put back without a review, and its versions are kept in
`openshell/<profile>/handback/held`.

If the sandbox cannot be stopped, the profile stays marked. Run `hermes -p <profile> sandbox off`.

### A switch-on that failed can leave the profile marked

If a switch-on fails while the launcher does not answer its stop request, the launcher can mark
the profile and be ended before it clears the mark.
Hermes then says that the profile runs elsewhere although no sandbox runs.
Run `hermes -p <profile> sandbox off`.

### A profile that is switched on and whose marker is gone

If the run-elsewhere marker of a switched-on profile is removed, the launcher stops the sandbox
and removes its login service. It puts nothing back.

- Until the review, Hermes on this computer runs the profile with what the sandbox changed.
- The next switch-on lists those changes and asks.
  `hermes -p <profile> sandbox off --revert` or `--keep` answers the list without switching on.

### A sandbox whose launcher has stopped

If the launcher stops by itself, the profile stays switched on for the sandbox, and the page
cannot turn it off.
See [Troubleshooting](troubleshooting.md#the-sandbox-isnt-answering).

### The sandbox's gateway stopped

The plugin starts the gateway and the sandbox again, once. A reply that was streaming is cut.
See [Troubleshooting](troubleshooting.md#the-sandboxs-gateway-stopped).

### The first folder restart is slower

The first restart for a folder grant in a session takes about 15 seconds longer than later ones.

## Windows: the sandbox's programs

### The first switch-on shows only "Starting sandbox…"

Unless `sandbox runtime install` ran before it, the first switch-on downloads and installs the
sandbox's programs, about 100 MB in all, and the page shows only "Starting sandbox…" meanwhile.
Wait for it, or run `hermes -p <profile> sandbox runtime install` in a terminal first.
See [Install](install.md#install-openshell).

### A failed download leaves a long notice on the page

If the PC cannot reach `registry.npmjs.org` or `frippery.org` during a switch-on, the switch turns
itself off and the page shows a notice with the terminal's message. The notice stays until you
close it, also after a later switch-on worked.

Check the connection, turn the switch on again, and close the notice yourself.
See [Troubleshooting](troubleshooting.md#the-plugin-could-not-install-wxc-exec-or-the-shell).

### A changed program file is replaced without a message

The plugin compares `wxc-exec.exe` and the shell with their pinned sha256 before every use.
A copy that was changed or damaged is downloaded and installed again at the next switch-on.
No message says so, and no log file records it or any other install of the two programs.

To see what is installed now, run `hermes -p <profile> sandbox runtime status`.

### A changed program file is reported as "not installed yet"

`sandbox check` and `sandbox runtime status` report a `wxc-exec.exe` or shell file that no longer
matches its pinned sha256 as if it were missing: `"file": null`, `"installed": false` and the note
"not installed yet: ...". The file is still at its path.
The next switch-on or `sandbox runtime install` installs it again.

## Cards and replies

### `[Sandbox]` notes appear inside your next message

Notes from the plugin (for example that a rule change closed open connections) are shown in your
next message bubble, as if you had typed them. The agent reads them as the plugin's notes.

### "Response stopped" can flash when a paused reply goes on

While the plugin applies your answer to a card, and during a folder restart, the reply shows that
it is continuing. As it goes on, "Response stopped" can show for an instant.
A reply you stopped yourself keeps it.

### A late Allow can take up to about 35 seconds

If the agent has meanwhile hit a second refusal in the same chat (it often tries curl next), your
answer to the first card applies only when the second card's wait ends.
Answer the second card too, or wait.

### Deny on a web tool card covers the tool

After Deny on a "Web extract" card, web extract stays refused for every site in that chat.
The site itself is not denied. When the agent then tries it another way (curl, say), a
**Website access** card asks about that.

### After a Deny, the same chat is not asked again

After a Deny on a site's card, later refused calls for that site in the same chat get no second
card. Each result carries the reason you gave.

### A connection refused outside a tool call is not asked about

A connection that is refused while no tool call is open raises no card.
The next tool call that names that host is asked about the site first.

### A folder refused in a command that did not fail needs its full path

When a command does not fail although a folder was refused (`ls A; ls B`), the **Folder access**
card comes only if the command names the folder by its full path.

A relative path, `~`, a variable or a path that only a script names raises no card. Neither does
a line that says only "No such file or directory". The agent reads the refusal in the command's
output.

### A write from a script or from code is asked for in two cards

When a script, a variable or code the agent runs is refused a write, the refusal does not say that
it was a write. The first **Folder access** card asks for **Read only**. The agent's next try
fails again, and a second card asks for **Read and write**. Each Allow restarts the sandbox.

The second card comes only for a call that failed. Code that catches the error and ends normally
raises none. A file that your own account cannot read raises none either.

### A very long command or result is read in part

The plugin reads the first 32,768 characters of a command and of a result's refusal lines.
A path named after that point is asked for as **Read only** first or raises no card.

### Windows: a program that connects without the proxy

A program that connects directly to an address outside this computer, without the sandbox's proxy,
is refused and leaves no record. No card can come for it.

A program that connects directly to one of this computer's own addresses (`127.0.0.1`, `localhost`,
`::1`) reaches the service that listens there, and the connection leaves no record.
See [Security](security.md#services-on-this-computer-windows).

### An IP address on a port that another destination uses

An IP address or a range (`203.0.113.0/24`) needs a port to itself. **Add destination…** refuses
one on a port that a website, a site allowed from a chat or another address uses, and a website on
a port that an address uses: "Port 443 is in use by postman-echo.com, and an IP address or range
needs a port to itself."

The page compares the destinations it has saved. When OpenShell refuses an address that the page
let through:

- With the sandbox on, the dialog says "Not added: an IP address or range needs a port that
  nothing else in the sandbox uses." and the list stays as it was.
- With the sandbox off, the address is saved, and the switch-on says "The sandbox didn't start:
  an IP address or range in the allowed destinations shares its port with another destination."
  Remove the address and switch on again.
- While an address shows "Pending": press **Remove** on it instead of **Restart**.
- After a **Restart** that did not start the sandbox, the page cannot start it, and its switch
  does not respond. Do not reload the window: a reloaded page does not offer **Switch back**.
  1. Run `hermes -p <profile> sandbox off` in a terminal.
  2. Two to three minutes later the page reads "The sandbox isn't answering.": press
     **Switch back** ([Troubleshooting](troubleshooting.md#the-sandbox-isnt-answering)).
  3. Answer the desktop's question with **Switch back**, then remove the address.

## Folders

### A link inside a folder you added

The folder check does not look inside a folder you add. A link or a junction below it that points
into a protected folder (your home folder, the Hermes data folder, a credential folder) is not
found, and on Windows a program in the sandbox can make a junction in a folder it can write.
A link changed between the launcher's check of a path the sandbox named and its opening is followed.

Add folders whose contents you know, and give **Read only** where that is enough.

### Windows: a folder on a network share can't be added

The sandbox takes folders on this computer's drives only. A folder on a network share is refused,
by its `\\server\share` path and by a mapped drive letter. Copy the files to a local folder first.

A folder saved under such a path keeps the sandbox from starting, and the message names the
folder. Remove it on the Sandbox page, then add the folder by its drive path.

### Two programs that save a change in the same moment

The Sandbox page and `hermes sandbox on` in a terminal each save a profile's folders and
destinations. Two programs that save within the same moment do not see each other's change: the
later one is kept, and the other program can answer with an error. The page then shows the lists
as they are saved. Make the missing change again.

## Keys and providers

### Keys set from a terminal

A key set with `hermes config set` for a profile whose sandbox is on does not stay.
The launcher puts the profile's `.env` back as it was and keeps the changed file in
`openshell/<profile>/quarantine`. The command itself reports success.

Save keys on the Sandbox page or the desktop's Keys page, or switch the sandbox off first.

### Keys that stay on this computer

Keys for image, video, speech and browser tools, tokens of MCP servers and keys of memory
providers are not handed to the sandbox. Those tools report a missing key there.

### Providers that are not available in the sandbox

Some providers cannot work in a sandbox. The Sandbox page names each one before the switch, and
the switch stays off while the profile's model uses one.
The list is in [API keys and providers](credentials.md#providers-that-work-in-the-sandbox).

### Gemini on Hermes 1.0 needs the `google` plugin

On Hermes 1.0 the Gemini provider comes from the `google` plugin in the profile's `plugins` folder.
The launcher hands a Gemini key in with or without that plugin, and the Sandbox page shows the
key's row either way. Without the plugin, Hermes does not know the provider `gemini`, and a
Gemini model does not answer.

The `plugins` folder is read-only inside the sandbox, so Hermes in the sandbox cannot install the
plugin. Install it on this computer: `hermes -p <profile> plugins install google`.

### A fallback or auxiliary model on this computer (Linux)

In a Linux sandbox only the profile's main model is pointed at this computer.
A fallback or auxiliary model at `127.0.0.1` or `localhost` does not answer there.

### A model server on another computer that takes no key

The launcher opens a model server without a key only on this computer.
For a server on another computer the Sandbox page's "Network" section says "Blocked" until its
address is among the allowed destinations.

### Nous Portal on an inference address of your own

For a Nous Portal model, Hermes inside the sandbox asks Nous's own inference address.
An address set with `NOUS_INFERENCE_BASE_URL` in the profile's `.env` is used on this computer and
is not handed in. Such a profile's Nous Portal model does not answer in the sandbox.

### A message sent as the local model server stops

The launcher looks at the local model server every 5 seconds. A message sent after the server
stopped and before that look stays without a reply while Hermes in the sandbox retries the
server's address. Stop the reply and send the message again.

### Local Models page: add, delete and choose a model with the sandbox off

While the sandbox is on, the Local Models page does not download, add or delete a model, and it
does not choose a model for the profile. Each of these controls says to turn the sandbox off first.

### Local Models page: a download started before the switch is not shown

While the sandbox is on, the Local Models page lists the installs that the launcher runs. A download
or an install that Hermes started before you turned the sandbox on keeps running and is not listed.
The model appears in the list once its download is complete.

### A model server started while the sandbox is on stops at the switch-off

A server you start on the Local Models page while the sandbox is on belongs to the launcher. It
stops when you turn the sandbox off, and an engine install that still runs ends there.
Start the server or the install again on the Local Models page.

### The Local Models page cannot stop a server another Hermes process runs

While the sandbox is on, the page's switch does not stop a server that another Hermes process
started. It answers "Another Hermes process owns this server, or its ownership could not be
verified". Turn the sandbox off for this profile, then stop the server.

### A model file in the profile's `models` folder moves to the shared store

Hermes on this computer moves every `.gguf` file from a profile's `models` folder into the model
store all profiles share, also while the sandbox is on: when the Local Models page is open or
the local model server starts. A file the sandbox wrote there moves too. The review has no row
for it, and Revert leaves it. After a session, delete any listed model that you did not add.

A model file in the store makes Hermes's model picker list local models. The next switch-on of a
profile then hands the local model server in, unless the profile's
`model_catalog.excluded_providers` names `llamacpp`.

### Local models that the model picker lists only after the switch-on

The launcher reads what Hermes's model picker lists when you turn the sandbox on. For a profile
whose own models are on other providers, local models the picker lists only later have no route to
the local model server while the sandbox is on. Turn the sandbox off and on.

### The sandbox reaches every route of the local model server

The sandbox's placeholder for the local model server's key is good for every request to that
server. Chat is one of them: Hermes in the sandbox can also list the server's models with their
command lines and unload a model.

## Sign-ins

### Sign in with the sandbox off

Signing in or out of a provider is refused while the sandbox is on.
See [Provider sign-ins](sign-ins.md#sign-in-with-the-sandbox-off).

### A reply that is streaming when a sign-in must be renewed

The launcher renews a sign-in between replies. On Linux, if replies stream until shortly before
the token expires, the renewal cuts the reply that is streaming. Hermes asks the model again by
itself, and the chat shows no error.

See [Sign-in renewal](sign-in-renewal.md#a-reply-that-is-streaming-when-a-renewal-is-due).

### A sign-in that the provider no longer renews

The Sandbox page says "Sign-in expired", and a notice says the same once, whichever page is open.
Turn the sandbox off, sign in, turn it on.

A message sent after the sign-in ended can show Hermes's "Provider temporarily unavailable" and
retry for several minutes before it fails.
See [Sign-in renewal](sign-in-renewal.md#a-sign-in-that-the-provider-no-longer-renews).

### A provider that answers a renewal with a token that does not last

The launcher limits how often it asks a provider to renew a sign-in. A sign-in whose renewal was
tried 150 times within an hour is left alone until the sandbox is turned off and on, and the page
shows "Sign-in expired" for it.

## Credential files

### Speech with a key of its own

The launcher hands the sandbox a key only for the addresses of the profile's models and of the
tools it knows. A speech key is not among them: `tts.openai.api_key`, `stt.openai.api_key` or
`voice.live.api_key`, once moved to `.env`. Text to speech and speech to text that need such a key
do not work inside the sandbox. Use them with the sandbox off.

### A copy of a credential file that is not found

While the sandbox is on, a copy of a credential file is found by its name (`.env.save`,
`auth.json.bak`, `.env.swp`) at the top of the profile folder. The sandbox then restarts, and until
that is done it can read the copy. `hermes update` writes such a copy: switch the sandbox off
before you run it.

Not found:

- a copy under another name (`my-keys.txt`) or in a folder below the top;
- in `config.yaml`, a secret under a name that does not say so and without a known shape, or a
  pass phrase of words under a name such as `key`;
- a copy that Hermes writes through a link that appears under the name `state-snapshots`,
  `backups` or `backend_migration`, in the second before the launcher moves the link out.

### A full backup written where the sandbox can read

`hermes backup` puts the keys and sign-ins of every profile into one zip, with or without `-p`.
With `--output` in the profile's folder, its workspace or a folder you added, the sandbox can read
the zip, and the review does not list it. Leave `--output` out, or name a folder the sandbox
cannot read.

### Linux: a credential file replaced by hand

A program that renames a new file over a credential file at the top of the profile folder (an
editor that saves by rename, `mv`) puts a plain file where the launcher's link was. The sandbox
can read that file until the launcher looks again, four times a second. Then the file is moved
to the quarantine folder and the link is put back.

Switch the sandbox off before you edit or replace a credential file by hand.

### Linux: a credential store that first appears while the sandbox runs

`.env`, `.op.env`, `auth.json.corrupt`, `auth.json` without a sign-in the sandbox can use, and the
folders `state-snapshots`, `backups` and `backend_migration` are hidden even when they don't exist
at the start. The launcher makes each absent folder, empty, and leaves it in the profile.

Any other credential store created on this computer while the sandbox runs can be read inside
until it stops, and is then moved to the quarantine folder. Create such a file with the sandbox off.

### Linux: a snapshot or backup folder removed while the sandbox runs

`state-snapshots`, `backups` and `backend_migration` are hidden by a mount, which a folder loses
when it is removed on this computer. Made again, by hand or by `hermes backup --quick`, it can be
read in the sandbox until the launcher finds it, within about a second, and restarts the sandbox.
The review lists it under "Always reverted" and keeps it in `openshell/<profile>/handback/held`.

Remove such a folder with the sandbox off.

### Windows: a first snapshot taken while the sandbox is on

A folder among `state-snapshots`, `backups` and `backend_migration` that the profile did not have
at switch-on and that Hermes makes while the sandbox is on is listed under "Always reverted" in
the review. The folder, with the snapshot in it, is then kept in
`openshell/<profile>/handback/held`. Take the first snapshot of a profile with the sandbox off.

### Windows: names and sizes

A hidden credential file cannot be opened inside the sandbox, but its name and size can be seen
there.

## Cron jobs

### A cron job does not run while the sandbox is on

While the sandbox is on, a cron job of the profile (a "routine" in the desktop) does not start at
its time, and **Run now** ends as failed. A job whose time passed runs after the sandbox is turned
off. With the sandbox on, the desktop's Routines page lists the routines of that profile only.

## Review at switch-off

### Large files in the review

The launcher keeps a copy of each script, hook file and named program for Revert only up to 8 MB a
file and 128 MB in all. A larger file that the sandbox changed is listed as "No copy kept".
See [Review changes at switch-off](switching-off.md#limits).

### The files an MCP server runs

The review compares the folders an MCP server, a shell hook or a cron job runs from, as
[Review changes at switch-off](switching-off.md#what-the-review-covers) lists them. Revert turns
such a server off and puts none of its files back. The review does not compare:

- files loaded from outside those folders: a `node_modules` folder further up, data files, a
  folder that any other argument names, a folder that no setting of a hook or a job names;
- the packages of a virtual environment, when the server's command is its `python` or one of its
  scripts and the server has no `cwd`;
- a script that the server's arguments name without a folder, when the server has no `cwd`;
- a folder that its `env` names in a setting other than `PATH`, `PYTHONPATH` and `NODE_PATH`;
- a folder you add while the sandbox is on, until the next switch-on.

Keeping a server's code out of the folders the sandbox can write holds for all of these. Setting
`cwd` to the server's project folder makes the review follow the two cases that name `cwd`.

- Revert cannot turn a shell hook off while `hooks_auto_accept` is on in `config.yaml`, or in a
  Hermes started with `--accept-hooks` or `HERMES_ACCEPT_HOOKS`. The hook's row is left as it is.
- A server past the review's [limits](switching-off.md#limits), or whose folder is reached through
  a link, is a row at every switch-off.
- A Python server that runs from a folder the sandbox can write leaves the row "bytecode written in
  the sandbox" at a switch-off where nothing was edited.
- For a server whose program sits at the top of the profile folder, the review compares the files
  at the top and nothing below. A file Hermes writes there counts as a change.
- `hermes mcp test <name>` starts a server even while it is turned off. Look at its files first.

### Windows: a link that Revert cannot make again

Revert makes a link again that the profile had at switch-on and the sandbox changed or removed.
On Windows a symbolic link needs a right that most accounts do not have. A link to a folder is then
made as a junction. A link to a file, or a link with a relative target, is not made: the message
names the link and its target, and you create it yourself.

### A setting saved in the instant Revert or a key move replaces the file

A setting saved by another Hermes command in the instant Revert or a key move replaces
`config.yaml` or `.env` is lost. Hermes has no lock that both take; for reminders it has one.

### A next run that moved within one step of its schedule

A next run of a cron job later than the recorded one is a row only when it lies past the next time
the schedule gives from now, or two hours past it on a calendar schedule. Up to that time the
review cannot tell the sandbox's move from the scheduler's own.

A job that Hermes holds back while a provider's usage limit is reached can be listed with
"changed (next_run_at)". Keep it, or revert it: the next run then follows the schedule again.

### The run records of a cron job are not compared

The review compares what a cron job runs and when. It does not compare what Hermes writes as a
job runs: the job's state and counts in `cron/jobs.json`, and the run ledger `cron/executions.db`.
A sandboxed agent can mark a reminder done before it ran or make a job run again after switch-off.
What runs is the job as the review shows it. After a session, look at `hermes cron list --all`.

### Permissions that the review does not compare

On Linux the review compares the permission bits of scripts, hook files, programs and the folders
that hold them. It does not compare those of `config.yaml`, `cron/jobs.json`, env files, credential
stores, skills, memories, `SOUL.md`, the `hooks` folder or the files inside an MCP server install.
The review and Revert do not cover access control lists or extended attributes.

On Windows the review compares no permissions.

### A sandboxed agent can turn usage sharing on

A sandboxed agent can edit its own profile's `config.yaml` and so turn usage sharing on.
That opens `telemetry.nousresearch.com` on port 443 and nothing else.
See [Security](security.md#usage-data-shared-with-nous).

## Website rules in spec.yaml

### A rule of your own is not shown on the page

A rule that you wrote or changed in `spec.yaml`, and that the page does not list as a
destination, applies while the sandbox is on. The Sandbox page shows no row for it.
See [How it works](how-it-works.md#website-rules-in-specyaml) for the rules the page lists.

### A pattern that looks like the page's own

A rule under a name the page makes, whose programs all end in `/python-*/python.exe` or
`/python-*/bin/python3*`, counts as the page's rule whatever folder the pattern names.
Hermes binds it to its own interpreter. Give a rule for another Python a name of your own.

### A rule that OpenShell does not accept

Hermes sends a rule of your own to OpenShell as written and checks only its shape.
A rule that OpenShell does not accept keeps the sandbox from starting.
Correct the rule in `spec.yaml`, or remove it.
