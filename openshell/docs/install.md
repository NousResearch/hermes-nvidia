# Install, update and uninstall

This page takes you from a computer without the plugin to a profile that is ready to switch on,
and back again.

## The steps

Do these in order. Each one links to its section.

1. [Set up your system](#supported-platforms): the Windows version, Docker on Linux, or Podman or Docker on macOS.
2. [Install Hermes](#install-hermes), with the desktop.
3. [Set up a model and create a profile](#choose-a-profile).
4. [Install the plugin for the profile](#install-the-plugin).
5. [Check the computer](#check-the-computer) and [install OpenShell](#install-openshell).
6. [Turn on the plugin in the desktop](#turn-on-the-plugin-in-the-desktop).
7. [Turn the sandbox on](using.md#turn-the-sandbox-on).

Steps 2 to 5 are typed in a terminal. Steps 6 and 7 are done in the desktop app.

The `hermes` commands on these pages are the same in PowerShell and in a Linux or macOS shell.
Commands that differ are shown once for each.

## Supported platforms

The plugin supports Windows 11 and Linux, on x64 and arm64, and macOS on Apple silicon.

Finish the setup for your system before you go on:

- [Set up Windows](setup-windows.md)
- [Set up Linux](setup-linux.md)
- [Set up macOS](setup-macos.md)

## Install Hermes

The plugin needs Hermes v0.23.6 or newer. The installer installs the latest published release.

### Run the installer

Windows (PowerShell):

```powershell
& ([scriptblock]::Create((irm https://hermes-agent.nousresearch.com/install.ps1))) -IncludeDesktop
```

If PowerShell answers `The assignment expression is not valid`, run the installer from a file:

```powershell
irm https://hermes-agent.nousresearch.com/install.ps1 -OutFile "$env:TEMP\hermes-install.ps1"
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\hermes-install.ps1" -IncludeDesktop
```

Linux and macOS:

```bash
curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash -s -- --include-desktop
```

Leave out `--include-desktop` on a machine without a desktop session.

### Update an existing install

```bash
hermes update
hermes desktop
```

- `hermes update` installs the latest published release.
- `hermes desktop` builds the desktop app from this install and starts it.

### Check the version

1. Open a new terminal, so that it finds the `hermes` command, and run `hermes --version`.
   The first line starts with `Hermes Agent v` and the version, for example `Hermes Agent v0.23.6`.
2. Use the desktop that the installer or `hermes desktop` builds from this install.

Hermes Desktop from the website or from the Microsoft Store is not supported with the plugin.

If the Sandbox page or `hermes sandbox check` says "Needs a newer version of Hermes.", run
`hermes update`.

## Choose a profile

The switch does not turn on for the default profile. Use another profile.

1. On a new Hermes install, set up a model first:

   ```bash
   hermes setup
   ```

2. Create a profile and check that its model answers:

   ```bash
   hermes profile create work --clone
   hermes -p work -z "say hi"
   ```

- `--clone` copies the active profile's model settings and keys.
- Hermes needs a model context of at least 64K tokens.
- The commands on these pages use `work` as the profile's name.

The model can use an API key stored in the profile's `.env`, a provider the profile is signed in
to, or a model server on this computer.
[API keys and providers](credentials.md) lists what works in the sandbox.

## Install the plugin

The plugin is in the `openshell` folder of this repository. Install it for the profile:

```bash
hermes -p work plugins install NousResearch/hermes-nvidia/openshell --enable
```

The plugin is not in the Hermes catalog, so the command first prints
`Warning: custom (unreviewed) source — not from the Hermes catalog.`
The first install in a new Hermes root takes about a minute.

`--enable` turns the plugin on for the profile.
The plugin's page in the desktop app is turned on separately, in
[Turn on the plugin in the desktop](#turn-on-the-plugin-in-the-desktop).

## Check the computer

```bash
hermes -p work sandbox check
```

| Field | Meaning |
|---|---|
| `"ok": true` | This computer can run the sandbox. Otherwise `"reason"` is the one reason it can't, and `"action"` says what to do about it. |
| `"ready"` | Whether the switch would turn on for this profile now. |
| `"switch_refused"` | The reason, when `"ready"` is `false`. The exit status is then 2. |

A profile that has no model yet also answers `"ready": true`.
Set up the model before the first chat: see [Choose a profile](#choose-a-profile).

The other fields and exit statuses are in the [command reference](cli.md#check).
What each reason means is in [Troubleshooting](troubleshooting.md#the-switch-does-not-turn-on).

On Windows, run the check again after the next step.
Before `wxc-exec` is installed, the check answers from the Windows version alone.
See [Set up Windows](setup-windows.md#see-which-files-are-used).

## Install OpenShell

Switching the sandbox on installs the pinned OpenShell build too.
Running the install here first shows the result, or the error, in the terminal.
The command prints nothing while it downloads, then one JSON result:

```bash
hermes -p work sandbox runtime install
hermes -p work sandbox runtime status
```

The files are installed in `openshell/runtime/` in the Hermes data folder.
That folder is `%LOCALAPPDATA%\hermes` on Windows and `~/.hermes` on Linux and macOS.

On macOS the command installs what it does on Linux, with the Mac's own OpenShell programs, and
builds the image with Hermes for Linux. `runtime status` shows `openshell-macos-v0.1.9`. See
[Set up macOS](setup-macos.md#the-first-switch-on).

| | Windows | Linux |
|---|---|---|
| What is installed | The four OpenShell programs from NVIDIA's signed Windows package for the PC's architecture (a download of about 60 MB from the OpenShell v0.1.9 release on GitHub) | The OpenShell v0.1.9 release for your architecture, its two Docker images, the OpenShell Python SDK, and the sandbox's base image, which is built on your computer (a few minutes the first time) |
| `runtime status` shows | `openshell-windows-0.1.9` on x64, `openshell-windows-0.1.9-arm64` on Arm64, with `"signer": "NVIDIA Corporation"` and `"signature": "valid"` | `openshell-v0.1.9` |

What the plugin checks before it accepts a file is in
[Security](security.md#what-is-verified-at-install).

Notes for Windows:

- If you skip this step, the first switch-on downloads about 100 MB, and the Sandbox page shows
  only "Starting sandbox…" meanwhile.
- The same command installs MXC's `wxc-exec` and the sandbox's shell.
  See [Set up Windows](setup-windows.md#mxc-and-the-sandboxs-shell).
- To install from a folder that already holds the four programs, use
  `hermes sandbox runtime install --build-dir <dir>` or set `HERMES_OPENSHELL_BUILD_DIR`.
  The same checks apply.

OpenShell's own usage telemetry is turned off for every OpenShell program the plugin starts.
See [Telemetry](security.md#telemetry).

## Turn on the plugin in the desktop

The Sandbox page belongs to the desktop app. It is turned on once for the app, whichever profile
the window shows.

1. Start the desktop:

   ```bash
   hermes desktop
   ```

2. Go to **Capabilities** > **Plugins**.
3. Type `openshell` in the search box, or choose **Filters** > **Installed**.
4. Open **OpenShell** and turn on **Desktop: OpenShell**.
   **Sandbox** appears in the sidebar.

Then select the profile in the profile rail and turn the sandbox on:
[Use the sandbox](using.md#turn-the-sandbox-on).

## Update

Before you update the plugin, switch the sandbox off in every profile, on the Sandbox page or with
`hermes -p <profile> sandbox off`.

The update replaces the plugin's files and restarts nothing. A sandbox that stays on keeps running
the build it was started with, and that build reviews its changes at switch-off, until you switch
it off and on.

| What | Command |
|---|---|
| Hermes | `hermes update`, after you switch the sandbox off in every profile: an update that migrates the settings writes a copy of `.env` into the profile folder, and a running sandbox can read that copy until it restarts. |
| The plugin | `hermes -p <profile> plugins update openshell`, for each profile that has it |
| OpenShell | Nothing to run. After a plugin update that changes the pinned build, the new build is installed the next time a sandbox starts. |

`plugins update` downloads the plugin again from the repository it was installed from.
When the repository holds no newer commit, it prints `Plugin openshell is already up to date.`

## Uninstall

1. Switch the sandbox off for every profile that uses it, on the Sandbox page or with
   `hermes -p <profile> sandbox off`.
   When the last one is off, the plugin stops the OpenShell gateway too.
2. Remove the gateway's files and the installed OpenShell:

   ```bash
   hermes -p work sandbox gateway remove
   hermes -p work sandbox runtime remove
   ```

3. Turn off **Desktop: OpenShell** in Capabilities > Plugins.
4. Remove the plugin: `hermes -p <profile> plugins remove openshell`.
5. Optional: delete `openshell/<profile>/` in the Hermes data folder. It holds the saved folders,
   sites and card log. Delete the profile itself with `hermes profile delete work`.
6. Windows: remove what [Set up Windows](setup-windows.md#remove-the-windows-prerequisites) lists.
7. Linux and macOS: remove the images if you don't need them. See
   [Set up Linux](setup-linux.md#remove-the-images) or
   [Set up macOS](setup-macos.md#remove-the-images).
