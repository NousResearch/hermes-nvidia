# Set up macOS

This page lists what a Mac needs before the sandbox can run, and what is different there.

The sandbox needs a Mac with Apple silicon, and Podman or Docker.
Both run containers in a small Linux virtual machine, and the sandbox is a container in it.

The macOS support was tested with Podman 6 on macOS 27. The Docker path uses OpenShell's Docker
driver and has not been tested on a Mac yet.

## Install Podman

1. Install Podman, for example with Homebrew:

   ```bash
   brew install podman
   ```

2. Create its virtual machine and start it:

   ```bash
   podman machine init --memory 4096
   podman machine start
   ```

The machine must be rootless, as `podman machine init` makes it, and its Linux 6.2 or newer.

## Choose between Podman and Docker

With both installed, the sandbox uses Podman. To use Docker, set `HERMES_OPENSHELL_ENGINE=docker`
where you run `hermes sandbox on`, and in the environment of the desktop app.

## The first switch-on

A Mac's Hermes can't run in a Linux container. The plugin builds an image that holds the same Hermes
for Linux: your installed source tree, and the packages its `uv.lock` names.

- The first build takes several minutes, downloads the packages and uses about 1.5 GB in the virtual
  machine. Run `hermes -p <profile> sandbox runtime install` to do it before the first switch-on.
- After a Hermes update the next switch-on builds the image again.
- No key, setting or profile file goes into the image.

## After a restart

Podman's machine does not start by itself when you sign in. Start it with `podman machine start`.
A sandbox that was on waits two minutes for it.

When the virtual machine stops while the sandbox is on, the sandbox ends with it. Start the machine,
then turn the sandbox off and on again.

## Chats while the sandbox is on

The profile's chats are a database that macOS and the virtual machine can't use at the same time. While
the sandbox is on, that database is kept inside the virtual machine. It is copied back when you turn
the sandbox off.

- What Hermes on the Mac reads of the profile's chats meanwhile is from before the switch-on. The
  file rows of the page's activity list appear after the switch-off.
- If the virtual machine is off, the sandbox can't be turned off: start the machine first.
- After a crash the newest chats are still in the virtual machine. The next switch-on or switch-off
  takes them from there.
- Don't remove the machine or its `hermes-chats-...` volume while a sandbox is on. The chats since the
  switch-on are lost with it.

## Folders

- A folder must be one that the virtual machine sees. Folders in your home folder always are.
- `/opt` and `/opt/hermes` can't be shared: the sandbox keeps its own Hermes there.
- Programs in the sandbox are Linux programs. A Mac program in a shared folder does not run there.

Go on with [Install Hermes](install.md#install-hermes).

## Remove the images

```bash
podman image ls | grep -E 'hermes-sandbox|nvidia/openshell'
```

Remove the ones listed with `podman image rm`. With Docker, use `docker` in both commands.
