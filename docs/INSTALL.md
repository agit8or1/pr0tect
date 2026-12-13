# Install the local dashboard

[Quick start](../README.md#one-command-demo) · [Dashboard guide](GATEWAY.md#interactive-dashboard) · [Installer source](../install.sh)

## What you need

Use a private Linux machine with Bash, curl, current CA certificates and port 8787 free on loopback. Ubuntu 22.04 or 24.04 and Debian 12 or 13 are suitable targets. On Windows use the Ubuntu terminal in WSL 2. Run the command as your normal user. No Docker, database server, Git checkout, third-party accounts or production certificates are required.

- Python 3.10 or later needs venv, ensurepip, SQLite and SSL. On an apt-based system the installer can request sudo to install missing Python packages and CA certificates. On other systems supply these first.
- The first run needs HTTPS access to raw.githubusercontent.com, codeload.github.com, PyPI and its file hosts. The [Python requirements](../requirements.txt) need compatible binary wheels. The installer will stop if none are available.
- From a checkout, you can inspect the script and run `bash install.sh`. The installer uses its pinned source revision even when the checkout includes newer code. To run your own changes, follow the [source instructions](TLS_LAB.md) and run `python3 -m pr0tect dashboard --open`.

## First run

1. Paste the [one-line command](../README.md#one-command-demo) into your terminal. The installer checks the application files against a SHA-256 digest, creates a private virtual environment and runs the gateway self-test.
2. Keep that terminal running. Open [http://127.0.0.1:8787](http://127.0.0.1:8787) using the numeric address. The dashboard checks the host and port. It tries to open a browser automatically in a local graphical Linux session.
3. Choose **Run test → Mixed traffic**. Inspect the latest batch in **Request log**. Seven requests reach the local test site, including three with rule matches. An unknown host gets HTTP 421. Select any request to see its decision.
4. Press **Ctrl+C** in the terminal to close the dashboard and remove the disposable lab. Each start creates a fresh session. Use **Export report** before stopping if you want to keep a record.

On a remote lab host, run the installer over SSH. Open a second terminal on your workstation and forward the port with `ssh -N -L 8787:127.0.0.1:8787 user@lab-host`, substituting the SSH account and host. Use the same numeric dashboard address on the workstation. Keep the listener private. Anyone with access to loopback on the host can use the lab.

## Run it again

```sh
~/.local/share/pr0tect-demo/start
```

This works offline. Running the original installer again also checks the existing build before starting it. If port 8787 is busy, use `~/.local/share/pr0tect-demo/start --port 0` and open the URL printed in the terminal.

To make a standalone replay, run `~/.local/share/pr0tect-demo/start --export "$HOME/pr0tect-replay.html"`. Open the file in Edge or Chrome. **Replay test** uses recorded responses. The file contains no private keys or live session credentials.

## Files and removal

The installer uses versioned directories in `~/.local/share/pr0tect-demo` and switches the `start` link after the self-test. It leaves the inventory workspace alone. It installs no system service and does not modify firewall rules, browser trust settings or DNS. Stop the demo and remove that demo directory to uninstall. Any exported reports and host packages installed through apt remain.

## Automated checks

Run `python3 scripts/check_demo_install.py -v` in the matching Git checkout with the prerequisites above. This separate integration check uses a temporary home and an archive of the runtime files in HEAD. Set `PR0TECT_DEMO_ARCHIVE` to the pinned GitHub source ZIP if the runtime has since changed. Set `PIP_NO_INDEX=1` and `PIP_FIND_LINKS` to a local wheel directory to repeat without external downloads.

The December 13, 2026 Linux check used the GitHub-verified source tree and local packages. It rejected a modified archive, installed into a clean user directory, reused the verified build and restarted offline. Each launch served 134 initial requests and passed an eight-request mixed test. A pre-existing workspace file survived all runs. Public downloads, apt bootstrap, WSL, an upgrade between distinct builds and reversal on a target VM still need independent checks. This is a monitor-only demo.
