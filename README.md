# sniff

sniff is a terminal user interface (TUI) for Linux. It shows the processes that listen on TCP ports on your computer. You can find a process by its port and stop it with the keyboard.

sniff reads the data directly from the `/proc` file system. It does not use `ss`, `lsof` or `netstat`.

## What sniff shows

sniff shows one row for each TCP port that is in the listen state. It reads IPv4 and IPv6 ports. It refreshes the table every 2 seconds.

Each row has these columns:

| Column | Content |
| --- | --- |
| PORT | The TCP port number. |
| PROCESS | The process name from `/proc/<pid>/comm`. sniff adds `(docker)` if the process runs in Docker or containerd. |
| PID | The process ID. |
| PROJECT | The name of the working directory of the process. |
| FRAMEWORK | A guess from the process name and command line. The values are Next.js, Vite, Node.js, Bun and Go. |
| UPTIME | The time since the process started. |
| STATUS | `healthy`, or `locked` if the process belongs to a different user. |

The details panel below the table shows the selected process. It has the PID, the full command, the executable path, the user ID and the container hint. If the terminal is less than 80 columns wide, the panel shows a short version.

## Requirements

- Linux. sniff reads `/proc`, so it does not work on macOS or Windows.
- Go 1.25 or later. You need Go only to build sniff.

## Install

Use one of these procedures.

### Install with go install

1. Run this command:

   ```sh
   go install github.com/zoldyzdk/sniff/cmd/sniff@latest
   ```

2. Make sure that the Go binary directory is in your `PATH`. Run `go env GOBIN` to see this directory. If the value is empty, the directory is `$(go env GOPATH)/bin`.

### Build from the source

1. Clone the repository:

   ```sh
   git clone https://github.com/zoldyzdk/sniff.git
   cd sniff
   ```

2. Build the binary:

   ```sh
   go build -o sniff ./cmd/sniff
   ```

3. Move the binary to a directory in your `PATH`. For example:

   ```sh
   mv sniff ~/.local/bin/
   ```

## Usage

Start sniff:

```sh
sniff
```

To run sniff without installation, run this command in the repository root:

```sh
go run ./cmd/sniff
```

### Keys

| Key | Action |
| --- | --- |
| Up arrow, down arrow | Move the selection in the table. |
| `/` | Start a search. |
| `r` | Refresh the table now. |
| `s` | Stop the selected process with SIGTERM. sniff asks for confirmation. |
| `f` | Stop the process with SIGKILL. This key works only after a SIGTERM did not release the port. sniff asks for confirmation. |
| `y`, `n` | Accept or cancel a stop action. |
| `q`, Ctrl+C | Quit. |

### Search

Push `/` and type a word. sniff shows only the rows where the port, the process name, the command or the executable path contain the word. The search ignores letter case.

- Push Enter to keep the filter and go back to the table.
- Push Escape to clear the filter.
- Push Backspace to delete the last character.

### Stop a process

1. Select the row of the process.
2. Push `s`.
3. Push `y` to confirm, or `n` to cancel.

sniff sends SIGTERM to the process. Then it waits for the port to become free.

If the port is still in use after the wait, sniff tells you. Then you can push `f` and `y` to send SIGKILL. SIGKILL stops the process immediately. The process cannot save its data or close its connections, so use SIGKILL only when SIGTERM does not work.

After a stop, sniff watches the port for 2 seconds. If a new process opens the same port in this time, sniff shows a warning. This can occur when a supervisor, for example systemd or a file watcher, starts the process again.

The "Recent actions" list shows the last 5 stop actions and their results.

### Processes of other users

sniff can read processes of other users, but it cannot stop them. These rows show `locked` in the STATUS column. To control these processes, run sniff as root:

```sh
sudo sniff
```

## Known limitations

- The stop actions are not connected to the operating system at this time. `cmd/sniff/main.go` does not give a stopper to the app. Thus `s` and `f` show a success message, but sniff does not send a signal. Use `kill <pid>` until this problem is fixed.
- The FRAMEWORK column uses a text match on the command line. It can show an incorrect value. For example, a command that contains the letters "go" shows "Go".
- The UPTIME value comes from the modification time of `/proc/<pid>`. It is an approximate value.
- sniff shows only TCP ports. It does not show UDP ports.
- The footer shows only the navigation, search, refresh and quit keys. The stop keys are in the table above.

## Project structure

| Path | Content |
| --- | --- |
| `cmd/sniff/` | The entry point. It creates the scanner and starts the TUI. |
| `internal/discovery/` | The scanner. It reads `/proc/net/tcp`, `/proc/net/tcp6` and the data of each process. |
| `internal/app/` | The TUI model, the view and the color theme. It uses [Bubble Tea](https://github.com/charmbracelet/bubbletea) and [Lip Gloss](https://github.com/charmbracelet/lipgloss). |
| `internal/action/` | The stop service. It sends SIGTERM and waits for the port to become free. |
| `internal/refresh/` | The rebind detector. It finds ports that open again soon after a stop. |

### How the scanner works

1. The scanner reads `/proc/net/tcp` and `/proc/net/tcp6`. It keeps the rows in the listen state and records the socket inode of each port.
2. The scanner reads the file descriptors in `/proc/<pid>/fd` for all processes. It finds the process that owns each socket inode.
3. The scanner reads `comm`, `cmdline`, `exe`, `cwd` and `cgroup` for each process. It uses this data for the columns and the details panel.

## Development

Run the tests:

```sh
go test ./...
```

Use the Conventional Commits style for commit messages. For example:

```text
feat(search): filter rows by executable path
```

Refer to `AGENTS.md` for the rules for AI agents.

## License

sniff uses the MIT License. Refer to [LICENSE](LICENSE).
