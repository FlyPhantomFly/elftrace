# ELFTrace on the desktop

`elftrace-mcp` is the analysis engine of the ELFTrace app as an MCP server for
Linux and macOS: the same tools, without the screens and without a phone.

## Install

Download `elftrace-mcp-<version>-<system>-<machine>.tar.gz` from the
[releases](https://github.com/FlyPhantomFly/elftrace/releases) and unpack it.
Keep the folder together: the program finds the decompiler, the plugins and the
signature libraries beside itself. A symlink to it may be anywhere.

```sh
tar xzf elftrace-mcp-*.tar.gz -C ~/.local/share
ln -s ~/.local/share/elftrace-mcp-*/elftrace-mcp ~/.local/bin/elftrace-mcp
elftrace-mcp --version
```

`SHA256SUMS` of the release has the checksums; the macOS archive has its own
`.sha256` file and can arrive later than the rest. The Linux build needs glibc 2.35
or newer (Ubuntu 22.04, Debian 12). The macOS build is not notarized; if macOS
blocks it, run `xattr -dr com.apple.quarantine` on the folder.

## Connect a client

Clients that start a server themselves need the command:

```json
{
  "mcpServers": {
    "elftrace": { "command": "/home/you/.local/bin/elftrace-mcp" }
  }
}
```

For a client that connects to an address, start the server and give it
`http://127.0.0.1:8765/mcp`:

```sh
elftrace-mcp --http                  # or --http 127.0.0.1:9000
```

## What to know

- The server reads and writes any file you can, wherever a client asks it to.
  On the phone it is confined to one folder; here it is not. Give it only to
  clients you trust. `--http` asks for a token when the environment variable
  `ELFTRACE_MCP_TOKEN` is set, and every program on this machine can use it when
  it is not. An address other machines can reach is refused without one.
- Edits stay in memory until a client calls `save`, which writes a new file.
- `ELFTRACE_PLUGINS_DIR` and `ELFTRACE_SIGNATURES_DIR` replace the plugins and
  signature libraries of the archive with your own folder.
- `THIRD-PARTY-LICENSES.txt` lists the components and their licenses.
- `elftrace-mcp --schemas` prints every tool with its argument and reply
  schemas as JSON, to generate a typed client from.

## Build it

`tools/build_desktop.sh` in the [source](https://github.com/FlyPhantomFly/elftrace)
builds the archive for the machine it runs on, and
`python3 tools/desktop_smoke.py <archive>` tests it.
