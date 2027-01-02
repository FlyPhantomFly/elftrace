# Connecting an AI client

ELFTrace includes an **MCP server**. MCP (Model Context Protocol) is a standard
way to give an AI assistant tools. Once connected, your assistant can open files,
read functions, search, run code in the emulator and patch, using the same engine
as the app.

You can then ask for things like "Find where this library checks for root" or
"Compare these two versions and tell me what changed".

## With your phone

### 1. Start the server

In ELFTrace, tap the gear on the Files screen, then **MCP Server** on the
**General** tab, and turn the switch on.

The first time, Android 13 and newer asks whether ELFTrace may send
notifications. The server starts whichever you answer. If you allow it, a
notification stays visible while the server runs, which is a useful reminder to
turn it off.

The dialog shows:

- **Local address**, normally `http://127.0.0.1:8765/mcp`
- **Access token**, a password the client must send. Use **Copy**.
- **Client config**, the address and token written the way most clients'
  settings files expect them.

### 2. Make the server reachable from your computer

The server listens only on the phone. If your AI client runs on a computer,
connect the phone with USB, turn on USB debugging, and run:

```sh
adb forward tcp:8765 tcp:8765
```

The same address now works on the computer. (`adb` is part of Android's
[platform tools](https://developer.android.com/tools/releases/platform-tools).)

A client that runs on the phone itself can use the address without this step.

### 3. Add it to your client

The client needs the address and a header:

```
Authorization: Bearer <token>
```

For example, with Claude Code:

```sh
claude mcp add --transport http elftrace http://127.0.0.1:8765/mcp \
    --header "Authorization: Bearer <token>"
```

Other clients have a settings screen or a JSON file for the same two values. For
a JSON file, copy **Client config** and paste it in; **Settings** has the same
under **Other AI clients**.

### 4. Try it

Open a library in ELFTrace, then ask your assistant: "What file do I have open in
ELFTrace, and what does it do?"

## Without a phone

The desktop program `elftrace-mcp` is the same server for Linux and macOS. See
[Desktop server](DESKTOP.md) for installation and setup.

## Which files can it reach?

On the phone, the assistant can read and write only the **home folder**,
`/storage/emulated/0/ELFTrace`, plus the file you currently have open. Anything
you want it to work on goes in that folder.

To let the app use the folder, open the MCP dialog, tap **Settings** and then
**Grant** beside the home folder. Android calls this permission "All files
access". You can choose a different home folder there.

On the desktop there is no such limit: the server can reach any file you can.

## Stay safe

- **Keep the token on.** Without it, any app on your phone with network access
  can use the server while it runs. ELFTrace stores it encrypted.
- **Use Read only when looking is enough.** In **Settings**, set **Access mode**
  to **Read only**: the server then refuses anything that changes a session or
  writes a file, such as patching, renaming or saving.
- **Treat the token like a password.** If it has been shared by mistake, create a
  new one in **Settings**.
- **Leave "Allow other devices" off** unless you need it. It opens the server to
  your network, and the connection is not encrypted. On Android 17 and later,
  turning the switch on asks for local-network access first.
- **Turn the server off** when you are done.
- **Mind what you share.** What the assistant reads from a file is sent to the
  company that runs the assistant. Don't use it on files you are not allowed to
  share.
- **Files can contain instructions.** Text inside an analyzed file could be
  written to mislead an assistant. Check what it proposes before you let it
  change anything important.

## Things to know

- Patches made by an assistant stay in memory until it saves them with `save`
  (or `hbc_save`), which writes a new file.
- Long jobs report progress and can be canceled from the client.
- If the server stops answering while the screen is off, open the MCP dialog's
  **Settings** and tap **Battery exemption**.
- Ready-made tasks are offered as MCP *prompts*: triage an app, a library or a
  React Native bundle, explain a function, and compare two builds.

The [tool reference](MCP_TOOLS.md) lists everything an assistant can do.
