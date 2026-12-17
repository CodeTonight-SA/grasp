# Install GRASP in OpenCode

OpenCode manages MCP servers with the `opencode mcp` command group and
launches local servers over stdio. Verified against OpenCode 2.2.5.

## 1. Put `grasp-mcp` on PATH

```bash
pipx install "grasp-provenance[pqc] @ git+https://github.com/CodeTonight-SA/grasp"
```

## 2. Add the server

```bash
opencode mcp add --global grasp -- grasp-mcp
```

`--global` writes the server to OpenCode's global configuration
(`~/.config/opencode/opencode.json(c)`), so every project can use it.
Leave the flag out to register GRASP for the current project only.

To configure it by hand instead, put the server under OpenCode's own key,
`mcp.servers`, with `"type": "local"` and the command as an array:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "grasp": {
        "type": "local",
        "command": ["grasp-mcp"]
      }
    }
  }
}
```

OpenCode does not read the generic `mcpServers` entry that other MCP hosts
use. On OpenCode 2.2.5 such an entry is ignored without an error, and the
server never appears in the list.

## 3. Check the wiring

```bash
opencode mcp list
```

A working install shows this row:

```text
✓ grasp                     connected
```

For the first few seconds after OpenCode starts in a folder, the listing
can print `No MCP servers configured` and exit 0, because its servers have
not connected yet (measured on OpenCode 2.2.5). Run it again after a few
seconds before you conclude that the install failed.

## 4. Behaviour contract

OpenCode loads `~/.config/opencode/AGENTS.md`, then every `AGENTS.md` from
the current workspace up towards the home directory. Add the GRASP contract
to the `AGENTS.md` of any project where conduct should be recorded, or to
the global file to record it everywhere:

```markdown
## GRASP conduct records
- Record consequential decisions with grasp_record_decision (what/why/how).
- Record reasoning-state changes with grasp_record_belief.
- Before asserting a verbatim quote from a file, prove it with
  grasp_prove_claim: a fabricated quote returns not_found and cannot pass.
```

## 5. Where records land

Records land in `~/.grasp/` (`idr.jsonl`, `context.jsonl`), or wherever
`GRASP_HOME` points, and re-verify offline with this package alone:

```bash
grasp verify
```

To move the ledger, give the server its own `GRASP_HOME`: add
`--env GRASP_HOME=/absolute/path/for/the/ledger` to the `opencode mcp add`
command, or put an `"environment"` object beside `"command"` in the
configuration.
