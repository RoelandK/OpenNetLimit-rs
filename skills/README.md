# OpenNetLimit-RS agent skill

`skills/opennetlimit/SKILL.md` is an Agent Skills-format skill that teaches coding agents
(OpenCode, Claude Code, Codex and other hosts following the `SKILL.md` convention) how to use
the OpenNetLimit-RS MCP server: the tools, units, workflows, safety rules and how to revoke a key.

It works together with the MCP server itself, which ships in the OpenNetLimit-RS release
(`onl.exe mcp` over stdio, or `POST http://127.0.0.1:47719/mcp` on the service).

## Install the skill

Copy the `opennetlimit` folder into the skills folder of your agent, or run the helper script:

```powershell
# from the repository root; default installs for every agent found below
.\scripts\install-skill.ps1

# or pick one or more targets
.\scripts\install-skill.ps1 -Agent opencode,claude,codex,agents
```

| Agent | Skill folder |
|---|---|
| OpenCode | `%USERPROFILE%\.config\opencode\skills\opennetlimit\` (or `.opencode/skills/opennetlimit/` per project) |
| Claude Code | `%USERPROFILE%\.claude\skills\opennetlimit\` (or `.claude/skills/opennetlimit/` per project) |
| Codex / shared Agent Skills | `%USERPROFILE%\.agents\skills\opennetlimit\` (also copied to `%USERPROFILE%\.codex\skills\opennetlimit\`) |

Restart or reload your agent after installing so it picks up the new skill.

## Add the MCP server

The skill assumes the OpenNetLimit-RS MCP server is configured. Use the path where OpenNetLimit-RS is
installed; the installer puts it in `C:\Program Files\OpenNetLimit-RS\`.

**OpenCode** (`opencode.json` / `opencode.jsonc`, inside the existing `mcp.servers` block):

```json
"opennetlimit": {
  "type": "local",
  "command": ["C:\\Program Files\\OpenNetLimit-RS\\onl.exe", "mcp"]
}
```

**Claude Desktop / Claude Code** (`claude_desktop_config.json` or project `.mcp.json`):

```json
{
  "mcpServers": {
    "opennetlimit": {
      "command": "C:\\Program Files\\OpenNetLimit-RS\\onl.exe",
      "args": ["mcp"]
    }
  }
}
```

**Codex** (`%USERPROFILE%\.codex\config.toml`):

```toml
[mcp_servers.opennetlimit]
command = 'C:\Program Files\OpenNetLimit-RS\onl.exe'
args = ["mcp"]
```

Hosts that prefer Streamable HTTP can point at `http://127.0.0.1:47719/mcp` instead (loopback
needs no token; remote clients must send the API key as `Authorization: Bearer <key>`).

Full server guide: [`docs/mcp.html`](../docs/mcp.html) (or [`docs/mcp.md`](../docs/mcp.md)).
