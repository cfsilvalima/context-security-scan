# Changelog

## 2.1.0

Security review of the tool itself, applied immediately:

- **Fixes a real bypass of the "always blocks" download-and-execute rule.**
  The previous detection required `|`/`;` connecting a download command and
  an interpreter *on the same line*. A multi-line command in the same tool
  call — e.g. `curl -o x.sh URL` on one line, `bash x.sh` on the next — slipped
  through undetected. Detection is now presence-based (a download verb AND
  an execution verb anywhere in the command text, regardless of line breaks
  or connectors), closing that gap. This trades a higher false-positive rate
  for not missing a disguised download-and-execute.
- Broadened verb coverage: adds `irm`/`Invoke-RestMethod` (a very common
  PowerShell download verb, previously missing entirely) and Windows LOLBins
  (`certutil`, `bitsadmin`, `mshta`, `regsvr32`, `rundll32`, `wscript`,
  `cscript`, `pwsh`, `cmd`) as recognized download/execution verbs.
- **`.mcp.json` (MCP server configs) added to scope.** An MCP server's
  `command`/`args` launches an arbitrary process — same risk class as a hook
  — and was entirely missing from both `--post-edit` and `--full` before
  this release.
- File-size cap (2MB) on skill/CLAUDE.md scanning, so a deliberately huge
  injected file can't stall `--session-start` (which runs synchronously on
  every session).
- Host is validated against a safe character set and URL-encoded before
  being used to build an RDAP/VirusTotal request — defense in depth, even
  though the request target itself was always fixed (not attacker-steerable).

## 2.0.0

**Breaking:** download-and-execute in a single command (`curl ... | bash`,
`iwr ... | iex`, etc.) now always blocks in `--hook`, even from a domain
already on your allowlist. Previously it only warned when the domain was
trusted. If your workflow relies on one-shot install scripts from a trusted
domain, that now requires two separate commands (download, then run).

Added:
- `--post-edit` mode (PostToolUse hook): forces a comprehension read on
  hook/skill/CLAUDE.md files right after they're written or edited, zero
  cost on ordinary source files.
- `--session-start` mode (SessionStart hook): re-runs `--full` silently at
  the start of every session, only surfaces output when there's a finding.
- Domain-age check via RDAP (standard library only): a domain outside the
  allowlist registered less than 12 months ago now blocks even without a
  download-execute pattern. Fails open (does not block) if the lookup
  itself fails or times out.
- Optional VirusTotal domain-reputation lookup in `--full`/`--session-start`
  (set `VT_API_KEY`) — informational only, never blocks in real time.
- `.cache/` (RDAP + VirusTotal results, 24h TTL) to keep repeat lookups
  cheap and within rate limits.

## 1.0.0

Initial release: `--full` (static audit of hooks/skills/CLAUDE.md) and
`--hook` (PreToolUse real-time link check, allowlist-based).
