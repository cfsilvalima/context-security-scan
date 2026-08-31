# Changelog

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
