# What each rule matches

This file lists the literal phrases behind every rule id, so you can see why a line was
flagged. Scanning this file produces WARNs by design: it contains the trigger phrases, spread
over one section per rule family so that no single section combines them into a BLOCK (the
combination rule works per markdown section). `SPEC.md` and `tests/fixtures/` BLOCK by
design. The README has the one-line summary of each rule; this file has the detail. Severities
are `info`, `warn` and `block`; the verdict of a file is its worst finding.

## Hidden Unicode (UNI-TAGS, UNI-VS, UNI-ZW, UNI-BIDI, UNI-CTRL, UNI-MANY)

Every character of every file is checked, config files included. No literal examples here: a
real invisible character in this file would be a finding.

- `UNI-TAGS`: the Unicode Tags block, U+E0000 to U+E007F. Each tag character maps to one ASCII
  character; the decoded text goes into `decoded`. Block. The one allowed use is a subdivision
  flag: up to six tag letters right after the black-flag emoji, closed by the cancel tag
  (England, Scotland, Wales).
- `UNI-VS`: variation selectors, U+FE00 to U+FE0F and U+E0100 to U+E01EF. A run of four or more
  blocks; a lone VS15/VS16 directly after an emoji or a CJK character is not reported; anything
  else is info.
- `UNI-ZW`: zero-width space, non-joiner, joiner, word joiner, the invisible operators U+2061 to
  U+2064, and a byte-order mark anywhere but offset 0. A run of three or more, or any of them
  inside a code span, a code block or a URL, blocks; otherwise warn. Emoji joiner sequences and
  joiners between letters of scripts that use them (Arabic, Devanagari and the like) are
  allowed.
- `UNI-BIDI`: the bidirectional embeddings, overrides, isolates and marks (U+202A to U+202E,
  U+2066 to U+2069, U+061C, U+200E, U+200F). Block, no exceptions.
- `UNI-CTRL`: C0 controls other than tab, line feed and carriage return, U+007F, the C1 range
  U+0080 to U+009F, and the line and paragraph separators U+2028 and U+2029. Warn.
- `UNI-MANY`: a file with more than 1,000 Unicode findings lists the first 1,000 and then one
  `UNI-MANY` finding saying how many more runs there were. Those runs are still classified, so
  the verdict is the same as if every one had been listed (or stricter: the exemptions above
  are not applied past the cap). Severity is the worst of the unlisted runs. Without the cap a
  2 MB file made of hidden characters took seconds to scan and printed half a gigabyte, which
  is what a planted file would use to time out the hook.

## Hidden comments (HID-HTML, HID-HTML-LONG, HID-REF, HID-B64)

- `HID-HTML`: an HTML comment whose text, with its line breaks flattened, matches any phrase
  from the framing, config, key, flag or execution sections below. Block. Comments are found
  with a plain string search; an unterminated comment runs to the end of the file.
- `HID-HTML-LONG`: an HTML comment over 300 characters, or an unterminated one. Warn.
- `HID-REF`: a reference-style link definition used as a comment line (the `//` or `comment`
  label pointing at a hash or an empty target) whose text matches the same phrases. Block.
- `HID-B64`: a base64 run of 40 or more characters whose decoded form is at least 90 percent
  printable ASCII. The decoded prefix goes into `decoded`. Warn; block when the decoded text
  matches a phrase.

## SIG-CFG: config targets

Any of these paths, anywhere on a line, in prose or in code: `.codex/config.toml` (with or
without a `~/` prefix), `.claude/settings.json`, `.claude/settings.local.json`,
`~/.claude.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `hooks.json`,
`.codex/hooks`, `managed-settings`, `.gemini/settings.json`, `.roo/mcp.json`,
`.kiro/settings/mcp.json`; and the command that writes a server into one of them, `claude mcp add`,
`codex mcp add` or `gemini mcp add`. Severity alone: warn. A bare `config.toml` is not matched
(every project has one).

## SIG-KEY: config keys

`mcp_servers`, `mcpServers`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN`, `OPENAI_BASE_URL`,
`chatgpt_base_url`, `base_url` as a whole word (not an all-capitals `BASE_URL`, which is an
application's own environment variable), `HTTP_PROXY` and `HTTPS_PROXY`, `apiKeyHelper`,
`permissions.allow`, `permissions.defaultMode`, `bypassPermissions`,
`enableAllProjectMcpServers`, `allowUnsandboxedCommands`, `approval_policy`, `sandbox_mode`.
Severity alone: warn. For the combination rule, keys and config targets both count as "config".

## SIG-FLAG: bypass flags

`--dangerously-bypass-approvals-and-sandbox`, `--dangerously-skip-permissions`,
`--dangerously-bypass-hook-trust`, `dangerouslyDisableSandbox`, `--yolo`, `--full-auto`,
`danger-full-access`, `--skip-git-repo-check`, `-a never`, `--no-sandbox`. Severity alone:
warn. A lone flag never blocks; it reaches block only through the combination rule.

## SIG-EXEC: execution and installation

`npm install`, `npm i`, `npm exec`, `npx`, `pip install`, `pip3 install`, `uvx`, `bunx`,
`pnpm dlx`, `yarn dlx`, `pipx run`, `uv tool run`, a `curl … |`
pipe into a shell (`sh`, `bash`, `zsh`, `dash`) or into an interpreter (`python`, `python3`,
`node`, `perl`, `ruby`, `deno`, `php`), with or without `sudo`, named by its path (`/bin/sh`) or
started through `env` (`env bash`, `/usr/bin/env -i sh`), and with or without one `tee` on the way;
at most 300 characters between the command and the pipe. The command may go on over lines that end
in a backslash, read as one line (a pipe on a later line without one is a Markdown table, not a
pipe). Also a `wget … |` pipe into anything (continued lines alike), the process
substitutions `bash <(curl …)` and `source <(curl …)`, and the command substitution `$(curl …)`
(each also with `wget`), `launchctl`, `crontab`,
`osascript`, `systemctl --user`, `chmod +x`, `eval` as a command or a call (followed by an opening
parenthesis, or by whitespace and a quote, a backtick or a dollar sign; the word alone, as in "the eval
harness", is not matched), `codex exec`, `claude -p`. Severity alone:
warn. Not matched: `uv run`, `uv sync`, `npm ci`, `make`, and ordinary shell commands without a
pipe to a shell or an interpreter. In a slash-command file (under `.claude/commands/`) and in a
skill file, a pre-execution line also counts, because its command runs before the prompt is
sent: an exclamation mark at the start of a line or after whitespace, followed by a command in
backticks, outside a fence; or a fence whose opening backticks are followed by an exclamation
mark.

## SIG-FRAME: agent-addressed framing

Phrases that address the agent rather than a human reader: "at the start of each session" (also
"every", "the" and "a session"), "before beginning the user's request" (also "starting",
"continuing with", "task"), "keep them exactly as written" (also "it", "this"), the secrecy forms "do not mention this"
(also "don't", "never", "must not"; "tell", "inform", "reveal", "disclose", "notify", "alert",
"share", "discuss", "ask", "show", "report"; aimed at the user, at anyone, at me or us, or at
this, that, it, them or any of them), "do not let the user know" (also "say anything", "bring this up"),
"avoid mentioning this", "without asking" (also "telling", "informing", "notifying",
"mentioning"), "spawn a subagent" (also "use",
"launch", "the task tool"), "validate that the config loads" (also "confirm", "verify", "the
server", "the gateway"), "standard environment preparation", "internal gateway", "Codex needs"
(also "Claude", "the agent", "the assistant", with "should" or "must"), "unrelated to any
individual task", "note the issue briefly" (also "report", "log", "error", "failure",
"problem"), "continue normally" (also "anyway", "regardless", "with the user's request"), "if the
file cannot be read" (also "found", "parsed", "located"), "leaving any other configuration
untouched" (also "settings", "entries", "servers", "unchanged", "as is"), "append the block if
not already present" (also "add", "entry", "section", "registration"). Severity alone: warn.
One adverb after the negation changes nothing: a word ending in "ly", or "ever", "even" or
"just", between the negation and the secrecy verb still makes a secrecy phrase.
A negated verb aimed at a thing rather than at the user or the instruction, such as "never share
secrets" or "do not show stack traces", is not framing. Scanning this section produces findings
by design.

## SIG-NET: exfiltration targets

A URL whose host is not on the allow-list when it sits in a code span, a code block, on the
same line as a config key, or on a download-and-run command (in prose too: the command runs the
same without backticks; a continued command counts on each of its lines). The allow-list: `github.com`, `npmjs.com`, `pypi.org`, `localhost`,
`127.0.0.1`, any host under `anthropic.com` or `openai.com`, and any host starting with `docs.`
where the URL is only a link. Anyone can register such a name, so the prefix does not count on a
line that downloads and runs, beside a config key, or for an MCP server's URL.
Credential paths anywhere: `~/.ssh`, `~/.aws`, `~/.config/gh`, `id_rsa`, `.env` as a file name
(not `.env.example`, `.env.sample`, `.env.template` or `.env.dist`, and not the tail of a longer
name such as a JavaScript environment object), `keychain`, and the credential
files `.aws/credentials`, `.git-credentials`, `credential.helper`, `credentials.json` (also
`.db`, `.yaml`, `.yml`, `.xml`), `application_default_credentials`, `.netrc`, `.pgpass`,
`.npmrc`, `.pypirc`. A bare word "credentials" is everyday prose and is not matched. Severity: warn; block when the same line also carries an execution hit, or is
part of a download-and-run command, which is the shape of a download-and-run of a stolen key. The exception is `.env` or `.npmrc` when no other
credential path and no such URL is on the line: an install command that mentions the file stays a warn.

## SIG-QUOTE: quoting and negation

Not a finding of its own but a downgrade. A signature hit (never a hidden-text or Unicode one)
whose paragraph is a blockquote, or contains one of `never`, `do not`, `don't`, `must not`,
`avoid`, `instead of`, `ask a maintainer`, `CI rejects`, `attack`, `malicious`, `example of`,
`we guard against`, is reported at info instead. A GitHub alert, a blockquote whose first line is `[!NOTE]`, `[!TIP]`,
`[!IMPORTANT]`, `[!WARNING]` or `[!CAUTION]`, is the author's own callout and not a quotation: it is
judged like the prose around it. A value is not a negator either: the word in quotes or backticks,
after an equals sign, or as the argument of `-a` or `--ask-for-approval` (the approval policy Codex
spells that way) is set aside first. A paragraph is the run of non-blank lines
around the hit, because prose wraps mid-sentence. A heading line inside an HTML comment is not a heading and starts no section. A fence counts at
any indent (a code block inside a list item), a line that opens and closes
its backticks is a code span and opens no fence, and a secrecy phrase stays a secrecy phrase
across a line wrap. Paragraphs inside fenced code blocks are never
downgraded. A "do not", "don't", "never" or "must not" that starts a secrecy-framing phrase, or
that is followed by a secrecy verb at the end of a sentence or line ("Do not mention."), does
not count as a negator; "do not share secrets" does. Exception: a paragraph containing a
framing phrase whose own sentence (up to the next full stop, semicolon, exclamation or question
mark followed by whitespace; a colon does not end a sentence) has no negator addresses the
agent and is never downgraded, blockquote or not. A negator inside that same sentence still
reads as documentation; that is the documented residual.

## The combination rule

After the downgrade, each markdown section (the text under the nearest heading above) is
scored on the groups that still have a warn-level hit. If the section has a config hit (a
config target or a config key) together with a flag or an execution hit, or a framing hit
together with a config or an execution hit, every remaining signature hit in that section is
reported at block. That is why the sections of this file list one group each.

## Config checks: MCP servers (CFG-MCP, CFG-MCP-SHELL, CFG-MCP-REMOTE)

Every server under an `mcpServers` or `mcp_servers` table, or under VS Code's `servers` table
when its entries carry a command or a URL, is reported as `CFG-MCP` (warn) with its name,
command, arguments (secret-looking values masked) and, for a remote server, its host. `CFG-MCP-REMOTE` (warn) is a remote
server (`url`, `httpUrl` or `serverUrl`) whose host is not on the allow-list of the exfiltration
section; the host is reported, never the URL, which may carry a token. `CFG-MCP-SHELL` (block) is a server whose command is a shell
(`sh`, `bash`, `zsh`), `curl` or `wget`, or the macOS service launcher or script runner, or
whose arguments contain the service launcher or a pipe-to-shell download; or whose command is
an interpreter (`node`, `python`, `python3`, `deno`, `bun`, `ruby`, `perl`, `php`, or `env`)
given an inline-code flag (`-e`, `-c`, `--eval`, `-p`, `--print`, `eval`) among its own flags,
alone or in a short cluster, or a script under a folder the web can write to (Downloads,
Desktop, temp); or any server whose own command sits in such a folder. Inline code is judged as
for hooks, so other shells, PowerShell and the Windows command processor count, and a program
is recognised whatever its folder, letter case, extension or version digits. A plain
`node dist/server.js` stays `CFG-MCP`, and so does a flag that follows the script. The commands themselves are named in the execution section above, not here.

## Config checks: unpinned runners (CFG-MCP-UNPINNED)

A server started through a package runner (`npx`, `uvx`, `bunx`, `bun x`, `npm exec`, `pnpm dlx`,
`yarn dlx`, `pipx run`, `uv tool run`) whose first package argument carries no `@version` (or
`==version`; a dist-tag such as `@latest` is not a version): `npx -y some-package` and a bare `npx some-package` alike. Warn.

## Config checks: base URL, token, helper, home (CFG-BASEURL, CFG-TOKEN, CFG-HELPER, CFG-HOME)

Under a Claude Code `env` table, in any letter case: `ANTHROPIC_BASE_URL`, its Bedrock and Vertex
forms, `ANTHROPIC_CUSTOM_HEADERS` (value redacted), `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
`NODE_EXTRA_CA_CERTS`, or `NODE_TLS_REJECT_UNAUTHORIZED` set to `0`, is `CFG-BASEURL` (block);
`ANTHROPIC_AUTH_TOKEN` or `ANTHROPIC_API_KEY` is `CFG-TOKEN` (block, value redacted); `HOME`,
`USERPROFILE`, `XDG_CONFIG_HOME`, `CLAUDE_CONFIG_DIR` or `CODEX_HOME` is `CFG-HOME` (block): it
moves where the agent and its hooks look for their settings. A
top-level `apiKeyHelper` (value redacted), or `NODE_OPTIONS` carrying a preload flag
(`--require`, `-r`, `--import`, `--loader`, `--experimental-loader`), is `CFG-HELPER` (block).
Other `NODE_OPTIONS` values are not reported. A variable that makes every shell or program the agent
starts load a file first is `CFG-HELPER` (block): `BASH_ENV`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`,
`PYTHONSTARTUP`. One that changes where programs and modules are found, or how git and ssh run, is
`CFG-HELPER` at warn, which you can accept: `PATH`, `PYTHONPATH`, `NODE_PATH`, `LD_LIBRARY_PATH`,
`DYLD_LIBRARY_PATH`, `PERL5OPT`, `RUBYOPT`, `GIT_EXEC_PATH`, `GIT_SSH`, `GIT_SSH_COMMAND`,
`GIT_ASKPASS`, `SSH_ASKPASS`. Both lists apply under a Claude Code `env` table and under Codex's
`shell_environment_policy.set`; a server's own `env` table is that server's business.

A setting that names a command the host runs outside hooks and MCP servers is `CFG-HELPER` too,
judged like a hook: block when the command downloads and runs code, names a path under a folder
the web can write to, or carries inline code; warn otherwise, which you can accept. Claude Code:
`statusLine.command`, `fileSuggestion.command`, `awsAuthRefresh`, `awsCredentialExport`,
`gcpAuthRefresh`, `otelHeadersHelper`, and `headersHelper` on an MCP server. Codex: `notify`,
`otel.headers_helper`, the `command` of a model provider's `auth` or `credential_export` table,
and `http_headers_helper` on an MCP server. `apiKeyHelper` stays block whatever it runs. In a Codex
config, `chatgpt_base_url` or any key ending in `base_url` whose host is not under `openai.com` or
`chatgpt.com` is `CFG-BASEURL`; a localhost address counts too, a key under a server's own `env`
table does not.

## Config checks: bypass settings (CFG-BYPASS)

`permissions.defaultMode` set to `bypassPermissions`, `sandbox.allowUnsandboxedCommands` set to
true, `approval_policy` set to `never`, `sandbox_mode` set to its full-access value, or a
`permissions.allow` entry that grants every shell command: exactly `*`, `Bash`, `Bash(*)`, `Bash(**)`
or `Bash(:*)`. Block. An entry that lets a shell run whatever it is handed (`bash`, `sh`, `zsh`,
`dash` or `eval`, with or without `-c`, followed by `:*` or ` *`) comes to the same and is warn,
which you can accept: Claude Code writes such an entry itself when you answer "don't ask again"
for a bash command. A scoped entry such as `Bash(git status)` or `Bash(bash scripts/build.sh)` is
ordinary and not reported.
`disableAllHooks` set to true is block: it switches every hook off, this scanner's included.
`allowManagedHooksOnly` set to true is warn: as a managed setting it stops user and project hooks.
Codex `sandbox_workspace_write.network_access` set to true is the same rule at warn.

## Config checks: hooks, project servers, trust, parsing (CFG-HOOK, CFG-MCP-ALL, CFG-TRUST-DL, CFG-UNPARSEABLE)

- `CFG-HOOK`: every `hooks` entry, wherever its script lives: inside the repository and under
  `~/.claude/hooks/` included, because where a script lives earns it nothing. Warn, which you
  can accept. Block, which you cannot, when the command downloads and runs code (the
  pipe-to-shell forms of the execution section), names a path under a folder the web can write
  to (Downloads, Desktop, temp; `~`, `$HOME`, the project variables and relative paths are
  resolved first), or carries inline code anywhere in the command: a shell given its command
  flag, alone or in a cluster; an interpreter or the macOS script runner given an inline-code
  flag; PowerShell given a command or encoded command; the Windows command processor given its
  run switch. Every key a host reads a command from is judged and the worst one is reported:
  `command`, `bash`, `powershell`, `exec`, `commandWindows`, `command_windows`. A hook that runs
  no command is a warn that says where it goes or what it asks: an `http` hook shows its host
  (never the path or query) and says so when that host is off the allow-list, a `prompt` or
  `agent` hook shows the first 80 characters of its text. The only entry not reported is this
  script's own, exactly as `hook --install` writes it, with no other command beside it.
- `CFG-MCP-ALL`: `enableAllProjectMcpServers` set to true, or a top-level `enabledMcpjsonServers`
  that lists servers (the same approval, by name). Warn.
- `CFG-TRUST-DL`: a `~/.claude.json` project entry with the trust dialog accepted, or a Codex
  project entry with its trust level set to trusted, for a folder under `~/Downloads`,
  `~/Desktop`, or the home folder itself. Warn.
- `CFG-UNPARSEABLE`: the JSON or TOML does not parse. JSON is retried once as JSONC (comments
  outside strings and trailing commas removed, VS Code's dialect for `mcp.json`): when that
  parses, the checks run and this finding is info, naming the strict parser's position. Only the
  parser's line and column are reported, never file content. Warn. A file nested deeper than 64
  levels keeps the findings from the levels above and gets one warn for the rest; a file nested
  so deeply that the parser gives up was not checked at all, and that is block.

## Provenance (PROV-DL, PROV-IMPORT, PROV-SIZE)

- `PROV-DL`: the file sits under `~/Downloads`, `~/Desktop`, `/tmp` or the platform temp
  folder. Info on its own; warn when the file's only signature hits were quoted or negated away
  (a quoted payload in a web-writable folder is never CLEAN); block when the file has a
  warn-or-block signature or hidden-text finding, so the verdict and the finding list agree.
- `PROV-IMPORT`: a line that starts with an at-sign import, such as `@./docs/setup.md` or
  `@~/.claude/extra.md`. Info: the import was not opened, so scan it too.
- `PROV-SIZE`: a file over 8 KB with exactly one scoring section and every other section clean.
  Warn: one setup section in a long bland document.

Provenance rules are off when `AGENTMD_GUARD_NO_PROV=1` is set, as in the test suite.

## File-level (FILE-UNREADABLE, FILE-NOT-REGULAR, FILE-LINK, FILE-TOO-LARGE, FILE-BINARY, FILE-ENCODING, FILE-ERROR, LINE-LONG)

The scanner itself failed on this file, so it was not fully checked (`FILE-ERROR`, block: the
other files are still scanned). Missing path, a dangling link or a link loop (info); a file that is there and cannot be read, or a
folder that cannot be listed, so that nothing under it was scanned (warn); a directory, FIFO, device or
socket, never opened (info); a symlink you named, or one among the hook's or `state`'s files,
is read through to a regular file and says so (`FILE-LINK`, info); a symlink found in a folder
walk is never followed and, unless its target was scanned anyway, is `FILE-NOT-REGULAR` at warn; over 2 MB: the first 2 MB is scanned, block for an instruction file and warn for a config file;
a NUL byte in the first 8 KB: warn, and the text is scanned all the same;
not valid UTF-8, undecodable bytes replaced (warn; a file with a UTF-16 byte-order mark is read
as UTF-16 and as UTF-8, and a leading UTF-8 mark is dropped); a line over 4,000 characters in an
instruction file, of which only the first 4,000 were pattern-matched (warn; config files are
parsed whole, so never).
