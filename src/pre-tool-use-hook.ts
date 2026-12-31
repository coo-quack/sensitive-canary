#!/usr/bin/env node

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { extractCommandRefs } from "./lib/bash-commands.ts";
import type { CommandRefs, ListedFiles } from "./lib/command-tables.ts";
import {
  detectUtf16,
  looksBinary,
  utf8Runs,
  utf16GuessRuns,
} from "./lib/encoding.ts";
import { blockOnUnhandledError } from "./lib/fail-closed.ts";
import {
  type ExecReads,
  evaluateFind,
  type FindEntry,
  type FindSearch,
} from "./lib/find-command.ts";
import { parsePayload, readStdin } from "./lib/hook-payload.ts";
import {
  allowTagLines,
  applyAllowTags,
  dedupeFindings,
  findingsToLines,
  forOutput,
  randomBird,
} from "./lib/inspector.ts";
import { consultPiiSentinel, REFUSED_SOCKET_NOTE } from "./lib/pii-sentinel.ts";
import { addProgramEnvironment } from "./lib/program-environment.ts";
import {
  beginScanBudget,
  enabledCategoriesFromEnv,
  type Finding,
  scan,
  scanBudgetElapsed,
  skipToolsFromEnv,
  USER_CONFIG_PATH,
} from "./lib/rules.ts";
import {
  blankComments,
  extractEnvVarNames,
  extractQuotedLiterals,
  tokenizeCommand,
} from "./lib/shell.ts";
import {
  collectCommandFields,
  collectPathFields,
  isSkippedTool,
  isWritingTool,
  TOOLS_WITHOUT_FILE_OUTPUT,
} from "./lib/tool-inputs.ts";
import { loadAllowTagsFromTranscript } from "./lib/transcript.ts";

blockOnUnhandledError();

interface HookInput {
  transcript_path?: string;
  // The directory Claude Code runs the tool in. A relative path in a command is
  // relative to this, and reading it is the difference between scanning
  // `cat secrets.txt` and dropping it as a file that is not there.
  cwd?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown> & {
    file_path?: string;
    command?: string;
  };
}

// Whether a tool is searching, and named nothing to search. `Grep` is the one
// Claude Code ships; an MCP server offering the same thing is recognised by the
// shape of its input rather than by name, since the names are the server's to
// choose. A pattern with no path is a search of the working directory.
function searchesWithoutAPath(
  tool: string,
  input: Record<string, unknown>,
): boolean {
  const hasSearchTerm =
    typeof input["pattern"] === "string" ||
    typeof input["query"] === "string" ||
    typeof input["regex"] === "string";
  return hasSearchTerm && (tool === "Grep" || tool.startsWith("mcp__"));
}

// ── Constants ─────────────────────────────────────────────────────────────────

// Maximum bytes scanned from the head of a file. `readFileSync` has no size
// limit, so without a cap a multi-GB log is read whole and every rule run over
// all of it, which is the hang this hook cannot afford: a hook killed by the
// PreToolUse timeout does not block the call (see isRegularFile). A secret past
// the cut is missed, the same trade the transcript read makes for its tail.
const MAX_FILE_SCAN_BYTES = 1_048_576; // 1 MiB

// Total bytes one hook invocation will read across every file it scans. The
// per-file cap bounds one file and nothing else bounds the number of them: a
// glob naming three hundred large files costs half a minute, which is long
// enough for the PreToolUse timeout to kill the hook, and a killed hook does
// not block the call.
//
// Files past the budget are not scanned, so the budget is also a way through:
// enough large files named before the one that matters and it is spent.
// Sixty-four megabytes is about two seconds of scanning here, which keeps the
// hook well inside the timeout while making that trick need sixty-four files
// rather than eight. It does not remove it — written up as a limitation.
const MAX_TOTAL_SCAN_BYTES = 64 * 1_048_576; // 64 MiB

const ENABLED_CATEGORIES = enabledCategoriesFromEnv();
const SKIP_TOOLS = skipToolsFromEnv();

// Mutable for one run of the process: what has been read, and what has already
// been looked at. Overlapping globs name the same file several times over, and
// each of those is a file read and a scan.
const scanned = new Set<string>();
let bytesScanned = 0;

// The file contents this invocation read and found clean, kept for the
// pii-sentinel server when the user has set one up. The rules have already had
// their say on each; the model is asked once they are all through.
const modelTexts: { source: string; text: string }[] = [];

// When this invocation has to stop reading files, whatever it has read.
//
// A byte budget bounds the reading and not the walking: a pattern reaching one
// level under a home directory costs ten seconds, close enough to the PreToolUse
// timeout to matter, and a hook killed by that timeout does not block. This is
// checked between files, so it bounds the reading of many files where a byte
// count would not. It does not bound a single `globSync` call, which cannot be
// interrupted: a pattern several directories deep still costs what the walk
// costs. Files reached once the read window (`READ_WINDOW_MS`) has closed are not
// scanned, and a `.env` name reached after it falls back on the name.
//
// The clock is the scan budget's (see rules.ts), so it starts when the payload
// arrives, not when the process does. The wait for stdin belongs to the runtime,
// and counting it against the scan lets a slow handover spend the whole
// allowance before a single file is read. Files are not read once the window
// has gone; the rules themselves get the budget's full ten seconds.
//
// The window is five seconds. `SENSITIVE_CANARY_DEADLINE_MS` is a test seam,
// not a setting: it is honoured only when `VITEST` is set, which vitest does in
// the processes it runs, so a shell or a Claude Code `env` block cannot shorten
// the window. A value that is not a positive integer falls back to the default
// silently.
const DEFAULT_WINDOW_MS = 5_000;

function readWindowMs(): number {
  if (process.env["VITEST"] === undefined) return DEFAULT_WINDOW_MS;
  const raw = process.env["SENSITIVE_CANARY_DEADLINE_MS"];
  const ms = raw !== undefined && /^\d+$/.test(raw) ? Number(raw) : 0;
  return Number.isSafeInteger(ms) && ms > 0 ? ms : DEFAULT_WINDOW_MS;
}

const READ_WINDOW_MS = readWindowMs();

// The directory a relative path is relative to. Set from the payload before any
// scanning; `process.cwd()` is where the hook was started, which is not
// necessarily where the command will run.
let baseDirectory = currentDirectoryOrRoot();

// `process.cwd()` throws when the directory the hook was started in has been
// removed, which a build script does every time it runs `rm -rf dist` from
// inside `dist`, and `git worktree remove` does to a worktree. The throw would
// happen while this module is still being evaluated, before the transcript is
// read, so it would stop every tool call with a message telling the user to add
// an allow tag that could not be honoured. There is nothing sensitive about a
// missing directory: a relative path simply has no base, and one that resolves
// to nothing is scanned as the name it is.
function currentDirectoryOrRoot(): string {
  try {
    return process.cwd();
  } catch {
    return path.sep;
  }
}

// ── .env pattern ──────────────────────────────────────────────────────────────

// .env and .env.* (e.g. .env.local, .env.production) match the env filename pattern.
// The block only applies while the "secret" category is enabled (see shouldBlockEnvFile).
// Files that merely end in .env (e.g. production.env) are handled by content scanning.
// Said in two places — the name guard and the partial-read guard — and a
// difference between them would read as two different rules.
const ENV_BLOCK_REASON =
  "🚫 Blocked: .env and .env.* files contain secrets and must not be read into the conversation.";

// Suffixes that say a file is the template rather than the filled-in thing.
// These are committed on purpose, carry placeholders, and a tool that refuses to
// read `.env.example` is refusing the file people write in order to explain the
// other one. Their contents are still scanned like any file's, so a template
// with a real key in it is still caught — by what is in it, not by its name.
const ENV_TEMPLATE_SUFFIXES = [
  ".example",
  ".sample",
  ".template",
  ".dist",
  ".defaults",
];

// Any `.env` name, template or not. The comparison ignores case, since a
// case-insensitive file system opens `.ENV` when asked for `.env`.
function isEnvName(filePath: string): boolean {
  if (!filePath) return false;
  const base = path.basename(filePath).toLowerCase();
  return base === ".env" || base.startsWith(".env.");
}

// The file a path resolves to through symbolic links, or the path itself when it
// does not resolve. `realpathSync` walks the components of the path and never
// opens the file, so a FIFO or a device at the end of a link is not read here,
// which is the hang `isRegularFile` guards against. A dangling link, a loop or a
// file that is gone throws; the given path stands, and there is nothing behind
// it to leak.
function resolvedPath(filePath: string): string {
  try {
    return fs.realpathSync(filePath);
  } catch {
    return filePath;
  }
}

// Whether a path is an `.env` name as given, or as the file it links to.
// `ln -s .env notes.txt` names the secret under another name, and the name guard
// reads names, so the target's name is asked as well.
function isEnvNameOrTarget(filePath: string): boolean {
  return isEnvName(filePath) || isEnvName(resolvedPath(filePath));
}

// The same names, minus the templates, for one name.
function isBlockedEnvName(filePath: string): boolean {
  if (!isEnvName(filePath)) return false;
  const base = path.basename(filePath).toLowerCase();
  return !ENV_TEMPLATE_SUFFIXES.some((suffix) => base.endsWith(suffix));
}

// Blocked when either the path as given or the file it links to is a `.env` that
// is not a template. A link named `.env.example` pointing at `.env` is blocked by
// the target; a link named `notes.txt` pointing at `.env.example` is exempt, as
// the template it is.
function isBlockedEnvFile(filePath: string): boolean {
  return isBlockedEnvName(filePath) || isBlockedEnvName(resolvedPath(filePath));
}

// The .env name-based block is a secret guard: it only applies while the
// "secret" category is enabled.
function shouldBlockEnvFile(filePath: string): boolean {
  return ENABLED_CATEGORIES.has("secret") && isBlockedEnvFile(filePath);
}

// ── Output helpers ────────────────────────────────────────────────────────────

// Build the allow-tag hint lines shown to Claude.
// showAllTags: when true, always show [allow-secret] and [allow-pii] hints
// regardless of findings content (used for .env name blocks).
function buildAllowHints(
  exampleContext: string,
  findings: Finding[],
  showAllTags = false,
): string[] {
  const hasSecret =
    showAllTags || findings.some((f) => f.category === "secret");
  const hasPii = showAllTags || findings.some((f) => f.category === "pii");

  const lines = [...allowTagLines(findings, { showAll: showAllTags }), ""];

  const example =
    hasSecret && hasPii
      ? "allow-all"
      : hasSecret
        ? "allow-secret"
        : hasPii
          ? "allow-pii"
          : "allow-all";
  lines.push(`Example: "[${example}] ${exampleContext}"`);

  return lines;
}

function block(
  source: string,
  detectionLines: string[],
  allowHints: string[],
): never {
  const bird = randomBird();
  const terminalMessage = [
    "",
    `${bird} sensitive-canary: blocked — ${forOutput(source)}`,
    "",
    ...detectionLines,
    "",
  ].join("\n");

  try {
    const fd = fs.openSync("/dev/tty", "w");
    try {
      fs.writeSync(fd, terminalMessage);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    // No controlling terminal. The reason written to stderr below carries the
    // same detection lines, so there is nothing to fall back to.
  }

  const reasonLines = [
    `${bird} sensitive-canary blocked: ${forOutput(source)}`,
    "",
    ...detectionLines,
    "",
    "To allow this, the user must add an allow tag to their next prompt:",
    ...allowHints,
    "",
    "Please tell the user about this block and suggest the appropriate tag.",
  ];

  // Exit 2 blocks the tool call and stderr is the documented way to say why.
  //
  // Not stdout as `{"decision":"block", …}`. That form does reach Claude on the
  // current version — measured with a probe hook, not assumed — but the
  // documentation says stdout is ignored on a non-zero exit, and that PreToolUse
  // takes its decision from `hookSpecificOutput` rather than a top-level
  // `decision` field. It would work by way of behaviour described nowhere, which
  // a release could drop without breaking a documented contract. Blocking would
  // survive that (exit 2 is the block); the reason and the allow-tag guidance
  // would not.
  //
  // When both channels carry text, stdout wins and stderr is discarded, so
  // writing both would leave the documented one dead. Hence stderr alone.
  // Wrapped, and the exit is outside it: a closed stderr made this write throw,
  // and an exception exits 1, which passes the call through. The block became
  // its opposite because the message could not be delivered.
  try {
    process.stderr.write(`${reasonLines.join("\n")}\n`);
  } catch {
    // Nothing to say and nowhere to say it. The verdict stands.
  }
  process.exit(2);
}

// Scan a piece of text and block if anything survives the tags.
//
// Five places did this — an environment variable's value, each end of a file, a
// Bash command line, and a command carried in a tool input — and each wrote out
// the same four steps and the same message shape, differing only in the source,
// the header and the hint. Gathered here so the shape is one thing rather than
// five things that agree for now.
//
// `[allow-secret]` never lifts a PII block, and what holds that is the
// deduplication key: it carries the category, so one value matched by a rule of
// each kind stays two findings and the tag removes only its own. Tagging before
// deduplicating gives the same answer — measured, by swapping the two and
// watching the suite stay green — and is kept because it is also the order that
// survives the key ever narrowing back to the value alone.
function scanTextAndBlock(
  text: string,
  source: string,
  header: string,
  hintContext: string,
  allowTags: Set<string>,
): void {
  const findings = dedupeFindings(
    applyAllowTags(scan(text, ENABLED_CATEGORIES), allowTags),
  );
  if (findings.length === 0) return;
  block(
    source,
    [header, "", ...findingsToLines(findings)],
    buildAllowHints(hintContext, findings),
  );
}

// ── Core scan logic ───────────────────────────────────────────────────────────

// Characters that make a token a pattern rather than a filename. `{` is here
// because the shell expands `{a,b}` too, and without it `cat .env{,.bak}`
// reaches the name guard as the single name `.env{`, which is nothing on disk.
const GLOB_METACHARACTERS = /[*?[{]/;

// How many matches of one pattern are scanned. This bounds the reading, not the
// walk: `globSync` builds the whole expansion before this takes a slice of it, so
// a pattern over a large tree still costs the walk.
const MAX_GLOB_MATCHES = 256;

// Paths built by substituting an environment variable, each mapped to the path
// as it was written. The expanded path is the one read; the written one is the
// one shown. A block's message is sent to Claude, and `cat "$DB_PASSWORD/.env"`
// is blocked on its name alone, so printing the path it expanded to put the
// password in the message whether or not any rule would have caught it.
const writtenAs = new Map<string, string>();

// What a block calls a path: as written when a variable was substituted into
// it, as resolved otherwise. A file found by listing a directory that came from
// a variable is shown under the directory as written.
function shownPath(filePath: string): string {
  const written = writtenAs.get(filePath);
  if (written !== undefined) return written;
  const parent = writtenAs.get(path.dirname(filePath));
  if (parent !== undefined) return path.join(parent, path.basename(filePath));
  return filePath;
}

// The paths a candidate stands for.
//
// A token carrying glob metacharacters names whatever the shell will expand it
// to, and the file is in the expansion rather than in the token. Without this,
// `cat sec*` collects `sec*`, finds no file by that name and allows the read;
// `cat .env*` does the same, one character away from `cat .env`, which is
// blocked on its name — the guard this hook is most sure of, a wildcard away
// from being skipped.
//
// Expanded here rather than in the tokenizer because it needs the filesystem,
// which is also why it can differ from what the shell will do a moment later.
function expandCandidate(candidate: string): string[] {
  const written = fromFileUrl(candidate);
  const literal = path.resolve(baseDirectory, expandPath(written));
  const fromVariable = expandShellVars(written) !== written;
  if (fromVariable) writtenAs.set(literal, written);
  if (!GLOB_METACHARACTERS.test(literal)) return [literal];
  // `**` matches across directories, and expanding it walks a whole tree:
  // `cat ~/**/*` runs until the hook is killed, which is the failure this file
  // spends a `stat` per path to avoid. Refusing the pattern outright is worse,
  // since the shell still expands it and reads the files. Collapsed to one `*`,
  // which costs a listing per matching directory the way every other pattern
  // here does, and reaches one level rather than every level. Written up as a
  // limitation.
  const pattern = literal.replace(/\*{2,}/g, "*");
  let matches: string[] = [];
  try {
    matches = fs.globSync(pattern).slice(0, MAX_GLOB_MATCHES);
  } catch {
    matches = [];
  }
  // When the last component contains a variable (`$P*`, `*$P.env`), a match's name
  // can contain the expanded value, so the whole pattern as written is shown.
  // Otherwise the match is shown under the directory as written.
  if (fromVariable) {
    const writtenName = path.basename(written);
    const basenameHasVariable = expandShellVars(writtenName) !== writtenName;
    for (const match of matches) {
      writtenAs.set(
        match,
        basenameHasVariable
          ? written
          : path.join(path.dirname(written), path.basename(match)),
      );
    }
  }
  // The literal is kept as well as the expansion. Returning only the matches
  // would be a way through that this hook did not have before the expansion
  // existed: `cat /nonexistent/.env.*` matches nothing, so nothing would be
  // scanned and the `.env` name guard — which reads the name, not the disk —
  // would never run. A file really named `report[2].txt` goes the same way,
  // since glob reads `[2]` as a character class and expands it to
  // `report2.txt`.
  return [literal, ...matches];
}

// A `file://` URI names a path, and MCP tools pass one under `uri` where another
// would pass `path`. Resolved as a relative path it named nothing, so it fell to
// the not-a-file check before the `.env` name guard could read it.
function fromFileUrl(candidate: string): string {
  if (!candidate.startsWith("file://")) return candidate;
  try {
    return fileURLToPath(candidate);
  } catch {
    return candidate;
  }
}

// `$VAR` and `${VAR}` in a path, substituted from this process's environment,
// which is the one the command will inherit.
//
// An unset variable is left as written rather than removed: a shell expands it
// to nothing, and the shortened path names a different file. Finding nothing is
// the safer of the two wrong answers.
function expandShellVars(candidate: string): string {
  return candidate.replace(
    /\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/g,
    (whole, braced: string | undefined, bare: string | undefined) =>
      process.env[braced ?? bare ?? ""] ?? whole,
  );
}

// A path as the shell will see it: variables substituted, then `~` and `~/…`
// resolved to the home directory. `~user/…` is left alone, since resolving it
// needs the password database.
function expandPath(candidate: string): string {
  const expanded = expandShellVars(candidate);
  if (expanded === "~") return os.homedir();
  if (!expanded.startsWith("~/")) return expanded;
  return path.join(os.homedir(), expanded.slice(2));
}

// The regular files directly inside a directory, for the tools that read a
// directory's contents — `grep -r`, and a Grep whose `path` names a folder.
//
// One level, and capped at the same limit a glob is, because the walk is the
// part that cannot be interrupted. `readdirSync` rather than a glob: `*` does
// not match a leading dot, and `.env` is the file this most needs to find.
//
// Binaries are skipped here, though a file the user names outright is still
// scanned whole. Nobody asked for these: they are swept up because the
// directory was named, and a folder of images cost three seconds and reported
// the compressed bytes as email addresses.
function filesDirectlyUnder(candidate: string): string[] {
  try {
    return (
      fs
        .readdirSync(candidate, { withFileTypes: true })
        .filter((entry) => entry.isFile())
        .slice(0, MAX_GLOB_MATCHES)
        .map((entry) => path.join(candidate, entry.name))
        // An `.env`, or a link to one, is kept whatever its bytes look like,
        // because `scanFile` judges it on its name when the contents cannot speak
        // for it. Dropping it here runs first, so a binary-looking one would never
        // reach that guard — and eight bytes of NUL are all it takes to look binary.
        .filter((file) => isEnvNameOrTarget(file) || !looksBinary(file))
    );
  } catch {
    // Not a directory, or not readable.
    return [];
  }
}

// Whether a path names something whose bytes can be read to the end.
//
// A character device or a FIFO can be opened and read from forever: `cat
// /dev/zero` never returns, and neither did the hook, until Claude Code's
// PreToolUse timeout killed it. A killed hook does not block the call, so a hang
// is a fail-open — the one failure mode worth spending a `stat` on every path to
// avoid.
function isDirectory(candidate: string): boolean {
  try {
    return fs.statSync(candidate).isDirectory();
  } catch {
    return false;
  }
}

function isRegularFile(candidate: string): boolean {
  try {
    return fs.statSync(candidate).isFile();
  } catch {
    return false;
  }
}

// Scan a candidate only when it names an existing regular file. A tool input
// whose "path" means something else (a URL route, an object key) names nothing on
// disk, so it is dropped here and never reaches the `.env` name guard — which is
// the difference from the Bash path, where a name that exists on no disk is still
// blocked. Existing files go on to `scanFile` and are name-guarded there.
function scanIfRegularFile(
  candidate: string | undefined,
  allowTags: Set<string>,
  options: { namesOnly?: boolean } = {},
): void {
  if (!candidate) return;
  for (const p of expandCandidate(candidate)) {
    if (isRegularFile(p)) {
      if (options.namesOnly)
        blockUnreadEnvFile(p, allowTags, SEARCH_ROOT_ENV_REASON);
      else scanFile(p, allowTags);
      continue;
    }
    for (const child of filesDirectlyUnder(p)) {
      if (options.namesOnly)
        blockUnreadEnvFile(child, allowTags, SEARCH_ROOT_ENV_REASON);
      else scanFile(child, allowTags);
    }
  }
}

// The directories searched by a command that names no path, judged on the names
// in them alone.
function checkSearchedDirectories(
  refs: CommandRefs,
  allowTags: Set<string>,
): void {
  const directories = [
    ...(refs.searchesWorkingDirectory ? [baseDirectory] : []),
    ...refs.searchedDirectories,
  ];
  for (const directory of directories) {
    scanIfRegularFile(directory, allowTags, { namesOnly: true });
  }
}

const UNREAD_ENV_REASON =
  "Its contents were not read — it is not a regular file, or the scan for this call had already stopped — so the name is what decides.";

const SEARCH_ROOT_ENV_REASON =
  "The search names no path, so it runs here and prints from whatever it matches. This file was not read; it is the name that decides.";

// A `.env` file that will not be read is judged on its name, template or not.
function blockUnreadEnvFile(
  filePath: string,
  allowTags: Set<string>,
  reason: string = UNREAD_ENV_REASON,
): void {
  if (!isEnvNameOrTarget(filePath) || !ENABLED_CATEGORIES.has("secret")) return;
  // A path that names nothing has nothing to leak. `cat .env.example` in a
  // checkout without one is an ordinary command, and the plain `.env` guard
  // above already decides the names that are blocked whether they exist or not.
  if (!fs.existsSync(filePath)) return;
  if (allowTags.has("secret")) return;
  const shown = shownPath(filePath);
  block(
    shown,
    [ENV_BLOCK_REASON, "", reason],
    buildAllowHints(`please read ${forOutput(shown)}`, [], true),
  );
}

// The variables a command puts in play: the ones it names, plus the ones the
// command line references directly. A bare `env` or `printenv` prints
// everything, so there the answer is every variable there is.
//
// Asked in two places — the Bash branch and the tool that runs a shell through
// an input field — and a difference between them would be a difference in what
// each of those two paths protects.
function environmentNamed(commandText: string, refs: CommandRefs): string[] {
  if (refs.dumpsEnvironment) return Object.keys(process.env);
  return [...new Set([...extractEnvVarNames(commandText), ...refs.envVars])];
}

// The values a command would print, whichever tool is running it.
function scanEnvironment(names: string[], allowTags: Set<string>): void {
  for (const varName of names) {
    const value = process.env[varName];
    if (!value) continue;
    scanTextAndBlock(
      value,
      "bash command",
      `🚫 Blocked: environment variable $${varName} contains sensitive data`,
      "please run the command",
      allowTags,
    );
  }
}

// Files named outright, then the ones a pattern has to be expanded to find.
//
// Expanding a pattern costs what the walk costs and cannot be interrupted, so a
// deep one could use up the read window, and every file named after it in the
// same command went unscanned. `cat ~/*/*/*/*/* secrets` read nothing of
// `secrets`. Ordering does not make the walk cheaper; it stops one token
// starving the rest.
function scanPathsLiteralsFirst(
  paths: string[],
  allowTags: Set<string>,
  opts?: { onlyExisting?: boolean },
): void {
  const scanOne = (candidate: string): void => {
    if (opts?.onlyExisting) {
      scanIfRegularFile(candidate, allowTags);
      return;
    }
    scanFile(candidate, allowTags);
    // `grep -r AKIA .` names a directory, and `scanFile` has nothing to read
    // from one.
    for (const child of filesDirectlyUnder(candidate)) {
      scanFile(child, allowTags);
    }
  };
  const patterns: string[] = [];
  for (const candidate of paths) {
    if (GLOB_METACHARACTERS.test(candidate)) patterns.push(candidate);
    else for (const p of expandCandidate(candidate)) scanOne(p);
  }
  for (const candidate of patterns) {
    for (const p of expandCandidate(candidate)) scanOne(p);
  }
}

// How many entries one search looks at. A home directory holds millions, and
// walking them would spend the read window before a file was read. The walk goes
// level by level, so what is given up is the deepest part of the tree.
const MAX_FIND_ENTRIES = 50_000;

const readWindowClosed = (): boolean => scanBudgetElapsed() > READ_WINDOW_MS;

// What one search may still look at: the entries of the directories walked and
// read, and the files scanned.
interface FindBudget {
  entries: number;
  files: number;
}

// Scans the files a `find` hands to a command that reads them, each as the walk
// comes to it. They were not named one by one, so a binary among them is skipped
// as one in a swept directory is, and so is anything past the cap on a pattern's
// matches, which counts the files in a directory found too. `.env` names are
// excepted from both.
function scanFinds(finds: FindSearch[], allowTags: Set<string>): void {
  for (const search of finds) {
    const budget = { entries: MAX_FIND_ENTRIES, files: MAX_GLOB_MATCHES };
    const seen = new Set<string>();
    const scanFound = (file: string): void => {
      if (seen.has(file)) return;
      seen.add(file);
      const reading = budget.files > 0 && !readWindowClosed();
      if (!(reading ? isEnvNameOrTarget(file) : isEnvName(file))) {
        if (!reading || !isRegularFile(file)) return;
        budget.files--;
        if (looksBinary(file)) return;
      }
      scanFile(file, allowTags);
    };

    for (const { file, readsDirectory } of filesFound(search, budget)) {
      if (seen.has(file)) continue;
      if (!isDirectory(file)) {
        scanFound(file);
      } else if (readsDirectory) {
        seen.add(file);
        for (const entry of directoryEntries(file, budget)) {
          if (readWindowClosed()) break;
          // `grep -R` and `cat dir/*` read through a link, and `grep -r` does
          // not. It is scanned for all of them.
          if (!entry.isDirectory()) scanFound(path.join(file, entry.name));
        }
      }
    }
  }
}

// The entries of a directory, read as they are asked for, so that one holding a
// great many does not have to be listed whole before a limit is checked.
function* directoryEntries(
  directory: string,
  budget: FindBudget,
): Generator<fs.Dirent> {
  let handle: fs.Dir;
  try {
    handle = fs.opendirSync(directory, { bufferSize: 256 });
  } catch {
    return;
  }
  try {
    while (budget.entries > 0) {
      const entry = handle.readSync();
      if (entry === null) return;
      budget.entries--;
      yield entry;
    }
  } catch {
    // Unreadable from here on.
  } finally {
    handle.closeSync();
  }
}

// What find's `-type` calls an entry. A link that is followed is what it points
// at, and only a dangling one is still a link.
function entryType(
  entry: Pick<fs.Dirent, "isFile" | "isDirectory" | "isSymbolicLink">,
  file: string,
  followsLinks: boolean,
): FindEntry["type"] {
  if (entry.isFile()) return "f";
  if (entry.isDirectory()) return "d";
  if (!entry.isSymbolicLink()) return "other";
  if (!followsLinks) return "l";
  if (isDirectory(file)) return "d";
  if (isRegularFile(file)) return "f";
  return fs.existsSync(file) ? "other" : "l";
}

function directoryId(directory: string): string {
  try {
    const { dev, ino } = fs.statSync(directory);
    return `${dev}:${ino}`;
  } catch {
    return directory;
  }
}

interface FoundFile {
  file: string;
  // Whether the files in it are read when it is a directory.
  readsDirectory: boolean;
}

// The files a search hands over, level by level.
function* filesFound(
  search: FindSearch,
  budget: FindBudget,
): Generator<FoundFile> {
  const followsLinks = search.followsLinks === "always";
  const start = path.resolve(baseDirectory, expandPath(search.directory));
  // `path` is the directory on disk and `written` is how find prints it. `above`
  // is the directories it is under, itself included, when links are followed:
  // find does not enter one again through a link.
  const queue: {
    path: string;
    written: string | null;
    depth: number;
    above: string[];
  }[] = [];

  // The files an `-execdir` reads from the directory it runs in.
  function* filesBeside(
    file: string,
    name: string,
    written: string | null,
    depth: number,
    reads: ExecReads,
  ): Generator<FoundFile> {
    if (reads.beside.length === 0) return;
    const shown = shownPath(file);
    const fromVariable =
      shown !== file || expandShellVars(search.directory) !== search.directory;
    const runsIn = [
      {
        directory:
          depth === 0 && written !== null
            ? path.resolve(start, path.dirname(written))
            : path.dirname(file),
        shownAs: path.dirname(shown),
      },
    ];
    // The macOS find stays where it started when it follows links.
    if (followsLinks) {
      runsIn.push({ directory: start, shownAs: search.directory });
    }
    for (const { file: relative, readsDirectory } of reads.beside) {
      for (const { directory, shownAs } of runsIn) {
        const besideIt = path.resolve(
          directory,
          relative.replaceAll("{}", () => name),
        );
        if (reads.found && besideIt === file) continue;
        if (fromVariable && besideIt !== file) {
          const shownName = relative.replaceAll("{}", () =>
            path.basename(shown),
          );
          writtenAs.set(besideIt, path.join(shownAs, shownName));
        }
        yield { file: besideIt, readsDirectory };
      }
    }
  }

  function* visit(
    file: string,
    written: string | null,
    type: FindEntry["type"],
    depth: number,
    above: string[],
  ): Generator<FoundFile> {
    const isDir = type === "d";
    if (depth >= search.minDepth) {
      // find calls the roots `.` and `a/.` by that name, not the directory's own.
      const name = path.basename(written ?? file);
      const entry = { name, path: written, type };
      const reads = evaluateFind(search, entry);
      if (reads.found || (isDir && reads.directories)) {
        // One that matches as a directory only (`-type d`) is read as one
        // whatever the command is.
        const readsDirectory =
          reads.directories ||
          (isDir && !evaluateFind(search, { ...entry, type: "f" }).found);
        yield { file, readsDirectory };
      }
      yield* filesBeside(file, name, written, depth, reads);
      if (reads.prunes) return;
    }
    if (!isDir || depth >= search.maxDepth) return;
    if (followsLinks) {
      const id = directoryId(file);
      if (above.includes(id)) return;
      above = [...above, id];
    }
    queue.push({ path: file, written, depth, above });
  }

  for (const root of search.roots) {
    const expanded = expandPath(root);
    const located =
      search.directory === "" ||
      path.isAbsolute(expanded) ||
      root.startsWith("file:")
        ? root
        : path.join(search.directory, root);
    // `link/` and `link/.` name the directory behind the link.
    const follows =
      search.followsLinks !== "never" || /(?:^|\/)\.{0,2}$/.test(expanded);
    for (const [i, candidate] of expandCandidate(located).entries()) {
      const expandedByShell = i > 0 || /^~|^file:|\$/.test(root);
      const written = expandedByShell ? null : root;
      let stats: fs.Stats;
      try {
        stats = fs.lstatSync(candidate);
      } catch {
        continue;
      }
      const type = entryType(stats, candidate, follows);
      yield* visit(candidate, written, type, 0, []);
    }
  }

  // The first directory is walked even when the window has closed, since a
  // `.env` in it is judged on its name.
  for (const directory of queue) {
    const outOfTime = (): boolean =>
      directory !== queue[0] && readWindowClosed();
    if (budget.entries <= 0 || outOfTime()) return;
    const shown = writtenAs.get(directory.path);
    for (const entry of directoryEntries(directory.path, budget)) {
      if (outOfTime()) return;
      const file = path.join(directory.path, entry.name);
      if (shown !== undefined)
        writtenAs.set(file, path.join(shown, entry.name));
      yield* visit(
        file,
        directory.written === null
          ? null
          : `${directory.written.replace(/\/$/, "")}/${entry.name}`,
        entryType(entry, file, followsLinks),
        directory.depth + 1,
        directory.above,
      );
    }
  }
}

// The names in the lists a command reads (`tar -T`, `rsync --files-from`): each
// line of a list is a source, resolved against each of the list's directories.
// The list is read the way a file is read: a regular file only, and only its head,
// so a FIFO is not opened and a long list cannot hold the hook past its timeout.
// A list that cannot be read names nothing; the list itself is scanned as a file
// all the same.
function listedSources(lists: ListedFiles[]): string[] {
  const names: string[] = [];
  for (const list of lists) {
    for (const listPath of expandCandidate(list.file)) {
      const text = readListHead(listPath);
      if (text === null) continue;
      for (const line of text.split(/\r?\n/)) {
        if (line === "") continue;
        for (const dir of list.dirs) {
          names.push(
            path.isAbsolute(line) || dir === "" ? line : path.join(dir, line),
          );
        }
      }
    }
  }
  return names;
}

function readListHead(listPath: string): string | null {
  if (!isRegularFile(listPath)) return null;
  let fd: number | undefined;
  try {
    fd = fs.openSync(listPath, "r");
    const buf = Buffer.alloc(MAX_FILE_SCAN_BYTES);
    const read = fs.readSync(fd, buf, 0, buf.length, 0);
    return buf.subarray(0, read).toString("utf8");
  } catch {
    return null;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

// What one read of a file yields for scanning: the head of the file, and for a
// file past the cap also its tail, each as the text the rules are run over.
interface ScanWindows {
  content: string;
  tailContent: string;
  // Whether the read stopped short of the end of the file, or of its text.
  readWasPartial: boolean;
}

// Reads the windows a file is scanned through. Null when the file cannot be read,
// and then there is nothing to scan or to judge.
function readScanWindows(filePath: string): ScanWindows | null {
  let content: string;
  let tailContent = "";
  let readWasPartial = false;
  try {
    // The buffer is the cap, not the reported size. Sizing it from `stat` made
    // the read believe the file: procfs and sysfs entries are regular files that
    // report a size of zero and produce content anyway, so their content was
    // read as empty and passed. `readFileSync` handled that case by reading to
    // EOF, and replacing it took the handling with it.
    //
    // The cap is what bounds it: the first megabyte and, on a larger file, the
    // last. Every run of text between NUL separators inside those windows is
    // scanned, so a NUL-separated file such as `/proc/self/environ` is read
    // through rather than cut at its first entry.
    const buf = Buffer.alloc(MAX_FILE_SCAN_BYTES);
    const fd = fs.openSync(filePath, "r");
    let raw: Buffer;
    let tail: Buffer | null = null;
    try {
      const bytesRead = fs.readSync(fd, buf, 0, buf.length, 0);
      raw = buf.subarray(0, bytesRead);
      // The end as well as the beginning, when the file is larger than the cap.
      // The head window holds the start of the file; the tail window holds its
      // last megabyte, because the last lines of a log are the ones shown by
      // `tail -2 app.log`, and a failure has just printed its connection string
      // there. A file of exactly the cap is its own head, so it has no tail.
      const size = fs.fstatSync(fd).size;
      if (size > MAX_FILE_SCAN_BYTES) {
        const end = Buffer.alloc(MAX_FILE_SCAN_BYTES);
        const read = fs.readSync(
          fd,
          end,
          0,
          end.length,
          size - MAX_FILE_SCAN_BYTES,
        );
        tail = end.subarray(0, read);
      }
    } finally {
      fs.closeSync(fd);
    }
    bytesScanned += raw.length;
    if (tail !== null) {
      bytesScanned += tail.length;
      const tailUtf16 = detectUtf16(tail);
      const windows: string[] = [];
      if (tailUtf16 !== null) {
        const text = tailUtf16.bytes.toString("utf16le");
        // Past the last NUL rather than up to the first: this window is the end
        // of the file, so what follows a separator is the part that gets
        // printed.
        const nul = text.lastIndexOf("\0");
        windows.push(nul === -1 ? text : text.slice(nul + 1));
      }
      if (tailUtf16 === null || !tailUtf16.fromBom)
        windows.push(utf8Runs(tail));
      if (tailUtf16 === null) windows.push(...utf16GuessRuns(tail));
      tailContent = windows.join("\n");
    }
    // UTF-16 puts a NUL in every other byte, so the rule below stopped after one
    // character and the file went through unread. PowerShell 5.1 writes UTF-16LE
    // by default, which makes `Get-Something > creds.txt` a file this tool did
    // not look at. Detected by the byte-order mark, or by NULs falling on one
    // side of every pair through the prefix.
    const utf16 = detectUtf16(raw);
    // Whether the file was read to its end. Recorded here and acted on below,
    // outside the catch: `block` exits the process, and anything it threw on the
    // way — a closed stderr, say — would be swallowed by the `catch` and turn a
    // block into a pass.
    //
    // A NUL counts as partial for the `.env` template guard below even though
    // every run is scanned: the guard turns on whether the contents can speak
    // for the name, and a file that is part binary cannot. The NUL that counts
    // is one in the text, not one in the bytes — UTF-16 is half NUL by
    // construction, and reading those bytes directly makes every UTF-16 file
    // partial.
    // A read that fills the buffer counts as cut, since it cannot be told from a
    // longer file. The cost is a file of exactly the cap, which is judged on its
    // name when it is a template.
    const hitTheCut = raw.length >= MAX_FILE_SCAN_BYTES;
    if (utf16 === null) {
      readWasPartial = raw.indexOf(0) !== -1 || hitTheCut;
      // A file whose sample held too few NULs to decide is read as UTF-16 too,
      // in both byte orders, since its first 16 KiB may be Japanese with the
      // NULs further on. The UTF-8 reading stays the primary one.
      content = [utf8Runs(raw), ...utf16GuessRuns(raw)].join("\n");
    } else {
      const text = utf16.bytes.toString("utf16le").replace(/^\uFEFF/, "");
      const nul = text.indexOf("\0");
      readWasPartial = nul !== -1 || hitTheCut;
      const decoded = nul === -1 ? text : text.split("\0").join("\n");
      // Without a byte-order mark that reading is a guess, and the NUL counts
      // it rests on cannot tell a UTF-8 file carrying a few NULs from a page of
      // Japanese UTF-16. Both readings are scanned rather than one of them
      // chosen: the cost is a second pass over the prefix, and what it buys is
      // that a wrong guess hides nothing. Sixteen bytes of NUL in front of a
      // file are otherwise enough to decode the rest of it out of reach of
      // every rule.
      content = utf16.fromBom ? decoded : `${decoded}\n${utf8Runs(raw)}`;
    }
  } catch {
    return null;
  }
  return { content, tailContent, readWasPartial };
}

// Judges the windows of one read: the `.env` template exemption, then each window
// against the rules, then the text for pii-sentinel.
function judgeScanWindows(
  filePath: string,
  shown: string,
  { content, tailContent, readWasPartial }: ScanWindows,
  allowTags: Set<string>,
): void {
  // Exempting a template name from the guard assumed the contents would be read
  // instead. A NUL byte and the per-file cut both stop that, and a file named
  // `.env.something.example` carrying either was passing on its name after all.
  // When the read is partial, the name is what is left to decide on.
  if (
    readWasPartial &&
    isEnvNameOrTarget(filePath) &&
    ENABLED_CATEGORIES.has("secret") &&
    !allowTags.has("secret")
  ) {
    block(
      shown,
      [
        ENV_BLOCK_REASON,
        "",
        "This one is named as a template, which is normally read. It could not be read whole — it holds a NUL byte or runs past the scan limit — so the name is what decides.",
      ],
      buildAllowHints(`please read ${forOutput(shown)}`, [], true),
    );
  }

  // A second window over the same file, judged on its own: a finding in either
  // end is a finding.
  if (tailContent.length > 0) {
    scanTextAndBlock(
      tailContent,
      shown,
      "🚫 Blocked: file contains sensitive data",
      `please read ${forOutput(shown)}`,
      allowTags,
    );
  }

  if (content.length === 0) return;

  scanTextAndBlock(
    content,
    shown,
    "🚫 Blocked: file contains sensitive data",
    `please read ${forOutput(shown)}`,
    allowTags,
  );
  modelTexts.push({ source: shown, text: content });
}

function scanFile(filePath: string, allowTags: Set<string>): void {
  // What every message below calls the file; `filePath` is what is opened.
  const shown = shownPath(filePath);
  if (shouldBlockEnvFile(filePath)) {
    // The guard is a secret guard — `shouldBlockEnvFile` already asks whether the
    // secret category is on — so the tag that lifts it has to be one that allows
    // secrets. Asking only whether any tag was present let `[allow-banana]` and
    // a mistyped `[allow-pi]` turn it off.
    //
    // Lifting the name guard is not permission to skip the file: `[allow-secret]`
    // says nothing about the PII in it, and returning here skipped the content
    // scan along with the name. So this falls through, and `applyAllowTags`
    // below drops the findings the tag really covers.
    if (!allowTags.has("secret")) {
      block(
        shown,
        [ENV_BLOCK_REASON],
        buildAllowHints(`please read ${forOutput(shown)}`, [], true),
      );
    }
  }

  // The name guard above runs first and on the name alone, so `cat .env.missing`
  // is still blocked. Everything past here opens the file.
  //
  // Each of these is a way of not reading it: something that is not a regular
  // file, a budget already spent, a read window already closed. For a `.env` name
  // the contents were what the template exemption relied on, so when they are
  // not going to be read the name decides — otherwise naming enough large files
  // first was a way past the guard, and so was a FIFO called `.env.x.example`.
  if (!isRegularFile(filePath)) {
    blockUnreadEnvFile(filePath, allowTags);
    return;
  }
  if (scanned.has(filePath)) return;
  scanned.add(filePath);
  if (bytesScanned >= MAX_TOTAL_SCAN_BYTES) {
    blockUnreadEnvFile(filePath, allowTags);
    return;
  }
  if (scanBudgetElapsed() > READ_WINDOW_MS) {
    blockUnreadEnvFile(filePath, allowTags);
    return;
  }
  const windows = readScanWindows(filePath);
  if (windows === null) return;
  judgeScanWindows(filePath, shown, windows, allowTags);
}

// Follows a `cd` that opens a command line, so the relative paths after it are
// resolved where the command will run. Moves `baseDirectory` in place.
function followLeadingCd(command: string): void {
  // `cd build && cat secrets` runs the read somewhere else, and the payload's
  // cwd is where the command starts rather than where it ends up.
  //
  // Only the `cd` before the first other command is followed. A later `cd` takes
  // effect after the reads that come before it, so following it would resolve
  // those reads against the wrong directory. A `cd` inside a subshell is undone
  // when the subshell exits, and the tokenizer does not tell it apart once the
  // line is split at the paren, so a command that opens with a subshell keeps
  // the payload's cwd.
  //
  // Comments are blanked first: the tokenizer reads a comment's words as a
  // command, so a quote in one hid the `cd` after it and a `;` in one started
  // a `cd` the shell never runs.
  const uncommented = blankComments(command);
  if (!uncommented.trimStart().startsWith("(")) {
    for (const segment of tokenizeCommand(uncommented)) {
      const [head, target] = segment;
      // `head.redirect` is defensive rather than reachable: the tokenizer
      // marks a token as a redirect only when it built it from `<` or `>`, so
      // no input produces one whose value is `cd`. Kept because the guard
      // costs nothing and the tokenizer is free to change.
      if (head?.value !== "cd" || head.redirect) break;
      if (target === undefined || target.redirect) break;
      // `cd -`, `cd b*ld` and a `cd` into an unset variable name a directory
      // this cannot work out. Following one anyway moves the base somewhere
      // the command will not read, and every relative path after it resolves
      // against the wrong directory.
      const destination = expandPath(target.value);
      if (
        target.value === "-" ||
        target.value === "--" ||
        destination.includes("$") ||
        GLOB_METACHARACTERS.test(destination)
      ) {
        break;
      }
      // A `cd` the shell will fail is a `cd` that does not happen. Following
      // it moved the base somewhere neither the command nor this will read.
      const moved = path.resolve(baseDirectory, destination);
      if (!isDirectory(moved)) break;
      baseDirectory = moved;
    }
  }
}

// ── pii-sentinel ──────────────────────────────────────────────────────────────

// The files read this run go to the pii-sentinel server after every rule has
// passed them. Whether they are sent, and what the answer blocks on, is decided
// in lib/pii-sentinel.ts; only the wording of each block is this hook's.
async function blockOnPiiSentinel(allowTags: Set<string>): Promise<void> {
  const decision = await consultPiiSentinel(
    modelTexts,
    allowTags,
    ENABLED_CATEGORIES,
    "this file",
  );
  if (decision.kind === "pass") return;
  const first = modelTexts[0]?.source ?? "file";
  const hints = buildAllowHints(`please read ${forOutput(first)}`, [], false);
  if (decision.kind === "settings") {
    block(
      "pii-sentinel settings",
      [
        `🚫 Blocked: the "piiSentinel" entry in the sensitive-canary config (${USER_CONFIG_PATH}) cannot be used: ${decision.problem}`,
        "",
        "Fix the entry, or remove it to stop asking pii-sentinel.",
      ],
      hints,
    );
  }
  if (decision.kind === "refused") {
    block(
      "pii-sentinel",
      [
        `🚫 Blocked: the pii-sentinel socket at ${forOutput(decision.target)} was refused: ${forOutput(decision.reason)}`,
        "",
        REFUSED_SOCKET_NOTE,
      ],
      hints,
    );
  }
  if (decision.kind === "judged") {
    block(
      decision.verdict.source,
      [
        `🚫 Blocked: pii-sentinel ${decision.phrase}`,
        "",
        ...findingsToLines(decision.findings),
      ],
      buildAllowHints(
        `please read ${forOutput(decision.verdict.source)}`,
        decision.findings,
      ),
    );
  }
  if (decision.kind === "unavailable") {
    block(
      "pii-sentinel",
      [
        `🚫 Blocked: pii-sentinel did not answer at ${forOutput(decision.target)}: ${forOutput(decision.reason)}`,
        "",
        'Start it with `pii-sentinel serve`, or set "onUnavailable": "allow" in the "piiSentinel" entry to fall back on the rules alone.',
      ],
      hints,
    );
  }
}

// The end of every path that found nothing by the rules. The pii-sentinel server
// still has its say, and it can block here with exit 2. Otherwise the process
// exits 0. It never returns to the caller, hence `Promise<never>`.
async function finishWithoutFindings(allowTags: Set<string>): Promise<never> {
  await blockOnPiiSentinel(allowTags);
  process.exit(0);
}

// ── Main ──────────────────────────────────────────────────────────────────────

readStdin(main);

async function main(raw: string): Promise<void> {
  // One budget for the whole invocation rather than one per `scan()` call: a
  // call is made per environment variable and per end of each file, so the
  // payload sets how many there are.
  beginScanBudget();
  const data = parsePayload(raw) as HookInput;

  const tool = typeof data.tool_name === "string" ? data.tool_name : "";
  // Before the transcript is read or a path resolved: a listed tool is not
  // looked at, whatever its input names.
  if (isSkippedTool(tool, SKIP_TOOLS)) process.exit(0);
  // Before anything resolves a path: a relative path in a command is relative to
  // where Claude Code will run it, not to where this hook was started.
  if (typeof data.cwd === "string" && data.cwd) baseDirectory = data.cwd;

  const input = data.tool_input ?? {};

  const allowTags = data.transcript_path
    ? loadAllowTagsFromTranscript(data.transcript_path)
    : new Set<string>();

  if (tool === "Read") {
    // Through the same expansion as everything else: this branch resolved
    // nothing, so a relative `file_path`, a `~`, a `file://` URI and a pattern
    // all named something that is not on disk.
    //
    // And through the same collector, so a `file_path` that is not a string is
    // read rather than dropped. Coercing it to "" exited 0 here while every
    // other tool name reached `collectPathFields` and blocked — the same shape,
    // two answers.
    for (const target of collectPathFields(input)) {
      for (const candidate of expandCandidate(target)) {
        scanFile(candidate, allowTags);
      }
    }
    await finishWithoutFindings(allowTags);
  }

  if (tool === "Bash") {
    // A tool input is whatever the tool declares, so a `command` that is not a
    // string is a shape this really receives. Throwing on it exits 1, which does
    // not block, so the call goes through unscanned.
    const command = Array.isArray(input.command)
      ? input.command
          .filter((v): v is string => typeof v === "string")
          .join(" ")
      : typeof input.command === "string"
        ? input.command
        : "";
    followLeadingCd(command);
    const refs = extractCommandRefs(command);

    scanEnvironment(environmentNamed(command, refs), allowTags);

    scanTextAndBlock(
      command,
      "bash command",
      "🚫 Blocked: bash command contains sensitive data",
      "please run the command",
      allowTags,
    );

    scanPathsLiteralsFirst(
      [...refs.paths, ...listedSources(refs.lists)],
      allowTags,
    );
    scanFinds(refs.finds, allowTags);
    // `rg PATTERN` and `grep -r PATTERN` name nothing and print from the working
    // directory. Judged on names alone, for the reason set out where the same
    // thing is done for the search tools.
    checkSearchedDirectories(refs, allowTags);

    await finishWithoutFindings(allowTags);
  }

  // Every other tool, Grep and the MCP tools included: those can return file
  // contents the same way Read does, so a field naming an existing file is
  // scanned before the call. Grep needs no branch of its own — its `path` is one
  // of the fields collected here, and it is neither exempt nor named as a writer.
  if (!TOOLS_WITHOUT_FILE_OUTPUT.has(tool)) {
    // An MCP server that runs a shell takes the command as an input field, and
    // an IDE bridge takes code the same way. Only `Bash` was read as a command,
    // so `mcp__desktop-commander__start_process` with `{"command":"cat .env"}`
    // was looked at as a path, found not to be a file, and let through — with
    // the default matcher sending every `mcp__*` tool here.
    for (const { value, field } of collectCommandFields(input)) {
      // What the command says, as well as what it opens. A key in an argument
      // list is a key whichever tool runs the shell.
      scanTextAndBlock(
        value,
        `${tool} command`,
        "🚫 Blocked: tool command contains sensitive data",
        "please run the command",
        allowTags,
      );

      const refs = extractCommandRefs(value);
      // Code is not a command line: `print(open("secrets").read())` has no
      // command in it this can classify, and the path is a quoted literal — the
      // same shape inline `-c` text is read for.
      refs.paths.push(...extractQuotedLiterals(value));
      scanPathsLiteralsFirst(
        [...refs.paths, ...listedSources(refs.lists)],
        allowTags,
        {
          onlyExisting: true,
        },
      );
      scanFinds(refs.finds, allowTags);
      // Code is not a command line, and a word in it can look like a search.
      if (field !== "code") checkSearchedDirectories(refs, allowTags);

      // Code reaches the environment in its own language:
      // `print(os.environ)` prints every value as `env` does.
      if (field === "code") addProgramEnvironment(refs, null, value);

      // A command names an environment as readily as a file. The Bash branch
      // has always scanned the variables a command would print; a tool that
      // runs a shell was collected for paths and nothing else, so
      // `{"command":"printenv"}` handed the environment back whole.
      scanEnvironment(environmentNamed(value, refs), allowTags);
    }

    // The write-verb exemption is about a tool's *output*: naming a file it only
    // writes to is not a leak. A command is not output — `create_process` runs
    // what it is handed — so the command fields above are read whatever the name
    // says, and only the path fields are exempt.
    if (!isWritingTool(tool)) {
      const candidates = collectPathFields(input);
      for (const candidate of candidates) {
        scanIfRegularFile(candidate, allowTags);
      }
      // A search tool given no path searches where it is run, and that is its
      // ordinary form: `Grep {pattern}` with no `path` is what Claude reaches
      // for first. With no field to collect there is nothing to scan, so the
      // directory the search prints from is the one directory never looked at.
      //
      // Names only. A directory the user pointed at is one they asked about, and
      // reading its files is answering the question they asked; a directory
      // nobody named is every repository anyone searches, and content-scanning
      // those stopped an ordinary `rg TODO` in a third of the checkouts on this
      // machine — a README quoting a connection string is enough. The name guard
      // keeps the case worth keeping, since a `.env` sitting in the search root
      // is both the likeliest leak and the one no pattern has to match for.
      if (candidates.length === 0 && searchesWithoutAPath(tool, input)) {
        scanIfRegularFile(baseDirectory, allowTags, { namesOnly: true });
      }
    }
  }

  await finishWithoutFindings(allowTags);
}
