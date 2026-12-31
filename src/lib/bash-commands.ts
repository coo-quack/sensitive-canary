// What this hook knows about how each command treats its operands.
//
// The tables are the knowledge: which commands print a file they are handed,
// which take a pattern first, which run another command. extractCommandRefs
// turns a command line into the files it may print and the environment it may
// expose, leaving the parsing to shell.ts.

import path from "node:path";
import {
  ARGUMENT_ONLY_COMMANDS,
  AST_GREP_OTHER_SUBCOMMANDS,
  AST_GREP_SEARCH_SUBCOMMANDS,
  AST_GREP_VALUE_FLAGS,
  asksForRecursion,
  type CommandRefs,
  classifyCommand,
  commandName,
  editsInPlace,
  emptyRefs,
  GIT_GLOBAL_FLAGS_WITH_OPERAND,
  GREP_FAMILY,
  gitLineRangeFile,
  gitSubcommandPrintsFiles,
  INLINE_CODE_COMMANDS,
  isWrapperTarget,
  type ListedFiles,
  MAX_NESTING_DEPTH,
  mergeRefs,
  PACKAGE_RUNNER_DIRECTORY_FLAGS,
  PACKAGE_RUNNER_VALUE_FLAGS,
  PACKAGE_RUNNERS,
  POSIX_SHELLS,
  patternSupplyingFlag,
  RECURSIVE_BY_DEFAULT,
  RTK_READ_SUBCOMMANDS,
  RTK_RUN_SUBCOMMANDS,
  readsDirectories,
  TAR_COMMANDS,
  TARGET_DIRECTORY_COMMANDS,
  WRAPPER_COMMANDS,
  WRITE_TARGET_FLAGS,
} from "./command-tables.ts";
import { type ExecReads, parseFind } from "./find-command.ts";
import { addProgramEnvironment } from "./program-environment.ts";
import {
  blankComments,
  extractQuotedLiterals,
  extractSubstitutions,
  findComments,
  isNonCommandToken,
  type ShellSegment,
  type ShellToken,
  splitHeredocBodies,
  tokenizeSegments,
} from "./shell.ts";

interface FoundCommand {
  start: number;
  name: string;
  // Where a package runner runs it, when that is not the working directory.
  directory?: string;
}

// The command whose operands matter: the index of the token naming it, and the
// name it is looked up by.
//
// The lead command is the first token that is not a flag, redirection or
// `VAR=value` assignment. Only a known wrapper (`sudo`, `env`, `timeout`, …)
// is peeled, by searching the rest of the segment for the first token this
// hook can classify (`env` and `printenv` included, so their detection behind
// wrapper operands works); anything else is treated as the command itself. Searching
// unconditionally mistook operands for commands: `echo cat secrets` resolved
// to `cat`, and a file that was never read was scanned and blocked. Wrappers
// are still not peeled by counting their flags: `sudo -u root cat f` would
// mistake `root` for the command, and `timeout -s KILL 5 cat f` would
// mistake `5`. Falling back to the lead leaves an unknown command classified
// as itself.
//
// The search past a wrapper carries the same hazard one step further in, which
// is why it stops at an ARGUMENT_ONLY_COMMANDS name: `sudo echo cat secrets`
// otherwise resolved to the `cat` sitting in echo's arguments. Past any other
// unclassifiable name the search continues, since that name may be a wrapper
// flag's value rather than the command.
function findCommand(tokens: ShellToken[], from = 0): FoundCommand {
  const lead = leadCommandIndex(tokens, from);
  if (lead === -1) {
    return { start: from, name: commandName(tokens[from]?.value ?? "") };
  }

  const leadName = commandName(tokens[lead]?.value ?? "");
  const handed = findHandedCommand(tokens, lead, leadName);
  if (handed !== null) return handed;
  if (!WRAPPER_COMMANDS.has(leadName)) return { start: lead, name: leadName };

  for (let i = lead + 1; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === undefined || isNonCommandToken(tok)) continue;
    const name = commandName(tok.value);
    const handed = findHandedCommand(tokens, i, name);
    if (handed !== null) return handed;
    if (isWrapperTarget(name) || ARGUMENT_ONLY_COMMANDS.has(name)) {
      return { start: i, name };
    }
  }
  return { start: lead, name: leadName };
}

// The command that the one at `index` hands on to, when `name` is one whose own
// arguments are known, or null.
function findHandedCommand(
  tokens: ShellToken[],
  index: number,
  name: string,
): FoundCommand | null {
  if (name === "rtk") return findRtkCommand(tokens, index);
  if (Object.hasOwn(PACKAGE_RUNNERS, name)) {
    return findPackageRunnerCommand(tokens, index, name);
  }
  return null;
}

// The command a package runner runs: `pnpm exec cat f`, `bun run cat f`. A
// command line in one word is read as `eval` reads it: `npx -c "cat f"`,
// `bun exec "cat f"`. Null when no command follows, and for `bun run -e`, which
// is bun's own inline code.
function findPackageRunnerCommand(
  tokens: ShellToken[],
  index: number,
  name: string,
): FoundCommand | null {
  const wordAfter = (from: number): number => {
    let at = leadCommandIndex(tokens, from);
    const wordBefore = (): string =>
      wordsOf(tokens.slice(index, Math.max(index, at))).at(-1)?.value ?? "";
    while (PACKAGE_RUNNER_VALUE_FLAGS.has(wordBefore())) {
      at = leadCommandIndex(tokens, at + 1);
    }
    return at;
  };

  let start = index;
  const subcommands = PACKAGE_RUNNERS[name] ?? [];
  if (subcommands.length > 0) {
    start = wordAfter(index + 1);
    if (!subcommands.includes(tokens[start]?.value ?? "")) return null;
  }

  const inner = wordAfter(start + 1);
  const flags = tokens.slice(start + 1, inner === -1 ? undefined : inner);
  if (name === "bun" && flags.some((t) => isInlineCodeFlag(name, t.value))) {
    return null;
  }
  const directory = lastFlagValue(
    wordsOf(tokens.slice(index + 1, inner === -1 ? undefined : inner)),
    PACKAGE_RUNNER_DIRECTORY_FLAGS[name] ?? [],
  );
  if (
    flags.some((t) => /^(?:-c|--call)(?:=|$)/.test(t.value)) ||
    isCommandLine(tokens[inner])
  ) {
    return { start, name: "eval", directory };
  }
  if (inner === -1) return null;
  const command = findCommand(tokens, inner);
  return {
    ...command,
    directory: joinDirectory(directory, command.directory ?? ""),
  };
}

// The value of the last of `flags` in `words`, separate or after a `=`, or "".
function lastFlagValue(words: ShellToken[], flags: string[]): string {
  let last = "";
  for (const [i, { value }] of words.entries()) {
    if (flags.includes(value)) last = words[i + 1]?.value ?? "";
    else if (flags.includes(value.replace(/=.*$/s, "")))
      last = value.slice(value.indexOf("=") + 1);
  }
  return last;
}

// Whether a single word holds a command line rather than a command's name.
function isCommandLine(token: ShellToken | undefined): boolean {
  return /[\s;&|<>()]/.test(token?.value ?? "");
}

// The command that the `rtk` at `index` stands for. A reading subcommand is
// looked up as `cat`. `rtk env` prints the environment whatever follows it,
// unlike `env`, so it keeps a name of its own. A command line in a single word,
// which rtk hands to a shell (`rtk run -c "cat f"`, `rtk summary "cat f"`), is
// read as `eval` reads it.
function findRtkCommand(tokens: ShellToken[], index: number): FoundCommand {
  const start = leadCommandIndex(tokens, index + 1);
  if (start === -1) return { start: index, name: "rtk" };

  const subcommand = tokens[start]?.value ?? "";
  if (RTK_READ_SUBCOMMANDS.has(subcommand)) return { start, name: "cat" };
  if (subcommand === "env") return { start, name: "rtk env" };
  if (!RTK_RUN_SUBCOMMANDS.has(subcommand)) return findCommand(tokens, start);

  const inner = leadCommandIndex(tokens, start + 1);
  const flags = tokens.slice(start + 1, inner === -1 ? undefined : inner);
  const inOneWord =
    inner === -1 ||
    isCommandLine(tokens[inner]) ||
    flags.some((t) => /^(?:-c|--command|--shell)(?:=|$)/.test(t.value));
  return inOneWord ? { start, name: "eval" } : findCommand(tokens, inner);
}

// The words in a token list, with each redirection's target taken out along with
// its operator. A target is a file or a heredoc delimiter, not an argument, so
// the loops that read a command's words get them from here rather than each
// stepping over the token after an operator.
function wordsOf(tokens: readonly ShellToken[]): ShellToken[] {
  const words: ShellToken[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (token === undefined) continue;
    if (!token.redirect) {
      words.push(token);
      continue;
    }
    i++; // its target, or a heredoc delimiter
  }
  return words;
}

// The files opened by the `<` redirections in a token list.
function inputFiles(tokens: readonly ShellToken[]): string[] {
  const files: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i]?.redirect !== true) continue;
    const target = tokens[i + 1];
    if (target === undefined || target.redirect) continue;
    if (tokens[i]?.value === "<") files.push(target.value);
    i++;
  }
  return files;
}

// Index of the first token at or after `from` that is not a flag, redirection,
// keyword or `VAR=value` assignment, or -1 when there is none. `function NAME`
// is skipped as a keyword with its name, so `function f { env; }` leads with
// `env`, as `f() { env; }` does.
function leadCommandIndex(tokens: ShellToken[], from = 0): number {
  // A redirection may come before the command — `< secrets cat` is `cat` reading
  // `secrets`. The operator is skipped as a non-command token, but its target is
  // an ordinary word, so `secrets` was taken for the command name and the real
  // one went unclassified: nothing of its operands was collected, and a spelling
  // away from `cat < secrets`, which blocks.
  let skipRedirectTarget = false;
  for (let i = from; i < tokens.length; i++) {
    const token = tokens[i];
    if (token === undefined) continue;
    if (skipRedirectTarget) {
      skipRedirectTarget = false;
      continue;
    }
    if (token.redirect) {
      skipRedirectTarget = true;
      continue;
    }
    if (token.value === "function") {
      i++; // its name
      continue;
    }
    if (isNonCommandToken(token)) continue;
    return i;
  }
  return -1;
}

// Shell builtins that print variables with their values. Given no names,
// `export` (with or without `-p`), `declare`, `typeset` and zsh's `local` list
// every variable, and so does a bare `set`; the hook sees only its own
// environment, so a listing is scanned as a dump of that. Given names,
// `declare -p NAME`, `export -p NAME` in zsh and zsh's `typeset NAME` print
// those, so the names are scanned, while a bare `export NAME` prints nothing.
// `-f` and `-F` list functions instead. An operand that is not a plain name
// (`"$v"`, `${!AWS_*}`, a zsh `-m` pattern such as `'AWS*'`) names what only
// the shell decides, so it is scanned as a dump. A builtin cannot
// run behind `sudo` or `env`, only behind the prefixes below, and
// `command -v set` only describes it.
const BUILTIN_PREFIXES = new Set([
  "builtin",
  "command",
  "time",
  "noglob",
  "nocorrect",
]);
const VARIABLE_LISTING_BUILTINS = new Set([
  "export",
  "declare",
  "typeset",
  "local",
  "set",
]);

function inspectVariableBuiltin(
  tokens: ShellToken[],
): { dumps: boolean; named: string[] } | null {
  let start = leadCommandIndex(tokens);
  while (BUILTIN_PREFIXES.has(tokens[start]?.value ?? "")) {
    // The prefix's own flags and redirections come before the command.
    const rest = tokens.slice(start + 1);
    const next = leadCommandIndex(rest);
    const own = next === -1 ? rest : rest.slice(0, next);
    if (own.some((t) => t.value === "-v" || t.value === "-V")) return null;
    start = next === -1 ? -1 : start + 1 + next;
  }
  const name = tokens[start]?.value;
  if (name === undefined || !VARIABLE_LISTING_BUILTINS.has(name)) return null;

  const flags: string[] = [];
  const operands: string[] = [];
  for (const t of wordsOf(tokens.slice(start + 1))) {
    if (/^[-+]/.test(t.value)) flags.push(t.value);
    else operands.push(t.value);
  }
  if (name === "set")
    return { dumps: flags.length === 0 && operands.length === 0, named: [] };
  if (operands.length === 0)
    return { dumps: !flags.some((f) => /^-.*[fF]/.test(f)), named: [] };
  const printsNamed = name !== "export" || flags.some((f) => /^-.*p/.test(f));
  if (!printsNamed) return { dumps: false, named: [] };
  const named: string[] = [];
  for (const o of operands) {
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(o)) continue; // an assignment
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(o)) return { dumps: true, named: [] };
    named.push(o);
  }
  return { dumps: false, named };
}

// `env` and `printenv` print the environment unless they are being used to run
// another command. `sudo printenv` counts; `env FOO=1 cat f` does not. The
// command is located with findCommand, so wrapper flags and operands
// (`sudo -u root printenv`, `timeout 5 env`) cannot hide it. The shell builtins
// that list variables are read first.
function inspectEnvironmentCommand(tokens: ShellToken[]): {
  dumps: boolean;
  named: string[];
} {
  const nothing = { dumps: false, named: [] };

  const builtin = inspectVariableBuiltin(tokens);
  if (builtin !== null) return builtin;

  const { start, name } = findCommand(tokens);
  if (name === "rtk env") return { dumps: true, named: [] };
  if (name !== "env" && name !== "printenv") return nothing;

  // `printenv` prints the whole environment unless it is given variables to
  // print. A redirection target is not one of them: `printenv > out.txt` prints
  // everything, and counting `out.txt` as a named variable left the environment
  // unscanned.
  if (name === "printenv") {
    const named: string[] = [];
    for (const t of wordsOf(tokens.slice(start + 1))) {
      if (isNonCommandToken(t)) continue; // flags
      named.push(t.value);
    }
    return named.length === 0
      ? { dumps: true, named: [] }
      : { dumps: false, named };
  }

  // `env` prints the environment unless a subcommand follows its own
  // arguments: assignments (`FOO=1`), flags, and the values of flags that
  // take one (`-u FOO`, `-C dir`) are all env's own. The `-S` split string
  // is the subcommand itself (`env -S "cat f"` runs cat), so it rules a dump
  // out. With no subcommand the whole environment is printed — `env FOO=1`
  // and `env -u FOO` included. Exception: `-i` starts from an empty
  // environment, so only the given assignments (already scanned as command
  // text) print.
  const rest = tokens.slice(start + 1);
  let ignoreEnvironment = false;
  let hasCommand = false;
  for (let j = 0; j < rest.length; j++) {
    const t = rest[j];
    if (t === undefined) continue;
    const value = t.value;
    if (value === "-i" || value === "--ignore-environment") {
      ignoreEnvironment = true;
      continue;
    }
    if (t.redirect) {
      j++; // redirection operator: its target is env's own argument here
      continue;
    }
    if (
      value === "-u" ||
      value === "--unset" ||
      value === "-C" ||
      value === "--chdir"
    ) {
      j++; // flag value
      continue;
    }
    if (value === "-S" || value === "--split-string") {
      hasCommand = true; // the split string is the subcommand
      break;
    }
    if (isNonCommandToken(t)) continue; // flags and FOO=1 assignments
    hasCommand = true;
    break;
  }
  return { dumps: !hasCommand && !ignoreEnvironment, named: [] };
}

// True when `token` introduces inline program text for `cmd`. POSIX shells only
// take code after -c; other interpreters also use -e and combined forms (-pe).
function isInlineCodeFlag(cmd: string, token: string): boolean {
  if (token === "-c" || token === "--command" || token === "--eval")
    return true;
  if (POSIX_SHELLS.has(cmd)) {
    // A shell bundles its switches too: `bash -lc 'cat secrets'` runs the same
    // string `bash -c` would, and only the exact spelling was recognised. The
    // letters before the `c` have to be switches that take no value of their
    // own, or the `c` is part of something else's value.
    return /^-[abefhilmnpuvxCPT]*c$/.test(token);
  }
  // Python bundles its switches as the shells do: `python3 -Ic` is `-I -c`.
  // The letters before the `c` are the switches that take no value.
  if (cmd === "python" || cmd === "python3")
    return /^-[bBdEhiIOPqRsSuvVx]*c$/.test(token);
  if (token === "-r") return true; // php -r
  // `node -p` and `bun -p` evaluate the expression and print its value.
  if ((cmd === "node" || cmd === "bun") && /^(?:-p|--print)$/.test(token))
    return true;
  return /^-[A-Za-z]*[eE]$/.test(token);
}

// The command line with its comments blanked, or null when it has none. The
// first reading takes a comment's words for arguments: a quote in one folds the
// lines after it into a single word, and even a plain one hides what the
// command does without it — `env # list` reads as env running `list`, and
// `grep -r foo # search` as a grep of two files rather than of the working
// directory.
function withCommentsBlanked(command: string): string | null {
  return findComments(command).length > 0 ? blankComments(command) : null;
}

// `$IFS` between two words separates them as a space does: `cat${IFS}f`. In
// `cat$IFS$9f` the `$9` is an empty parameter that ends the name. A quoted one
// separates nothing, and reading it as a space as well only adds scanning.
const IFS_REFERENCE =
  /\$(?:\{IFS(?![A-Za-z0-9_])[^}]*\}|IFS(?![A-Za-z0-9_]))(?:\$[\d@*])?/g;

// Everything a Bash command reveals that the hook can inspect before it runs:
// the files whose contents it may print, and the environment it may expose.
//
// The command is read as it always was. When it has a comment, it is read a
// second time with its comments blanked, and the two readings' refs are
// merged. The second reading has none of the comment's words, so merging can
// only add scanning to the first reading's result. A command that refers to
// `$IFS` is read again with a space in its place, for the same reason.
export function extractCommandRefs(command: string, depth = 0): CommandRefs {
  const refs = readCommandLine(command, depth);

  const blanked = withCommentsBlanked(command);
  if (blanked !== null) mergeRefs(refs, readCommandLine(blanked, depth));

  for (const reading of [command, blanked]) {
    const split = reading?.replace(IFS_REFERENCE, " ");
    if (split !== undefined && split !== reading) {
      mergeRefs(refs, readCommandLine(split, depth));
    }
  }

  return {
    paths: [...new Set(refs.paths)],
    directories: [...new Set(refs.directories)],
    envVars: [...new Set(refs.envVars)],
    dumpsEnvironment: refs.dumpsEnvironment,
    searchesWorkingDirectory: refs.searchesWorkingDirectory,
    searchedDirectories: [...new Set(refs.searchedDirectories)],
    lists: refs.lists,
    // The readings mostly describe the same searches, and each is a walk.
    finds: [...new Map(refs.finds.map((f) => [JSON.stringify(f), f])).values()],
  };
}

// One reading of a command line, as extractCommandRefs has always made it.
function readCommandLine(command: string, depth: number): CommandRefs {
  const refs: CommandRefs = emptyRefs();

  if (depth > MAX_NESTING_DEPTH) return refs;

  // Heredoc bodies are text, not commands, unless an interpreter reads one as
  // its program (stdinPrograms); strip them before any other pass.
  const { text, bodies } = splitHeredocBodies(command);

  // `echo $(cat secrets)` reads secrets just as `cat secrets` does.
  for (const inner of extractSubstitutions(text)) {
    mergeRefs(refs, extractCommandRefs(inner, depth + 1));
  }

  // Both readings are scanned, and their refs merged, so a mistake in either
  // can only add scanning. The default is kept because POSIX sh reads `&>` as
  // `&` then `>`, and a command behind that `&` runs. The joined reading is
  // what bash does with `2>&1`, `>|` and `&>`. Where the two agree, a
  // segment is identical and is processed once.
  const readings = [
    tokenizeSegments(text),
    tokenizeSegments(text, { joinRedirections: true }),
  ];
  const seen = new Set<string>();
  const programsRead = new Set<string>();
  for (const segments of readings) {
    // `echo env | bash` runs what echo prints, read the way `bash -c` is. The
    // readings mostly find the same programs, and each is read once.
    for (const { interpreter, text } of stdinPrograms(segments, bodies)) {
      const key = `${interpreter}\0${text}`;
      if (programsRead.has(key)) continue;
      programsRead.add(key);
      readProgram(refs, interpreter, text, depth);
    }

    for (const { tokens } of segments) {
      const key = JSON.stringify(tokens);
      if (seen.has(key)) continue;
      seen.add(key);

      const environment = inspectEnvironmentCommand(tokens);
      if (environment.dumps) refs.dumpsEnvironment = true;
      refs.envVars.push(...environment.named);

      mergeRefs(refs, collectSegmentRefs(tokens, depth));
    }
  }

  return refs;
}

// A program and the interpreter that runs it.
interface StdinProgram {
  interpreter: string;
  text: string;
}

// The text a command line hands a shell or interpreter on stdin, which it runs
// as its program: a here-string (`bash <<< env`), the heredoc bodies when one
// of them feeds an interpreter (`bash <<'EOF'`), and what an earlier command
// writes into a pipe the interpreter reads, when that text is on the command
// line: what `echo` and `printf` print, and the here-strings and heredocs
// handed to anything else (`cat <<'EOF' | bash`). `cat script | bash` runs a
// file's contents, as `bash script` does, and is left alone.
//
// Each of these is over-read rather than matched exactly, so a mistake can only
// add scanning. The bodies are read for a heredoc on any interpreter in the
// line, or on any command before one that reads a pipe, since pairing one body
// with one `<<` would have to agree with the shell's order across both
// readings. What reaches a pipe is everything those commands wrote earlier on
// the line, not only in the segment just before it: in `{ echo env; } | bash`
// that segment is the closing brace. The operands of `echo` and `printf` are
// read joined by spaces, as `echo` prints them, and for `printf` through its
// format as well.
// Text holding a backslash escape is read again with it decoded, which
// `printf`, `echo -e` and zsh's `echo` do. Text that only exists once the
// command runs is not read: a variable (`echo $v | bash`), a substitution
// (`bash <<< $(…)`, `bash < <(echo env)`), or the output of several commands
// joined into one line (`(echo -n en; echo v) | bash`).
function stdinPrograms(
  segments: ShellSegment[],
  bodies: string[],
): StdinProgram[] {
  const programs: StdinProgram[] = [];
  const written: string[] = [];
  let heredocWritten = false;
  // The interpreters a heredoc on the line may feed.
  const heredocReaders = new Set<string>();

  for (const { tokens, afterPipe } of segments) {
    const { start, name: cmd } = findCommand(tokens);
    // `source /dev/stdin` and `. /dev/stdin` run what they are piped too.
    const interpreter =
      INLINE_CODE_COMMANDS.has(cmd) || cmd === "source" || cmd === ".";
    if (interpreter && afterPipe) {
      for (const text of written) programs.push({ interpreter: cmd, text });
      if (heredocWritten) heredocReaders.add(cmd);
    }

    const hereStrings: string[] = [];
    let heredoc = false;
    const words: string[] = [];
    for (let k = 0; k < tokens.length; k++) {
      const t = tokens[k];
      if (t === undefined) continue;
      if (t.redirect) {
        const target = tokens[k + 1];
        if (t.value === "<<<" && target !== undefined && !target.redirect)
          hereStrings.push(target.value);
        if (t.value === "<<") heredoc = true;
        k++; // its target, or a heredoc delimiter
        continue;
      }
      if (k > start) words.push(t.value);
    }

    if (interpreter) {
      for (const text of hereStrings) programs.push({ interpreter: cmd, text });
      if (heredoc) heredocReaders.add(cmd);
      continue;
    }
    for (const text of hereStrings) written.push(text);
    if (heredoc) heredocWritten = true;
    if (cmd === "echo" || cmd === "printf") {
      const texts = [words.join(" ")];
      if (cmd === "printf" && words.length > 0) texts.push(printfOutput(words));
      for (const text of texts) {
        written.push(text);
        const decoded = decodeEscapes(text);
        if (decoded !== text) written.push(decoded);
      }
    }
  }
  for (const interpreter of heredocReaders)
    for (const text of bodies) programs.push({ interpreter, text });
  return programs;
}

// What `printf FORMAT ARGS…` prints, as far as the text goes: each conversion
// takes the next argument, and the format is reused while arguments remain, so
// `printf 'e%sv' n` prints `env`. Escapes are left to decodeEscapes.
function printfOutput(words: string[]): string {
  const [format = "", ...args] = words[0] === "--" ? words.slice(1) : words;
  const conversion = /%%|%[-+ #0]*\d*(?:\.\d*)?[a-zA-Z]/g;
  let out = "";
  let next = 0;
  do {
    out += format.replace(conversion, (spec) =>
      spec === "%%" ? "%" : (args[next++] ?? ""),
    );
  } while (next > 0 && next < args.length);
  return out;
}

// The backslash escapes `printf`, `echo -e` and zsh's `echo` turn into
// characters: `\n`, `\t` and the like, an octal byte (`\156`, or `\0156` for
// echo) and a hex one (`\x65`).
function decodeEscapes(text: string): string {
  const named: Record<string, string> = {
    a: "\x07",
    b: "\b",
    f: "\f",
    n: "\n",
    r: "\r",
    t: "\t",
    v: "\v",
    "\\": "\\",
  };
  return text.replace(
    /\\(?:0([0-7]{1,3})|([0-7]{1,3})|x([0-9A-Fa-f]{1,2})|([abfnrtv\\]))/g,
    (_, echoOctal?: string, octal?: string, hex?: string, letter?: string) => {
      if (letter !== undefined) return named[letter] ?? letter;
      const code =
        hex !== undefined
          ? Number.parseInt(hex, 16)
          : Number.parseInt(echoOctal ?? octal ?? "0", 8);
      return String.fromCharCode(code);
    },
  );
}

// Program text `interpreter` runs, from `-c` or on stdin: read as a command
// line, for the paths its quoted literals may name, and for what it does with
// the environment.
function readProgram(
  refs: CommandRefs,
  interpreter: string,
  program: string,
  depth: number,
): void {
  mergeRefs(refs, extractCommandRefs(program, depth + 1));
  refs.paths.push(...extractQuotedLiterals(program));
  addProgramEnvironment(refs, interpreter, program);
}

// What one segment of a command line reads, wherever a package runner runs it.
// The shell opens the segment's redirections before the runner changes directory,
// so those stay relative to the working directory.
function collectSegmentRefs(tokens: ShellToken[], depth: number): CommandRefs {
  const { start, name, directory = "" } = findCommand(tokens);
  const refs = readSegment(directory === "" ? tokens : wordsOf(tokens), depth);
  if (readsDirectories(name, tokens.slice(start + 1))) {
    refs.directories.push(...refs.paths);
  }
  if (directory === "") return refs;

  // A path that starts with a variable may be absolute once it is expanded.
  const moved = (p: string): string[] =>
    p.startsWith("$")
      ? [p, joinDirectory(directory, p)]
      : [joinDirectory(directory, p)];
  return {
    ...refs,
    paths: [
      ...refs.paths.flatMap(moved),
      ...(classifyCommand(name).printsNoFileContents ? [] : inputFiles(tokens)),
    ],
    directories: refs.directories.flatMap(moved),
    searchesWorkingDirectory: false,
    searchedDirectories: [
      ...refs.searchedDirectories.flatMap(moved),
      ...(refs.searchesWorkingDirectory ? [directory] : []),
    ],
    lists: refs.lists.map(({ file, dirs }) => ({
      file: joinDirectory(directory, file),
      dirs: dirs.map((dir) => joinDirectory(directory, dir)),
    })),
    finds: refs.finds.map((search) => ({
      ...search,
      directory: joinDirectory(directory, search.directory),
    })),
  };
}

// File paths one segment of a command line may print, plus anything found inside
// inline program text it carries.
function readSegment(tokens: ShellToken[], depth: number): CommandRefs {
  const refs: CommandRefs = emptyRefs();

  const { start, name: cmd } = findCommand(tokens);
  const cmdToken = tokens[start];
  if (cmdToken === undefined) return refs;

  const operands = tokens.slice(start + 1);

  // `< secrets cat` puts the redirection before the command, so its target is
  // not among the operands and the loop below never sees it. The command still
  // reads it.
  //
  // `$(<secrets)` has no command at all: bash reads the file and substitutes its
  // contents. There the whole token list is in front of the "command", which is
  // the redirection operator itself.
  const beforeCommand = cmdToken.redirect ? tokens.length : start;
  if (!classifyCommand(cmd).printsNoFileContents) {
    refs.paths.push(...inputFiles(tokens.slice(0, beforeCommand)));
  }

  // In-place editing sends the result back to the file, so the files are not
  // read into the conversation. The code that does the editing still runs
  // with the terminal as its stdout: `perl -pi -e 'BEGIN { print %ENV }' f`
  // and a `system()` in it print there, so that code is read.
  if (editsInPlace(cmd, operands)) {
    if (classifyCommand(cmd).takesInlineCode) {
      for (let k = 0; k < operands.length - 1; k++) {
        const flag = operands[k];
        const code = operands[k + 1];
        if (flag === undefined || code === undefined || flag.redirect) continue;
        if (!isInlineCodeFlag(cmd, flag.value)) continue;
        readProgram(refs, cmd, code.value, depth);
      }
    }
    return refs;
  }

  // A copy or an archive tool is settled from its operands as a whole, which is
  // what readOperands is for. The loop below has nothing to add to it.
  const operandReads = readOperands(cmd, operands);
  if (operandReads !== null) {
    refs.paths.push(...operandReads.paths);
    refs.lists.push(...operandReads.lists);
    return refs;
  }

  if (classifyCommand(cmd).isFind) {
    collectFindRefs(refs, operands, depth);
    // A command in an `-exec` inherits find's stdin.
    refs.paths.push(...inputFiles(operands));
    return refs;
  }

  if (classifyCommand(cmd).isAstGrep) {
    const searched = astGrepPaths(operands);
    refs.paths.push(...(searched ?? []), ...inputFiles(operands));
    refs.searchesWorkingDirectory =
      searched?.length === 0 && !operands.some((t) => t.value === "--stdin");
    return refs;
  }

  // `eval 'cat secrets'` is a command line in a single word, the same shape
  // `env -S` carries. Stepping past `eval` finds that word as the command name,
  // which classifies as nothing at all.
  if (cmd === "eval") {
    for (const operand of operands) {
      if (operand.redirect) continue;
      const script = operand.value.replace(/^--(?:command|call)=/, ""); // rtk run, npx
      mergeRefs(refs, extractCommandRefs(script, depth + 1));
      refs.paths.push(...extractQuotedLiterals(script));
    }
  }

  // `env -S "cmd args"` splits the string into the command it runs, so scan
  // inside it the way inline code is scanned.
  if (cmd === "env") {
    for (let k = 0; k < operands.length; k++) {
      const t = operands[k]?.value;
      if (t !== "-S" && t !== "--split-string") continue;
      const script = operands[k + 1]?.value;
      if (script === undefined) continue;
      mergeRefs(refs, extractCommandRefs(script, depth + 1));
      k++;
    }
  }

  const behaviour = classifyCommand(cmd);

  let skipNext = false;
  let collectNext = false;
  let codeNext = false;
  let denoEval = false;
  // The first word after the command that is not a flag: a subcommand such as
  // deno's `eval`, as opposed to a file of that name further along.
  const subcommand = operands.find(
    (t) => !t.redirect && !t.value.startsWith("-"),
  );
  let inlineCodeSeen = false;
  let patternSkipped = false;
  let gitSubcommandSeen = false;
  let gitReadsFiles = false;
  let optionsEnded = false;
  let lineRangeNext = false;

  for (const tok of operands) {
    if (skipNext) {
      skipNext = false;
      continue;
    }
    if (collectNext) {
      collectNext = false;
      refs.paths.push(tok.value);
      continue;
    }
    if (codeNext) {
      codeNext = false;
      // The expression came from -e/-c, so a later operand is a file, not the
      // script `perl file` would have run. That is `inlineCodeSeen` below: no
      // command takes inline code *and* a leading pattern, an assumption the
      // tests pin, so there is no pattern here to mark as supplied.
      if (behaviour.inlineCodeReadsOperands) inlineCodeSeen = true;
      readProgram(refs, cmd, tok.value, depth);
      continue;
    }

    if (tok.redirect) {
      if (tok.value === "<") {
        // stdin is fed from the next token, unless nothing of it is printed
        collectNext = !behaviour.printsNoFileContents;
        skipNext = behaviour.printsNoFileContents;
      } else {
        // A heredoc or herestring delimiter, or an output target: never read.
        skipNext = true;
      }
      continue;
    }

    // `--` ends option parsing: every token after it is an operand, whatever it
    // is spelled like. `grep -- -aws secrets` searches for `-aws` in `secrets`,
    // so the file is a file — read as a flag, `-aws` left the pattern
    // unaccounted for and `secrets` was consumed in its place.
    if (!optionsEnded && tok.value === "--") {
      optionsEnded = true;
      continue;
    }

    if (
      !optionsEnded &&
      behaviour.takesInlineCode &&
      isInlineCodeFlag(cmd, tok.value)
    ) {
      codeNext = true;
      continue;
    }

    // `deno eval` takes its code as the first operand after its own flags,
    // some of which take a value (`--ext ts`). Every word after `eval` is read
    // as code, rather than working out which of those flags take one; a flag
    // read as code names nothing. deno has no `-e`.
    if (cmd === "deno" && tok === subcommand && tok.value === "eval") {
      denoEval = true;
      continue;
    }
    if (denoEval) {
      readProgram(refs, cmd, tok.value, depth);
      continue;
    }

    // `git log -L1,10:f` prints the lines of `f` themselves, and the file is
    // written inside the range spec after the last `:`. The flag branch below
    // consumes any `-`-shaped token, so this has to come before it, and the
    // operand branch would never see the file anyway.
    if (
      behaviour.isGit &&
      (tok.value.startsWith("-L") || tok.value.startsWith("--line-range"))
    ) {
      const inFlag = gitLineRangeFile(tok.value);
      if (inFlag !== null) refs.paths.push(inFlag);
      else lineRangeNext = true;
      continue;
    }
    if (lineRangeNext) {
      lineRangeNext = false;
      const separate = gitLineRangeFile(tok.value);
      if (separate !== null) refs.paths.push(separate);
      continue;
    }

    if (!optionsEnded && tok.value.startsWith("-")) {
      // A global git flag with a separate value consumes the next token too:
      // in `git -C repo show f`, `repo` is not the subcommand.
      if (
        behaviour.isGit &&
        !gitSubcommandSeen &&
        GIT_GLOBAL_FLAGS_WITH_OPERAND.has(tok.value)
      ) {
        skipNext = true;
      }

      // The value of an output flag is written, not read.
      if (WRITE_TARGET_FLAGS[cmd]?.has(tok.value)) skipNext = true;

      // The pattern arrived as a flag, so no operand stands in for it.
      if (behaviour.firstOperandIsPatternOrScript) {
        const supply = patternSupplyingFlag(tok.value);
        if (supply !== null) {
          patternSkipped = true;
          // Only a flag still waiting for its value consumes the next token. A
          // value already attached — `--regexp=aws`, or `-eaws` — is part of
          // this one.
          if (supply === "separate") skipNext = true;
        }
      }
      continue;
    }

    if (behaviour.isGit) {
      if (!gitSubcommandSeen) {
        gitSubcommandSeen = true;
        gitReadsFiles = gitSubcommandPrintsFiles(tok.value, operands);
        continue;
      }
      if (gitReadsFiles) refs.paths.push(tok.value);
      continue;
    }

    // `if=<file>` names an input only for `dd`; other commands taking an
    // `if=` argument are not reading the file it names.
    if (behaviour.isDd) {
      const ddInput = /^if=(.+)$/.exec(tok.value);
      if (ddInput?.[1]) {
        refs.paths.push(ddInput[1]);
        continue;
      }
    }

    if (behaviour.firstOperandIsPatternOrScript && !patternSkipped) {
      patternSkipped = true; // the pattern, expression or script name
      // An awk or sed program can name a file inside itself, the way inline code
      // does: `awk 'BEGIN{ while ((getline l < "secrets") > 0) print l }'` reads
      // one without ever naming it as an operand.
      refs.paths.push(...extractQuotedLiterals(tok.value));
      continue;
    }

    if (
      behaviour.printsOperands ||
      behaviour.firstOperandIsPatternOrScript ||
      inlineCodeSeen
    ) {
      refs.paths.push(tok.value);
    }
  }

  // A searcher handed no file searches where it is run. `rg PATTERN` and
  // `grep -r PATTERN` are the ordinary forms and name nothing, so the loop above
  // collects the pattern and stops with no path — and the tree they print from
  // is the working directory. The caller is what knows which directory that is.
  if (
    refs.paths.length === 0 &&
    (RECURSIVE_BY_DEFAULT.has(cmd) ||
      (GREP_FAMILY.has(cmd) && asksForRecursion(operands)))
  ) {
    refs.searchesWorkingDirectory = true;
  }

  return refs;
}

// What a `find` reads through its `-exec`: whatever the command there would read
// on its own, and the files found when it reads those. They reach it as `{}`, or
// as a parameter of an inline script (`sh -c 'cat "$1"' _ {}`). An `-execdir`
// runs in the directory of each entry found, so what it names is relative to that.
function collectFindRefs(
  refs: CommandRefs,
  operands: ShellToken[],
  depth: number,
): void {
  const search = parseFind(wordsOf(operands), (command, inEntryDirectory) => {
    const environment = inspectEnvironmentCommand(command);
    if (environment.dumps) refs.dumpsEnvironment = true;
    refs.envVars.push(...environment.named);

    // A variable stands for what is found only in a script handed it: anywhere
    // else the shell has expanded it before find starts.
    const inScript = INLINE_CODE_COMMANDS.has(findCommand(command).name);
    const namesFound = (p: string): boolean =>
      p === "{}" || /.\{\}/.test(p) || (inScript && p.includes("$"));
    // `sh -c 'cat "$1"/*' _ {}`
    const namesInsideFound = (p: string): boolean =>
      /^\{\}\/.*[*?[{]/.test(p) || (inScript && /\$\{?[\d@*]\}?\//.test(p));

    const inner = collectSegmentRefs(command, depth);
    const reads: ExecReads = {
      found: inner.paths.some(namesFound),
      directories:
        inner.directories.some(namesFound) ||
        inner.paths.some(namesInsideFound),
      beside: [],
    };
    const named: string[] = [];
    for (const file of inner.paths) {
      const relative = inEntryDirectory && !/^(?:\/|~|\$|file:)/.test(file);
      // `{}.bak` is beside the entry wherever the command runs.
      if (relative || /^\{\}./.test(file)) {
        const readsDirectory = inner.directories.includes(file);
        reads.beside.push({ file, readsDirectory });
      } else if (!file.includes("{}")) {
        named.push(file);
      }
    }
    if (inEntryDirectory && inner.searchesWorkingDirectory) {
      reads.beside.push({ file: ".", readsDirectory: true });
      inner.searchesWorkingDirectory = false;
    }
    mergeRefs(refs, { ...inner, paths: named });
    return reads;
  });
  if (search !== null) refs.finds.push(search);
}

// The paths an ast-grep command searches, or null when it prints no source:
// another subcommand, or `-U`, which writes the matches back.
function astGrepPaths(operands: ShellToken[]): string[] | null {
  const words = wordsOf(operands);
  // The config is the one option that may come before the subcommand.
  while (/^(?:-c|--config(?:=|$))/.test(words[0]?.value ?? "")) {
    words.splice(0, /^(?:-c|--config)$/.test(words[0]?.value ?? "") ? 2 : 1);
  }
  const subcommand = words[0]?.value ?? "";
  if (AST_GREP_OTHER_SUBCOMMANDS.has(subcommand)) return null;

  const paths: string[] = [];
  let optionsEnded = false;
  for (
    let i = AST_GREP_SEARCH_SUBCOMMANDS.has(subcommand) ? 1 : 0;
    i < words.length;
    i++
  ) {
    const value = words[i]?.value ?? "";
    if (optionsEnded || !value.startsWith("-")) paths.push(value);
    else if (value === "--") optionsEnded = true;
    else if (value === "-U" || value === "--update-all") return null;
    else if (AST_GREP_VALUE_FLAGS.has(value)) i++;
  }
  return paths;
}

// ── Copies and archives ─────────────────────────────────────────────────────

// What a copy or an archive tool reads, settled from its operands as a whole.
// `paths` are the files whose contents are scanned. `lists` are the files that
// name other files (`tar -T`, `rsync --files-from`), which are read by the hook
// since reading a file is I/O this module does not do.
export interface OperandReads {
  paths: string[];
  lists: ListedFiles[];
}

// The files a copy (`cp`, `mv`, `ln`, `install`, `rsync`) or an archive written
// in create mode (`tar -c`, `zip`) reads. Null for every other command, so the
// caller falls through to the table-driven loop.
//
// A copy reads every operand but its destination. An archive reads every
// operand after its name, and tar's names come after the directory `-C` put in
// force before them. The archive's own name is not read, and nor is the
// destination of a copy, which is the last operand unless `-t` has named it.
export function readOperands(
  cmd: string,
  operands: ShellToken[],
): OperandReads | null {
  const behaviour = classifyCommand(cmd);
  const tarStyle = TAR_COMMANDS.has(cmd);
  const archive =
    behaviour.writesArchive && (!tarStyle || createsTarArchive(operands));
  if (!behaviour.copiesOperands && !archive) return null;

  const copies = behaviour.copiesOperands;
  const paths: string[] = [];
  const lists: ListedFiles[] = [];
  const sources: string[] = [];
  // rsync's list names, which are relative to its sources, so they are resolved
  // once the sources are known.
  const rsyncLists: string[] = [];
  // The directory `tar -C` has in force, which the names after it are relative to.
  let dir = "";
  // What the next operand is, when an option took it as its value.
  let pending: "skip" | "dir" | "list" | null = null;
  let targetDirectory = false;
  let archiveNamed = false;
  let optionsEnded = false;

  const listFile = (value: string): void => {
    if (value === "-") return;
    if (tarStyle) {
      const file = joinDirectory(dir, value);
      paths.push(file);
      lists.push({ file, dirs: [dir] });
    } else {
      paths.push(value);
      rsyncLists.push(value);
    }
  };

  for (let i = 0; i < operands.length; i++) {
    const tok = operands[i];
    if (tok === undefined) continue;

    if (tok.redirect) {
      // A `<` input is read, as it is for every command. The target of any other
      // redirection is written, or is a delimiter.
      const target = operands[i + 1];
      if (tok.value === "<" && target !== undefined && !target.redirect) {
        paths.push(target.value);
      }
      i++;
      continue;
    }

    if (pending !== null) {
      const kind = pending;
      pending = null;
      if (kind === "dir") dir = joinDirectory(dir, tok.value);
      else if (kind === "list") listFile(tok.value);
      continue;
    }

    if (!optionsEnded && tok.value === "--") {
      optionsEnded = true;
      continue;
    }

    // The old form of tar takes its options as a bare first word, `tar cf out.tar
    // f`, so that word is read as the bundle it is.
    const oldFormBundle =
      archive && tarStyle && i === 0 && /^[A-Za-z]+$/.test(tok.value);
    if (!optionsEnded && (tok.value.startsWith("-") || oldFormBundle)) {
      const flag = tok.value.startsWith("-") ? tok.value : `-${tok.value}`;

      if (tarStyle) {
        // The archive's name is the value of `-f`, which is not read.
        if (optionValue(flag, "f", "--file")?.kind === "next") pending = "skip";

        const directory = optionValue(flag, "C", "--directory");
        if (directory?.kind === "next") pending = "dir";
        else if (directory?.kind === "attached") {
          dir = joinDirectory(dir, directory.value);
        }

        const fileList = optionValue(flag, "T", "--files-from");
        if (fileList?.kind === "next") pending = "list";
        else if (fileList?.kind === "attached") listFile(fileList.value);
      }

      if (cmd === "rsync") {
        const fileList = optionValue(flag, "", "--files-from");
        if (fileList?.kind === "next") pending = "list";
        else if (fileList?.kind === "attached") listFile(fileList.value);
      }

      // `cp -t DIR SRC...` names the destination as the flag's value, so every
      // operand is a source.
      if (TARGET_DIRECTORY_COMMANDS.has(cmd)) {
        const target = targetDirectoryFlag(flag);
        if (target !== null) targetDirectory = true;
        if (target === "separate") pending = "skip";
      }
      continue;
    }

    if (archive && cmd === "zip" && !archiveNamed) {
      archiveNamed = true;
      continue;
    }
    sources.push(joinDirectory(dir, tok.value));
  }

  // The last operand of a copy is where it goes, unless `-t` has named that
  // already.
  const settled = copies && !targetDirectory ? sources.slice(0, -1) : sources;
  paths.push(...settled);
  for (const file of rsyncLists) lists.push({ file, dirs: ["", ...settled] });

  return { paths, lists };
}

// A name taken relative to `dir`, which is the current directory when it is "".
function joinDirectory(dir: string, value: string): string {
  if (dir === "" || path.isAbsolute(value)) return value;
  if (/^(?:~(?:\/|$)|file:)/.test(value)) return value;
  return path.join(dir, value);
}

// The value a tar-style option carries, in the three ways a shell gives one: the
// next operand (`-f out`, `--file out`), attached to a long option (`--file=out`)
// or attached in a bundle (`-fout`). In a bundle the option is its letter, and
// the value is the next operand when that letter is the bundle's last. Null when
// the token does not carry the option. `short` is "" for an option with no short
// form.
type OptionValue = { kind: "next" } | { kind: "attached"; value: string };

function optionValue(
  token: string,
  short: string,
  long: string,
): OptionValue | null {
  if (token === long) return { kind: "next" };
  if (token.startsWith(`${long}=`)) {
    return { kind: "attached", value: token.slice(long.length + 1) };
  }
  if (short === "" || token.startsWith("--") || !token.startsWith("-")) {
    return null;
  }
  const letters = token.slice(1);
  const at = letters.indexOf(short);
  if (at === -1) return null;
  if (at === letters.length - 1) return { kind: "next" };
  return { kind: "attached", value: letters.slice(at + 1) };
}

// Whether a tar invocation creates an archive: `-c` or `--create`, or a `c` in a
// bundle such as `-czf`. The old form without a dash (`tar cf out.tar f`) is
// read from its first operand only, since that is where tar takes its options.
function createsTarArchive(operands: ShellToken[]): boolean {
  return operands.some(({ value, redirect }, index) => {
    if (redirect) return false;
    if (value === "--create") return true;
    if (value.startsWith("--")) return false;
    if (value.startsWith("-")) return value.slice(1).includes("c");
    return index === 0 && /^[A-Za-z]+$/.test(value) && value.includes("c");
  });
}

// How a copy command's target-directory flag names its destination: the next
// operand (`-t DIR`, `-rt DIR`), or attached to the flag (`--target-directory=DIR`,
// `-tDIR`). Null for every other flag.
function targetDirectoryFlag(token: string): "separate" | "attached" | null {
  if (token === "--target-directory" || token === "-t") return "separate";
  if (token.startsWith("--target-directory=")) return "attached";
  if (token.startsWith("--") || !token.startsWith("-")) return null;
  const at = token.indexOf("t", 1);
  if (at === -1) return null;
  return at === token.length - 1 ? "separate" : "attached";
}
