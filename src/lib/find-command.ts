// Which files a `find` command line hands to the command in its `-exec`.
//
// The expression is parsed and evaluated the way find does it, because the
// everyday spellings turn on it: `! -name .env` and `-name node_modules -prune
// -o …` name exactly the files that are not read. A test this cannot answer
// (`-size`, `-newer`, `-regex`) may go either way, so it only adds files.
//
// Walking the disk is left to the hook, which asks about one entry at a time.

import type { ShellToken } from "./shell.ts";

type FindExpression =
  | {
      kind: "and" | "or" | "comma";
      left: FindExpression;
      right: FindExpression;
    }
  | { kind: "not"; operand: FindExpression }
  | { kind: "name" | "path"; pattern: string; ignoreCase: boolean }
  | { kind: "type"; types: string[] }
  | { kind: "always" | "unknown" | "prune" | "read" };

export interface FindSearch {
  roots: string[];
  expression: FindExpression;
  // How many levels below a root to look. A search that selects no file by name
  // is read as a directory named to `grep -r` is: one level and no further.
  maxDepth: number;
  followsLinks: boolean;
}

export interface FindEntry {
  name: string;
  // As find prints it, starting with the root as written, or null when the shell
  // expands the root to something else.
  path: string | null;
  type: "f" | "d" | "l" | "other";
}

const EXEC_ACTIONS = new Set(["-exec", "-execdir", "-ok", "-okdir"]);
const ALWAYS_TRUE = new Set([
  "-true",
  "-print",
  "-print0",
  "-ls",
  "-depth",
  "-d",
  "-follow",
  "-mount",
  "-xdev",
]);
const NAME_TESTS: Record<
  string,
  { kind: "name" | "path"; ignoreCase: boolean }
> = {
  "-name": { kind: "name", ignoreCase: false },
  "-iname": { kind: "name", ignoreCase: true },
  "-path": { kind: "path", ignoreCase: false },
  "-wholename": { kind: "path", ignoreCase: false },
  "-ipath": { kind: "path", ignoreCase: true },
  "-iwholename": { kind: "path", ignoreCase: true },
};

const startsExpression = (word: string): boolean =>
  /^-./.test(word) || word === "(" || word === "!";

// The search `words` (everything after `find`) describes, or null when no
// `-exec` in it reads what was found. `readsFound` is asked once per `-exec`,
// with the command in it.
export function parseFind(
  words: ShellToken[],
  readsFound: (command: ShellToken[]) => boolean,
): FindSearch | null {
  let at = 0;
  const peek = (): string | undefined => words[at]?.value;

  let followsLinks = false;
  for (;;) {
    const word = peek() ?? "";
    if (word === "-L") followsLinks = true;
    else if (word === "-D") at++;
    else if (!/^-(?:[HPEXdsx]|O\d*)$/.test(word)) break;
    at++;
  }

  const roots: string[] = [];
  for (let word = peek(); word !== undefined; word = peek()) {
    if (startsExpression(word)) break;
    roots.push(word);
    at++;
  }

  let reads = false;
  let maxDepth = Number.POSITIVE_INFINITY;
  let selects = false;

  const parsePrimary = (negated: boolean): FindExpression => {
    const word = peek();
    at++;
    if (word === undefined) return { kind: "unknown" };
    if (word === "!" || word === "-not") {
      return { kind: "not", operand: parsePrimary(!negated) };
    }
    if (word === "(") {
      const inner = parseList(negated);
      if (peek() === ")") at++;
      return inner;
    }

    if (EXEC_ACTIONS.has(word)) {
      const from = at;
      while (at < words.length) {
        const value = peek();
        if (value === ";") break;
        if (value === "+" && words[at - 1]?.value === "{}") break;
        at++;
      }
      const command = words.slice(from, at);
      at++; // the terminator
      if (!readsFound(command)) return { kind: "unknown" };
      reads = true;
      return { kind: "read" };
    }

    if (word === "-prune") return { kind: "prune" };
    if (word === "-follow") followsLinks = true;
    if (ALWAYS_TRUE.has(word)) return { kind: "always" };

    const value = peek();
    const test = NAME_TESTS[word];
    if (test !== undefined && value !== undefined) {
      at++;
      if (!negated) selects = true;
      // A variable is the shell's to expand, and a `[:class:]` depends on locale.
      if (/[$`]|\[:/.test(value)) return { kind: "unknown" };
      return { ...test, pattern: value };
    }
    if (word === "-type" && value !== undefined) {
      at++;
      return { kind: "type", types: value.split(",") };
    }
    if (word === "-maxdepth" && value !== undefined && /^\d+$/.test(value)) {
      at++;
      maxDepth = Number(value);
      return { kind: "always" };
    }

    // Any other test, with the argument it takes when there is one.
    if (value !== undefined && !startsExpression(value) && value !== ")") at++;
    return { kind: "unknown" };
  };

  const parseAnd = (negated: boolean): FindExpression => {
    let left = parsePrimary(negated);
    for (let word = peek(); word !== undefined; word = peek()) {
      if (word === ")" || word === "," || word === "-o" || word === "-or")
        break;
      if (word === "-a" || word === "-and") at++;
      left = { kind: "and", left, right: parsePrimary(negated) };
    }
    return left;
  };

  const parseOr = (negated: boolean): FindExpression => {
    let left = parseAnd(negated);
    while (peek() === "-o" || peek() === "-or") {
      at++;
      left = { kind: "or", left, right: parseAnd(negated) };
    }
    return left;
  };

  const parseList = (negated: boolean): FindExpression => {
    let left = parseOr(negated);
    while (peek() === ",") {
      at++;
      left = { kind: "comma", left, right: parseOr(negated) };
    }
    return left;
  };

  const expression = parseList(false);
  if (!reads) return null;
  return {
    roots: roots.length === 0 ? ["."] : roots,
    expression,
    maxDepth: selects ? maxDepth : Math.min(1, maxDepth),
    followsLinks,
  };
}

// Which ways a test can come out for one entry.
interface Outcome {
  canPass: boolean;
  canFail: boolean;
}

// Whether find may hand `entry` to a reading `-exec`, and whether it is sure not
// to go into it.
export function evaluateFind(
  search: FindSearch,
  entry: FindEntry,
): { reads: boolean; prunes: boolean } {
  let reads = false;
  let prunes = false;

  const known = (passes: boolean): Outcome => ({
    canPass: passes,
    canFail: !passes,
  });

  // `certain` is whether find is sure to get as far as this node.
  const evaluate = (node: FindExpression, certain: boolean): Outcome => {
    switch (node.kind) {
      case "and": {
        const left = evaluate(node.left, certain);
        if (!left.canPass) return left;
        const right = evaluate(node.right, certain && !left.canFail);
        return {
          canPass: right.canPass,
          canFail: left.canFail || right.canFail,
        };
      }
      case "or": {
        const left = evaluate(node.left, certain);
        if (!left.canFail) return left;
        const right = evaluate(node.right, certain && !left.canPass);
        return {
          canPass: left.canPass || right.canPass,
          canFail: right.canFail,
        };
      }
      case "comma":
        evaluate(node.left, certain);
        return evaluate(node.right, certain);
      case "not": {
        const { canPass, canFail } = evaluate(node.operand, certain);
        return { canPass: canFail, canFail: canPass };
      }
      case "name":
        return known(matchesPattern(node.pattern, entry.name, node.ignoreCase));
      case "path":
        if (entry.path === null) return { canPass: true, canFail: true };
        return known(matchesPattern(node.pattern, entry.path, node.ignoreCase));
      case "type":
        if (
          entry.type === "other" ||
          (entry.type === "l" && search.followsLinks)
        ) {
          return { canPass: true, canFail: true };
        }
        return known(node.types.includes(entry.type));
      case "prune":
        if (certain) prunes = true;
        return known(true);
      case "read":
        reads = true;
        return { canPass: true, canFail: true };
      case "always":
        return known(true);
      case "unknown":
        return { canPass: true, canFail: true };
    }
  };

  evaluate(search.expression, true);
  return { reads, prunes };
}

// ── Patterns ────────────────────────────────────────────────────────────────

type PatternPart = "*" | ((char: string) => boolean);

const compiled = new Map<string, PatternPart[]>();

// A shell pattern as find's `-name` and `-path` read it: `*` and `?` match a `/`
// and a leading dot too. Matched by hand rather than as a regular expression,
// where a pattern of many stars takes long enough to hold the hook past its
// timeout.
function matchesPattern(
  pattern: string,
  text: string,
  ignoreCase: boolean,
): boolean {
  const source = ignoreCase ? pattern.toLowerCase() : pattern;
  const subject = ignoreCase ? text.toLowerCase() : text;
  let parts = compiled.get(source);
  if (parts === undefined) {
    parts = compilePattern(source);
    compiled.set(source, parts);
  }

  let part = 0;
  let char = 0;
  let starAt = -1;
  let resumeAt = 0;
  while (char < subject.length) {
    const current = parts[part];
    if (current === "*") {
      starAt = part++;
      resumeAt = char;
    } else if (current?.(subject.charAt(char))) {
      part++;
      char++;
    } else if (starAt !== -1) {
      part = starAt + 1;
      char = ++resumeAt;
    } else {
      return false;
    }
  }
  while (parts[part] === "*") part++;
  return part === parts.length;
}

function compilePattern(pattern: string): PatternPart[] {
  const parts: PatternPart[] = [];
  for (let i = 0; i < pattern.length; i++) {
    const char = pattern.charAt(i);
    if (char === "*") {
      parts.push("*");
    } else if (char === "?") {
      parts.push(() => true);
    } else if (char === "[") {
      const set = /^\[([!^]?)(\]?[^\]]*)\]/.exec(pattern.slice(i));
      if (set === null) {
        parts.push((c) => c === "[");
        continue;
      }
      const negated = set[1] !== "";
      const members = set[2] ?? "";
      parts.push((c) => inSet(members, c) !== negated);
      i += set[0].length - 1;
    } else {
      const literal =
        char === "\\" && i + 1 < pattern.length ? pattern.charAt(++i) : char;
      parts.push((c) => c === literal);
    }
  }
  return parts;
}

function inSet(members: string, char: string): boolean {
  for (let i = 0; i < members.length; i++) {
    const low = members.charAt(i);
    if (members[i + 1] === "-" && i + 2 < members.length) {
      if (low <= char && char <= members.charAt(i + 2)) return true;
      i += 2;
    } else if (low === char) {
      return true;
    }
  }
  return false;
}
