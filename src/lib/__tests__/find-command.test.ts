import { describe, expect, it } from "vitest";
import {
  evaluateFind,
  type FindEntry,
  type FindSearch,
  parseFind,
} from "../find-command.ts";
import { tokenizeSegments } from "../shell.ts";

// Every `-exec cat` reads what was found, and an `-execdir cat f` reads the `f`
// beside it; any other command reads nothing.
function parse(command: string): FindSearch | null {
  const words = tokenizeSegments(command)[0]?.tokens.slice(1) ?? [];
  return parseFind(words, ([name, ...operands], inEntryDirectory) => {
    const files = name?.value === "cat" ? operands.map((t) => t.value) : [];
    return {
      found: files.includes("{}"),
      directories: false,
      beside: files
        .filter((f) => inEntryDirectory && f !== "{}")
        .map((file) => ({ file, readsDirectory: false })),
    };
  });
}

function ask(
  command: string,
  path: string,
  type: FindEntry["type"] = "f",
): { reads: boolean; prunes: boolean } {
  const search = parse(command);
  if (search === null) throw new Error(`no reading -exec in: ${command}`);
  const name = path.slice(path.lastIndexOf("/") + 1);
  const { found, prunes } = evaluateFind(search, { name, path, type });
  return { reads: found, prunes };
}

const reads = (...args: Parameters<typeof ask>): boolean => ask(...args).reads;

describe("the search a find command describes", () => {
  it.each([
    ["find . -name f -exec cat {} +", ["."]],
    ["find -name f -exec cat {} +", ["."]],
    ["find a b -name f -exec cat {} +", ["a", "b"]],
    ["find -L a -name f -exec cat {} +", ["a"]],
    ["find -D tree -O3 a -name f -exec cat {} +", ["a"]],
    ["find a ! -name f -exec cat {} +", ["a"]],
    ["find a \\( -name f \\) -exec cat {} +", ["a"]],
  ])("%s starts from %j", (command, roots) => {
    expect(parse(command)?.roots).toEqual(roots);
  });

  it.each([
    "find . -name f",
    "find . -name f -exec wc {} +",
    "find . -name f -delete",
  ])("%s reads nothing", (command) => {
    expect(parse(command)).toBeNull();
  });

  it.each([
    ["find -L . -exec cat {} +", "always"],
    ["find . -follow -exec cat {} +", "always"],
    ["find -H . -exec cat {} +", "roots"],
    ["find . -exec cat {} +", "never"],
    ["find -P . -exec cat {} +", "never"],
    ["find -L -P . -exec cat {} +", "never"],
    ["find -P -L . -exec cat {} +", "always"],
  ])("%s follows links: %s", (command, follows) => {
    expect(parse(command)?.followsLinks).toBe(follows);
  });

  it.each(["-exec", "-execdir", "-ok", "-okdir"])("%s is read", (action) => {
    expect(parse(`find . -name f ${action} cat {} \\;`)).not.toBeNull();
  });

  it("each -exec is asked about on its own", () => {
    expect(
      parse("find . -exec wc {} \\; -name f -exec cat {} +"),
    ).not.toBeNull();
    expect(parse("find . -exec wc + {} \\; -exec wc {} +")).toBeNull();
  });

  it.each([
    ["find . -name f -exec cat {} +", Number.POSITIVE_INFINITY],
    ["find . -path '*/f' -exec cat {} +", Number.POSITIVE_INFINITY],
    ["find . -maxdepth 3 -name f -exec cat {} +", 3],
    ["find . -type f -exec cat {} +", 1],
    ["find . ! -name f -exec cat {} +", 1],
    ["find . -maxdepth 3 -type f -exec cat {} +", 1],
    ["find . -maxdepth 0 -exec cat {} +", 0],
    ["find . -mindepth 1 -type f -exec cat {} +", 1],
    ["find . -mindepth 3 -type f -exec cat {} +", 3],
    ["find . -mindepth 3 -maxdepth 2 -type f -exec cat {} +", 2],
  ])("%s looks %d levels down", (command, depth) => {
    expect(parse(command)?.maxDepth).toBe(depth);
  });

  it("-mindepth is the first level tested", () => {
    expect(parse("find . -name f -exec cat {} +")?.minDepth).toBe(0);
    expect(parse("find . -mindepth 2 -name f -exec cat {} +")?.minDepth).toBe(
      2,
    );
  });

  it("an -execdir is asked for what it names beside each entry", () => {
    const beside = (command: string): string[] | undefined => {
      const search = parse(command);
      const entry: FindEntry = { name: "f", path: "./a/f", type: "f" };
      if (search === null) return undefined;
      return evaluateFind(search, entry).beside.map(({ file }) => file);
    };
    expect(beside("find . -name f -execdir cat g \\;")).toEqual(["g"]);
    expect(beside("find . -name f -okdir cat g \\;")).toEqual(["g"]);
    expect(beside("find . -name x -execdir cat g \\;")).toEqual([]);
    expect(beside("find . -name f -exec cat g \\;")).toBeUndefined();
  });
});

describe("the files a find command reads", () => {
  it.each([
    ["-name '*.ts'", "./a/b.ts", true],
    ["-name '*.ts'", "./a/b.js", false],
    ["-name 'a?c'", "./abc", true],
    ["-name 'a?c'", "./ac", false],
    ["-name '[a-c]x'", "./bx", true],
    ["-name '[!a-c]x'", "./bx", false],
    ["-name '[]x]'", "./]", true],
    ["-name 'x[1'", "./x[1", true],
    ["-name 'x\\*'", "./x*", true],
    ["-name 'x\\*'", "./xy", false],
    ["-name '*'", "./.env", true],
    ["-name 'F'", "./f", false],
    ["-iname 'F'", "./f", true],
    ["-path './a/*'", "./a/b/c", true],
    ["-path './a/*'", "./b/c", false],
    ["-wholename './a/*'", "./a/c", true],
    ["-ipath './A/*'", "./a/c", true],
    ["-iwholename './A/*'", "./a/c", true],
    ["-name a -name b", "./a", false],
    ["-name a -a -name b", "./a", false],
    ["-name a -and -name b", "./a", false],
    ["! -name .env", "./.env", false],
    ["! -name .env", "./a", true],
    ["-not -name .env", "./.env", false],
    ["! ! -name .env", "./.env", true],
    ["\\( -name a -o -name b \\)", "./b", true],
    ["\\( -name a -or -name b \\)", "./c", false],
    ["! \\( -name a -o -name b \\)", "./b", false],
    ["-name a -o -name b", "./a", false],
    ["-name a , -name b", "./b", true],
    ["-name a , -name b", "./a", false],
    ["-name a -empty , -name b", "./b", true],
    ["-name a -mtime -7 , -name b", "./b", true],
    ["-size +1k -name a", "./a", true],
    ["-size +1k -name a", "./b", false],
    ["-mtime -7 -name a", "./a", true],
    ["! -newer x -name a", "./a", true],
    ['-name "$x"', "./a", true],
    ['! -name "$x"', "./a", true],
    ["-name '[[:alpha:]]'", "./a", true],
    ["-print -name a", "./a", true],
  ])("%s takes %s: %s", (tests, path, expected) => {
    expect(reads(`find . ${tests} -exec cat {} +`, path)).toBe(expected);
  });

  it("a test after the -exec does not hold it back", () => {
    expect(reads("find . -exec cat {} \\; -name a", "./b")).toBe(true);
  });

  it("an -exec before it may fail or pass", () => {
    const command = "find . -exec wc {} \\; -o -exec cat {} \\;";
    expect(reads(command, "./a")).toBe(true);
  });

  it("-type is answered, except for an entry of another type", () => {
    expect(reads("find . -type f -exec cat {} +", "./a", "f")).toBe(true);
    expect(reads("find . -type f -exec cat {} +", "./a", "l")).toBe(false);
    expect(reads("find . -type f,l -exec cat {} +", "./a", "l")).toBe(true);
    expect(reads("find . -type p -exec cat {} +", "./a", "other")).toBe(true);
  });

  it("a path the shell expands is not held to a -path", () => {
    const search = parse("find ~/x ! -path '*/a' -exec cat {} +");
    if (search === null) throw new Error("not parsed");
    const entry: FindEntry = { name: "a", path: null, type: "f" };
    expect(evaluateFind(search, entry).found).toBe(true);
  });
});

describe("the directories a find command does not enter", () => {
  const command = "find . -name skip -prune -o -name '*.js' -exec cat {} +";

  it("a pruned one", () => {
    expect(ask(command, "./skip", "d")).toEqual({ reads: false, prunes: true });
    expect(ask(command, "./keep", "d").prunes).toBe(false);
    expect(reads(command, "./a.js")).toBe(true);
  });

  it("not one whose -prune may not be reached", () => {
    const unsure = "find . -size +1 -name skip -prune -o -exec cat {} +";
    expect(ask(unsure, "./skip", "d").prunes).toBe(false);
  });

  it.each([
    "find . -depth -name skip -prune -o -exec cat {} +",
    "find . -name skip -prune -o -exec cat {} + -depth",
    "find -d . -name skip -prune -o -exec cat {} +",
    "find . -name skip -prune -o -exec cat {} \\; -delete",
  ])("%s has been in it by then", (depthFirst) => {
    expect(ask(depthFirst, "./skip", "d").prunes).toBe(false);
  });

  it("a pruned entry is still read by what follows", () => {
    expect(reads("find . -name a -prune -exec cat {} +", "./a")).toBe(true);
  });
});

it("a pattern of many stars does not backtrack for ever", () => {
  const pattern = `${"a*".repeat(60)}z`;
  const started = performance.now();
  expect(
    reads(`find . -name '${pattern}' -exec cat {} +`, `./${"a".repeat(250)}`),
  ).toBe(false);
  expect(performance.now() - started).toBeLessThan(500);
});
