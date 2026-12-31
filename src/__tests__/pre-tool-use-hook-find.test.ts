// The files the hook walks to for a `find`, on a real tree.
//
// Each case puts one secret in the tree and asks whether a command that would, or
// would not, print it is blocked.

import { execFileSync } from "node:child_process";
import { mkdirSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  AWS_KEY,
  runBashHook,
  runToolHook,
  useFixtureDir,
} from "./hook-harness.ts";

const fixture = useFixtureDir("find");

// A tree holding `files`, each written with the text given or, for `null`, with
// the secret, and `links` from a name to its target.
let trees = 0;
function tree(
  files: Record<string, string | null>,
  links: Record<string, string> = {},
): string {
  const root = `tree-${++trees}`;
  mkdirSync(fixture.path(root));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(join(fixture.path(root), name, ".."), { recursive: true });
    fixture(join(root, name), text ?? AWS_KEY);
  }
  for (const [name, target] of Object.entries(links)) {
    symlinkSync(target, join(fixture.path(root), name));
  }
  return fixture.path(root);
}

const blocks = (command: string, cwd: string): boolean =>
  runBashHook(command, { cwd }).blocked;

describe("a file read beside what is found", () => {
  it("-execdir reads it in the directory of the entry", () => {
    const cwd = tree({ "a/f": "x", "a/g": null, g: "x" });
    expect(blocks("find . -name f -execdir cat g \\;", cwd)).toBe(true);
    expect(blocks("find . -name none -execdir cat g \\;", cwd)).toBe(false);
    expect(blocks("find . -name g -execdir cat g \\;", cwd)).toBe(true);
  });

  it("not in the working directory", () => {
    const cwd = tree({ "a/f": "x", "a/g": "x", g: null });
    expect(blocks("find . -name f -execdir cat g \\;", cwd)).toBe(false);
    expect(blocks("find . -name f -exec cat g \\;", cwd)).toBe(true);
  });

  it("{} stands for the name of the entry", () => {
    const cwd = tree({ "a/f": "x", "a/f.bak": null });
    expect(blocks("find . -name f -execdir cat {}.bak \\;", cwd)).toBe(true);
    expect(blocks("find . -name f -exec cat {}.bak \\;", cwd)).toBe(true);
    expect(blocks("find . -name f -execdir cat {} \\;", cwd)).toBe(false);
    const odd = tree({ "a/$&$$": "x", "a/$&$$.bak": null });
    expect(blocks("find . -type f -name '*$' -exec cat {}.bak \\;", odd)).toBe(
      true,
    );
  });

  it("a directory one command cannot read is still read by another", () => {
    const cwd = tree({ "conf/f": null, "a/x": "x" });
    const opened = "find . -name conf -execdir cat {} \\;";
    expect(blocks(opened, cwd)).toBe(false);
    expect(
      blocks(`${opened} -o -name x -execdir grep -r key ../conf \\;`, cwd),
    ).toBe(true);
  });

  // The macOS find does not change directory under -L; GNU find does.
  it("under -L it may be where find started", () => {
    const cwd = tree({ "a/f": "x", "a/g": "x", f: null, g: null });
    for (const read of ["f", "g", "{}"]) {
      const command = `find -L a -name f -execdir cat ${read} \\;`;
      expect(blocks(command, cwd), command).toBe(true);
      expect(blocks(command.replace("-L ", ""), cwd), command).toBe(false);
    }
  });

  it("a starting point is in the directory find runs in", () => {
    const cwd = tree({ "a/f": "x", g: null });
    expect(blocks("find a -maxdepth 0 -execdir cat g \\;", cwd)).toBe(true);
    expect(blocks("find . -maxdepth 0 -execdir cat g \\;", cwd)).toBe(true);
  });
});

describe("the levels and directories walked", () => {
  it("-mindepth leaves out what is above it", () => {
    const cwd = tree({ f: null, "a/f": "x" });
    expect(blocks("find . -name f -exec cat {} +", cwd)).toBe(true);
    expect(blocks("find . -mindepth 2 -name f -exec cat {} +", cwd)).toBe(
      false,
    );
  });

  it("-mindepth holds back a -prune above it", () => {
    const cwd = tree({ "skip/f": null });
    const search = "-name skip -prune -o -name f -exec cat {} +";
    expect(blocks(`find . ${search}`, cwd)).toBe(false);
    expect(blocks(`find . -mindepth 2 ${search}`, cwd)).toBe(true);
  });

  it("-depth has been in a pruned directory", () => {
    const cwd = tree({ "skip/f": null });
    expect(
      blocks("find . -depth -name skip -prune -o -name f -exec cat {} +", cwd),
    ).toBe(true);
  });

  it("a directory found is read by a command that reads directories", () => {
    const cwd = tree({ "conf/f": null });
    expect(blocks("find . -name conf -exec grep -r key {} +", cwd)).toBe(true);
    expect(blocks("find . -name conf -exec cat {} +", cwd)).toBe(false);
    expect(blocks("find . -type d -exec grep -r key {} +", cwd)).toBe(true);
  });

  it("a file is read through a link in it", () => {
    const cwd = tree({ "conf/x": "x", key: null }, { "conf/link": "../key" });
    expect(blocks("find . -name conf -exec grep -R key {} +", cwd)).toBe(true);
  });

  it("a directory beside it only by a command that reads directories", () => {
    const cwd = tree({ "a/f": "x", "a/conf/g": null });
    const search = "find . -name f -execdir";
    expect(blocks(`${search} grep -r key conf \\;`, cwd)).toBe(true);
    expect(blocks(`${search} cat conf \\;`, cwd)).toBe(false);
  });

  it("only what is named from it when that is all that is read", () => {
    const cwd = tree({ "a/f": null, "a/f.bak": "x" });
    expect(blocks("find . -name f -exec cat {}.bak \\;", cwd)).toBe(false);
    expect(blocks("find . -name f -exec cat {} \\;", cwd)).toBe(true);
  });

  it("a starting point is called what it is written as", () => {
    const cwd = tree({ "a/f": null });
    const read = "-exec cat {}/f \\;";
    expect(blocks(`find a/. -maxdepth 0 -name . ${read}`, cwd)).toBe(true);
    expect(blocks(`find a/. -maxdepth 0 -name a ${read}`, cwd)).toBe(false);
    expect(blocks(`find a/ -maxdepth 0 -name a ${read}`, cwd)).toBe(true);
  });

  it("where a package runner starts it", () => {
    const cwd = tree({ "a/f": null, "b/f": "x" });
    const search = "exec find . -path './f' -exec cat {} +";
    expect(blocks(`pnpm -C a ${search}`, cwd)).toBe(true);
    expect(blocks(`pnpm -C b ${search}`, cwd)).toBe(false);
    expect(blocks("pnpm -C a exec cat f", cwd)).toBe(true);
    expect(blocks("pnpm -C b exec cat f", cwd)).toBe(false);
  });
});

describe("links", () => {
  it("a starting point that is one is entered only when find enters it", () => {
    const cwd = tree({ "real/f": null }, { link: "real" });
    const search = "-name f -exec cat {} +";
    expect(blocks(`find link ${search}`, cwd)).toBe(false);
    for (const start of ["link/", "link/.", "-H link", "-L link"]) {
      expect(blocks(`find ${start} ${search}`, cwd), start).toBe(true);
    }
  });

  it("the working directory is entered even when it is one", () => {
    const cwd = tree({ "real/f": null }, { link: "real" });
    expect(blocks("find . -name f -exec cat {} +", join(cwd, "link"))).toBe(
      true,
    );
  });

  it("-L does not go round a loop, and still takes another way in", () => {
    const loops = Object.fromEntries(
      Array.from({ length: 12 }, (_, i) => [`a/loop${i}`, "../a"]),
    );
    const cwd = tree({ "a/b/c/d/e/f": null }, { ...loops, other: "a/b" });
    expect(blocks("find -L a -name f -exec cat {} +", cwd)).toBe(true);
    expect(blocks("find -L . -path './other/*/f' -exec cat {} +", cwd)).toBe(
      true,
    );
  });
});

it("a link followed to a FIFO is not taken for a dangling one", () => {
  const cwd = tree({}, { ".env": "pipe" });
  execFileSync("mkfifo", [join(cwd, "pipe")]);
  const search = "-type p -name '.e*' -exec cat {} +";
  expect(blocks(`find -L . ${search}`, cwd)).toBe(true);
  expect(blocks(`find . ${search}`, cwd)).toBe(false);
});

describe("how much of it is read", () => {
  // Sixteen directories, each with two links to the next, are 65,536 paths under
  // -L: far more than the window has time for, from a tree that is quick to make.
  it("a file found early is read when the walk outlasts the window", () => {
    const links = Object.fromEntries(
      Array.from({ length: 16 }, (_, i) => [
        [`d${i}/l`, `../d${i + 1}`],
        [`d${i}/r`, `../d${i + 1}`],
      ]).flat(),
    );
    const dirs = Array.from({ length: 17 }, (_, i) => [`d${i}/x`, ""]);
    const cwd = tree({ f: null, ...Object.fromEntries(dirs) }, links);
    const { blocked } = runBashHook(
      "find -L f d0 -name '[fx]' -exec cat {} +",
      {
        cwd,
        env: { SENSITIVE_CANARY_DEADLINE_MS: "500" },
      },
    );
    expect(blocked).toBe(true);
  });

  // The walk goes level by level, so what is in `a` comes after what is beside it.
  it("the cap is one for the search, and leaves .env names out", () => {
    const beside = (count: number): Record<string, string> =>
      Object.fromEntries(
        Array.from({ length: count }, (_, i) => [`${i}`, "x"]),
      );
    const byName = "find . -name '*' -type f -exec cat {} +";
    const byDirectory = "find . -type d -exec grep -r key {} +";
    for (const command of [byName, byDirectory]) {
      const within = tree({ ...beside(200), "a/f": null });
      expect(blocks(command, within), command).toBe(true);
      const past = tree({ ...beside(256), "a/f": null });
      expect(blocks(command, past), command).toBe(false);
      const env = tree({ ...beside(256), "a/.env": "x" });
      expect(blocks(command, env), command).toBe(true);
    }
    // Each file is met twice: in the directory, and on its own.
    const twice = tree({ ...beside(200), "a/f": null });
    expect(blocks("find . -name '*' -exec grep -r key {} +", twice)).toBe(true);
  });
});

it("a block names what a variable stands for as it was written", () => {
  const cwd = tree({ "hidden/g": null, "a/f": "x", "hidden/f": "x" });
  const env = { FIND_TEST_DIR: join(cwd, "hidden") };
  for (const command of [
    `pnpm -C "$FIND_TEST_DIR" exec find -L ${cwd}/a/f -execdir cat g \\;`,
    'pnpm -C "$FIND_TEST_DIR" exec find f -execdir cat g \\;',
    "find $FIND_TEST_DIR -name f -execdir cat g \\;",
    "find -L $FIND_TEST_DIR -name f -execdir cat g \\;",
  ]) {
    const { blocked, reason } = runBashHook(command, { cwd, env });
    expect(blocked, command).toBe(true);
    expect(reason, command).toContain("$FIND_TEST_DIR/g");
    expect(reason, command).not.toContain("hidden");
  }
});

it("a search with no path is checked for an .env in a tool that runs a shell", () => {
  const cwd = tree({ ".env": "x" });
  const run = (command: string): boolean =>
    runToolHook("mcp__shell__run", { command }, { cwd }).blocked;
  expect(run("ast-grep -p foo")).toBe(true);
  expect(run("rg foo")).toBe(true);
  expect(run("rg foo src")).toBe(false);
});

it("a search with no path in a package runner's directory is judged on names", () => {
  const cwd = tree({ "clean/f": null, "env/.env": "x" });
  expect(blocks("pnpm -C clean exec rg foo", cwd)).toBe(false);
  expect(blocks("pnpm -C env exec rg foo", cwd)).toBe(true);
});
