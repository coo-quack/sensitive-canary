import { execFileSync } from "node:child_process";
import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import {
  AWS_KEY,
  runBashHook,
  runToolHook,
  useFixtureDir,
  useTranscripts,
} from "./hook-harness.ts";

const fixture = useFixtureDir("pre-tool-use-paths");
const writeFixture = fixture;
const _tmpDirOf = () => fixture.path();
const writeTranscript = useTranscripts(fixture);
const _writeTranscriptWithToolResults = writeTranscript.withToolResults;
const _writeRawTranscript = writeTranscript.raw;

// Working out which file a command names, before any of it is read: the
// directory a relative path is relative to, a `cd` that may or may not happen,
// and what the shell would expand.

// A relative path is relative to where the tool runs, which the payload carries.
// Nothing asserted that, so deleting the line that reads it left the suite green
// while every relative path went unscanned.
// A `cd` the shell would refuse does not move the shell, so the read that
// follows happens where it started. Following it anyway left the relative path
// resolving against nothing, and so unscanned. Tested here rather than in the
// parser: the guard asks the filesystem, which the parser cannot.
describe("pre-tool-use-hook — a cd that would not happen", () => {
  const writeFixture = useFixtureDir("cd-guard");

  it("a cd into a directory that does not exist leaves the base alone", () => {
    writeFixture("relative-secret.txt", `key=${AWS_KEY}`);
    expect(
      runBashHook("cd /definitely-not-here && cat relative-secret.txt", {
        cwd: writeFixture.path(),
      }).exitCode,
    ).toBe(2);
  });

  it("a cd through an unexpanded variable leaves the base alone", () => {
    writeFixture("var-secret.txt", `key=${AWS_KEY}`);
    expect(
      runBashHook("cd $TARGET && cat var-secret.txt", {
        cwd: writeFixture.path(),
      }).exitCode,
    ).toBe(2);
  });

  it("a cd into a file rather than a directory leaves the base alone", () => {
    const notADirectory = writeFixture("not-a-dir", "x");
    writeFixture("file-secret.txt", `key=${AWS_KEY}`);
    expect(
      runBashHook(`cd ${notADirectory} && cat file-secret.txt`, {
        cwd: writeFixture.path(),
      }).exitCode,
    ).toBe(2);
  });

  // The directory test alone would let this through: a directory really named
  // `$TARGET` exists, so following the unexpanded name lands somewhere real —
  // just not where the shell would have gone.
  it("a variable is not followed even when a directory bears its name", () => {
    const literal = writeFixture.path("$TARGET");
    mkdirSync(literal, { recursive: true });
    writeFileSync(join(literal, "decoy.txt"), "nothing here\n", "utf8");
    writeFixture("decoy.txt", `key=${AWS_KEY}`);
    expect(
      runBashHook("cd $TARGET && cat decoy.txt", {
        cwd: writeFixture.path(),
      }).exitCode,
    ).toBe(2);
  });

  // And the base does move when the shell's would.
  it("a cd into a directory that exists moves the base", () => {
    const inner = writeFixture.path("inner");
    mkdirSync(inner, { recursive: true });
    writeFileSync(join(inner, "moved-secret.txt"), `key=${AWS_KEY}`, "utf8");
    expect(
      runBashHook("cd inner && cat moved-secret.txt", {
        cwd: writeFixture.path(),
      }).exitCode,
    ).toBe(2);
  });

  // A comment is not a command. Read as one, a quote in it hid the `cd` after
  // it, and a `;` in it made a `cd` the shell never runs move the base, so the
  // relative path resolved where the file is not.
  it.each([
    "# it's\ncd commented && cat after-comment.txt",
    "cd commented # ; cd ..\ncat after-comment.txt",
  ])("%j moves the base as the shell does", (command) => {
    const commented = writeFixture.path("commented");
    mkdirSync(commented, { recursive: true });
    writeFileSync(
      join(commented, "after-comment.txt"),
      `key=${AWS_KEY}`,
      "utf8",
    );
    expect(runBashHook(command, { cwd: writeFixture.path() }).exitCode).toBe(2);
  });
});

describe("pre-tool-use-hook — the directory a relative path is relative to", () => {
  const writeFixture = useFixtureDir("cwd");

  it("a relative path in a command resolves against the payload's cwd", () => {
    const dir = writeFixture.path();
    writeFixture("creds.txt", `key=${AWS_KEY}`);
    const result = runToolHook(
      "Bash",
      { command: "cat creds.txt" },
      { cwd: dir },
    );
    expect(result.exitCode).toBe(2);
  });

  it("a relative path in a Read resolves against it too", () => {
    const dir = writeFixture.path();
    writeFixture("read-me.txt", `key=${AWS_KEY}`);
    const result = runToolHook(
      "Read",
      { file_path: "read-me.txt" },
      { cwd: dir },
    );
    expect(result.exitCode).toBe(2);
  });

  it("a leading cd moves it", () => {
    const dir = writeFixture.path();
    writeFixture("cd-target.txt", `key=${AWS_KEY}`);
    expect(runBashHook(`cd ${dir} && cat cd-target.txt`).exitCode).toBe(2);
  });

  // A `cd` after the read, inside a subshell, or with an argument this cannot
  // resolve, all leave the base where it was — pointing the scan somewhere else
  // is how a read stops being seen.
  it.each([
    "cat cd-after.txt && cd /tmp",
    "(cd /tmp && ls) && cat cd-after.txt",
    "cd - && cat cd-after.txt",
    "cd $SOMEWHERE && cat cd-after.txt",
  ])("%s still scans against the payload's cwd", (command) => {
    const dir = writeFixture.path();
    writeFixture("cd-after.txt", `key=${AWS_KEY}`);
    expect(runToolHook("Bash", { command }, { cwd: dir }).exitCode).toBe(2);
  });

  // Two files of the same name in different directories are two files.
  it("the same basename in two directories is scanned twice", () => {
    const dir = writeFixture.path();
    const { mkdirSync, writeFileSync } = require("node:fs");
    mkdirSync(`${dir}/a`, { recursive: true });
    mkdirSync(`${dir}/b`, { recursive: true });
    writeFileSync(`${dir}/a/notes.md`, "nothing here");
    writeFileSync(`${dir}/b/notes.md`, `key=${AWS_KEY}`);
    expect(
      runBashHook(`cat ${dir}/a/notes.md ${dir}/b/notes.md`).exitCode,
    ).toBe(2);
  });
});

// ── path shapes the shell expands ────────────────────────────────────────────

// Each of these names a real file once the shell is done with it, and each was
// allowed: the candidate was collected and then dropped, because nothing on disk
// is called `~/secrets.txt` or `.env{,.bak}`.
describe("pre-tool-use-hook — shell expansion of a path", () => {
  const writeFixture = useFixtureDir("expansion");

  it("~ is the home directory", () => {
    const dir = writeFixture.path();
    writeFixture("secrets.txt", `key=${AWS_KEY}`);
    const result = runBashHook("cat ~/secrets.txt", { env: { HOME: dir } });
    expect(result.exitCode).toBe(2);
  });

  it("a brace expansion names both files", () => {
    writeFixture(".env", "TOKEN=whatever");
    const result = runBashHook(`cat ${writeFixture.path()}/.env{,.bak}`);
    expect(result.exitCode).toBe(2);
    expect(result.blocked).toBe(true);
  });

  // The literal is kept beside the expansion. Returning only the matches lost
  // two things the hook had before expansion existed.
  it("a pattern matching nothing is still blocked on its name", () => {
    const result = runBashHook(
      `cat ${writeFixture.path()}/nothing-here/.env.*`,
    );
    expect(result.exitCode).toBe(2);
    expect(result.blocked).toBe(true);
  });

  it("a file whose name contains glob characters is scanned", () => {
    const file = writeFixture("report[2].txt", `key=${AWS_KEY}`);
    expect(runBashHook(`cat ${file}`).exitCode).toBe(2);
  });

  // A variable is substituted to find the file, and the reason for a block goes
  // to Claude. Printing the path it expanded to put the variable's value in the
  // reason, whatever the value was. The ANSI-C form is one the shell does not
  // expand at all, so only the hook ever saw the value.
  it.each([
    ["in double quotes", 'cat "$CANARY_PATH_PART/.env"'],
    ["in ANSI-C quotes", "cat $'\\x24CANARY_PATH_PART/.env'"],
  ])("a variable in a path is shown as written (%s)", (_label, command) => {
    const result = runBashHook(command, {
      env: { CANARY_PATH_PART: "value-that-must-not-print" },
    });
    expect(result.exitCode).toBe(2);
    expect(result.reason).toContain("$CANARY_PATH_PART/.env");
    expect(result.reason).not.toContain("value-that-must-not-print");
  });

  it("a file a pattern finds under a variable is shown under its name", () => {
    writeFixture("under-variable.txt", `key=${AWS_KEY}`);
    const result = runBashHook("cat $CANARY_DIR/under-*.txt", {
      env: { CANARY_DIR: writeFixture.path() },
    });
    expect(result.exitCode).toBe(2);
    expect(result.reason).toContain("$CANARY_DIR/under-variable.txt");
    expect(result.reason).not.toContain(writeFixture.path());
  });

  // The file's name begins with the variable's value, so showing the match by
  // its own name printed the value. The pattern as written is shown instead.
  it("a variable in the last component is shown whole, not by the file's name", () => {
    const value = "distinct-value-7f3a";
    writeFixture(`${value}-secret.env`, `key=${AWS_KEY}`);
    const result = runBashHook(`cat ${writeFixture.path()}/$CANARY_PREFIX*`, {
      env: { CANARY_PREFIX: value },
    });
    expect(result.exitCode).toBe(2);
    expect(result.reason).toContain("$CANARY_PREFIX*");
    expect(result.reason).not.toContain(value);
  });

  it("a variable after the wildcard in the last component is shown whole, not by the file's name", () => {
    const value = "distinct-suffix-9b2c";
    writeFixture(`secret-${value}.env`, `key=${AWS_KEY}`);
    const result = runBashHook(
      `cat ${writeFixture.path()}/*$CANARY_SUFFIX.env`,
      {
        env: { CANARY_SUFFIX: value },
      },
    );
    expect(result.exitCode).toBe(2);
    expect(result.reason).toContain("*$CANARY_SUFFIX.env");
    expect(result.reason).not.toContain(value);
  });
});

// ── file:// URIs ─────────────────────────────────────────────────────────────

// MCP servers pass a `file://` URI under `uri` where another tool would pass
// `path`. Resolved as a relative path it named nothing, so it fell to the
// not-a-file check before the `.env` name guard could read it. Nothing here
// exercised the conversion: it could be deleted and the suite stayed green.
describe("pre-tool-use-hook — a file:// URI names a path", () => {
  const writeFixture = useFixtureDir("file-url");

  it("a URI naming a .env is blocked on the name", () => {
    const file = writeFixture(".env", `TOKEN=${AWS_KEY}`);
    const result = runToolHook("mcp__fs__read_resource", {
      uri: pathToFileURL(file).href,
    });
    expect(result.exitCode).toBe(2);
    expect(result.blocked).toBe(true);
  });

  it("a URI naming an ordinary file is scanned for content", () => {
    const file = writeFixture("notes.txt", `key=${AWS_KEY}`);
    const result = runToolHook("mcp__fs__read_resource", {
      uri: pathToFileURL(file).href,
    });
    expect(result.exitCode).toBe(2);
  });

  // The conversion belongs to the candidate, not to the field it arrived in.
  it("a URI under file_path is converted too", () => {
    const file = writeFixture("under-file-path.txt", `key=${AWS_KEY}`);
    const result = runToolHook("Read", {
      file_path: pathToFileURL(file).href,
    });
    expect(result.exitCode).toBe(2);
  });

  // A percent-encoded name is the reason the conversion exists rather than a
  // `slice(7)`: the URI for a file with a space in its name carries `%20`, and
  // trimming the scheme by hand hands the filesystem a name nothing is called.
  it("a URI for a name with a space is resolved, not trimmed", () => {
    const file = writeFixture("my secrets.txt", `key=${AWS_KEY}`);
    const result = runToolHook("mcp__fs__read_resource", {
      uri: pathToFileURL(file).href,
    });
    expect(result.reason).toContain("my secrets.txt");
    expect(result.exitCode).toBe(2);
  });

  // Both ways the conversion can refuse. `fileURLToPath` throws on a URI it
  // cannot read and on one naming another host, and the candidate is then left
  // as written — which names nothing on this disk. The hook has to come back
  // either way: a throw here reaches the top level, and an unhandled throw is a
  // hook that does not block.
  it.each([
    ["malformed", "file://%%%/nope"],
    ["another host", "file://server/share/.env"],
  ])("a URI that cannot be converted (%s) returns", (_label, uri) => {
    const result = runToolHook("mcp__fs__read_resource", { uri });
    expect(result.exitCode).toBe(0);
    expect(result.stderr).not.toContain("ERR_INVALID");
  });
});

// ── Bash tool — env var expansion ────────────────────────────────────────────

describe("pre-tool-use-hook — Bash tool (env var expansion)", () => {
  it("blocks echo $TOKEN when TOKEN contains an AWS key", () => {
    const { exitCode, blocked } = runBashHook("echo $TOKEN", {
      env: { TOKEN: `${AWS_KEY}` },
    });
    expect(exitCode).toBe(2);
    expect(blocked).toBe(true);
  });

  it("includes the variable name and rule in reason", () => {
    const { reason } = runBashHook("echo $MY_SECRET", {
      env: { MY_SECRET: `${AWS_KEY}` },
    });
    expect(reason).toContain("$MY_SECRET");
    expect(reason).toContain("aws-access-key");
  });

  it("blocks ${TOKEN} brace syntax", () => {
    const { exitCode } = runBashHook("curl -H 'Auth: ${API_TOKEN}'", {
      env: { API_TOKEN: `${AWS_KEY}` },
    });
    expect(exitCode).toBe(2);
  });

  it("allows echo $TOKEN when TOKEN value is clean", () => {
    const { exitCode } = runBashHook("echo $TOKEN", {
      env: { TOKEN: "nothing_sensitive_here" },
    });
    expect(exitCode).toBe(0);
  });

  it("allows echo $TOKEN when TOKEN is unset", () => {
    const { exitCode } = runBashHook("echo $TOKEN");
    expect(exitCode).toBe(0);
  });

  it("ignores special shell variables like $? and $0", () => {
    const { exitCode } = runBashHook("exit $?; echo $0");
    expect(exitCode).toBe(0);
  });
});

// ── Bash tool — command string scanning ──────────────────────────────────────

describe("pre-tool-use-hook — Bash tool (command string)", () => {
  it("allows a harmless Bash command", () => {
    const { exitCode } = runBashHook("ls -la /tmp");
    expect(exitCode).toBe(0);
  });

  it("blocks a Bash command containing an AWS key (e.g. echo)", () => {
    const { exitCode, blocked } = runBashHook(`echo ${AWS_KEY}`);
    expect(exitCode).toBe(2);
    expect(blocked).toBe(true);
  });

  it("includes aws-access-key in reason for inline secret", () => {
    const { reason } = runBashHook(`echo ${AWS_KEY}`);
    expect(reason).toContain("aws-access-key");
  });

  it("includes a bird emoji in the reason for Bash block", () => {
    const { reason } = runBashHook(`echo ${AWS_KEY}`);
    expect(reason).toMatch(/[🐦🐧🐤🐔]/u);
  });
});

// ── Bash tool — file-reading command blocking ─────────────────────────────────

describe("pre-tool-use-hook — Bash tool (file-reading commands)", () => {
  it.each(["cat", "head", "tail", "less", "more", "bat", "nl"])(
    "blocks %s on a file with secrets",
    (cmd) => {
      const p = writeFixture(`creds-${cmd}.txt`, `AWS_KEY=${AWS_KEY}\n`);
      const { exitCode, blocked } = runBashHook(`${cmd} ${p}`);
      expect(exitCode).toBe(2);
      expect(blocked).toBe(true);
    },
  );

  it("blocks cat on a file with PII", () => {
    const p = writeFixture(
      "contacts-bash.txt",
      "Email: ada@analytical-engines.org\n",
    );
    const { exitCode, blocked } = runBashHook(`cat ${p}`);
    expect(exitCode).toBe(2);
    expect(blocked).toBe(true);
  });

  it("allows cat on a clean file", () => {
    const p = writeFixture("clean-bash.txt", "nothing sensitive here\n");
    const { exitCode } = runBashHook(`cat ${p}`);
    expect(exitCode).toBe(0);
  });

  it("allows cat on a non-existent file (let shell handle the error)", () => {
    const { exitCode } = runBashHook("cat /tmp/does-not-exist-xyz.txt");
    expect(exitCode).toBe(0);
  });

  it("blocks cat in a compound command (pipe) on a file with secrets", () => {
    const p = writeFixture("pipe-secret.txt", `AWS_KEY=${AWS_KEY}\n`);
    const { exitCode, blocked } = runBashHook(`cat ${p} | grep KEY`);
    expect(exitCode).toBe(2);
    expect(blocked).toBe(true);
  });

  it("allows cat in a compound command (pipe) on a clean file", () => {
    const p = writeFixture("pipe-clean.txt", "nothing sensitive here\n");
    const { exitCode } = runBashHook(`cat ${p} | grep text`);
    expect(exitCode).toBe(0);
  });

  it("blocks cat on a .env.* file by name", () => {
    const p = writeFixture(".env.bash-name", "DEBUG=true\n");
    const { exitCode, blocked } = runBashHook(`cat ${p}`);
    expect(exitCode).toBe(2);
    expect(blocked).toBe(true);
  });

  // The `.env` block is a secret guard, so the PII tag does not lift it. It used
  // to, along with every other bracketed word beginning `allow-`.
  it("[allow-pii] does not bypass cat on a .env.* file", () => {
    const transcript = writeTranscript(["[allow-pii] show me the env"]);
    const p = writeFixture(".env.bash-pii", "DEBUG=true\n");
    const { exitCode } = runBashHook(`cat ${p}`, {
      transcriptPath: transcript,
    });
    expect(exitCode).toBe(2);
  });

  it("[allow-secret] bypasses cat on a .env.* file", () => {
    const transcript = writeTranscript(["[allow-secret] show me the env"]);
    const p = writeFixture(".env.bash-secret", "DEBUG=true\n");
    const { exitCode } = runBashHook(`cat ${p}`, {
      transcriptPath: transcript,
    });
    expect(exitCode).toBe(0);
  });
});

// The walk behind `find … -exec cat {} +`. Which files a search takes is tested
// beside the parser; these are what needs a tree on disk.
describe("pre-tool-use-hook — the files a find hands to a reader", () => {
  const tree = useFixtureDir("find");
  const write = (name: string, content: string): void => {
    mkdirSync(join(tree.path(name), ".."), { recursive: true });
    tree(name, content);
  };
  const run = (command: string, env?: Record<string, string>) =>
    runBashHook(command, {
      cwd: tree.path(),
      ...(env === undefined ? {} : { env }),
    });

  beforeAll(() => {
    write("a/b/c/deep.txt", `key=${AWS_KEY}`);
    write("a/b/c/clean.txt", "nothing here");
    write("node_modules/x/k.js", `key=${AWS_KEY}`);
    write("src/ok.js", "nothing here");
    write("env/one/.env", "DEBUG=true");
    write("bin/blob.dat", `${"\0\x01\x02".repeat(2000)}key=${AWS_KEY}`);
    mkdirSync(tree.path("links"));
    symlinkSync(tree.path("a/b/c/deep.txt"), tree.path("links/to-deep"));
    mkdirSync(tree.path("linked"));
    symlinkSync(tree.path("a/b/c"), tree.path("linked/dir"));
    mkdirSync(tree.path("fifo"));
    execFileSync("mkfifo", [tree.path("fifo/a-pipe")]);
    write("fifo/b.txt", `key=${AWS_KEY}`);
  });

  it.each([
    "find . -name deep.txt -exec cat {} \\;",
    "find a -type f -name 'd*' -exec sh -c 'cat \"$1\"' _ {} +",
    "find a/ -path 'a/b/*' -exec cat {} +",
    "find a/b/c/deep.txt -exec cat {} +",
    "find a/b/c -type f -exec cat {} +",
    "find a/b -type d -name c -exec grep -r key {} +",
    "find a/*/c -name 'deep*' -exec cat {} +",
    "find env -name '.env' -exec cat {} +",
    "find links -name 'to-*' -exec cat {} +",
    "find -L links -type f -name 'to-*' -exec cat {} +",
    "find -L linked -name deep.txt -exec cat {} +",
    "find fifo -exec cat {} +",
    "find . -name '*.js' -exec cat {} +",
  ])("%s is blocked", (command) => {
    expect(run(command).exitCode).toBe(2);
  });

  it.each([
    "find . -name clean.txt -exec cat {} +",
    "find . -maxdepth 2 -name deep.txt -exec cat {} +",
    "find . -name deep.txt -exec wc -l {} +",
    "find . -name node_modules -prune -o -name '*.js' -exec cat {} +",
    "find . -name '*.js' ! -path '*/node_modules/*' -exec cat {} +",
    "find env/one -type f ! -name '.env*' -exec cat {} +",
    "find links -type f -name 'to-*' -exec cat {} +",
    "find bin -name '*.dat' -exec cat {} +",
    "find linked -name deep.txt -exec cat {} +",
    "find fifo -name 'a-*' -exec cat {} +",
    "find missing -name deep.txt -exec cat {} +",
  ])("%s is allowed", (command) => {
    expect(run(command).exitCode).toBe(0);
  });

  it("a search that selects no name is read one level down", () => {
    expect(run("find a/b -type f -exec cat {} +").exitCode).toBe(0);
  });

  it("a file under a variable is shown under its name", () => {
    const { exitCode, stderr } = run(
      'find "$TREE_ROOT" -name deep.txt -exec cat {} +',
      { TREE_ROOT: tree.path("a") },
    );
    expect(exitCode).toBe(2);
    expect(stderr).toContain("$TREE_ROOT/b/c/deep.txt");
    expect(stderr).not.toContain(tree.path("a"));
  });

  it("a tool that runs a command is walked for too", () => {
    const { exitCode } = runToolHook(
      "mcp__shell__run",
      { command: "find . -name deep.txt -exec cat {} +" },
      { cwd: tree.path() },
    );
    expect(exitCode).toBe(2);
  });
});
