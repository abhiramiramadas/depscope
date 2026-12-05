# depscope

[![CI](https://github.com/abhiramiramadas/depscope/actions/workflows/ci.yml/badge.svg)](https://github.com/abhiramiramadas/depscope/actions/workflows/ci.yml)
![Node 18+](https://img.shields.io/badge/node-%3E%3D18-3c873a)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-blue)
![License MIT](https://img.shields.io/badge/license-MIT-lightgrey)

Point it at a Node.js project and get a cleanup plan: what you can remove (with proof), what is vulnerable, what is outdated, and the exact commands to fix it. One HTML report, no account, no dependencies, and it never edits your project.

![depscope report](docs/report.png)

## Why

`npm audit` lists vulnerabilities. `depcheck` and `knip` find unused packages. `npm outdated` lists updates. depscope runs all three locally and merges them into one ordered plan, so that, for example, a package you are about to uninstall is not also told to upgrade, and the vulnerabilities its removal clears are counted.

## Run

```bash
git clone https://github.com/abhiramiramadas/depscope.git
cd depscope
node bin/depscope.js /path/to/project --open
```

Or link it once and use it anywhere:

```bash
npm link
depscope /path/to/project
```

Needs Node 18+. `npm audit` and `npm outdated` need internet access, and `npm audit` also needs a `package-lock.json` (create one with `npm install --package-lock-only`). Use `--no-audit --no-outdated` to run fully offline.

If a check cannot run, depscope says so instead of reporting a clean result.

## What you get

- **Fix it**: ordered, copy-paste commands with a risk label. Removing an unused package drops its upgrade step and counts the vulnerabilities it clears.
- **Every package, with proof**: Keep, Remove or Review. Each verdict shows the `file:line` that uses the package, or what was searched when nothing was found.
- **Plain-English vulnerabilities**: severity, direct or inherited, and the command that fixes each. If npm suggests a downgrade as the "fix", depscope tells you not to take it.
- **Imported but not declared**: packages your code uses that `package.json` does not list.
- **Scripts and metadata**: scripts pointing at missing files, the placeholder `test` script, a bad `main` or `bin`, duplicate dependency entries.
- **Health score** with the full breakdown of lost points.

## Options

| Option | What it does |
|---|---|
| `--no-audit`, `--no-outdated` | skip those npm checks |
| `--out <file>` | report path (default `<project>/depscope-report.html`) |
| `--json` | print the full result as JSON |
| `--no-html` | do not write the report |
| `--open` | open the report in your browser |
| `--fail-on vuln,unused,missing,any` | exit 1 if a rule trips (for CI) |
| `--fail-severity high` | lowest severity counted by `vuln` (default `high`) |

Exit codes: `0` ok, `1` a `--fail-on` rule tripped, `2` could not run (bad folder, bad `package.json`, bad option).

### Use it in CI

```yaml
- run: npx --yes github:abhiramiramadas/depscope . --no-html --fail-on vuln,missing
```

## How "unused" is decided

A package counts as used if it is:

- imported or required in source (`import`, `require`, `import()`, `jest.mock`, CSS `@import`), ignoring comments and strings,
- run by an npm script,
- named in a config file (eslint, babel, tsconfig, CI workflows and so on),
- required as a peer by an installed package, or
- the `@types/*` package for something you use.

Tools that are normally loaded by name from config (plugins, loaders, linters) get **Review** instead of **Remove** when nothing points to them.

It is a static search, so dynamic `require(variable)` and framework conventions can be missed. Treat **Remove** as "check this", not "delete this". Monorepos and workspaces are not specially handled yet: run depscope in each package folder.

## Test

```bash
npm test
```

The tests run offline on throwaway projects.

## License

MIT
