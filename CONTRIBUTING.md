# Contributing to PhishNet Detector

Thanks for helping. This file covers the conventions every change follows: how to commit,
how to check a change, and how a release is made. For how the code is organized and how to
add a command-line option, see the [Contributing section of the README](README.md#contributing).

## Commit messages

Every commit message follows [Conventional Commits](https://www.conventionalcommits.org/).
The changelog and the GitHub Release notes are generated from these messages, so a commit
that doesn't follow the format is left out of them.

```
<type>[(<scope>)][!]: <description>

[optional body]

[optional footer]
```

- **type** says what kind of change it is (see below). It decides the changelog section.
- **scope** (optional) names the part of the project, in lower case: `cli`, `api`,
  `dashboard`, `extension`, `history`, `feeds`, `ml`, `monitor`, `queue`, `i18n`, `docker`,
  `deps`, or `security`.
- **description**: an imperative summary in lower case, without a period at the end - "add
  X", not "Added X." or "Adds X". It becomes the changelog line, so write it for someone
  reading release notes.
- **body** (optional): why the change was made, and anything a reviewer should know.
- **!** after the type or scope, or a `BREAKING CHANGE:` footer, marks a change that breaks
  existing usage (a renamed option, a changed API response). It's flagged in the changelog
  and calls for a new major version.

| Type | Use it for | Changelog section |
| --- | --- | --- |
| `feat` | A new feature or option | Features |
| `fix` | A bug fix | Bug Fixes |
| `perf` | A change that makes something faster or use less | Performance |
| any type with the `security` scope | A security fix or hardening, e.g. `fix(security): ...` | Security |
| `refactor` | Code restructuring that changes no behavior | Refactoring |
| `docs` | Documentation only | Documentation |
| `test` | Tests only | Tests |
| `build`, `ci` | The Maven/npm build, Docker, or GitHub Actions workflows | Build & CI |
| `style` | Formatting only | Style |
| `revert` | Reverting an earlier commit | Reverts |
| `chore` | Anything else (housekeeping) | Miscellaneous |

Two kinds of commits are left out of the changelog on purpose:

- `chore(release): set version to X.Y.Z` - the version bump before a release.
- `docs(changelog): ...` - the changelog update the release workflow commits itself.

Examples:

```
feat(cli): add --lang to choose the output language
fix(api): return 404 for an unknown history id
perf(history): batch database writes in --batch mode
fix(security): reject API keys longer than 256 characters
docs: add CONTRIBUTING.md with the commit message convention
ci: run the security scan weekly
feat(api)!: rename the "risk" field to "level"
```

Keep each commit to one logical change that builds and passes the tests on its own, and let
the message describe that change and nothing else.

## Checking a change

```bash
mvn -B clean verify                     # build, all tests, and the JaCoCo report
cd dashboard && npm install && npm test # the web dashboard's tests, if it changed
```

Changes must keep the existing output identical unless changing it is the point:
`GoldenOutputTest` compares scan output with golden files and fails on any difference.
For performance work, see [PERFORMANCE.md](PERFORMANCE.md) for the benchmarks.

## Releases

1. Make sure `main` builds and the tests pass.
2. Bump the version in `pom.xml`, `dashboard/package.json`, `browser-extension/manifest.json`,
   and the `--version` example in the README, in a commit of its own:
   `chore(release): set version to X.Y.Z`.
3. Tag that commit and push the tag:

   ```bash
   git tag -a vX.Y.Z -m "<one-line summary>"
   git push origin vX.Y.Z
   ```

The release workflow (`.github/workflows/release.yml`) then builds and tests the tag,
generates the notes for the commits since the previous version with
[git-cliff](https://git-cliff.org/) (configured in [`cliff.toml`](cliff.toml)), publishes the
GitHub Release with those notes and `phishnet.jar`, and commits the new section to
[CHANGELOG.md](CHANGELOG.md) on `main`. The Docker Publish workflow publishes the image for
the same tag.

To preview the notes for the commits that haven't been released yet:

```bash
git cliff --unreleased --strip header
```
