<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# qa: release QA plan and site check

Stdlib-only Python 3.11 or later. Nothing here is wired into CI or the release gate.
Exit codes: `0` pass, `1` violations, `2` could not check.

## Test plan and matrix (`testplan.py`)

`specs/impl/IMPL-RM6-RELEASE-CANDIDATE.md` S6. The input is the list of pull requests merged
for the release, in the JSON shape of the GitHub CLI. Choosing the right range is your job;
if the list is as long as `--limit`, it may be cut off.

Command: export the merged pull requests (needs network and `gh`; not run here).

```sh
gh pr list --state merged --limit 1000 --json number,title,labels > prs.json
```

Command: write `qa/<ver>/test-plan.md` (never overwrites).

```sh
python3 qa/testplan.py generate --version 1.0.0-rc.1 --prs prs.json
```

Command: completeness check before release.

```sh
python3 qa/testplan.py check --version 1.0.0-rc.1 --prs prs.json
```

The matrix is CE-SINGLE and CE-HARDENED, by Desk on Linux, macOS and Windows, by the source UI
locales in the tree. `components.toml` says which components are not built; those cells are
`not-applicable` with the reason. When a listed path appears, or a listed crate gains a binary
target, the tool exits 2 until the file is updated.

**Today every cell is not-applicable and `check` fails**: nothing can be tested, so no release
can pass. No plan is committed because there is no release candidate.

The check does not verify testers, evidence, the RC commit or any signature. The "signed by the
release manager" requirement needs a real signature outside this tool.

## Information site (`c37_check.py`)

See `docs/operator/c37-site.md`.

## Tests

```sh
python3 -m unittest discover -s qa/tests -t qa/tests
```
