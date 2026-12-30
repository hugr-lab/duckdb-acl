# Contributing to duckdb-acl

Thank you for helping with duckdb-acl. Bug reports, questions and pull requests are welcome.

## Before you start

- **A vulnerability is not an issue**: report it privately, as [SECURITY.md](SECURITY.md) says.
- **Open an issue first** for anything larger than a small fix - a feature, a change in behaviour, a new statement
  or setting - so we agree on the approach before you write the code. A small fix (a typo, a clear bug with its
  test) can go straight to a pull request.
- A feature is described in a short spec under [`specs/`](specs/README.md), written before or alongside the code -
  the problem, the design, enforcement and security, the tests. We can help you write it.
- duckdb-acl is access control: a change to what it enforces comes with negative tests - queries run as a
  restricted principal, checking that the gate refuses what it must. Prefer sqllogictest (`test/sql/`); the code
  follows duckdb's conventions (tabs, at most 120 columns, the repository's `.clang-format`), and a change in
  behaviour updates its page in `website/docs/`. [CLAUDE.md](CLAUDE.md) has the build and test commands and the
  model.

## Developer Certificate of Origin

duckdb-acl is licensed under the MIT License ([LICENSE](LICENSE)), and contributions come in under the same licence.
We ask for no contributor licence agreement; instead each commit is signed off: a `Signed-off-by:` line in a
commit's message certifies the [Developer Certificate of Origin 1.1](DCO) for that commit - in short, that you wrote
the change or otherwise have the right to submit it under the project's open source licence, and that the record of
it is public. This summary is not the certificate: read the [DCO](DCO), it is short.

Sign off each commit with `-s`; git adds the line from your `user.name` and `user.email`:

```sh
git commit -s -m "Fix the thing"
# the message ends with:
# Signed-off-by: Jane Doe <jane@example.com>
```

Forgot it? Sign off what you have and push again:

```sh
git commit --amend -s --no-edit       # the last commit
git rebase --signoff HEAD~3           # the last three commits (the check's message names the exact base)
git push --force-with-lease
```

A check on every pull request (`.github/workflows/dco.yml`) names each commit without a sign-off. Pull requests by
the maintainer and by bots are not checked.
