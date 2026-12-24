# Spec 239: policy as code - sets, scopes, a plan, an export

- **Status**: draft - before the release, together with spec 234 (the owner, 2026-12-24)
- **Date**: 2026-12-23
- **Author**: Claude, on the owner's question: how an update goes, and how what is no longer in the files is removed
- **Builds on**: spec 234 (the load, its JSON)

## Summary

Files are kept in sets: a set says which part of the policy its files may describe. A plan says what would be created,
changed and removed; a sync writes exactly that difference. Only what the set itself wrote can be removed. An export gives
what the policy holds in the same format.

## Problem

A load adds and changes, it never removes. A grant deleted from a file would stay on the node for ever. Removing
everything the files do not name is worse: it would take what an administrator wrote by hand, what dbt created and what
another repository keeps, and one file missing from a build would close a table to its readers.

## Design

**A set** is the name a load gives to what it wrote: `LOAD POLICY SET <name> …` keeps a row per object, role and grant in
`policy_sets (set, kind, vcat, vname, role)`, in its own transaction. A thing belongs to one set at most. What a load
wrote before there were sets, or a hand did, joins one when its files name it (`adopt` below). No rights are read from
this table.

```sql
ACL ADMIN PLAN  POLICY SET sales_model FROM (SELECT * FROM read_json('policy/**/*.json'));
ACL ADMIN SYNC  POLICY SET sales_model FROM (…) PLAN '<id>';
ACL ADMIN DROP  POLICY SET sales_model;           -- forgets the set, keeps what it wrote
```

**A set's scope** is what its files may hold. It is said on the node, by an administrator, never in the files: a file
could otherwise widen its own reach.

```sql
ACL ADMIN CREATE POLICY SET platform_roles CONTAINS (resource_groups, roles);
ACL ADMIN CREATE POLICY SET sales_model  CONTAINS (objects) IN (CATALOG sales);
ACL ADMIN CREATE POLICY SET sales_eu     CONTAINS (objects) IN (SCHEMA sales.eu);
ACL ADMIN CREATE POLICY SET sales_access CONTAINS (grants)  IN (CATALOG sales);
ACL ADMIN CREATE POLICY SET everything   CONTAINS (all);
```

| Part | Kinds |
| --- | --- |
| `resource_groups`, `functions` | the groups; the function categories, and what `everyone` is granted |
| `roles` | roles with their claims, scripts and links |
| `objects` | catalogs, schemas, tables, views, functions, references, their comments |
| `grants` | on catalogs, schemas and objects, wherever in the format they are written |

- An entry outside the scope refuses the sync and is named. `grants` written inside a table's entry need the `grants`
  part, so a model's repository cannot open its own tables unless it was given that.
- Scopes may overlap; a thing still belongs to one set. `sales_model` and `sales_eu` may both hold `sales.eu.orders`, and
  whoever wrote it first keeps it until it leaves that set's files.
- **The right to a set**: `GRANT PLAN | SYNC ON POLICY SET <s> TO ROLE <r>`. `SYNC` writes what the set's scope allows and
  nothing else; `PLAN` compares and writes nothing. Without it CI for one catalog's grants would hold the whole policy:
  a catalog's `manage` does not give grants, only the `policy` bundle does. Making a set and granting one is the `policy`
  bundle's, and a set is never made wider than who makes it. A set with `roles` or `functions` may carry scripts, which
  run as the node: that one is as good as the bundle, and the statement that grants it says so.

**Folders of one repository** are sets synced together. A row's `set` column says whose it is, so a folder's name can:

```sql
ACL ADMIN PLAN POLICY SETS FROM (
    SELECT split_part(filename, '/', 2) AS set, * FROM read_json('policy/*/**/*.json', filename = true));
```

All of them are one plan, one transaction and one version, so an object may leave `sales_model` in the change that takes
its grants out of `sales_access`. Sets named by no row are not touched: a folder that vanished is not an empty set.
Repositories apart are synced apart: an object still granted by another repository's set refuses its removal and says
whose grant it is.

**The plan** has one row per thing that differs: `action`, `kind`, `catalog`, `name`, `role`, `before`, `after`, `note`.

| In the files | On the node | Action |
| --- | --- | --- |
| yes | no | `create` |
| yes | the same | no row |
| yes | differs, the set's | `change`; the note says when it was changed by hand since the last sync |
| yes | exists, nobody's | `adopt`, with what changes |
| yes | another set's | `refused` |
| no | the set's | `remove` |
| no | not the set's | no row: not ours |

Its last row is the plan's id, a hash of the rows and the format's version. CI shows the plan on the pull request; the
merge runs the sync with the id that was reviewed. The sync plans again, and if the id differs - the files changed, or
somebody wrote the policy - it is refused with the new plan. Without `PLAN` a sync that removes nothing runs; one that
removes is refused and says to plan it.

**Removing**

- A grant: revoked.
- An object: its virtual record goes, never the physical table. If it still holds a grant, a reference or a comment that
  is not the set's, the sync is refused and names them.
- A role: refused while a mapping, a user, a resource group or a grant outside the set names it.
- In one transaction with the rest, as one version: no reader sees half a sync.

**Renaming** is `"renamed_from": "eu.orders_old"` in the entry: `RENAME`, which keeps the grants others gave. Without it a
new name is one object removed and one created, and the plan shows both.

**An empty set of files** is refused whatever the plan says: it is a build that found no files. To remove everything,
the files are planned with the set's removal said, `PLAN POLICY SET sales_model EMPTY`.

**Several repositories** are several sets. A team keeps its catalog's; a central one keeps the roles. A grant belongs to
the set that wrote it, so a team's set may grant on its object to a central role.

**The export** is the same format, one row per entry, and `COPY` writes it to files:

```sql
ACL ADMIN EXPORT POLICY;                     -- what the caller may read
ACL ADMIN EXPORT POLICY SET sales_model;     -- a set's, to begin its repository from what is there
ACL ADMIN EXPORT POLICY CATALOG sales;
```

- What is exported plans as no difference. This is a test over the whole format.
- It begins a repository for a policy written by hand: export, create the set, sync - every row is an `adopt` that changes
  nothing.
- **A backup** (the owner, 2026-12-24: a statement of its own) is more than the files hold: identity, administration, users. `EXPORT POLICY FULL`, for `passthrough`,
  adds the issuers, clients, mappings and administration as kinds only a restore reads; users come without passwords and
  secrets are only named. `RESTORE POLICY FROM (…)` runs on the operator's connection into an empty catalog. A dump of the
  policy database stays the exact backup, versions and all.

### In CI

This is a way to work, never a condition: a policy written by hand or in the console needs no set, no repository and no
tool. Where a repository is used it is most often a private one, inside the company's network.

A repository's pipeline signs in as itself, plans on a pull request and syncs after the merge.

| When | CI runs | Its identity holds |
| --- | --- | --- |
| a pull request | `check`, then `plan`; the plan is written to the pull request | `PLAN` on its sets |
| the merge to `main` | `plan`, then `sync` with that plan's id | `SYNC` on its sets |
| every night, if wanted | `plan` alone: a difference is a change by hand | as for a pull request |

- **One tool, no CI system's own.** `hugr-policy check | plan | sync | export` is a command of the Python package
  (`hugr-acl`) and a small container image. It takes a token from a variable, a file or a command, writes the plan as
  text, Markdown or JSON, and exits 0 for no difference, 2 for one, 1 for a refusal. A CI system is a few lines around it:
  an example for each in the docs, no plugins of ours to keep.
- **Two systems are built for and tested** (the owner, 2026-12-24): Azure DevOps, and Gitea in a Kubernetes cluster. Gitea
  Actions reads the workflows of GitHub Actions, so its example serves GitHub Enterprise too. Its runner is a pod of the
  cluster and signs in with its service account. The other rows below are examples in the docs.
- **No secret in the repository**, where the CI system can sign a token for its job. The node verifies it as any
  issuer's; the client names the repository and the protected environment, so a pull request's job, or another
  repository's, is not the one that syncs:

  | System | Its identity at the node |
  | --- | --- |
  | Azure DevOps | the service connection's Entra identity (workload identity federation): an Entra token for the platform's API. Entra is the platform's issuer already, so nothing new is trusted |
  | GitHub Enterprise | the job's token; the issuer is `https://<host>/_services/token` on Enterprise Server |
  | GitLab | the job's `id_tokens`; the issuer is the instance |
  | Jenkins | the OpenID Connect Provider plugin's token, or as the next row |
  | Argo CD, Gitea, anything that runs in the cluster | the pod's service account token (`CREATE ISSUER … KUBERNETES`, spec 225) |
  | anything else | a service of the company's IdP: its secret is in the CI system's own store |

  ```sql
  ACL ADMIN CREATE ISSUER ghe URL 'https://github.corp.example/_services/token';
  ACL ADMIN CREATE CLIENT sales_policy ISSUER ghe AUDIENCES ('hugr-policy')
      REQUIRE (repository = 'corp/sales-policy', environment = 'policy') ROLES CONSTANT ('sales_policy_ci');
  ACL ADMIN GRANT SYNC ON POLICY SET sales_model, sales_access TO ROLE sales_policy_ci;
  ```

  The nodes read the issuer's keys from its host, so they must reach it; it need not reach them.
- **The plan's approval.** The merge is of files, the sync is of a plan. The merged files are planned again: when the id
  is the one shown on the pull request, the sync runs. When it is not - the policy changed meanwhile - the job stops with
  the new plan. A protected environment is where a person approves that one, removals above all.
- **The files are read by the tool**, not the node, which cannot see them: it sends their entries as text,
  `FROM JSON '<entries>'`, through the front. It reads folders as sets and turns YAML into JSON.
- **The runner must reach the front**, as a company's own runners inside its network do.
- **Argo CD** pulls instead of being called: the tool runs as a hook Job of the application, in the cluster, with the
  files from the repository beside it. It has no pull request to show a plan on. A sync that removes something stops the
  Job with the plan, and is approved by its id written into the repository. The platform itself fetches no repository.
- **Two syncs at once** are ordered by the version: the second one's plan is stale and is refused.
- **What the plan shows** on a pull request is read by whoever reads the repository. Predicates and masks are in its
  files already; a change by hand is not, so the public form of the plan names it and leaves its text out.

## Enforcement & security

- Nothing removes by itself: no timer, no node start. A sync is a statement an administrator, or CI as one, runs.
- Authorization is per row, removals included: the row lies in the set's scope and the caller may sync the set, or the
  caller holds what the single statement needs. A source outside the catalog's is judged as for a catalog's
  administrator (spec 118): a set over `sales` names only sources its role was granted.
- A revoke by sync reaches the nodes as any revoke does.
- The plan shows predicates and masks to whoever may read the policy already; the audit records counts, never texts.

## Testing

- An entry of each part outside a set's scope, a grant inside an object's entry among them: refused, named.
- Two folders in one sync: an object and its grants removed together; one folder gone, its set untouched.
- An export of a policy that uses every kind and field: it plans no difference; restored into an empty catalog it is equal.
- No password, secret or claim value in any export.
- The tool against a node, with a GitHub-shaped token (`test/idp`), an Entra-shaped one and a service account's: the right
  repository and environment, another branch, a fork; no difference, a difference, a refusal by their exit codes; a policy changed between the plan and the sync.

- Each line of the table above, and each refusal.
- A sync of a plan whose files or node changed meanwhile.
- What a hand, dbt and another set wrote survives a sync.
- A sync repeated plans nothing and makes no version.
- A removal that fails leaves everything as it was.

## Alternatives

- **Everything not in the files goes.** The problem above.
- **Marking whole catalogs as kept by code.** Simple, but dbt creates objects in the same catalogs, and a central set of
  roles has no catalog.
- **Refusing changes by hand to a set's things.** It would stand in the way of an administrator closing access in a
  hurry. The next plan shows the change instead, and the sync puts the file's back only when that plan is approved.
- **State kept in the repository or a file, as Terraform does.** Two truths to lose apart; the node's policy database is
  the one that is backed up.
