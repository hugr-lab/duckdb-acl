# Spec 239: policy as code - sets, scopes, a plan, an export

- **Status**: draft - stages 1 to 3 implemented (`bootstrap`'s writers are hugr-node's, its spec 074); before the release, together with spec 234 (the owner, 2026-12-24)
- **Date**: 2026-12-23
- **Author**: Claude, on the owner's question: how an update goes, and how what is no longer in the files is removed
- **Builds on**: spec 234 (the load, its JSON)
- **Agreed with the owner** (2026-12-24): the parts of a set, scripts a part of their own, SQL as the files' format, the
  files bound to sets by the tool, duckdb alone reading a file's statements

## Summary

Files are kept in sets: a set says which part of the policy its files may describe. A plan says what would be created,
changed and removed; a sync writes exactly that difference. Only what the set itself wrote can be removed. An export gives
what the policy holds in the same format. The files are management SQL, or spec 234's JSON where a program writes them.

## Problem

A load adds and changes, it never removes. A grant deleted from a file would stay on the node for ever. Removing
everything the files do not name is worse: it would take what an administrator wrote by hand, what dbt created and what
another repository keeps, and one file missing from a build would close a table to its readers.

## Design

**A set** is a row of `policy_sets (set, parts, within, repository, comment)`; what it wrote is a row each of
`policy_set_items (kind, id, role, set, vcat, vname, state)`, written in the sync's own transaction. The key is the
thing's, so it belongs to one set at most. `state` is a digest of what the sync left, without what a probe of the source
filled in: another digest later is a change by hand. What a load wrote before there were sets, or a hand did, joins one
when its files name it (`adopt` below). No rights are read from these tables (schema v37).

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
| `roles` | roles with their claims and links |
| `scripts` | the session and user context scripts of roles, groups, and roles in a group |
| `bootstrap` | the cluster profile: extensions, settings, sources, node scripts, a group's sources (hugr-node) |
| `objects` | catalogs, schemas, tables, views, functions, references, their comments |
| `grants` | on catalogs, schemas and objects, wherever in the format they are written |

- An entry outside the scope refuses the sync and is named. `grants` written inside a table's entry need the `grants`
  part, so a model's repository cannot open its own tables unless it was given that.
- Scopes may overlap; a thing still belongs to one set. `sales_model` and `sales_eu` may both hold `sales.eu.orders`, and
  whoever wrote it first keeps it until it leaves that set's files.
- **The right to a set**: `GRANT PLAN | SYNC ON POLICY SET <s> TO ROLE <r>`. `SYNC` writes what the set's scope allows and
  nothing else; `PLAN` compares and writes nothing. It is a row of `platform_grants`, so its role administers: no file
  defines it, and it is mapped by `passthrough`. Without it CI for one catalog's grants would hold the whole policy:
  a catalog's `manage` does not give grants, only the `policy` bundle does. Making a set and granting one is the `policy`
  bundle's alone, never a point grant's.
- **The right replaces what a single statement needs, and nothing else.** The role's own sources and functions still bound
  a body, a table, `INTO` and `GRANT SOURCE`; `ACT FOR` stays the bundle's. The difference is judged too, whatever statement
  made it: a catalog's `manage` is neither given nor taken, and a side effect lies in the plan's sets.
- **Scripts run as the node**, so they are administration and a part of their own: a set without `scripts` refuses an
  entry that holds one, and a repository of roles can be left to an ordinary pipeline. `bootstrap` needs the `cluster`
  bundle as well. `all` holds neither: each is named. `SYNC` on a set of scripts gives the node's power, and the docs say so.
- **A script is a thing of the set's**, apart from its role's entry: taken out of the files, it is a `remove` of the plan.

### Files in SQL

People write management SQL; JSON stays for what programs write (dbt, a script over a catalog). Both may stand in one set.

```sql
-- roles/analyst.sql
CREATE ROLE analyst;
ALTER ROLE analyst SET COMMENT 'Sales analysts';
GRANT CATALOG sales TO ROLE analyst WITH (select);
GRANT TABLE sales.orders TO ROLE analyst WITH (select) MASK (phone AS 'x');

-- scripts/analyst.sql
ALTER ROLE analyst SET SESSION SCRIPT $$
  SET threads = 2;
$$ ON ERROR CONTINUE;
```

- **SQL is not turned into JSON.** The load turns a JSON entry into management statements; a file of SQL is those
  statements already, and both are judged and run on the copy the same way.
- **duckdb reads the file, nothing of ours splits it** (specs 150, 193-196). duckdb's tokenizer reads the text and its
  parser takes one statement after another by the grammar's own rule, `TopLevelStatement <- Statement? (';'+ /
  EndOfInput)`, with acl's management rules as the `Statement`: `ReadMgmtStatements`, which reads a batch today. So a `;` in
  a string, a comment, a script between `$$` or a view's body ends nothing. The tool sends a file's text whole and never
  looks into it. A string nobody closed refuses the file, and a statement no rule reads refuses it at its line.
- **What a statement says is asked of its call** (`DescribeFileStatement`): each management statement compiles to one
  `acl_*` call, a JSON entry's too, and the call names the thing and the part of it. So one thing said twice is found
  whichever form says it, and whatever a call not in that list does is refused.
- **How a file is sent**: an entry `{"kind": "sql", "file": "roles/analyst.sql", "sql": "…"}`, beside the others. A
  refusal names the file, the line and the statement.
- **No prefix**: the file is read as management statements alone. A query, `ACL …`, `ACL NATIVE` read by no rule there.
- **A file says what there is, never what to do.** `CREATE`, `GRANT`, `DENY`, `MAP`, `COMMENT ON` and `ALTER … SET | ADD`
  may stand in it; `DROP`, `REVOKE`, `UNMAP` and `RENAME` are refused - what is gone is found by the plan. `CREATE` of what
  exists is `CREATE OR REPLACE`: a file is read again and again. A category's `ADD` statements together are all of its
  members, as `functions` is in JSON. Administration, users and identity are refused as in JSON.
- **The order of statements says nothing**: they are sorted into spec 234's steps, so files need no numbers. Two
  statements for one thing are refused, whichever files they are in.
- **`$$ … $$`**: the management grammar takes `'…'` and `"…"` for a quoted value today and refuses a dollar-quoted one.
  It learns that one, as the tokenizer reads it, for what is written at length: a script, a comment, a policy document.
  What names or proves something - a session, a claim, an audience, a principal in the prefix - stays one plain `'…'`.

### Which files are which set's

The tool says it, in a file at the root of the repository, so that CI and a person run the same `hugr-policy plan`:

```yaml
# hugr-policy.yml
sets:
  sales_model:  model/**
  sales_access: access/**
```

| Where | What is said there |
| --- | --- |
| the repository, `hugr-policy.yml` | which files are a set's |
| the node | what the set may hold, and who may plan and sync it |

- It gives no right: the node checks the set's scope and the caller's, whatever the file says. A file in no set, or in
  two, is refused by the tool.
- **A set remembers its repository.** Two repositories naming one set would each plan to remove what the other wrote. The
  first sync writes the repository's name to the set; another one is refused until an administrator says so:
  `ALTER POLICY SET sales_model SET REPOSITORY '<name>'` (`DROP REPOSITORY`: the next one). A sync says its own with
  `REPOSITORY '<name>'`, and one that says none is not asked. The name is the tool's word, so this is
  for a mistake; who may sync is the token's and the right's to say.

### Several sets at once

**Folders of one repository** are sets synced together. A row's `set` column says whose it is, so a folder's name can:

```sql
ACL ADMIN PLAN POLICY SETS FROM (
    SELECT split_part(filename, '/', 2) AS set, * FROM read_json('policy/*/**/*.json', filename = true));
```

All of them are one plan, one transaction and one version, so an object may leave `sales_model` in the change that takes
its grants out of `sales_access`. Sets named by no row are not touched: a folder that vanished is not an empty set.
A thing named by one of them and written by another moves (`adopt`).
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
| no | the set's, outside its scope now | `release`: it stays, of no set |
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

**Renaming** (a later stage) is `"renamed_from": "eu.orders_old"` in the entry: `RENAME`, which keeps the grants others gave. Without it a
new name is one object removed and one created, and the plan shows both.

**An empty set of files** is refused whatever the plan says: it is a build that found no files. To remove everything,
the files are planned with the set's removal said, `PLAN POLICY SET sales_model EMPTY`.

### Several repositories, and the way back

**Several repositories** are several sets. A team keeps its catalog's; a central one keeps the roles. A grant belongs to
the set that wrote it, so a team's set may grant on its object to a central role.

**The export** is the same format, one row per entry, and `COPY` writes it to files:

```sql
ACL ADMIN EXPORT POLICY;                     -- what the caller may read
ACL ADMIN EXPORT POLICY SET sales_model;     -- a set's, to begin its repository from what is there
ACL ADMIN EXPORT POLICY CATALOG sales;
```

- `EXPORT POLICY … AS SQL` answers the same as management SQL, a row per entry with the file it would stand in; without
  it, JSON.
- What is exported plans as no difference, in either form. This is a test over the whole format.
- A row is `file, kind, catalog, name, role, entry, note`. The SQL is the JSON entry read by the load itself. A set's
  export holds what the set may hold and no other set does.
- The order of a load's entries does not matter for sources either: one that loads through a later one is run again.
- What a file cannot say is a row without an entry, and its note says why: a role that administers, a view a user
  made with `CREATE VIEW` (it reads what each of its readers may, spec 169), an expansion of a schema. `created_by` leaves
  nothing out: on a platform everybody writes with a token, a sync too. The built-in categories are not listed.
- It needs the `policy` bundle, `manage` on the catalog, or a right to the set; a script's text, `SYNC` on it; the
  cluster profile, the `cluster` bundle.
- It begins a repository for a policy written by hand: export, create the set, sync - every row is an `adopt` that changes
  nothing.
- **A backup** (the owner, 2026-12-24: a statement of its own) is more than the files hold: identity, administration,
  the sets, users' own objects. `BACKUP POLICY` answers the policy's rows as they lie, one JSON object a line, and
  `RESTORE POLICY FROM (…)` writes them as one version (the owner, 2026-12-25: tables, not kinds of entries only a
  restore reads). Both are grammar rules over functions, as every statement here, and both are passthrough's.
  - The first line has the schema's version and the number of rows. Another version, a missing line or a second backup
    among the lines is refused.
  - Into a new policy only: rows of its own are refused by name. What the platform's first administrator is made of may
    stand and stays (hugr-node spec 015). The seeded categories are replaced: a category the backup took from everyone
    is not given back by the seed.
  - No secret and no user: they are the secrets service's. A dump of the policy's database is the other backup.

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
  ACL ADMIN GRANT SYNC ON POLICY SET sales_model TO ROLE sales_policy_ci;
  ACL ADMIN GRANT SYNC ON POLICY SET sales_access TO ROLE sales_policy_ci;
  ```

  The nodes read the issuer's keys from its host, so they must reach it; it need not reach them.
- **The plan's approval.** The merge is of files, the sync is of a plan. The merged files are planned again: when the id
  is the one shown on the pull request, the sync runs. When it is not - the policy changed meanwhile - the job stops with
  the new plan. A protected environment is where a person approves that one, removals above all.
- **The files are read by the tool**, not the node, which cannot see them: it sends their entries as text
  through the front, an SQL file whole. It reads `hugr-policy.yml` and turns YAML into JSON.
- **The runner must reach the front**, as a company's own runners inside its network do.
- **Argo CD** pulls instead of being called: the tool runs as a hook Job of the application, in the cluster, with the
  files from the repository beside it. It has no pull request to show a plan on. A sync that removes something stops the
  Job with the plan, and is approved by its id written into the repository. The platform itself fetches no repository.
- **Two syncs at once** are ordered by the version: the second one's plan is stale and is refused.
- **What the plan shows** on a pull request is read by whoever reads the repository. Predicates and masks are in its
  files already; a change by hand is not, so the public form of the plan names it and leaves its text out.

### The nodes' bootstrap

What every node runs at its start is `CLUSTER` statements already (`CLUSTER SET threads = 8 IN GROUP etl`), so its files
are those, planned and synced as the `bootstrap` part.

- One sync is one `config_version`. Nodes take a new source or extension while they run; a setting, a script or a changed
  extension waits for a restart, and the plan's note says which rows do.
- The `CLUSTER` rules are hugr-node's module, and so are the writers (its spec 074). Here are the part, the facts of
  `cluster_items` / `cluster_deps`, and `config_version`, bumped in the sync's one transaction when an item differs. On
  the working copy a writer writes rows and nothing else (`PolicyStore::OnWorkingCopy`); `NodeTraits::profile_prepare`
  is told the items before the write, and what it throws writes nothing.
- `LOAD POLICY` takes the same statements, with the `cluster` bundle.
- Not in the files: the policy database's address, tresor and the first policy. A node needs them before it can read
  anything else; they are the chart's.

### Stages

1. Sets with their scope, `PLAN` and `SYNC` with removals, over SQL and JSON; `$$`.
2. The rights to a set, several sets at once, `scripts`; `bootstrap` in hugr-node.
3. `EXPORT` in both forms, `BACKUP` and `RESTORE`.
4. `hugr-policy`, with the examples for Azure DevOps and Gitea.

## Enforcement & security

- Nothing removes by itself: no timer, no node start. A sync is a statement an administrator, or CI as one, runs.
- Authorization is per row, removals included: the row lies in the set's scope and the caller may sync the set, or the
  caller holds what the single statement needs. A source outside the catalog's is judged as for a catalog's
  administrator (spec 118): a set over `sales` names only sources its role was granted.
- A revoke by sync reaches the nodes as any revoke does.
- The plan shows predicates and masks to whoever may read the policy already; the audit records counts, never texts.

## Testing

- The right to a set (`acl_policy_set_rights.test`): each refusal of the list above, the single statement and `LOAD
  POLICY` still refused, the right gone with its set, a second set under the name.
- The profile's part, with a module in small for the platform's (`test/cpp/test_acl_profile_set.cpp`).
- An entry of each part outside a set's scope, a grant inside an object's entry among them: refused, named.
- Two folders in one sync: an object and its grants removed together; one folder gone, its set untouched.
- An export of a policy that uses every kind and field: it plans no difference; loaded into an empty catalog it is equal.
- A backup restored into a new policy: every table equal, and it decides the same (`acl_policy_backup.test`).
- No password, secret or claim value in any export.
- The tool against a node, with a GitHub-shaped token (`test/idp`), an Entra-shaped one and a service account's: the right
  repository and environment, another branch, a fork; no difference, a difference, a refusal by their exit codes; a policy changed between the plan and the sync.

- Each line of the table above, and each refusal.
- The same policy as SQL and as JSON: no difference between them. A `;` inside a string, a comment, a script and a view's
  body; a string left open; a statement out of the grammar in the middle of a file: its line named, nothing written.
- A `DROP`, a `REVOKE`, a query, a prefix, administration in an SQL file: refused. Statements in a reversed order: the same.
- A script in a set without `scripts`: refused; taken out of the files of a set with it: a `remove`.
- A second repository on one set: refused, and taken after `SET REPOSITORY`.
- A sync of a plan whose files or node changed meanwhile.
- What a hand, dbt and another set wrote survives a sync.
- A sync repeated plans nothing and makes no version.
- A removal that fails leaves everything as it was.

## Alternatives

- **SQL turned into JSON by the tool.** It would need a parser of our SQL outside the node, or a splitter by `;`.
- **The set named in the files**, or by the call alone: a file could move itself to another set; a call's arguments are
  kept in a pipeline nobody runs at home.
- **Everything not in the files goes.** The problem above.
- **Marking whole catalogs as kept by code.** Simple, but dbt creates objects in the same catalogs, and a central set of
  roles has no catalog.
- **Refusing changes by hand to a set's things.** It would stand in the way of an administrator closing access in a
  hurry. The next plan shows the change instead, and the sync puts the file's back only when that plan is approved.
- **State kept in the repository or a file, as Terraform does.** Two truths to lose apart; the node's policy database is
  the one that is backed up.
