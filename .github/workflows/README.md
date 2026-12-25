# Workflows

Every GitHub Actions workflow in this directory, what starts it and what it
may write. GitHub runs only the `.yml` and `.yaml` files here; this page is
documentation. The rules every workflow follows are tested by
[`tests/test_repository_policy.py`](../../tests/test_repository_policy.py)
(`make policy`): actions pinned by full commit SHA, `persist-credentials: false`
on checkouts, a `timeout-minutes` on every job, write scopes granted per job
and listed in `WRITE_SCOPES`, and no cancellation of a `main` push run.

## Required for merging

The `Require CI and CodeQL` ruleset
([committed payload](../rulesets/require-ci-and-review.json),
[merge policy](../../docs/operations/merge-policy.md)) requires these checks on
pull requests to `main`: `test (3.11)`, `test (3.12)` and `CI gate` from
[CI](ci.yml), and `analyze` from [CodeQL](codeql.yml). Renaming one of those
jobs needs a ruleset change in the same pull request.

## Inventory

| Workflow | Starts on | What it does | Writes |
|---|---|---|---|
| [CI](ci.yml) | push to `main`, every pull request, Monday 05:17 UTC | DCO check (calls [DCO](dco.yml)), docs build, lint, type and complexity-ratchet checks, tests on Linux and macOS, coverage gates, evaluation corpora, wheel and container checks; `CI gate` summarizes them | nothing |
| [CodeQL](codeql.yml) | push to `main`, every pull request, Monday 05:29 UTC | Python code scanning | `security-events` |
| [Docs](docs.yml) | push and pull request touching docs or the package; manual | Builds the MkDocs site; a manual run with `publish` from `main` deploys GitHub Pages, and with the repository variable `DOCS_PUBLISH` set to `true` every docs push to `main` republishes it | `pages`, `id-token` (deploy job only) |
| [DCO](dco.yml) | called by CI | Checks every commit's `Signed-off-by` trailer | nothing |
| [Scorecard](scorecard.yml) | push to `main`, classic branch-protection changes (none configured), Monday 05:20 UTC, manual | OpenSSF Scorecard; publishes the result | `security-events`, `id-token` |
| [Dependency and governance audit](audit.yml) | Tuesday 04:41 UTC, manual | `pip-audit` of every hash lock; read-only check of the visible `main` rules | nothing |
| [Discovery benchmark](benchmark.yml) | Wednesday 06:23 UTC, manual | Regression gate on the public corpus in the [exact pinned companion](../../benchmarks/README.md) | nothing |
| [SymBiote interoperability](symbiote-interop.yml) | Thursday 06:43 UTC, manual | Uses isolated, pinned installations to verify [discovery import, scoped inventory export and MCP fingerprints](../../docs/integrations/symbiote.md) | nothing |
| [Fuzz](fuzz.yml) | Sunday 03:37 UTC, manual, pull requests touching `tools/fuzz/**`, `requirements-fuzz.lock` or the workflow | Atheris fuzzing of the redaction and source-lexing code ([guide](../../docs/operations/fuzzing.md)); a failing lexing input is kept as an artifact, a redaction input never is | nothing |
| [AI review](ai-review-gate.yml) | pull requests that change `.github/ai-review/**` | Validates and publishes AI review evidence ([gate design](../../docs/security/ai-review-gate.md)); never an approval | `pull-requests`, `checks` (publication job only) |
| [Release candidate evidence](release.yml) | manual only | Builds and attests a review bundle; uploads to an index only after review, from a protected environment; an explicit opt-in attaches verified evidence to an existing GitHub release | `attestations`, `id-token`; `contents` only in the protected attachment job |
| [Connector maintenance inventory](connector-inventory.yml) | Wednesday 05:43 UTC, manual | Checks documentation against the built-in registry and retains connector counts, dependency declarations, permissions and failure notes with the source SHA | nothing |
| [Labels](labels.yml) | push to `main` changing [`labels.yml`](../labels.yml), manual | Creates or updates every label in the taxonomy; never deletes one | `issues` |
| [Stale issues](stale.yml) | Monday 06:00 UTC, manual | Marks inactive issues and pull requests `stale`; never closes them | `issues`, `pull-requests` |

## Optional third-party scanners

These jobs skip unconfigured services, fork pull requests and Dependabot.
GitHub can show a skipped check as successful. For evidence that a scan ran,
check that the vendor step completed and review the result for the intended
revision. A pending environment review means the job has yet to start.

| Workflow | Repository variables that enable the job | Starts on | Writes |
|---|---|---|---|
| [Black Duck](black-duck-security-scan-ci.yml) | Any of `BLACKDUCKSCA_URL`, `COVERITY_URL`, `POLARIS_SERVER_URL` or `SRM_URL` | push to `main`, pull requests to `main`, Wednesday 06:25 UTC | nothing |
| [Checkmarx One](checkmarx-one.yml) | `CX_BASE_URI` | pull requests to `main` | `security-events` |
| [Semgrep](semgrep.yml) | `SEMGREP_ENABLED=true` with secret `SEMGREP_APP_TOKEN` | push to `main`, pull requests to `main`, Friday 08:24 UTC | `security-events` |

### Approving Checkmarx One and Black Duck

Keep the service URL variables unset during setup or migration. Checkmarx
uploads a repository archive. For Black Duck, assess every enabled service
and the source, metadata and findings each tool can send.

1. **Record the decision.** Keep a reviewed approval record in an access-controlled
   repository. Include the approver, review date, expiry, permitted repositories
   and events, destination tenants and regions, data shared, retention and deletion
   terms, and who may read results. Record the reviewed action commits, runtime
   tools and versions, how integrity was established and any accepted limits.
   The Black Duck record must cover all enabled services. Keep credentials out of
   the record.
2. **Protect the GitHub environments before enabling either job.** Configure
   required reviewers, prevent self-review and limit deployments to approved
   refs. Review the proposed workflow and source revision before allowing a run.
   The YAML names each environment. Its protection rules require separate setup
   in GitHub. Restrict who can edit repository variables, workflows and environments.
   Move credentials into the matching environment and remove repository-wide
   copies. Leave the integration disabled if the required protections are unavailable.
3. **Set the approval reference.** Use the full 40-character hexadecimal SHA
   of the commit containing the approval record in the repository variable below.
   Keep the record location available to reviewers. Set the service URLs last.

| GitHub environment | Approval reference | Environment secrets for the vendor step |
|---|---|---|
| `checkmarx-one` | `CX_APPROVAL_COMMIT` | `CX_CLIENT_ID`, `CX_CLIENT_SECRET`, `CX_TENANT` |
| `black-duck` | `BLACKDUCK_APPROVAL_COMMIT` | Configure only the relevant service credentials from `BLACKDUCKSCA_TOKEN`, `COVERITY_USER` and `COVERITY_PASSPHRASE`, `POLARIS_ACCESS_TOKEN`, `SRM_API_KEY`. |

Black Duck also requires the repository variable `BRIDGECLI_DOWNLOAD_VERSION`
with a reviewed `x.y.z` version. It checks that version first and passes it as
`bridgecli_download_version`. The wrapper downloads the bundle over HTTPS from
`repo.blackduck.com` without a checksum check. The version pin applies only to
Bridge. Assess any additional downloads separately.

Once an eligible configured job starts, a missing or malformed reference, an
all-zero SHA or an invalid Bridge version fails the job before checkout and
vendor execution. The checks validate syntax only. Reviewers must confirm the
record exists, covers the run and remains valid. The workflows do not verify
the record's contents, the approver's identity or vendor binaries.

Disable the affected service while renewing an expired approval or changing
scope, tenant, sharing or retention terms, workflow permissions, action commits
or runtime tools. Review the change and rotate the approval variable to the
new record commit before restoring the service URL. Keep the Bridge version
aligned with that record.

## Changing a workflow

Run `make policy` before pushing. A new write scope must be added to
`WRITE_SCOPES` in the policy test with the job that needs it; a new label used
by automation must exist in [`labels.yml`](../labels.yml). Dependabot keeps the
action pins here and in [`examples/`](../../examples/) moving together
([`dependabot.yml`](../dependabot.yml)).
