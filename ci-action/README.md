# AmberTheory lease for CI (Community)

Runs one CI step inside a kernel-enforced lease. The step can start only the programs you name,
reach only the hosts you name, write only where you say, and cannot open the paths you protect.
The daemon signs what happened, and the receipt can be checked offline by anyone.

The daemon it runs is the release `ci-daemon-7254ff97` of this repository; the action checks its
digest before starting it. Pin the action to a commit, as below, not to a branch.

```yaml
- uses: actions/checkout@v4
- uses: Platten-Industries/AmberTheory/ci-action@8e5b1579b5ecd786b6a7b2d4380f64eb44d3aa80
  with:
    run: python3 ci/agent.py review
    protected-paths: .env
    egress-hosts: api.github.com:443
    writable-paths: out
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: lease-receipt
    path: ambertheory-artifacts/
```

Check a receipt anywhere Python 3.9 runs, with nothing installed:

```
python3 ambertheory_ci.py verify lease-receipt.json
```

## Inputs

| Input | Meaning | Default |
| :--- | :--- | :--- |
| `run` | The step: one program and its arguments. No shell. | required |
| `allowed-exec` | Other programs the step may start. | none |
| `egress-hosts` | Hosts the step may reach, `name[:port]`. | none: no network |
| `protected-paths` | Files or directories the step may not open. | none |
| `writable-paths` | Existing workspace paths the step may write. | none |
| `duration` | Seconds before the lease ends the step. | 600 |
| `fail-on-refusal` | Fail when the step exits 0 but was refused something. | true |
| `receipt-dir` | Where the receipt is written. | `ambertheory-artifacts` |
| `daemon-path` | A daemon you built with `build-daemon.sh`. | download the release |

Outputs: `receipt`, `exit-code`, `refusals`.

## What has been run

One workflow run on GitHub-hosted runners, 2026-12-13 UTC, in a private repository, with the daemon
built from BPF source `7254ff97…` (binary `30f97f52…`). The workflow is
[proof/community-proof.yml](proof/community-proof.yml); what it left is in
[evidence/github-hosted-49059787678](evidence/github-hosted-49059787678).

| Case | `ubuntu-latest` (kernel 7.0.0-1020-azure) | `ubuntu-24.04` (kernel 7.0.0-1020-azure) |
| :--- | :--- | :--- |
| A step writes a file under `writable-paths`; the runner owns it afterwards | pass | pass |
| A step opens a protected `.env` | refused, counted 1 | refused, counted 1 |
| A step starts a program it did not name | refused, counted 1 | refused, counted 1 |
| A step with no hosts connects to an address | refused, counted 1 | refused, counted 1 |
| A step allowed one host reaches it and not another | 1 refused by the proxy | 1 refused by the proxy |
| The daemon comes from a release and its digest is checked | pass | pass |

- Outside a lease, the same three refusal steps did the thing (exit 42) on both images. That is the control.
- Every receipt verified on the runner and again on another machine, and an edited copy of each was refused.
- On `ubuntu-22.04` (kernel 6.8.0-1073-azure, no `bpf` in its LSM list) the action refused to run the step and wrote no receipt.
- A run earlier the same day ([evidence/github-hosted-49059682238](evidence/github-hosted-49059682238)) used `api.github.com` as the allowed host. On `ubuntu-latest` the runner resolved that name to a non-public address and the lease's proxy refused it, so that case failed there. `ubuntu-24.04` passed all six in that run, on kernel 7.0.0-1018-aws.

The same day, a second private repository used the action the way a stranger would: from this
public repository at commit `8e5b157…`, with the daemon downloaded from the public release. A clean
step and a protected-file step behaved as above on both images
([evidence/github-hosted-49059958330-public-consumer](evidence/github-hosted-49059958330-public-consumer)).

That is one run per image on one day. It has not been run on a self-hosted runner, on GitLab, on
arm64, or on a public repository's runners.

## What it does not do

- **No fallback.** A kernel that did not boot with BPF-LSM gets a refusal, not an uncontained run.
- **No shell.** `run` is one program and its arguments. A script the step runs can start only the programs in `allowed-exec`.
- **No inherited environment.** The step gets a fixed environment (`PATH=/usr/bin:/bin`, `HOME=/tmp`) and nothing from the job, so a secret in the job's environment does not reach it. There is no input to pass one.
- **A host that resolves to a non-public address is refused**, whatever `egress-hosts` says. On a GitHub-hosted runner that has included `api.github.com` (see above), so a step that must call GitHub's API from one may be refused.
- **The step is not the runner's user.** It runs under a private uid, so it writes only under `writable-paths`. The action widens those permissions for the step and restores them after it.
- **The signing key is made on the runner for each run.** The signature shows the receipt was not edited after the daemon wrote it. It does not show who ran the daemon; root on the runner can sign anything.
- **Needs glibc 2.39 or newer**, which both proven images meet.

The standing list of what a lease does not enforce is
[SUPPORTED_POLICY.md](../native/ambertheory-agent/SUPPORTED_POLICY.md).

## Files

- `action.yml`: the composite action.
- `ambertheory_ci.py`: runs the step and verifies receipts. Standard library only.
- `test_ambertheory_ci.py`: the verifier and path handling, without root. `python3 -m unittest ci-action/test_ambertheory_ci.py`
- `build-daemon.sh`: builds the daemon from this repository, with libelf, zlib and zstd linked in.
- `daemon.sha256`: the digest the downloaded daemon must have.
- `proof/`: the workflow, steps and checker behind the table above.
