# Task envelopes and `run_task`

**Built, and not run against a daemon.** Everything on this page was tested on the Windows side,
against stand-ins for the lease daemon and its proxy. It adds no enforcement and changes no row of
[SUPPORTED_POLICY.md](../native/ambertheory-agent/SUPPORTED_POLICY.md): it decides what a lease may *ask*
the existing enforcement for. No file under `native/` was changed for it.

| Part | State | Evidence |
| :--- | :--- | :--- |
| The template and its digest, the envelope file, admission | Tested without root | [`TaskEnvelopeTests`](../tests/AmberTheory.Tests/TaskEnvelopeTests.cs) |
| The envelope store; an approval and its ledger row in one transaction | Tested without root, on SQLite | `TaskEnvelopeTests`, [`StorageIndexTests`](../tests/AmberTheory.Tests/StorageIndexTests.cs) |
| `ambertheory-mcp envelope`: review, approve, list, withdraw | Tested without root | `TaskEnvelopeTests` |
| `run_task`: admission, refusal, the refusal profile, remembering | Tested against stand-ins | `TaskEnvelopeTests` |
| A `run_task` lease through a real daemon: several executables in one lease, the daemon's workspace, the bound receipt | **Not run** | none yet |

## What is missing without it

- `run_command`'s lease is the request itself. Its only bounds are the operator's egress policy and
  the guest's ceiling, and the ceiling `provision` writes admits every binary in six system
  directories.
- A catalog template is one tool, written by hand and compiled into the program.
- Nothing names a lease-shaped policy apart from one run of it: the daemon's
  `effectivePolicySha256` and the run record's lease hash both cover the mission id. So there was
  nothing stable to approve, to remember, or to find again in an audit.

## The rule

**A lease for a task is no wider than the envelope the operator approved for the task's class, in
any dimension, and nothing an agent can reach approves or widens an envelope.**

- **An envelope** is the most a lease for one class of task may hold. The operator writes it as a
  JSON file and approves it by its SHA-256.
- **`run_task`** names a task class, a command and its arguments, and may name the executables and
  hostnames it wants. Admission is ordinary code with no model in it
  ([`LeaseAdmission`](../src/AmberTheory.Host/LeaseAdmission.cs)).
- **The caller chooses two things, inside the envelope's lists:** which executables and which
  hostnames. Protected paths, the read-only flag, the duration and the limits are the envelope's,
  and a request that names a working directory, a duration or a limit is refused, not ignored.
- **Outside the envelope nothing runs.** The request is refused before a lease is asked for, and
  the ledger keeps what was asked for, in the terms an operator would approve it in.
- **The envelope is a second bound, not a way round the first.** Every hostname must also be
  inside the server's `--egress-host` policy, and the guest's ceiling still judges every lease.
- **The working directory is the daemon's.** Each run gets a workspace the daemon makes and removes.
- **A `run_task` lease runs only where the daemon is enforcing.**

## The envelope file

[`examples/task-envelopes/release-notes.envelope.json`](../examples/task-envelopes/release-notes.envelope.json):

```json
{
  "schema": 1,
  "taskClass": "release-notes",
  "description": "Fetch release notes from two package indexes.",
  "executables": ["/usr/bin/tar", "/usr/bin/curl"],
  "egressHosts": ["pypi.org", "example.com", "*.pythonhosted.org"],
  "protectedPaths": ["/etc/machine-id"],
  "readOnlyFs": false,
  "durationSeconds": 60,
  "maxMemoryBytes": 268435456,
  "maxCpuPercent": 50,
  "maxPids": 50,
  "allowsInterpreters": false
}
```

- **Every field is written out.** A missing field is not a default, an unknown field is refused,
  and so is a field written twice.
- **The hash is of a canonical form**, not of the file's bytes: fixed field order, sorted lists,
  host rules with their ports. Reformatting the file does not change the hash. Changing anything an
  operator would read differently does, the description included.
- **Paths** are absolute guest paths in letters, digits, `.`, `_`, `-` and `@`. **Host rules** use
  the grammar of [the egress proxy](EGRESS-PROXY.md).
- **Shells and interpreters.** With one on the list, the list no longer bounds what a lease can
  compute: the kernel still judges every program the lease starts, but not what a program does in
  its own process. An envelope that lists one is refused unless `allowsInterpreters` is `true`. The
  check is by the program's installed name against a list of the usual shells and language
  runtimes. It is not a list of every program that can be made to run code.

## Approving one

```
ambertheory-mcp envelope release-notes.envelope.json
ambertheory-mcp envelope release-notes.envelope.json --approve <the sha256 the review printed>
ambertheory-mcp envelope --list
ambertheory-mcp envelope --withdraw release-notes
```

- **Review changes nothing in the database.** It prints what a lease for the class may hold at
  most, and the hash. It reads the database without opening it to write, and makes none where there
  is none. Beside a database in WAL mode SQLite may leave an empty `-wal` file and its `-shm` index.
- **Approval takes that hash.** If the file changed after it was reviewed, the hash no longer
  matches and nothing is approved.
- **The approval and its ledger row commit together.** `ENVELOPE_APPROVED` carries the whole
  envelope, so the ledger says what was approved and not only its name.
- **One envelope per task class.** Approving another replaces it, and what tasks ran under the old
  one is forgotten. `--withdraw` takes the class out of force.
- **The server reads the store on every call**, so an approval is in force for the next `run_task`
  without a restart.
- **The list reads each row the way `run_task` does.** A row whose text no longer matches the hash
  stored beside it is shown as `NOT IN FORCE`, not as an approval.
- **A database that cannot be read is said to be unreadable.** Only one older than the envelope
  tables is reported as holding nothing.

## What is remembered

- A task is its envelope's hash, its class, its command and its arguments.
- When a run succeeds under an enforcing lease and reached for no host and no executable the lease
  lacked, the lease is remembered for that task. The same call, naming nothing, runs under it next
  time.
- **"No host" is measured two ways.** A lease with host rules has a proxy, and the proxy's account
  says which names it refused. A lease with none has no proxy: what it dials is refused in the
  kernel, which counts the attempt and reports no name. The caller is then told how many
  connections were refused and which hosts a request may name, and that run is not remembered.
- **What is remembered is what the run used, not what was asked for.** The proxy's list of the hosts
  it carried is in the guest's signed outcome. A host rule that carried nothing is left out.
  Executables are remembered as granted, because nothing records which of them ran.
- A remembered lease goes through admission again every time it is used. Remembering widens nothing.
- A refused run, a failed run, a timed-out run, a run that was refused a host and exited 0 anyway,
  and a run under a daemon that was not enforcing are not remembered.

## The record

- `TASK_ADMITTED` is written before the lease is requested: the class, the command and its
  arguments, the envelope's hash, the template's hash and text, and whether it came from the
  request, from memory, or was the command alone. `TASK_REFUSED` and `TEMPLATE_REMEMBERED` are the
  other two rows.
- The run facts name the template by `sha256:<digest>`, and the digest is the same for every run of
  that template. The tool result carries it too.
- The lease is a bound one. The guest signs, beside the outcome, an execution context whose
  `agentId` is the task class and whose `contractSha256` is the envelope's hash: the fields an
  agent's contract uses, because an envelope is the same kind of thing.

## What stays open

- **Who approved.** On the stdio bridge any process running as the operator can run
  `ambertheory-mcp envelope`. The command is not reachable from an MCP session, and every envelope it
  approves has a ledger row; that is short of proof that a person approved it.
- **The store does not check the ledger.** A row is in force when its text matches the hash stored
  beside it. A process that can write the host's database can therefore put an envelope in force
  with no `ENVELOPE_APPROVED` row, and without the ledger key the command asks for on a keyed
  ledger. No MCP tool writes there. Closing this means `run_task` also requiring the class's newest
  approval row in the ledger to name the same hash.
- **An approval does not expire.** An envelope stays in force until it is replaced or withdrawn,
  whatever changes in the guest. It names executables by path and not by content: nothing here
  notices a different binary at an approved path.
- **Arguments are not judged**, here or anywhere else in a lease.
- **A refused executable is named by inode**, not by path. The profile says what else the envelope
  allows instead of guessing which one was meant.
- **The template's own hash is not signed by the guest.** The envelope's is. The template's is in
  the host's ledger and in the run facts.
- **A connection dialled past the proxy** is refused by address whatever the lease names. No host
  rule changes that, so it is not held against a run when deciding whether to remember it.
- **One refusal hides the next.** A run stops at its first refusal on each path it took.
- **Remembering is a measurement of one run.** A later run that takes another path is refused what
  the remembered lease lacks, and says so.
- `run_task` is not offered on the managed service, to an agent-bound server, or over A2A.

## Proving it

Without root, in [`TaskEnvelopeTests`](../tests/AmberTheory.Tests/TaskEnvelopeTests.cs): the
template's canonical text and digest; every way an envelope file is refused; admission inside and
outside the envelope, with wildcards and with a remembered lease wider than the envelope; a stored
envelope whose text or hash was edited in the database, as the server and as the list read it; the
command line, a review
that creates nothing, an approval with a stale hash, and a file that is not a database; a fault
below the store reported as an error and not as a refusal; a lease with no host rule, whose refused
connection is counted and not named; and the whole loop through `run_task` - a narrow lease
refused, the request that names what it lacked admitted, the lease remembered as what it used, and
the same call run under it.

On the tree this was written on (2026-11-25), each of seventeen guards was removed in turn and a
test failed for each. That exercise has not been repeated since the code was renamed.

Under root, nothing yet. What a root run has to show is that a lease holding several executables
and hostname rules is installed as written, that the guest's signed context carries the envelope's
hash, and that the proxy's carried-host list is what the remembered lease was narrowed by. It also
has to show what the tests' stand-in assumes from the daemon's source: that a lease with no host
rule has no proxy, counts a refused connection on the connect hook, and carries no proxy fields in
its outcome.
