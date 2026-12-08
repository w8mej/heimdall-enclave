# Authenticated scoped plan execution

`IfcRequest::ExecuteTurnPlan` executes the authenticated execution dialect below.
It is a bounded subset of the existing frozen Starlark language; standalone
`EnclaveStarlarkV1::execute` retains its existing syntax and refuses tool dispatch.

Begin a scoped turn with `BeginTurn { holder_pk: None, ... }`. The runtime
privately creates one distinct holder/root for the exact tools and QIF budget.
Every subsequent execution uses that same authority and its 64-call lifetime
allotment. `holder_pk: Some(...)` preserves the external token flow and does not
admit `ExecuteTurnPlan`. The request owner must match the full authenticated
turn identity; every initial binding must name a live handle owned by that turn.

The execution dialect supports identifier assignment, scalar constants, typed
Refs, literal nested lists/tuples/dictionaries (string literal keys), `if`/`else`,
conditional expressions, `not`, `and`/`or`, and comparisons of scalar values.
Scalar inference is conservative over all assignments in the entire plan; a
variable possibly assigned a container or Ref cannot be compared. Unary plus
and minus apply only to numeric literals. `for` loops must use exactly
`range(N)` with a literal integer `0 <= N <= 16`; nested work is counted.

`tool_call("server", "tool", {...})` is the only general call. Tool targets are
literal strings. Typed Refs nested in arguments are resolved by the runtime,
then the exact canonical argument bytes pass through live PDP/PoP/accounting
before dispatch. Text resembling a handle is ordinary text. A tool result is
an opaque runtime Ref; raw output never enters the interpreter. A plan's final
value must be a scalar or a Ref. Containers are rejected before recursive
formatting, including aliased containers.

General native calls and methods, formatting (including lexically rejected
F-strings), arithmetic/sequence growth,
shifts, comprehensions, function/lambda definitions, attribute/index/slice
access, destructuring, mutable assignment and container comparisons are
unsupported. The AST check rejects them before evaluation, including in
unreached branches. This prevents native operations such as enormous string
repetition/range construction from allocating ahead of cooperative metering.

Limits are 64 KiB source, 64 initial bindings, 32 delimiter/indentation/AST nesting levels,
1024 non-string/comment characters per logical statement, 8192 weighted AST
work units and 256 KiB weighted string-literal bytes. Loop body weights multiply
by their literal bound. Arguments independently have depth 16, 1024 nodes,
64 KiB canonical bytes and 64 typed references. Fuel is 1 through 10000 ticks;
the evaluator also installs a cooperative 2 MiB heap threshold, call stack 64
and cancellation checks. These interpreter settings are defense in depth, not
OS process isolation or a hard preemption guarantee. Raw tool output is limited
to 250 KiB and tools/list to 64 KiB before publication.

Finish and Wipe cancel outstanding execution and fence late output. Wipe erases
local heap data immediately, then waits outside the state lock for transport
and remote-session cleanup. A transport must observe cancellation before
committing effects; cancellation cannot undo an already committed operation.
The default transport is unavailable and fails closed. A production adapter
must independently authenticate its artifact table and tools/list, own native
ticket issuance/replay authority and use the host clock and resource limits.
