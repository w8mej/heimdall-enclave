# L4G-20: Stateful PF rule interpretation and Darwin execution

Status: PLANNED. Original area 20 remains IN PROGRESS.

## Starting point and source anchors

`PacketPolicy.lean`/`StatefulPacketFilter.lean` model ordered quick/last-match
rules, destination-sensitive IPv4/IPv6 egress and policy-preserving state use.
Finite checks already compare exact production renderer text. They do not prove
the meaning of loaded rules, TCP windows, routing or Darwin enforcement.
Inspect `crates/mcp-enclave/src/pf.rs`, `crates/mcp-enclave/tests/pf.rs`,
`scripts/check-formal-correspondence.py`, `macme.md` and the packet-policy modules.

## L4G-20A: Actual rule text to policy semantics

Define the supported PF grammar, anchors, evaluation order, quick/last-match,
address families, interfaces, users/groups, ports and state directives used by
the renderer. Prove actual rendered/loaded rules denote the intended policy,
including destination-address and loopback behavior. Treat UID/group/interface
mapping and configuration substitution explicitly; renderer text equality alone
does not interpret any rule.

Test IPv4/IPv6, nonloopback destination on loopback interface, rule reordering,
missing anchor, changed group/interface and valid permitted traffic rules.
An arbitrary parser that returns the intended policy for every string is invalid.

## L4G-20B: Flow-key and TCP state-window semantics

Define the actual supported flow key, direction, TCP flag/sequence/window and
state-expiry/update rules needed for policy claims. Prove state creation/use
cannot authorize a packet outside that contract, including policy reload and
identity changes. Model bounded sequence arithmetic and documented PF behavior
explicitly rather than replacing TCP with a single `established` Boolean.

Test reverse tuples, port/address reuse, expired state, out-of-window flags/
sequences, reload boundaries and valid return traffic. A narrower logical
network model must retain missing kernel semantics as a named gap.

## L4G-20C: Authorized native loading/routing evidence

On the Mac runner, capture current anchors/routing, install the actual test
configuration in the authorized isolated scope, inspect `pfctl` output/states,
exercise allowed/denied IPv4/IPv6 traffic and restore prior state. Record host or
VM identity, OS version, group/interface mapping, commands, packet observations
and cleanup. VM results apply only to its real network configuration; do not
infer physical-host routing from a container test.

## Closure and dependencies

20A uses 00B; 20B uses 20A and kernel semantic contracts; 20C needs authorized
native access. Native successful traffic tests are evidence, not a universal
proof of the Darwin kernel. Keep that boundary explicit when applying the
source/test/documentation/two-pass requirements in [README.md](README.md).

## Source-derived details and boundary cases

The renderer has two anchors, not only the four LLM IPv4/IPv6 rules. Include
`com.enterprise.llm.isolation` and `com.enterprise.cas.swarm`, CAS group traffic
and loopback FUSE port-2049 rules for root versus interactive UID 501. For LLM,
loopback destination is 127.0.0.1/::1, ports 8443/11434 and group _llmagent.
Rule loading must also reach the parent anchor in pf.conf. State entries can
outlive policy reload unless explicitly flushed/revalidated: freeze the real
required behavior and demonstrate native enforcement. Namespace scope and
restoration must protect unrelated host rules and state.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-20A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All supported rendered PF rules/macros/anchors and real group/interface/address-family mappings, including both LLM and CAS/FUSE anchors.
- **Required result:** Interpret actual grammar/evaluation order and anchor installation so rules denote the independently specified policy; configuration inputs and destination address are not erased.
- **Positive witness:** Permitted LLM loopback TCP and separately permitted CAS/FUSE cases.
- **Semantic mutation:** Check only renderer string equality or omit the CAS anchor and its UID-specific FUSE restrictions.
- **Proposed declaration:** `Enclave.Crux.native_pf_rendered_anchors_denote_published_policy`.

### L4G-20B acceptance contract

- **Kind:** proof.
- **Quantified domain:** All supported flow keys, direction, TCP flags/sequences/windows, state expiry and policy-reload histories under an explicit kernel semantic contract.
- **Required result:** State creation/use preserves the published policy with finite sequence arithmetic and exact reload semantics; declare existing-state retention/revalidation rather than assuming reload revokes states.
- **Positive witness:** Valid TCP return traffic on an authorized established flow.
- **Semantic mutation:** Authorize a new tuple using an established Boolean or retain prohibited old state after a policy that requires revocation.
- **Proposed declaration:** `Enclave.Crux.supported_pf_state_cannot_bypass_flow_policy`.

### L4G-20C acceptance contract

- **Kind:** native.
- **Quantified domain:** Authorized identified Mac host/VM, isolated anchor/routing scope, real group/UID identities and restoration baseline.
- **Required result:** Collect loaded-rule/state/packet evidence for permitted and denied IPv4/IPv6 cases under both anchors, including existing-state/reload behavior and complete cleanup.
- **Positive witness:** Observed allowed loopback/CAS traffic and preserved unrelated host networking.
- **Semantic mutation:** Observe forbidden egress or a stale state bypass after a required policy transition.
- **Proof accounting:** no new security theorem is claimed merely by completing this native slice.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p mcp-enclave --test pf
python3 scripts/check-formal-correspondence.py
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
