---
schema_version: "1.0"
kind: technique
id: stale-indexed-assignment-memory-access
category: pwn
status: draft
claim_state: confirmed
evidence_scope: ["single_challenge", "implementation_verified"]
tested_versions:
  - "BKISC L Language Revenge Build ID 49cfb4e3fbda7aeca400af6c28015dc55573aa7e"
source_challenges:
  - pwn_l-language-revenge
---

# Stale indexed-assignment state in language interpreters

## Trigger

### Recognition cues

- The target is a language interpreter or VM with indexed assignment.
- The left-hand side uses a function or expression with side effects.
- The right-hand side can mutate the referenced string, array, or global target.

### Decision rule

Inspect whether the interpreter resolves and validates the lvalue before the RHS, then re-evaluates the target or index for the final store. Only treat this as a memory primitive after confirming the stored object identity and actual bounds behavior.

## Preconditions

- Assignment expressions can invoke side-effecting functions.
- RHS evaluation can replace or mutate the target object.
- The final store can reuse stale Value state or repeat target/index evaluation.

## Fast discriminating checks

1. Trace the assignment implementation or set a debugger watchpoint on the target object.
2. Use a minimal expression where the index returns one value initially and another after the RHS mutates shared state.
3. Check whether the length/pointer and data bytes change as predicted before building an arbitrary read/write helper.

## Procedure

1. Identify the parser/VM path for indexed assignment.
2. Record when the target, index, and RHS are evaluated, and whether references are copied or retained.
3. Make the RHS replace the target string while changing the later index result.
4. Verify a small, controlled metadata change and read it back.
5. Build byte-wise read/write helpers only after the target build's layout is confirmed.

### Verification points

- A debugger or equivalent observation confirms the value/string object used at the final store.
- A minimal input changes the intended length or data field and does not merely crash.
- Read/write helpers return known bytes before they are used for leaks or control-flow changes.

## Expected observations

- The interpreter may store through a stale reference, or may resolve a different target after RHS mutation.
- If the backing string metadata is reachable, the primitive may extend into neighboring memory. This is implementation-specific.

## Counterexamples / Negative cues

### Do not apply blindly when

- The interpreter evaluates and stores a stable lvalue reference exactly once.
- The RHS cannot mutate the target or index state.
- Bounds checks are repeated at the actual store using the final target.

### Known failure modes

- Assuming C-like evaluation order without checking the VM implementation.
- Treating an expanded logical length as an allocation-size increase.
- Reusing one build's Value layout or offsets against another build.

### Retry / transfer boundary

Retry only after confirming a different interpreter's assignment semantics, object layout, and allocator behavior. Start with a minimal mutation and a debugger observation.

## Version / Mitigation Boundary

Confirmed only on the supplied BKISC L Language Revenge binary (Build ID above). The PIE offsets and ROP layout are build-specific. GNU SHSTK/IBT property notes do not prove runtime enforcement; the local container's successful return chain is not evidence for a SHSTK-enforced host.

## Retrieval Cues

- language interpreter, VM, indexed assignment
- stale lvalue, lvalue reevaluation, side-effecting RHS
- string length corruption, pointer/length metadata, byte-wise arbitrary read/write

## Evidence

- solve.py, local end-to-end run in Ubuntu 24.04
- GDB observation of the string data pointer and length expansion
- Adapted approach informed by the public source linked in wu.md

