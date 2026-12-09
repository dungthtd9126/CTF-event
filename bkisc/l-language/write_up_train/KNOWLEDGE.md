# Reusable knowledge

## Techniques

- [Stale indexed assignment in language interpreters](knowledge/techniques/stale-indexed-assignment-memory-access.md): identify lvalue/index evaluation that is repeated after a side-effecting RHS; confirm object identity and bounds behavior before treating it as a memory primitive.

## Boundaries

- This behavior is confirmed only for the supplied L Language Revenge Build ID. The PIE offsets, stack location pattern, and runtime behavior are build and environment specific.
- The shipped glibc symbols are resolved dynamically by the solver, but the interpreter offsets and GNU-property enforcement assumptions are not portable.

