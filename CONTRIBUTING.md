# Contributing to Aksir

Aksir is in the design phase. The most valuable contributions right now are
specification reviews, counterexamples, benchmarks, and small prototypes that
test one claim at a time — not large code drops.

## Ground rules

- **Claims need evidence.** Performance, token, memory, and safety claims must
  come with a reproducible benchmark or test. "Should be faster" is not a
  contribution yet.
- **Design changes go through an RFC issue first.** Open an issue describing
  the problem, the proposed graph/IR change, alternatives considered, and how
  it affects budgets and contracts. Code follows an accepted RFC.
- **AI-generated contributions are welcome and must be disclosed.** State the
  model/tool used and what you verified yourself. Undisclosed bulk AI output
  will be closed.
- **No secrets, ever.** Never commit API keys, tokens, wallet seeds, or
  private data. Report security issues privately, not in a public issue.
- **Scope discipline.** Aksir is an intermediate language and compiler, not a
  general app framework, an LLM, or a robotics operating system. Proposals
  outside that scope need a strong justification.

## What to work on

- Review the Graph IR specification for ambiguity an agent could exploit.
- Write a failing example: a graph that should be rejected by budget or
  capability checks but is not.
- Benchmark one axis (tokens per feature, RAM idle, binary size, patch size)
  against Python, TypeScript, Harn, or KARN, with scripts others can rerun.
- Prototype one codegen target behind the typed-port interface.

## Licensing of contributions

By contributing, you agree your contribution is licensed under the project's
Apache-2.0 license. Sign your commits with a Developer Certificate of Origin
sign-off (`git commit -s`) once the DCO check is enabled.
