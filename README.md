# When Text Becomes Authority

## Five semantic-gap vulnerabilities in OpenClaw and LangChain

> **PRIVATE COORDINATED-DISCLOSURE DRAFT — DO NOT REDISTRIBUTE**
>
> This repository contains security findings that are not all fixed or publicly disclosed. It is intentionally private. Do not enable GitHub Pages, create a public fork, quote payloads publicly, or publish screenshots before the affected maintainers coordinate disclosure.

**Visual version:** open [`index.html`](index.html) locally for a responsive, diagram-rich presentation. Its four editable SVG sources are in [`diagrams/`](diagrams/), with renderer-validated copies in [`assets/`](assets/).

**Research date:** 2026-10-28  
**Projects:** OpenClaw and LangChain Python  
**Method:** source review plus harmless, local dynamic proofs  
**Author/reporter account:** `@ZZ2266`

## Abstract

Agent frameworks translate probabilistic, attacker-influenceable data into deterministic actions: shell commands, tool calls, deserialized objects, network connections, and human-approved operations. Their most important security property is therefore not merely “validate input.” It is **preserve the meaning of the validated representation until the action executes**.

I found five cases where that property breaks:

1. OpenClaw parses a `test` command as safe, but Bash later synthesizes the dangerous `-v` operand and evaluates a command substitution.
2. OpenClaw treats `:` as a safe builtin, but Bash reconstructs and recursively evaluates hidden command text inside legacy arithmetic expansion.
3. LangChain's deserializer rejects explicit Jinja templates, but Pydantic creates a nested Jinja prompt after that validator has run.
4. LangChain validates an MCP target as an HTTP URL, but FastMCP reinterprets the same string as a local script path.
5. LangChain records a human edit only when a tool-call ID is truthy, so an empty ID silently restores the model's original action.

The implementations are unrelated, but the failure shape is the same:

```text
untrusted value -> accepted representation -> semantic transformation -> privileged action
                         ^ security check             ^ meaning changes here
```

This article analyzes both projects' structure, execution mechanisms, and attack surfaces before walking through the five confirmed bugs.

## Scope, versions, and disclosure status

The work targeted current source rather than stale package snapshots.

| Project | Revision used for architecture review | Finding revisions | Disclosure state |
|---|---|---|---|
| OpenClaw | `ac0ca14148a7a30ff700e41b9d90b4b33a57f85f` | Originally isolated at `2b9dd45ec2b85eccba9332dcf044d32c54edb9c4` and `d1c8d42588a4badf8df75b0af5e65f05a9714f00`; both reconfirmed on `ac0ca141...` with supported Node `v24.16.0` | Two private GitHub advisories: `GHSA-7j88-289c-936q` and `GHSA-rp58-6f5f-3f95`, both initially in triage |
| LangChain | `facf2788ae1f60c62f2397d15698237c405a5f05` | Same | Three reports prepared for the LangChain Open Source VDP; not yet transmitted because the required Intigriti browser submission channel was unavailable |

All dynamic tests used marker text or marker files. They did not access third-party data, establish persistence, or connect to an external target. Public duplicate searches found related work but no exact public description of these five mechanisms. That cannot rule out private duplicates.

## 1. Two very different agent architectures

OpenClaw is a local-first agent runtime and control plane. LangChain is a compositional application framework. That difference determines where authority accumulates and where reviewers should look for semantic gaps.

### 1.1 OpenClaw: a control plane around a model-driven runtime

OpenClaw connects channels, models, sessions, tools, a gateway, optional paired nodes, workspaces, and host execution. Its gateway is the durable control plane: it authenticates operators, routes sessions and channel events, applies tool policy, coordinates approvals, and delegates execution to a gateway host, sandbox, or paired node.

The repository mirrors those responsibilities: `src/` contains the Gateway, agent runtime, tools, policy, approvals, channels, and sessions; `apps/` contains platform clients; `extensions/` contains optional integrations and plugins; `packages/` contains shared libraries; and `ui/` contains the Control UI. Security behavior is therefore spread across the runtime and its integration boundaries rather than isolated in one package. The project’s [architecture overview](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/docs/concepts/architecture.md#L8-L44) describes the Gateway as the owner of channel connections and the typed request/event plane.

The simplified command path is:

```mermaid
flowchart LR
    A[Channel / Control UI / API] --> B[Gateway authentication and routing]
    B --> C[Agent session and model]
    C --> D[Tool policy]
    D --> E[exec request]
    E --> F[Parse and explain shell command]
    F --> G[Build authorization plan]
    G --> H{Allowlist / safe builtin / approval}
    H -->|accepted| I[Render authorized command]
    I --> J[Gateway shell or paired node]
    J --> K[Host process and filesystem]
    H -->|ask| L[Operator approval UI]
    L --> I
```

This diagram hides an important detail: the authorization layer and the shell are two different interpreters. OpenClaw must reason about a command before Bash performs quote removal, ANSI-C escape decoding, pathname expansion, arithmetic evaluation, array-subscript evaluation, and command substitution.

The production implementation reflects this multi-stage design:

- [`exec-safe-builtins.ts`](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/src/infra/exec-safe-builtins.ts#L1-L64) defines a closed set of builtins that may satisfy authorization without a path allowlist.
- [`exec-authorization-plan.ts`](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/src/infra/exec-authorization-plan.ts#L185-L225) turns parser risks and command steps into an authorization plan.
- [`exec-authorization-render.ts`](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/src/infra/exec-authorization-render.ts#L22-L83) performs an additional source-text expansion check and decides whether an accepted command can be preserved or must be rewritten.

OpenClaw's own [security policy](https://github.com/openclaw/openclaw/blob/main/SECURITY.md) is unusually explicit about scope. It treats the gateway as local-first infrastructure for trusted operators, not as a multi-tenant isolation boundary. At the same time, it recognizes concrete auth, approval, allowlist, sandbox, and tool-policy bypasses as security-relevant. The two OpenClaw findings below cross the exec approval/allowlist boundary; they are not claims that a trusted operator's intentional shell access is a vulnerability.

### 1.2 LangChain: typed composition over a graph execution loop

LangChain is not a single daemon. Applications compose model interfaces, prompt objects, tools, middleware, serializers, retrievers, provider integrations, and LangGraph-backed agent workflows. The `create_agent()` factory builds a graph in which a model produces messages and tool calls, middleware observes or transforms them, tools run, and results return to the model until the graph reaches a terminal state.

Its monorepo separates `libs/core` (messages, prompts, runnables, serialization, and shared protocols), `libs/langchain_v1` (current high-level agents, middleware, and MCP integration), `libs/langchain` (compatibility and legacy surfaces), `libs/partners` (provider integrations), `libs/standard-tests` (shared conformance suites), and focused packages such as `text-splitters` and `model-profiles`. This layout makes cross-package and dependency contracts part of the security model.

```mermaid
flowchart LR
    A[Application input] --> B[Prompt and message objects]
    B --> C[create_agent / LangGraph]
    C --> D[Model call]
    D --> E[Model-produced tool calls]
    E --> F[Middleware and human review]
    F --> G[Tool execution]
    G --> C

    H[Serialized manifests] --> I[load / loads + Reviver]
    I --> B

    J[MCP target configuration] --> K[MCPAdapter]
    K --> L[FastMCP transport inference]
    L --> G
```

LangChain's security-sensitive boundaries are consequently distributed:

- the type and validation boundary between JSON dictionaries and live Python objects;
- the adapter boundary between LangChain and dependencies such as FastMCP;
- the state boundary between a model's proposal, a human decision, and the final dispatched tool call;
- the tool boundary between structured arguments and arbitrary application authority;
- the integration boundary across a large ecosystem of providers and optional packages.

The framework's modularity is its value, but each layer may normalize or reinterpret data. A check at one layer is safe only if later layers preserve the same meaning.

## 2. Threat model and attack-surface map

Agent security review should begin with **authority transitions**, not only public HTTP endpoints. The attacker may be a remote user, malicious retrieved content, a compromised MCP server, a model provider response, prompt injection, or an untrusted serialized artifact. Whether that input becomes a vulnerability depends on the application's configured boundary.

### 2.1 OpenClaw attack surfaces

| Surface | Attacker-influenceable material | Privileged sink | Main security controls |
|---|---|---|---|
| Channels and gateway APIs | messages, commands, attachments, session requests | agent turns and administrative RPCs | authentication, sender policy, owner checks, gateway scopes |
| Model context | user text, fetched content, quoted messages, tool output | model-generated tool calls | tool profiles, system policy, content handling |
| Tools | paths, URLs, process arguments, node selectors | filesystem, browser, network, host and node actions | tool policy, sandboxing, path checks, SSRF checks |
| Host execution | shell source text and working directory | OS processes with gateway/node privileges | exec allowlist, ask policy, approval binding, command analysis and rendering |
| Workspace | model-created or modified files | later command inputs and application state | workspace policy, sandbox, mutable-file binding |
| Plugins and skills | installed code and instructions | gateway process and tool surface | trusted installation and explicit enablement |
| Paired nodes | routed commands and device capabilities | remote host resources | pairing, capability advertisement, node-side approval |

For shell execution, the critical review question is: **Can the shell derive a more powerful program than the authorization layer approved?** High-value transformations include quoting, expansion, globbing, arithmetic, redirection, shell wrappers, interpreters, response files, and mutable file operands.

### 2.2 LangChain attack surfaces

| Surface | Attacker-influenceable material | Privileged sink | Main security controls |
|---|---|---|---|
| Prompts and templates | template text, variables, nested prompt configuration | formatter execution and model input | format selection, template validation, sandboxing |
| Serialization | JSON object graphs, constructor paths, kwargs, secret references | Python object construction and later method calls | class allowlists, namespace mappings, `init_validator` |
| Model output | messages, tool names, arguments, tool-call IDs | application tools | schema validation, middleware, application policy |
| Human-in-the-loop state | approvals, edits, rejections, checkpoint resumes | final dispatched tool call | interrupt schemas, stable identifiers, decision persistence |
| MCP adapters | target strings, paths, transport objects, server responses | network clients or local subprocesses | target validation, explicit transport selection |
| Provider integrations | provider-specific payloads and callbacks | credentials, remote APIs, local libraries | integration validation and dependency behavior |
| Loaders and retrievers | URLs, files, documents and metadata | network and filesystem access | SSRF/path controls and application sandboxing |

For LangChain, the recurring review question is: **Does a value keep the same type, identity, and interpretation after validation?** Dangerous transitions include dict-to-model coercion, raw string-to-transport inference, model call-to-review record mapping, serialization-to-constructor conversion, and framework-to-dependency delegation.

## 3. OpenClaw finding one: post-parse synthesis of `test -v`

### The intended invariant

OpenClaw classifies `test`, `[`, `:`, `cd`, `false`, `pwd`, and `true` as safe POSIX builtins. It already contains a special guard for `test -v` because Bash can evaluate an array subscript in its operand and execute nested command substitution. The classifier rejects a segment when its parsed argv contains an exact `-v` token.

The invariant is reasonable but too narrow:

> If the parser does not see `-v`, the shell must not be able to create `-v` before `test` interprets its operands.

### The semantic gap

The harmless proof creates a workspace file named `-v` and submits this Bash command:

```bash
test $'\0\''?v "a[\$(uname>&2)]"
```

The authorization parser sees an ANSI-C-quoted token plus a glob-like suffix, not an exact `-v`. The renderer's simplified quote-state scanner also misses the later expansion source. OpenClaw therefore reports:

```text
analysisOk = true
allowlistSatisfied = true
segmentSatisfiedBy = safeBuiltins
```

Bash then applies transformations the policy did not model:

1. ANSI-C decoding and NUL removal change the first operand.
2. Pathname expansion matches the prepared `-v` filename.
3. `test` receives `-v`, activating Bash's variable-existence predicate.
4. Bash evaluates the array subscript in the second operand.
5. The harmless `uname` command substitution runs.

The security check approves representation **A**, but the builtin receives representation **B**.

### Why this is a boundary bypass

The model-facing agent can create an ordinary file in its workspace and request an exec command. Neither capability alone grants arbitrary host execution when the operator configured an empty executable allowlist plus approval-on-miss. The command is positively classified as a safe builtin and bypasses the intended approval step.

This is distinct from a trusted operator deliberately opening a shell. It is a path from model-controlled workspace state and command text across an explicit host-exec guardrail.

### Repair direction

Matching one parsed token is insufficient when shell expansion can synthesize that token. A safer design would either:

- reject all dynamic constructs in `test` and `[` operands on the approval-free path;
- evaluate only a closed grammar of literal predicate operands; or
- execute a structured predicate implementation without passing the original text back to a general shell.

Regression tests should execute the authorized result under the real supported shells. Parser-only tests cannot prove semantic equivalence.

## 4. OpenClaw finding two: hidden command reconstruction in arithmetic expansion

### The intended invariant

For safe builtins other than `test`, [`isSafeBuiltinSegment()` returns true without examining operands](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/src/infra/exec-safe-builtins.ts#L45-L52). The source comment states the underlying assumption: trusted builtins must not re-evaluate their operands as shell grammar.

That assumption overlooks expansion performed by Bash **before the builtin receives its arguments**.

### The semantic gap

The harmless proof uses `:` and legacy `$[...]` arithmetic expansion:

```bash
: "$[ x[$'\x24\x28printf OC_ARITH_RCE >&2;printf 0\x29'] ]"
```

The ANSI-C bytes decode to a command-substitution expression only during shell evaluation. OpenClaw does not see a literal `$(`, and the dynamic-argument detector recognizes `$(` and `$((...))`-style fragments only insofar as they match its risk text pattern; it does not block the legacy `$[...]` carrier. Because `:` is a safe builtin, the renderer preserves the original shell source.

Bash then:

1. decodes the numeric ANSI-C escapes;
2. enters legacy arithmetic evaluation;
3. recursively evaluates the resulting array-subscript text; and
4. runs the reconstructed command substitution.

The proof printed only `OC_ARITH_RCE`, but the substituted command text is attacker-controlled.

### Why this is not the first bug twice

This chain does not use `test`, `[`, `-v`, pathname expansion, NUL removal, or a prepared file. It exploits the more general assumption that a “safe” builtin makes arbitrary shell-expanded operands safe. The command executes before `:` receives its final argument.

### Repair direction

- Treat both modern and legacy arithmetic expansion as blocking on approval-free paths.
- Do not treat the absence of literal metacharacters before ANSI-C decoding as proof that they cannot exist at execution time.
- Restrict `:`, `true`, and `false` to zero arguments when they satisfy authorization. Their arbitrary expanded operands add little operational value.
- Preserve structured expansion provenance through planning and rendering instead of rescanning raw text with a second partial parser.

## 5. LangChain finding one: nested Jinja appears after deserialization validation

### The intended invariant

LangChain's [`default_init_validator`](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/core/langchain_core/load/load.py#L220-L267) rejects `template_format="jinja2"` because Jinja templates can execute Python-relevant behavior. The `Reviver` applies that validator before instantiating allowlisted serialized constructors.

The intended invariant is:

> With the default validator active, `load()` and `loads()` must not return an object graph containing an active Jinja prompt created from the manifest.

### The semantic gap

The bypass places a plain dictionary in `FewShotPromptWithTemplates.example_prompt`. That field is typed as [`PromptTemplate`](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/core/langchain_core/prompts/few_shot_with_templates.py#L28-L49).

The phases are:

1. The recursive JSON reviver sees no LangChain constructor marker in the nested dictionary.
2. It leaves the dictionary unchanged and never calls `default_init_validator` for that value.
3. The outer allowlisted `FewShotPromptWithTemplates` constructor runs.
4. Pydantic coerces the dictionary into a real `PromptTemplate`.
5. The resulting nested prompt has `template_format="jinja2"` even though the default validator was active.
6. [`FewShotPromptWithTemplates.format()`](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/core/langchain_core/prompts/few_shot_with_templates.py#L125-L170) calls the nested prompt's formatter.

The validated input graph and constructed runtime graph are not the same graph.

### Demonstrated impact

The local proof used only the core object allowlist and did not disable the validator. During one `format()` call, the nested Jinja template invoked public methods on an otherwise allowed object, wrote attacker-controlled bytes into a temporary Python import path, triggered a lazy import, and created a harmless marker file.

Important preconditions remain:

- an application deserializes an attacker-controlled manifest using `core` objects;
- it later formats the resulting prompt;
- a directory on `sys.path` is writable; and
- the lazy import target has not already been imported.

LangChain's current loader documentation already warns that broad `core` or `all` object modes are unsafe for untrusted manifests. This finding is narrower: a specific default security validator promises to reject Jinja templates, but post-validation type coercion recreates the forbidden object.

### Repair direction

Validate the **fully constructed object graph**, not just explicit constructor dictionaries. When the default validator is active, recursively reject resulting prompt objects whose format is Jinja. Regression cases should cover plain dictionaries nested in typed Pydantic fields, including `example_prompt`, `prefix`, and `suffix`.

## 6. LangChain finding two: an HTTP target becomes a local subprocess

### The intended invariant

`MCPAdapter` narrows a raw string target to HTTP(S). Its source explains why: FastMCP tests a string as a filesystem path before treating it as a URL, so an existing `.py` or `.js` path can launch a subprocess. LangChain's [`_validate_url_target()`](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/langchain_v1/langchain/mcp/adapter.py#L72-L122) parses the input with Pydantic `AnyUrl` and allows only the `http` and `https` schemes.

The invariant is explicit:

> A raw string accepted as an MCP target addresses a network server; local execution requires an explicit `Path`, transport, or configuration object.

### The semantic gap

The string below has two valid interpretations:

```text
http:payload.py
```

- Pydantic accepts it as a URL with scheme `http`.
- POSIX accepts it as an ordinary relative filename.
- NTFS can represent it as an alternate data stream path.

After validation, [`MCPAdapter` passes the unchanged raw string to `FastMCPClient`](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/langchain_v1/langchain/mcp/adapter.py#L190-L200). FastMCP's path-first inference wins, selecting `PythonStdioTransport`. Connecting the client executes the local script before the expected MCP handshake fails.

The proof confirmed:

```text
target = http:payload.py
transport = PythonStdioTransport
guard_bypassed = true
marker = LANGCHAIN_MCP_RCE
```

### Preconditions and severity

This is not fileless code execution. An attacker must control the MCP target and cause a matching script path to exist in the working directory—for example through an upload, writable agent workspace, generated file, or archive extraction. The vulnerability is the interpretation conflict that turns a value explicitly accepted as network-only into a local subprocess target.

### Repair direction

Do not validate a raw string and then hand that same ambiguous string to another inference engine. Construct an explicit HTTP transport, or require a hierarchical URL with a host and pass a typed/normalized value that cannot enter FastMCP's path inference branch.

## 7. LangChain finding three: an empty ID cancels a human edit

### The intended invariant

[`HumanInTheLoopMiddleware`](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/langchain_v1/langchain/agents/middleware/human_in_the_loop.py#L397-L413) pauses gated tool calls so a reviewer can approve, edit, reject, or respond. Batched mode is the default. A human edit should replace the model-proposed action before the tool runs.

The security invariant is:

> Once a reviewer edits a gated call, only the edited action retains execution authority.

### The semantic gap

The batched path rebuilds tool calls and stores edited actions in a dictionary keyed by tool-call ID. The relevant condition is:

```python
if decision["type"] == "edit" and (edited_id := revised_tool_call.get("id")):
    edited_tool_calls[edited_id] = decision["edited_action"]
```

Elsewhere, an empty string is accepted as an ID rather than treated as missing. But `""` is false in Python, so the edited action is not added to `hitl_edited_tool_calls`. The revised call remains in the message while the wrapper lacks the state needed to substitute the reviewer's action. The model's original arguments reach the tool.

The harmless proof proposed a marker-writing shell command, simulated a reviewer replacing it with `print(12345)`, and confirmed:

```text
stored_edits = {}
executed = [original marker-writing command]
marker = LANGCHAIN_HITL_RCE
```

### Why this matters

Human review is often the final policy layer in front of consequential tools. A model or provider controls the tool-call ID. In default batched mode, an empty ID can cause a visible reviewer edit to fail open, silently restoring the untrusted action.

This is not merely an audit-log mismatch. The wrong command reaches the execution sink.

### Repair direction

Use an identity check, not truthiness:

```python
edited_id = revised_tool_call.get("id")
if decision["type"] == "edit" and edited_id is not None:
    edited_tool_calls[edited_id] = decision["edited_action"]
```

More broadly, normalize and validate call identifiers once, require stable non-ambiguous identities at the review boundary, and persist a terminal relationship between the original proposal and the approved replacement.

## 8. The common mechanism: semantic drift after validation

The findings can be reduced to one table:

| Finding | What the control validates | What actually executes | Transformation that changes meaning |
|---|---|---|---|
| OpenClaw `test -v` | parsed argv without an exact `-v` | Bash `test -v` plus evaluated subscript | ANSI-C decoding, NUL removal, pathname expansion |
| OpenClaw arithmetic | safe builtin `:` without visible `$(` | reconstructed command substitution | numeric escape decoding and recursive arithmetic evaluation |
| LangChain nested Jinja | explicit serialized constructors | Pydantic-created nested Jinja prompt | post-validation dict-to-model coercion |
| LangChain MCP | string parsed with HTTP scheme | local Python subprocess transport | dependency's path-first inference |
| LangChain HITL | reviewer decision attached to a call | original model action | empty identifier dropped by truthiness check |

Three patterns deserve special attention in future agent audits.

### 8.1 Parser differentials are authorization bugs when one parser gates another

Shells, URL parsers, path libraries, serializers, schema validators, and dependency inference engines implement different grammars. If parser A authorizes a value that parser B later executes, the system needs semantic equivalence—not merely successful parsing by both.

### 8.2 Type coercion is code, not plumbing

Pydantic and similar systems can create live objects, apply defaults, run validators, and normalize identity after an outer security check. Security validation must cover the final runtime object graph.

### 8.3 Human approval requires durable identity and fail-closed state

A review UI is only as strong as the mapping from proposal to decision to dispatched action. Missing, empty, duplicate, regenerated, or position-dependent IDs are security-relevant. An edit or rejection must consume the original proposal's authority exactly once.

## 9. Defensive design recommendations

### For shell authorization systems

1. Prefer structured execution (`executable` plus literal argv) over accepting and then replaying shell source.
2. When shell syntax is necessary, use one grammar and preserve its AST/provenance through authorization and rendering.
3. Treat quote decoding, arithmetic, globbing, substitution, redirection, and wrapper payloads as capability-bearing transformations.
4. Keep safe-builtin grammars narrow and operand-aware.
5. Test the final rendered command under every supported shell, with negative controls.

### For agent frameworks and adapters

1. Validate final typed objects, not only source dictionaries.
2. Replace ambiguous inference with explicit transport and execution types.
3. Normalize at the boundary, then pass the normalized value onward.
4. Bind human decisions to stable, non-empty identities and persist terminal decision state.
5. Test cross-layer contracts with the real dependency versions, not mocks that reproduce only one interpretation.

### For application developers

1. Treat model output, retrieved content, MCP data, and serialized manifests as untrusted even when the user is authenticated.
2. Run high-impact tools with least privilege and a constrained working directory.
3. Keep human approval meaningful by showing exact normalized arguments and preventing post-review transformation.
4. Separate agent workspaces from import paths, secrets, and trusted executable/configuration directories.
5. Pin and test dependency behavior at adapter boundaries.

## 10. Methodology and limitations

The review combined:

- source tracing from untrusted input to privileged sink;
- explicit trust-boundary comparison against each project's security documentation;
- differential reasoning across parser, type, and dependency layers;
- harmless local dynamic proofs against the stated commits;
- positive and negative controls where available; and
- public duplicate searches across issues, pull requests, and advisories.

The work does **not** establish how every downstream application configures these components. Severity depends on reachable input, tool authority, sandboxing, filesystem layout, shell choice, and deployment policy. “Zero-day” here means no exact public disclosure was found at research time; it does not guarantee the maintainers have never received a private report.

## Conclusion

The deepest lesson is not “shells are dangerous” or “validate model output.” It is that agent frameworks are chains of interpreters. A value may be parsed as shell text, normalized as a URL, coerced into a Python model, indexed by a tool-call ID, and finally executed somewhere else.

Every security control makes a claim about meaning. That claim remains valid only if later layers cannot silently change the meaning.

For OpenClaw, the highest-value work is reducing the distance between the command representation that is authorized and the one Bash executes. For LangChain, it is making types, transports, and decision identities explicit and stable across framework boundaries. Both projects benefit from the same test philosophy: **authorize one representation, execute that exact representation, and fail closed when equivalence cannot be proven**.

## Primary sources

- [OpenClaw security policy and trust model](https://github.com/openclaw/openclaw/blob/main/SECURITY.md)
- [OpenClaw safe-builtin classifier](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/src/infra/exec-safe-builtins.ts)
- [OpenClaw authorization planner](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/src/infra/exec-authorization-plan.ts)
- [OpenClaw authorization renderer](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/src/infra/exec-authorization-render.ts)
- [LangChain repository overview](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/README.md)
- [LangChain deserializer and default Jinja validator](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/core/langchain_core/load/load.py)
- [LangChain typed few-shot prompt](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/core/langchain_core/prompts/few_shot_with_templates.py)
- [LangChain MCP adapter](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/langchain_v1/langchain/mcp/adapter.py)
- [LangChain human-in-the-loop middleware](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/langchain_v1/langchain/agents/middleware/human_in_the_loop.py)
- [LangChain security reporting page](https://github.com/langchain-ai/langchain/security)
