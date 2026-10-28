# Source analysis for the private OpenClaw and LangChain article

> Embargoed research note. Keep this repository private. Two OpenClaw findings were submitted as private advisories; the three LangChain reports remain pending submission through the required Intigriti form.

## Research baseline

| Project | Inspected revision | Runtime evidence |
|---|---|---|
| OpenClaw | `ac0ca14148a7a30ff700e41b9d90b4b33a57f85f` | Both findings dynamically confirmed; the arithmetic proof was reconfirmed with supported Node `v24.16.0` |
| LangChain | `facf2788ae1f60c62f2397d15698237c405a5f05` | All three proofs reproduced on Python 3.13 |
| FastMCP | `4.1.4` installed for the LangChain MCP proof | Path-first transport inference confirmed in source and at runtime |

Primary-source links are pinned to the inspected commits.

## OpenClaw

### Structure and execution model

OpenClaw is a local-first assistant runtime and control plane, not only an SDK. A long-lived Gateway owns channel/provider connections, exposes typed WebSocket and HTTP interfaces, routes sessions, streams agent activity, and coordinates clients and paired nodes. See the [architecture overview](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/docs/concepts/architecture.md#L8-L44).

The repository separates several functional planes:

- `src/`: Gateway, agent runtime, tools, policy, approvals, channels, sessions, and production infrastructure.
- `apps/`: platform clients and applications.
- `extensions/`: optional channel, integration, and plugin surfaces.
- `packages/`: reusable packages shared by the runtime and applications.
- `ui/`: Control UI.
- `docs/`: operator, architecture, tool, and security documentation.
- `test/`, `qa/`, and adjacent test files: unit, integration, and end-to-end coverage.

The agent loop receives a message, prepares workspace/context/skills, invokes the model, executes requested tools, streams events, and persists the transcript. The Gateway resolves the session and calls the embedded runtime; events are bridged back to clients. See [agent loop lines 9–24](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/docs/concepts/agent-loop.md#L9-L24) and [lines 84–94](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/docs/concepts/agent-loop.md#L84-L94).

### Trust model

One Gateway is one trusted-operator boundary. OpenClaw does not promise adversarial multi-tenant isolation inside a shared Gateway, and a person able to modify Gateway host state or configuration is trusted. Exec approvals are operator guardrails, not an OS sandbox. See the [trust model](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/docs/gateway/security/trust-model.md#L11-L21).

The model remains untrusted: the documented defensive order is identity, capability restriction, then model behavior. See [trust model lines 71–79](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/docs/gateway/security/trust-model.md#L71-L79). The two confirmed findings cross an approval/allowlist guardrail; they are not claims that intentional operator shell access is a vulnerability.

### Exec authorization mechanism

The command path is multi-stage:

1. Explain shell text into commands, spans, and risks.
2. Build an authorization plan.
3. Resolve each segment against allowlists, safe binaries, safe builtins, or other trusted sources.
4. Render an authorized command.
5. Execute the rendered source through the real host shell.

The resolver can mark a segment `safeBuiltins` ([allowlist resolver](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/src/infra/exec-approvals-allowlist.ts#L543-L576)). The safe set includes `:`, `cd`, `false`, `pwd`, `test`, and `true`; only `test` and `[` receive a special operand check, which rejects an exact parsed `-v` token ([safe builtins](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/src/infra/exec-safe-builtins.ts#L4-L63)).

The dynamic-argument detector recognizes several expansions but not legacy `$[...]` arithmetic expansion ([authorization plan](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/src/infra/exec-authorization-plan.ts#L185-L236)). The renderer applies a simplified quote-state scan and preserves safe builtins as shell source ([authorization renderer](https://github.com/openclaw/openclaw/blob/ac0ca14148a7a30ff700e41b9d90b4b33a57f85f/src/infra/exec-authorization-render.ts#L30-L75)). Bash then performs its own decoding and recursive expansions.

### Attack surface

| Surface | Untrusted or semi-trusted input | Sensitive effect | Primary control |
|---|---|---|---|
| Channels and gateway | messages, attachments, sender identity, RPCs | agent turns, session and administrative actions | authentication, pairing, sender and owner rules |
| Model boundary | prompts, retrieved content, model tool calls | requests to privileged tools | tool policy, sandbox, approvals |
| Host execution | shell text, argv, cwd, referenced files | OS process execution and host mutation | allowlist, ask policy, approval binding, rendering |
| Workspace | model-created files and configuration | later command inputs and durable state | sandboxing, path and workspace policy |
| Browser and network | URLs and page content | SSRF, authenticated actions, credential use | network and browser isolation controls |
| Plugins, hooks, skills | installed code and instructions | in-process Gateway authority | trusted installation and enablement |
| Paired nodes | commands and device actions | remote host, camera, screen, location | pairing and node-local policy |

### Finding A: post-parse `test -v` synthesis

The classifier checks for an exact parsed `-v` operand. The proof creates a workspace file named `-v`, then combines ANSI-C decoding, NUL removal, and pathname expansion so Bash constructs `-v` only after authorization. Bash subsequently evaluates an attacker-controlled array subscript in the predicate operand.

The model can write an ordinary workspace file, but that does not grant arbitrary host process execution. The chain converts the workspace capability into an exec-approval bypass. The policy reported `analysisOk`, `allowlistSatisfied`, and `safeBuiltins`, then Bash produced the harmless `uname` output.

Repair direction: use a closed literal grammar for predicate operands or reject all dynamic constructs in approval-free `test`/`[` commands. Test the rendered command under the real shell.

### Finding B: ANSI-C reconstruction in legacy arithmetic expansion

The `:` builtin is accepted without operand inspection. Numeric ANSI-C escapes hide command-substitution metacharacters inside `$[...]`, a legacy arithmetic form not recognized by the dynamic-argument check. Bash decodes the bytes and recursively evaluates the resulting array-subscript text before `:` receives its argument.

This chain uses no `test`, `-v`, glob, NUL, or prepared file. The proof was accepted as `safeBuiltins` and produced only the `OC_ARITH_RCE` marker.

Repair direction: block all arithmetic expansion on approval-free shell paths, preserve decoding provenance, and consider zero-argument-only authorization for `:`, `true`, and `false`.

## LangChain

### Structure and execution model

LangChain is an embeddable Python framework for agents and LLM applications. It composes models, tools, prompts, middleware, serialization, provider integrations, and LangGraph workflows. See the [repository overview](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/README.md#L22-L68).

The repository's principal packages are:

- `libs/core`: `langchain-core` protocols, messages, prompts, runnables, serialization, and shared primitives.
- `libs/langchain_v1`: actively maintained high-level agents, middleware, MCP integration, and application-facing APIs.
- `libs/langchain`: compatibility and legacy high-level surfaces.
- `libs/partners`: provider-specific integrations.
- `libs/standard-tests`: shared conformance tests for integrations.
- `libs/text-splitters` and `libs/model-profiles`: focused supporting packages.

`create_agent()` constructs a LangGraph state graph that loops between a model node and tool node until a stop condition. Middleware nodes can inspect or modify model requests, state, tools, and tool-call requests. See [`create_agent()`](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/langchain_v1/langchain/agents/factory.py#L892-L915) and the [graph construction](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/langchain_v1/langchain/agents/factory.py#L1610-L1786).

### Attack surface

| Surface | Ambiguous or untrusted material | Sensitive effect |
|---|---|---|
| Model responses | tool names, arguments, IDs, structured output | tool dispatch and state changes |
| Tools and integrations | arguments, credentials, external responses | shell, filesystem, network, database, and cloud actions |
| Middleware | tool requests, state, resume decisions | approval, filtering, retry, and routing |
| Prompt templates | template source, variables, format selection | formatter evaluation and model input |
| Deserialization | constructors, kwargs, nested typed fields, secret references | live Python objects and later behavior |
| MCP adapters | raw targets, paths, transports, server tools | network connections or local subprocesses |
| Checkpoints and resume | persisted state, thread IDs, interrupt answers | replay and continuation of authority |
| Partner packages | provider-specific inputs and dependency behavior | remote calls and credential use |

### Finding C: nested Jinja after validator execution

The default loader validator rejects explicit constructors with `template_format="jinja2"` ([validator](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/core/langchain_core/load/load.py#L220-L267)). A plain nested dictionary has no LangChain constructor marker and is left unchanged. When the outer `FewShotPromptWithTemplates` is constructed, Pydantic coerces that dictionary into its typed `PromptTemplate` field ([field definition](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/core/langchain_core/prompts/few_shot_with_templates.py#L19-L50)). The forbidden prompt therefore appears after the validator returns and is later formatted.

The proof used the core allowlist with the validator enabled, wrote controlled bytes into a temporary import path through allowed public methods, triggered a lazy import, and created a harmless marker.

Repair direction: validate the fully constructed object graph, including objects produced by Pydantic coercion.

### Finding D: MCP URL/path interpretation conflict

`_validate_url_target()` accepts strings that Pydantic parses with an `http` or `https` scheme, but `MCPAdapter` then passes the original raw string to FastMCP ([adapter validation and handoff](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/langchain_v1/langchain/mcp/adapter.py#L72-L122)). FastMCP checks an existing `.py` or `.js` path before its HTTP branch.

`http:payload.py` is both an accepted opaque URL and a legal POSIX relative filename. The Windows proof used the equivalent NTFS alternate-stream path. FastMCP selected `PythonStdioTransport` and executed the harmless marker script before the MCP handshake failed.

The attacker must control the target and arrange the matching local script path. This is not fileless execution.

Repair direction: construct an explicit HTTP transport or pass a normalized typed value that cannot re-enter raw-string path inference.

### Finding E: empty tool-call ID drops a human edit

Human-in-the-loop middleware pauses gated calls for approval, editing, rejection, or response. Batched mode is the default ([middleware contract](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/langchain_v1/langchain/agents/middleware/human_in_the_loop.py#L397-L413)).

The per-call path treats only `None` as missing, so an empty string remains a valid call ID. The batched path stores edits only when `revised_tool_call.get("id")` is truthy ([batched decision path](https://github.com/langchain-ai/langchain/blob/facf2788ae1f60c62f2397d15698237c405a5f05/libs/langchain_v1/langchain/agents/middleware/human_in_the_loop.py#L826-L860)). An empty ID therefore discards the edited-action record. The tool wrapper receives the original model action.

The proof simulated a reviewer replacing a marker-writing command with harmless output. The stored edit map was empty and the original marker command executed.

Repair direction: define one ID contract and check `is not None` rather than truthiness if empty IDs are valid. Add a real batched-mode end-to-end test through the tool handler.

## Cross-project synthesis

| Finding | Representation checked | Representation executed | Drift |
|---|---|---|---|
| OpenClaw `test -v` | parser argv and raw quote scan | Bash-expanded predicate | dangerous token appears after authorization |
| OpenClaw arithmetic | safe builtin and incomplete expansion risks | Bash recursive arithmetic evaluation | hidden metacharacters appear later |
| LangChain Jinja | explicit serialized constructors | Pydantic-created object graph | forbidden object appears after validation |
| LangChain MCP | Pydantic URL | FastMCP raw-string inference | string changes semantic domain |
| LangChain HITL | reviewer decision and empty ID | truthiness-based edit lookup | valid identity is treated as absent |

The general rule is: **authorize the object that will actually execute**.

- Normalize once and preserve typed provenance.
- Validate after every coercion capable of creating runtime objects.
- Prefer structured argv and closed grammars to shell-source prediction.
- Define identity validity independently of truthiness.
- Test through the actual point of effect: real shell, transport, object construction, and tool handler.
