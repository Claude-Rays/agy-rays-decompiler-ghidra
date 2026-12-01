# Agy-Rays Decompiler for Ghidra

**Decompile a function with the models of the Antigravity CLI (Gemini, Claude...), from the disassembly and Ghidra's own decompiler.** A Ghidra extension that gives the model both views of a function, the annotated listing and the C of Ghidra's decompiler, and returns readable C.

Agy-Rays is a fork of [*Claude-Rays Decompiler for Ghidra*](https://github.com/Claude-Rays/claude-rays-decompiler-ghidra) that runs the queries through the [Antigravity CLI](https://antigravity.google) (`agy`) instead of the Claude Code CLI. Because Gemini's safety filters block vulnerability-discovery prompts, Agy-Rays keeps only the decompiler (`Decompile`), leaving out the vulnerability-analysis and patch commands of Claude-Rays (and the security assessment of the Diaphora-ng diff API). Everything else (context collector, decompiler prompt, validation, cache, views) is the same, and both extensions can be installed side by side.

> **Note:** So far the extension has only been tested on Windows, with Ghidra 12.1.4 and 12.2. The GUI was tested on x86/x64 binaries; the instruction facts of the other processors were checked headless on small ARM, AArch64, MIPS, RISC-V and PowerPC functions.

It is the sibling of [Agy-Rays Decompiler for IDA Free/Pro](https://github.com/Claude-Rays/agy-rays-decompiler-idafree), with the same validation and cache. The difference is the input: in IDA Free there is no decompiler a plugin can use, so the IDA plugin works from the disassembly alone; in Ghidra the decompiler is always there, so this extension also gives the model its C. It is also the engine behind the diff of pseudo-code in [Diaphora-ng for Ghidra](https://github.com/Claude-Rays/diaphora-ng-ghidra).

## Motivation

The idea came while designing an IDA Free version of [aidapal](https://github.com/atredispartners/aidapal), the plugin by Atredis Partners that sends the decompiled code of a function to a local model trained for the task and gets back a name, a comment and variable names. That was two years ago, with a model trained for one job. Why not use what today's large models can do instead, and go one step further: let them write the C itself? In Ghidra, it gets both the disassembly and the C of Ghidra's own decompiler to work from.

It is also the opposite of the MCP servers for disassemblers, such as [ida-free-mcp](https://github.com/0xshlomil/ida-free-mcp). Those connect the disassembler to the model: the model drives it through tools and decides what to look at. Agy-Rays Decompiler connects the model to the disassembler: the extension collects the context of one function deterministically, asks the model for one thing (decompile it), validates the answer against the program and shows it in a Ghidra view, next to Ghidra's decompiler.

### What you give up

- **The reverser's own work.** In Ghidra, understanding a function usually means renaming functions, variables and structures, retyping and commenting in the decompiler until the code reads well, and Ghidra keeps all of it. Here the model does that step in one go: you get higher-level code, with the names, types and structures the model chose, instead of building them yourself.
- **The view is read-only.** You cannot rename or retype in it. You can still follow the code: a double-click on a callee opens its own view, Shift+double-click and a double-click on a line jump to the listing. What you rename or retype in the program is part of the context of the next query (also through Ghidra's C); a cached result whose callees were renamed is marked `STALE`, and *Regenerate* picks up the new names. The only thing the extension writes back is the summary, as the function comment, when you ask for it.

### Not an act of faith

- The output is **plausible, not proven**. The model reconstructs the C from the listing and Ghidra's draft; the validator checks calls, basic blocks and addresses against the program, not the semantics. Treat the code as a strong hypothesis to confirm in the listing, especially on hostile binaries, which can also try to mislead the model.
- The disassembly, Ghidra's C and the names in the program **leave your machine** (see [Privacy and quota](#privacy-and-quota)).

## What it does

- **Decompile from both views.** The extension collects the function's context from the program: the listing annotated by basic block with exact instruction facts, the stack frame, callees, call sites, data and types, and **the C of Ghidra's decompiler as a draft**, each line tagged with the address of its first instruction. The model, through the Antigravity CLI, takes the structure and data flow from the draft and the facts from the listing, which wins when they disagree, and writes C without Ghidra's artifacts (`unaff_`, `CONCAT`, `uVar3`...). The answer opens in a colored, navigable view, next to Ghidra's decompiler. See [Context modes](#context-modes) for the other two inputs (listing only, or the draft first).
- **Validate.** The model tags every statement with the address of its first instruction (`/*0x401020*/`). The extension checks those addresses against the program: missing calls, basic blocks without code and addresses outside the function become warnings in the header of the view. The same addresses let you jump from any line to the listing. The view hides them by default.
- **Other processors.** x86/x64 get exact instruction facts from the mnemonics; the other processors get the same kinds of facts computed from the p-code. That path is much less tested (see the note above).
- **Cache.** Results are stored in the program, so each function is queried once. Open views are reopened from the cache with the program.
- **Diff of two versions.** A Ghidra service lets [Diaphora-ng for Ghidra](https://github.com/Claude-Rays/diaphora-ng-ghidra) ask for both versions of a changed function, decompiled and aligned in one query, with the list of changes.

## Requirements

- Ghidra 12.2+ and the JDK it runs on (25+).
- The [Antigravity CLI](https://antigravity.google) (`agy`), installed and signed in: run `agy` once in a terminal and sign in with your Google account. Tested with CLI 1.5.20.
- A Google account, the only account the extension needs.
- An Antigravity plan: the queries count against the model quota of your plan (`agy /usage`). No credential is stored by the extension: it runs the `agy` CLI, which uses your own sign-in.

## Build & install

```bat
set GHIDRA_INSTALL_DIR=C:\path\to\ghidra_12.2_PUBLIC
gradlew.bat buildExtension
```

The Gradle wrapper downloads Gradle the first time. The extension zip lands in `dist\` (`ghidra_12.2_PUBLIC_<date>_agyrays-ghidra.zip`).

To install it: in the Ghidra project window, *File > Install Extensions*, **+**, pick the zip, and restart Ghidra. In the CodeBrowser, enable **AgyRaysPlugin** when Ghidra offers the new plugins, or in *File > Configure* (package *Agy-Rays Decompiler*). The console shows `Agy-Rays Decompiler for Ghidra <version> by ClaudeMonkey (...)` when it loads.

A prebuilt zip only installs on the Ghidra version it was built for; for another version, build it with that Ghidra.

## Usage

In the Listing or in Ghidra's decompiler: right-click > *Agy-Rays Decompiler > Decompile*, or **Ctrl+Alt+F5** (change it in *Edit > Tool Options > Key Bindings*). The main menu *Agy-Rays Decompiler* has the same commands for the function at the cursor.

The view *Agy-Rays Decompiler: &lt;function&gt;* opens at once and shows the status. While the model works, a task dialog says which function is being decompiled and with which model; its **Cancel** kills the query. A query usually takes from a few seconds to a couple of minutes, depending on the size of the function and on the model.

| Where | Actions |
|---|---|
| Listing / decompiler | `Decompile` (Ctrl+Alt+F5, uses the cache), `Other model/<model>` (ignores the cache), `Decompile with context/<mode>` (ignores the cache), `Show collected context` (prints to the console what would be sent, without sending anything), `Cancel`, `Settings` |
| Agy-Rays Decompiler view | `Regenerate` (ignores and replaces the cached result), `Regenerate with other model/<model>`, `Decompile with context/<mode>`, `Apply summary as function comment` (asks before replacing an existing comment; undoable), `Copy code`, `Cancel`, `Settings` |
| Main menu *Agy-Rays Decompiler* | `Decompile the current function`, `Show collected context`, `Settings` |

![The view of a decompiled function, next to Ghidra's decompiler](screenshots/decompile.png)

An example of a `Decompile` query, from the command to the view:

![Decompiling a function with Agy-Rays Decompiler](screenshots/decompile.gif)

**Navigation:**
- **Double-click on another function** (qualified or templated C++ names too) opens its view: from the cache, or with a new query.
- **To the listing:** thunks and imports go there, and so does any **Shift+double-click**.
- **Elsewhere:** a double-click on a data item jumps to it; anywhere else on a line, to that line's address, or to the address of the closest line above that has one.

**Persistence:** the cache is a string property map of the program (one JSON per function, saved with the program). The open views are remembered in the program's user data and reopened from the cache when the program is opened again; nothing is queried.

### Context modes

*Settings > Context*, or one function with *Decompile with context*:

| Mode | What is sent of the function |
|---|---|
| `listing` | The disassembly annotated with the instruction facts only, without Ghidra's C. |
| `listing + Ghidra's C` (default) | The same, plus the C of Ghidra's decompiler as a draft (data flow, merged variables, structure), each line with the address of its first instruction. The prompt tells the model that the listing wins when they disagree, and not to copy the artifacts (`unaff_`, `CONCAT`, ...). |
| `Ghidra's C + plain listing` | The draft first and the listing without facts or listings of small callees: smaller, faster, less faithful. |

Ghidra's C is left out when it is larger than the listing, when it does not fit in the context budget, or when Ghidra's decompiler fails: the result is then made from the listing alone, and the view header says why. The cached result remembers its mode, and the view header says which one.

### The view header

```c
// Agy-Rays Decompiler: C reconstructed by Gemini 4 Neon (gemini-4-neon, effort medium, 2026-11-30 19:20) from the disassembly and the C of Ghidra's decompiler. ...
// Usage: 6382 input / 367 output tokens (216 thinking), counted against your Antigravity plan quota.
// Context asked by the model: 1 extra round(s).
// WARNING: ...      validator warnings
// UNCERTAIN 0x...:  doubts declared by the model itself
// STALE: ...        the names of the called functions changed since the result was generated
```

## Settings

Kept in Ghidra's user preferences (keys `agyrays.*`):

- **Antigravity CLI path:** `agy` by default, looked up in `PATH` and in `%LOCALAPPDATA%\agy\bin` (where the installer puts it); or a full path.
- **Default model:** **gemini-4-neon** (Gemini 4 Neon, effort `medium`), from the catalog in `core/Models.java`; *Extra models* takes IDs that are not in it (`agy models` lists the ones your account can use). The `Other model` menus offer both.
- **Effort:** `auto` uses the catalog default of each model, or a forced level from `low` to `max`, lowered to the highest level the model accepts. For a model outside the catalog whose ID already names an effort (`...-high`), `--effort` is not passed.
- **Context:** the [context mode](#context-modes).
- **Timeout** per answer (300 s), **max instructions** (1500), **context budget** (60000 characters).
- **Verbose:** full input and output, section sizes, token usage and `need_more` rounds in the console.
- **Show address annotations** in the view (off by default).
- **Keep the Antigravity conversations** of the queries (off by default): off deletes the conversation of each query when it ends (`agy conversations clean`), so they do not pile up in `agy conversations list`.

### Models

The built-in catalog (the first one is the default):

| ID | Name | Efforts | Auto effort |
|---|---|---|---|
| `gemini-4-neon` | Gemini 4 Neon | low, medium, high, xhigh | medium |
| `gemini-4-carbon` | Gemini 4 Carbon | low, medium, high | medium |
| `gemini-4-hydrogen` | Gemini 4 Hydrogen | low, medium, high, xhigh | high |
| `claude-opus-5-5` | Claude Opus 5.5 | low, medium, high | medium |
| `claude-sonnet-5-5` | Claude Sonnet 5.5 | low, medium, high | high |

Other models of your account can be added in *Extra models*.

## How it works

| File | Role |
|---|---|
| `program/Collector.java` | Context: header, stack frame (with register arguments), listing annotated by basic block (successors, kind, loops from dominators), switches, called functions (with the listing of small unnamed ones), call sites, data and types. Budget trimming and the `need_more` requests, in which the model asks for more context. |
| `program/Cfg.java` | Basic blocks, dominators and natural loops. |
| `program/InsnFacts.java` | x86/x64 facts: signedness of conditional jumps with their flag setter, size and extension of memory accesses, calls (`noreturn`, indirect, through import pointer, result used or ignored, tail calls), constants. Other processors: the same kinds of facts from the p-code (`LOAD`/`STORE` sizes and extensions, flow types, result registers of the calling convention, delay slots). |
| `program/PcodeCondition.java` | The relation of a conditional branch on any processor: its condition followed back through the flags to one or two values, evaluated on test values and matched against `signed <`, `unsigned >=`, `==`, `float <`, bit tests; a fact only when exactly one relation matches. |
| `program/ArchInfo.java` | Stack pointer, preserved, result, argument and return address registers, and flags, from the language and the compiler spec. |
| `program/GhidraC.java` | The C of Ghidra's decompiler for the context: one statement per line, each with the address of its first instruction. |
| `core/InsnTable.java` | Mnemonic tables, with no Ghidra dependency. |
| `core/Backend.java`, `core/AgyProcess.java`, `core/Prompts.java` | The `agy` call: stream-json in and out, the prompt written to stdin, the system prompt in a custom agent (`%TEMP%\agyrays\.agents\agents\agyrays-<hash>\agent.md`) whose only tool is `finish`, which delivers the structured output of the JSON schema; the conversation deleted afterwards, process tree killed on cancel, usage and model from the CLI events. |
| `program/Validator.java` | Missing calls, uncovered blocks (trivial blocks and expression pieces exempt), annotations outside the function or not on an instruction. |
| `program/Cache.java` | Cache in the program; dropped when the bytes change, stale when the callee names change. |
| `program/Decompilation.java` | The rounds (up to 2 `need_more` rounds, 5 requests each), validation and cache. |
| `program/PairDiff.java` | The diff of two versions for Diaphora-ng, cache `Agy-Rays Decompiler diff`. |
| `core/CodeShaper.java`, `core/CodeNav.java`, `ui/*` | Annotations out and indentation rebuilt, the view, highlighting, navigation, actions and settings. |
| `api/AgyRaysService.java` | The API for other extensions. |

## API for Diaphora-ng

The extension provides the Ghidra service `org.agyrays.ghidra.api.AgyRaysService`:

```java
int    apiVersion();                                  // 1
String diffFunctions(String requestJson);             // Swing thread: modal task dialog with Cancel
String diffFunctions(Program program, String requestJson, TaskMonitor monitor);  // any thread
```

Diaphora-ng finds it at run time by class name, so neither extension needs the other to build. The request and the response are the JSON of the IDA plugin's [C API](https://github.com/Claude-Rays/agy-rays-decompiler-idafree#c-api): version A is a function of the tool's current program (`"a": {"ea": "0x..."}`), version B comes in the request (`blocks`, `calls`, `constants`... from Diaphora's export), plus `a_is_new`, `asm_diff` and `force`. The response has `old` / `new` (with `code` as written and `lines` shaped, with the address of each line), `changes`, `warnings`, `model`, `effort`, `usage` (`input_tokens`, `output_tokens`, `thinking_tokens`, and `cost_usd`, always 0, kept for compatibility), `cached`; `"ok": false` and `error` on failure or cancel.

## Privacy and quota

The disassembly of the function, Ghidra's C of it, its context and the names in the program leave your machine and go to Google through the Antigravity CLI (and to the model provider, e.g. Anthropic for the Claude models): do not use the extension on binaries you may not share.

Each decompilation, and each `need_more` round, is a full query against the model quota of your Antigravity plan. Thanks to the cache, each function is queried once.

## License

Agy-Rays Decompiler is released under the Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
