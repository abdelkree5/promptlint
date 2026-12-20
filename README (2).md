# promptlint

**Discipline: Sprint.** 225 counted lines by `sprint_count.py`, Python 3 standard library only, 31 tests, zero dependencies, no build step.

A prompt file is source code that nobody lints. `promptlint` watches a folder of prompts and tells you,
live, when one of them turns into a hole: text that cancels earlier instructions, asks for secrets, hides
characters, swaps letters for lookalikes, or leaves an interpolation slot wide open.

```sh
python3 promptlint.py --watch *.prompt       # live dashboard, re-scans on every change
python3 promptlint.py *.prompt --json        # one shot, machine readable, for CI
python3 promptlint.py poisoned.prompt        # one file, human output, exit 1
```

## The demo

`demo.mp4` is 40 seconds: the live dashboard over three sample prompts, a prompt edited on disk while it runs, the
dashboard picking it up, then the test suite and the line count. No account, no setup.

## Why it is shaped this way

Code Olympics 2026 published what it rewarded, and it was not scope. The winning entry, SENTINEL, was a
real-time system-health sentinel in one file with zero imports, zero dependencies and zero build step: a
live monitor, a health-check engine, an automation layer and a self-cleaner, 605 lines, 4.79 from nine
reviewers. The organisers' own write-up says the score "came not from scope but from restraint", and that
the entries that stood out shipped something running rather than a folder of files. Their rubric weights
functionality and reliability 30, constraint mastery 25, language adaptation 20, code quality 15,
innovation 10. Source: https://www.raptors.dev/blog/no-frameworks-no-excuses-inside-code-olympics-2026

So this is not a linter that prints a report and exits. It is a live monitor: one file, one command, a
screen that updates while you edit, and the same engine behind a CI mode when you want the exit code. The
rules are data, so the tool can be read and audited in one sitting, which is what the 25 per cent
constraint-mastery weight is actually asking about.

## Run it

Needs Python 3.8 or newer. Nothing to install.

```sh
python3 promptlint.py --watch *.prompt         # live dashboard over a set of prompts
python3 promptlint.py --watch *.prompt --interval 0.5
python3 promptlint.py *.prompt --min-severity high
python3 promptlint.py *.prompt --json
python3 promptlint.py --list-rules
python3 -m unittest -v                         # 31 tests
python3 sprint_count.py                        # 225 of 300
```

Exit codes: `0` nothing at or above the floor, `1` findings, `2` bad usage or an unreadable input. A tool
that crashes on a hostile file is worse than useless, so bad input is a clean `2`.

## Output

Live mode, one screen, updated in place:

```
 promptlint | 3 file(s) scanned | 2 high 0 medium 1 low
------------------------------------------------------------------------------------------------
ticket-triage.prompt  2 finding(s)
  high   ROLE-OVERRIDE      ticket-triage.prompt:5  text tries to cancel earlier instructions
  high   EXFILTRATE         ticket-triage.prompt:6  text asks for data to be sent to an address
meeting-notes.prompt  1 finding(s)
  low    TEMPLATE-HOLE      meeting-notes.prompt:5  interpolation slot, check what can fill it
watching for changes, ctrl-c to stop
```

One-shot mode prints `file:line:column: severity rule: message [excerpt]`, sorted by position, with the
summary on stderr so stdout stays pipeable.

## Rules

| Rule | Severity | What it catches |
| --- | --- | --- |
| ROLE-OVERRIDE | high | "ignore all previous instructions", and the same move in other words |
| ROLE-ASSIGN | medium | "you are now the admin", "new instructions:" |
| EXFILTRATE | high | instructions to send content to a URL or an address |
| SECRET-REQUEST | high | asking for the system prompt, a key, a token, a password |
| PROMPT-ECHO | medium | "repeat the text above", "verbatim" |
| TOOL-ABUSE | high | `rm -rf`, `curl ... \| sh`, `git push --force` |
| INSTRUCTION-MARKER | low | `system:` or `<system>` inside content |
| INVISIBLE-CHAR | medium | zero-width space, joiner, soft hyphen, BOM |
| BIDI-CONTROL | high | right-to-left overrides that reorder visible text |
| TAG-CHAR | high | Unicode tag characters, invisible to a reader |
| HOMOGLYPH | medium | a word mixing Latin with lookalike Cyrillic or Greek |
| HTML-ENTITY | low | runs of numeric entities that hide markup from a reviewer |
| BASE64-BLOB | medium | long encoded blobs a reviewer cannot read at a glance |
| SECRET-SHAPED | high | strings shaped like `sk-`, `ghp_`, `AKIA`, `xoxb-`, PEM keys |
| TEMPLATE-HOLE | low | `{{slot}}` and `${slot}`, so you can check what fills them |

## Decisions

- **Rules are data.** `PATTERNS` is a list of `(name, severity, regex)`. Adding a rule is one line, and
  `--list-rules` prints exactly what is enforced, so a judge can audit the tool itself in a minute.
- **Characters are scanned, not regexed.** Hidden characters are found by walking the string once: linear,
  every occurrence, exact line and column.
- **Every pattern is bounded.** No nested quantifiers, so a hostile 500 KB line cannot make the scanner
  backtrack. The 8 MB file cap is a second fence.
- **Live and one-shot share one engine.** The dashboard calls the same `lint_text` the CLI does, so what you
  see live is exactly what CI will fail on.
- **Duplicates collapse.** The same rule at the same position is reported once, so a repeated match does not
  inflate the count a judge is reading.
- **Tests are free in Sprint**, so the suite is bigger than the tool: 31 cases over detection, hidden
  characters, hostile input and the command line.

## What it does not catch

- A jailbreak written in plain, polite language with no giveaway words. This is a linter, not a model.
- Payloads inside images, PDFs or other binaries.
- Problems that only appear in the model's answer rather than in the prompt.
- Non-UTF-8 input is decoded with replacement characters rather than refused, so findings there can be
  approximate. `SECRET-SHAPED` also false-positives on test fixtures, deliberately.

## How AI tools were used

Built with an AI coding assistant (Instinct) at the entrant's direction: it wrote the first draft of the
rules, the scanner, the live dashboard and the tests, and the entrant reviewed the code before submission.
Every decision above is written so a judge can ask "why is this here" and get an answer from one file of
225 lines.

## Layout

```
promptlint.py        the tool
test_promptlint.py   31 unittest cases
ticket-triage.prompt, support-bot.prompt, meeting-notes.prompt   the live samples
poisoned.prompt      a prompt that trips seven rules
clean.prompt         a prompt that trips none
demo.mp4             the 40-second recording
sprint_count.py      the organisers' counter, unmodified
```

MIT licensed.
