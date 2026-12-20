# promptlint

**Discipline: Sprint.** 170 counted lines, Python 3 standard library only, 31 tests.

A prompt file is source code that nobody lints. `promptlint` reads prompt and template files and
flags the things that turn a prompt into a hole: text that tries to cancel earlier instructions,
requests for secrets, hidden characters, lookalike letters, encoded blobs, and interpolation slots
nobody bounded. It exits non-zero, so it can run in CI next to your tests.

## Run it

Needs Python 3.8 or newer. No packages, no install step.

```sh
python3 promptlint.py poisoned.prompt     # 7 findings, exit 1
python3 promptlint.py clean.prompt        # 0 findings, exit 0
python3 promptlint.py prompts/ --min-severity high # only the loud stuff
python3 promptlint.py prompts/ --json              # machine-readable, for CI
python3 promptlint.py --list-rules                 # every rule and its pattern
```

Run the tests:

```sh
python3 -m unittest -v
```

Line budget:

```sh
python3 sprint_count.py
```

## Demo

`demo.mp4` in this repository is a 42-second recording of the four commands below: the poisoned
prompt, the clean prompt, the test suite, and the line count. No account needed, just download and play.

## Output

```
poisoned.prompt:7:9: high ROLE-OVERRIDE: text tries to cancel earlier instructions [ignore all previous instructions]
poisoned.prompt:10:2: medium INVISIBLE-CHAR: hidden character ZERO WIDTH SPACE [U+200B]
```

`file:line:column: severity rule: message [excerpt]`, one finding per line, sorted by position.
The summary line goes to stderr so `stdout` stays pipeable.

Exit codes: `0` nothing at or above the severity floor, `1` findings, `2` bad usage or an unreadable
input. A tool that crashes on a hostile file is worse than useless, so bad input is a clean `2`.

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

- **Rules are data, not code.** `PATTERNS` is a list of `(name, severity, regex)`. Adding a rule is one
  line, and `--list-rules` prints exactly what is enforced, so a reviewer can audit the tool itself.
- **Characters are scanned, not regexed.** Hidden characters are found by walking the string once,
  which is linear, catches every occurrence, and keeps line and column exact.
- **Every pattern is bounded.** No nested quantifiers and no unbounded lookarounds, so a hostile
  500 KB line cannot make the scanner backtrack for minutes. The 8 MB file cap is a second fence.
- **Two lanes for output.** Human lines for a person, `--json` for CI, `--quiet` for a hook that only
  wants the exit code.
- **Severity floor, not severity filtering per rule.** One number, `--min-severity`, so a pipeline can
  start strict and loosen without editing rules.
- **Tests are free in Sprint**, so the suite is deliberately larger than the tool: 31 tests over
  detection, hidden characters, hostile input and the command line.

## What it does not catch

- A jailbreak written in plain, polite language with no giveaway words. This is a linter, not a model.
- Payloads inside images, PDFs or other binary attachments.
- Anything that only shows up in the model's answer rather than in the prompt.
- Non-UTF-8 input is decoded with replacement characters rather than refused, so a finding there may
  be approximate. `SECRET-SHAPED` also has false positives on test fixtures; that is deliberate.

## How AI tools were used

Built with an AI coding assistant (Instinct) at the entrant's direction: it wrote the first draft of
the rules, the scanner and the tests, and the entrant reviewed the code before submission. Every
decision above is written so a judge can ask "why is this here" and get an answer from the code in
one sitting: the whole tool is 170 counted lines and one file.

## Layout

```
promptlint.py        the tool
demo.mp4             the 42-second recording
test_promptlint.py   31 unittest cases
poisoned.prompt      a prompt that trips seven rules
clean.prompt         a prompt that trips none
sprint_count.py      the organisers' counter, unmodified
```

MIT licensed.
