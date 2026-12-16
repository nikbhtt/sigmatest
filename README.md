# sigmatest

Unit tests for detection rules. Write a Sigma-style rule, list a few log events it **must** catch and a few it **must not**, and `sigmatest` runs them in CI like any other test suite. It also lints rules and scans a JSONL log, so you can see what a rule would have fired on before you ship it to the SIEM.

Detection engineers usually find out a rule is broken when it stays silent during a real incident, or when it floods the queue on day one. Testing rules the same way we test code catches both earlier.

## What it does

- **`sigmatest test`**: runs `match` / `no_match` cases for every rule and reports failures by name. Also flags rules with no tests, rules tested on one side only, selections that are never true in any test event (usually a typo in a field name), and tests that point at a rule id that no longer exists. Writes JUnit XML for CI test reports.
- **`sigmatest lint`**: unused selections, conditions that reference undefined selections, missing ATT&CK tags or descriptions.
- **`sigmatest scan`**: runs all rules over a JSONL log and counts hits per rule.

Supported rule features: field maps (AND), lists of maps (OR), keyword lists, value lists (OR), `*` / `?` wildcards (case-insensitive), dotted field paths for nested JSON (`userIdentity.type`), `null` for missing fields, conditions with `and` / `or` / `not` / parentheses / `1 of x*` / `all of them`, and the modifiers `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `gt`, `gte`, `lt`, `lte`, `exists`.

It is a testing tool, not a full Sigma backend: it does not convert rules to SIEM queries, and correlation rules and field mappings are out of scope.

## Install and run

```bash
pip install -e .[test]
sigmatest lint examples/rules
sigmatest test examples/rules --tests examples/rule_tests --junit rule-tests.xml
python examples/make_events.py examples/events.jsonl
sigmatest scan examples/rules examples/events.jsonl
```

Exit codes: `0` all good, `1` a test failed (or lint found problems), `2` a rule or test file could not be read.

## Writing a test

```yaml
# examples/rule_tests/linux_ssh_root_login.yml
rule: 7f0c2a10-5b1e-4c55-9e0a-1a2b3c4d5e06
match:
  - name: root from the internet
    event:
      program: sshd
      message: 'Accepted publickey for root from 198.51.100.23 port 51122 ssh2'
      src_ip: 198.51.100.23
no_match:
  - name: root from management subnet
    event:
      program: sshd
      message: 'Accepted publickey for root from 10.20.4.7 port 40022 ssh2'
      src_ip: 10.20.4.7
```

A case can also be a bare event without `name`/`event`.

## Example output

The repo ships 8 example rules (Windows process creation, Linux sshd, AWS CloudTrail) with 32 test cases:

```
$ sigmatest test examples/rules --tests examples/rule_tests
rules: 8  tested: 8  cases: 32  passed: 32  failed: 0
ATT&CK techniques covered: 8 (T1053.005, T1059.001, T1078.003, T1078.004, T1098, T1105, T1505.003, T1562.008)
result: OK
```

A failing case (here, a test showing the rule misses `-add`, which `net` also accepts) looks like this:

```
rules: 8  tested: 8  cases: 33  passed: 32  failed: 1
FAIL 7f0c2a10-5b1e-4c55-9e0a-1a2b3c4d5e04 match[2] 'net.exe with -add instead of /add': should match
ATT&CK techniques covered: 8 (...)
result: FAILED
```

Scanning a generated log of 2,000 events with 8 planted attacks finds exactly those 8 and nothing else:

```
$ sigmatest scan examples/rules examples/events.jsonl
events: 2000  rules: 8  rules with hits: 8
      1  [medium] AWS console login without MFA  (lines 1760)
      1  [high] Certutil used to download a file  (lines 569)
      1  [critical] CloudTrail logging stopped or trail deleted  (lines 204)
      ...
```

## Use it in CI

```yaml
- run: pip install sigmatest
- run: sigmatest lint rules/
- run: sigmatest test rules/ --tests rule_tests/ --require-tests --junit rule-tests.xml
```

## Layout

```
sigmatest/modifiers.py   value matching and modifiers
sigmatest/condition.py   condition parser (and/or/not, 1 of, all of)
sigmatest/rule.py        rule loading and selections
sigmatest/testing.py     test runner, coverage checks, lint, scan
sigmatest/report.py      text, JSON and JUnit output
examples/                8 rules, their tests, and a log generator
tests/                   pytest suite
```

## License

MIT
