# cmdicheck

Audit code for the shapes behind OS command injection: `shell=True`,
dynamic `os.system`, interpolated `exec` templates, shell-enabled
spawns, concatenation inside command calls, `os.popen`, curl-piped-to-
shell installers, and self-declared examples.

## Run

Node 20+, no dependencies:

```sh
node bin/cmdicheck.js check <file>
node bin/cmdicheck.js check <file> --json --fail-on-high
node bin/cmdicheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| D001 | high | `shell=True` |
| D002 | high | `os.system(` with `+` / `%` / `.format` / f-string on the line |
| D003 | high | `` exec(`...${...}`) `` template |
| D004 | medium | `spawn(..., shell: true)` |
| D005 | medium | `exec/spawn/system/popen/run(... + ...)` |
| D006 | medium | `os.popen(` |
| D007 | low | `curl ... \| sh` / `\| bash` |
| D008 | low | file declares itself an example |

`#`/`//` comments and `cmdicheck:ignore` exempt line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/cmdicheck.js check examples/sloppy.js
score=88 high=1 medium=0 low=1 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (argv calls stay
silent, commented lines stay silent), multi-finding aggregation,
scoring and formatting.

## Limits

- Reads text with line-scoped regexes — no command runs, no shell
  starts, no host is touched.
- Cannot track data flow across assignments, or what sandboxing the
  runtime already applies.
- A clean report means no obvious injection shape, not "execution is
  safe".

## License

MIT
