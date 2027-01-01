# The Zeek log the capture reader is tested on

`conn.log` is a real Zeek conn.log, not a hand-written one: Zeek's own test baseline for
`testing/btest/Baseline/opt.basic/conn.log` in the [zeek/zeek](https://github.com/zeek/zeek)
repository at commit `13366d62d5eff903623ccc9bd00491f438098b85`.

- source: `https://raw.githubusercontent.com/zeek/zeek/13366d62d5eff903623ccc9bd00491f438098b85/testing/btest/Baseline/opt.basic/conn.log`
- sha256: `ef8a120837353df085c41045653a3563a96fbff2575a0bad7dd492d73d6a360a`
- 22 fields, 34 rows, tab separated, with `-` unset cells

One thing to know before reading it: Zeek's `btest` normalises timestamps to `XXXXXXXXXX.XXXXXX`
in its baselines, so the `ts` column is shaped like a Zeek timestamp but is not a real one.
Every other field is the value Zeek produced. `tools/capture_check.py` verifies the sha256
before it uses the file, so a swapped fixture fails rather than passes quietly.
