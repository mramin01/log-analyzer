# Log Analyzer

A dependency-free Python tool that turns raw SSH authentication logs into an
actionable security summary: who is brute-forcing your server, which usernames
they target, when the attacks happen, and which errors keep repeating.

## Why

In monitoring/NOC work, the first question during an incident is often
"what do the logs say?". This tool answers it in one command instead of a
chain of `grep | awk | sort | uniq -c` pipelines.

## Features

- Top source IPs by failed SSH logins (brute-force candidates)
- Most targeted usernames (`root`, `admin`, ...)
- Failed vs. accepted logins per hour
- Most frequent `ERROR` / `CRITICAL` / `FATAL` messages
- Optional JSON and CSV export for reporting or further processing
- Python 3.9+ standard library only — nothing to install

## Usage

```bash
python3 log_analyzer.py /var/log/auth.log
python3 log_analyzer.py sample/auth.log --json report.json --csv report.csv
```

## Sample output

Run it against the bundled synthetic sample (`sample/auth.log`, 138 lines):

```
Failed logins   : 120
Accepted logins : 8

Top IPs by failed SSH logins (brute-force candidates):
  203.0.113.45     77
  198.51.100.23    28
  192.0.2.99       15

Logins per hour (failed / accepted):
  02:00     54 / 0
  03:00     48 / 0
  04:00     18 / 0
  09:00      0 / 8
```

The pattern is a textbook overnight brute-force: 120 failures between
02:00–04:00 from three IPs, zero successes, then legitimate logins at 09:00.

> All sample data is synthetic (documentation IP ranges 192.0.2.0/24,
> 198.51.100.0/24, 203.0.113.0/24). No real logs are included.

## Roadmap

- [ ] Apache/Nginx access-log mode (top 404s, top clients)
- [ ] `--since` time filtering
- [ ] Threshold alert exit code for cron/monitoring integration

## License

MIT
