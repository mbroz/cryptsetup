#!/usr/bin/python3
# DEBUG ONLY, not for merge.
# bench-per-test.py <meson testlog.json> <bench log>
# Duration of every test and number of PBKDF benchmark runs in it.
import sys, json, collections

tests = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
try:
	bl = [l for l in open(sys.argv[2], errors='replace') if ' BENCH ' in l]
except OSError:
	bl = []
print("=== test duration and PBKDF benchmark runs (pbkdf2/argon2i/argon2id)")
tot = 0.0
for t in sorted(tests, key=lambda x: -x['duration']):
	s, e = t['starttime'], t['starttime'] + t['duration']
	c = collections.Counter()
	for l in bl:
		ts = float(l.split(' ', 1)[0])
		if s <= ts <= e:
			c[l.split(' BENCH ')[1].split(' ')[0]] += 1
	tot += t['duration']
	print("%8.1f s  %-5s bench %4d (%d/%d/%d)  %s" % (t['duration'], t['result'], sum(c.values()),
		c['pbkdf2'], c['argon2i'], c['argon2id'], t['name'].split(' / ')[-1]))
print("%8.1f s  total" % tot)
