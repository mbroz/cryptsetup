#!/usr/bin/python3
# DEBUG ONLY, not for merge.
# trace-summary.py <trace> [bench log] [line offset]
# Summary of a bash xtrace log with PS4='+@${EPOCHREALTIME} ${LINENO}: '
import sys, re, collections

trace = sys.argv[1]
bench = sys.argv[2] if len(sys.argv) > 2 else None
off = int(sys.argv[3]) if len(sys.argv) > 3 else 0

ACTIONS = ('reencrypt', 'luksFormat', 'open', 'close', 'luksOpen', 'luksClose', 'luksDump',
	'luksAddKey', 'luksKillSlot', 'status', 'repair', 'resize', 'token', 'luksChangeKey',
	'luksHeaderBackup', 'luksHeaderRestore', 'luksSuspend', 'luksResume', 'config',
	'isLuks', 'luksUUID', 'luksRemoveKey', 'convert', 'luksErase')

ev = []
for l in open(trace, errors='replace'):
	m = re.match(r'^(\++)@(\d+\.\d+) (\d+): (.*)', l)
	if m:
		ev.append((float(m.group(2)), int(m.group(3)) - off, m.group(4).strip(), len(m.group(1))))
if len(ev) < 2:
	print("no trace data")
	sys.exit(0)

total = ev[-1][0] - ev[0][0]
print("=== TRACE SUMMARY: total %.1f s, %d commands" % (total, len(ev)))

def key(cmd):
	w = cmd.split()
	if not w:
		return '?'
	k = w[0].split('/')[-1]
	if k == 'cryptsetup':
		a = [x for x in w[1:] if x in ACTIONS]
		k = 'cryptsetup ' + (a[0] if a else '?')
	return k

# sections
sec = []
for t, ln, c, d in ev:
	m = re.match(r"^echo (?:-n )?'?(\[\d+\][^']*)", c)
	if m and d == 1:
		sec.append((t, m.group(1)))
print("=== time per section")
for i, (t, name) in enumerate(sec):
	e = sec[i + 1][0] if i + 1 < len(sec) else ev[-1][0]
	n = sum(1 for x in ev if t <= x[0] < e)
	nc = sum(1 for x in ev if t <= x[0] < e and key(x[2]).startswith('cryptsetup'))
	print("%7.1f s  %6d cmds %5d cryptsetup  %s" % (e - t, n, nc, name[:70]))
if sec:
	print("%7.1f s  before the first section" % (sec[0][0] - ev[0][0]))

agg = collections.defaultdict(lambda: [0.0, 0])
lines = collections.defaultdict(lambda: [0.0, 0, ''])
single = []
for a, b in zip(ev, ev[1:]):
	dt = b[0] - a[0]
	k = key(a[2])
	agg[k][0] += dt
	agg[k][1] += 1
	g = lines[(a[1], k)]
	g[0] += dt
	g[1] += 1
	g[2] = a[2]
	single.append((dt, a[1], a[2]))

print("=== time per command type (time until the next traced command)")
for k, (s, n) in sorted(agg.items(), key=lambda x: -x[1][0])[:30]:
	print("%8.1f s %5.1f%%  x%-6d avg %7.3f  %s" % (s, 100 * s / total, n, s / n, k))

print("=== slowest single commands")
for dt, ln, c in sorted(single, reverse=True)[:50]:
	print("%7.2f s  L%-5d %s" % (dt, ln, c[:160]))

print("=== time per script line")
for (ln, k), (s, n, c) in sorted(lines.items(), key=lambda x: -x[1][0])[:50]:
	print("%7.2f s  x%-4d L%-5d %s" % (s, n, ln, c[:150]))

print("=== sleep commands")
sl = collections.defaultdict(lambda: [0.0, 0])
for dt, ln, c in single:
	if c.split() and c.split()[0] == 'sleep':
		sl[(ln, c)][0] += dt
		sl[(ln, c)][1] += 1
for (ln, c), (s, n) in sorted(sl.items(), key=lambda x: -x[1][0])[:20]:
	print("%7.2f s  x%-4d L%-5d %s" % (s, n, ln, c))

if bench:
	try:
		bl = [l.rstrip() for l in open(bench, errors='replace') if ' BENCH ' in l]
	except OSError:
		bl = []
	t0, t1 = ev[0][0], ev[-1][0]
	ts = [x[0] for x in ev]
	import bisect
	per = collections.defaultdict(lambda: [0, ''])
	kinds = collections.Counter()
	cnt = 0
	for l in bl:
		t = float(l.split(' ', 1)[0])
		if t < t0 or t > t1:
			continue
		cnt += 1
		kinds[l.split(' BENCH ')[1].split(' ')[0]] += 1
		# last top level cryptsetup command started before the benchmark
		i = bisect.bisect_right(ts, t) - 1
		while i > 0 and not key(ev[i][2]).startswith('cryptsetup'):
			i -= 1
		g = per[(ev[i][1], key(ev[i][2]))]
		g[0] += 1
		g[1] = ev[i][2]
	print("=== PBKDF benchmark runs during the test: %d %s" % (cnt, dict(kinds)))
	byk = collections.Counter()
	for (ln, k), (n, c) in per.items():
		byk[k] += n
	for k, n in byk.most_common():
		print("%6d  %s" % (n, k))
	print("=== PBKDF benchmark runs per script line")
	for (ln, k), (n, c) in sorted(per.items(), key=lambda x: (-x[1][0], x[0][0]))[:80]:
		print("x%-4d L%-5d %s" % (n, ln, c[:150]))
