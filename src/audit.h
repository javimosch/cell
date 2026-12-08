/* audit.h — the evidence record: one JSONL line per execution, written by the
 * host-side parent after the jail is reaped. Included by shim.h after config.h.
 *
 * Design rules:
 *  - best-effort: an audit failure warns on stderr but never changes the run;
 *  - complete: failed launches are recorded too — a denied launch is evidence;
 *  - secret-aware: environment VALUES never appear (they are the secret
 *    carrier), only key names; argv is recorded whole because a command line
 *    is already visible in shell history and ps on the same trust domain;
 *  - append-only: one open(O_APPEND) + one write(), so concurrent cells
 *    interleave at line granularity at worst.
 */

/* JSON string escaping into a caller buffer. Returns bytes written, or -1 if
   the buffer was too small (the caller sizes generously and treats a record
   that does not fit as an audit failure, never a partial line). */
static long cell_jesc(char *out, long cap, const char *s) {
	long n = 0;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		char tmp[8];
		const char *rep = NULL;
		switch (*p) {
		case '"': rep = "\\\""; break;
		case '\\': rep = "\\\\"; break;
		case '\n': rep = "\\n"; break;
		case '\r': rep = "\\r"; break;
		case '\t': rep = "\\t"; break;
		default:
			if (*p < 0x20) {
				snprintf(tmp, sizeof tmp, "\\u%04x", *p);
				rep = tmp;
			}
		}
		if (rep) {
			long l = (long)strlen(rep);
			if (n + l >= cap) return -1;
			memcpy(out + n, rep, (size_t)l);
			n += l;
		} else {
			if (n + 1 >= cap) return -1;
			out[n++] = (char)*p;
		}
	}
	return n;
}

/* FNV-1a 64 over the canonical policy serialization. A config fingerprint for
   answering "did these two runs execute under the same policy?" — not a
   security primitive. */
static unsigned long long cell_fnv1a(const char *s, unsigned long long h) {
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		h ^= *p;
		h *= 1099511628211ULL;
	}
	return h;
}

static unsigned long long cell_policy_hash(void) {
	unsigned long long h = 1469598103934665603ULL;
	char canon[8192];
	snprintf(canon, sizeof canon, "net=%d;sec=%d;cg=%d;sw=%d;pids=%ld;mem=%ld;host=%s;wd=%s;",
		cell_cfg.net, cell_cfg.seccomp, cell_cfg.cgroup, cell_cfg.strict_writes,
		cell_cfg.pids_max, cell_cfg.mem_max, cell_cfg.hostname, cell_cfg.workdir);
	h = cell_fnv1a(canon, h);
	if (cell_cfg.cpu_milli > 0) {
		/* only when set, so existing policy hashes stay the same */
		snprintf(canon, sizeof canon, "cpu=%ld;", cell_cfg.cpu_milli);
		h = cell_fnv1a(canon, h);
	}
	for (int k = 0; k < cell_cfg.nbinds; k++) {
		struct cell_bind *b = &cell_cfg.binds[k];
		snprintf(canon, sizeof canon, "b=%s>%s:%d;", b->src, b->dst, b->rw);
		h = cell_fnv1a(canon, h);
	}
	for (int k = 0; k < cell_cfg.nenvs; k++) {
		/* key only, never the value */
		char key[256];
		snprintf(key, sizeof key, "%s", cell_cfg.envs[k]);
		char *eq = strchr(key, '=');
		if (eq) *eq = 0;
		snprintf(canon, sizeof canon, "e=%s;", key);
		h = cell_fnv1a(canon, h);
	}
	for (int k = 0; k < cell_cfg.nargs; k++) {
		snprintf(canon, sizeof canon, "a=%s;", cell_cfg.argv[k]);
		h = cell_fnv1a(canon, h);
	}
	return h;
}

/* mkdir -p for the directory part of a file path, best-effort. */
static void cell_mkdirp_for(const char *file) {
	char dir[CELL_PATH];
	snprintf(dir, sizeof dir, "%s", file);
	char *slash = strrchr(dir, '/');
	if (!slash) return;
	*slash = 0;
	for (char *p = dir + 1; *p; p++) {
		if (*p == '/') {
			*p = 0;
			mkdir(dir, 0755);
			*p = '/';
		}
	}
	mkdir(dir, 0755);
}

/* Append one JSON object field pair with an escaped string value. */
static long cell_jstr(char *out, long cap, long n, const char *key, const char *val, int comma) {
	if (comma) {
		if (n + 1 >= cap) return -1;
		out[n++] = ',';
	}
	int l = snprintf(out + n, (size_t)(cap - n), "\"%s\":\"", key);
	if (l < 0 || n + l >= cap) return -1;
	n += l;
	long e = cell_jesc(out + n, cap - n, val);
	if (e < 0) return -1;
	n += e;
	if (n + 1 >= cap) return -1;
	out[n++] = '"';
	return n;
}

/* --- tamper-evident chaining (see chain.h for the design) ---------------- */

/* Extract the 64-hex chain value of the last chained line in the audit file.
   Reads backwards from the tail; a line counts as chained when it ends with
   `,"chain":"<64hex>"}` — the write format below. Writes the hex into out
   (65 bytes); writes 64 zeros when the file is empty or the last line is
   unchained (legacy pre-chain records — verification applies the same rule,
   so mixed logs are continuous by construction). */
static void cell_chain_tail(int fd, char out[65]) {
	memset(out, '0', 64);
	out[64] = 0;
	off_t end = lseek(fd, 0, SEEK_END);
	if (end <= 0) return;
	long span = end < 8192 ? (long)end : 8192;
	char tail[8193];
	if (lseek(fd, end - span, SEEK_SET) < 0) return;
	if (read(fd, tail, (size_t)span) != span) return;
	tail[span] = 0;
	/* find the last newline-terminated line */
	char *nl = strrchr(tail, '\n');
	if (nl) *nl = 0;
	char *start = strrchr(tail, '\n');
	start = start ? start + 1 : tail;
	long len = (long)strlen(start);
	/* chained lines end with exactly: ,"chain":"<64hex>"} */
	if (len < 76) return;
	const char *marker = ",\"chain\":\"";
	const char *mc = start + len - 76;
	if (strncmp(mc, marker, 10) != 0) return;
	memcpy(out, mc + 10, 64);
	out[64] = 0;
}

/* Append one JSON line to the audit log with the chain field computed in,
   serialized with flock so concurrent cells can never fork the chain.
   line must be the full record text WITHOUT the closing newline and without
   a chain field; the field is inserted as the last member before '}'.
   Returns 0 or -1; failure semantics match the pre-chain write path. */
static int cell_audit_append_chained(const char *line) {
	if (cell_cfg.audit_path[0] == 0) return -1;
	cell_mkdirp_for(cell_cfg.audit_path);
	/* O_RDWR not O_WRONLY: the chain tail is read back through this same fd */
	int fd = open(cell_cfg.audit_path, O_RDWR | O_APPEND | O_CREAT, 0644);
	if (fd < 0) return -1;
	if (flock(fd, LOCK_EX) != 0) { close(fd); return -1; }

	char prev[65];
	cell_chain_tail(fd, prev);

	/* hash input: prevchainhex + record text without the chain field.
	   fixed-length hex makes the concatenation unambiguous. */
	CELL_SHA256_CTX ctx;
	uint8_t hash[32];
	cell_sha256_init(&ctx);
	cell_sha256_update(&ctx, (const uint8_t *)prev, 64);
	cell_sha256_update(&ctx, (const uint8_t *)line, strlen(line));
	cell_sha256_final(&ctx, hash);
	char chain[65];
	for (int i = 0; i < 32; i++) snprintf(chain + i * 2, 3, "%02x", hash[i]);
	chain[64] = 0;

	/* insert ,"chain":"..." before the final '}' */
	static char out[17000];
	long n = (long)strlen(line);
	if (n <= 0 || line[n - 1] != '}' || n + 90 >= (long)sizeof out) {
		flock(fd, LOCK_UN);
		close(fd);
		return -1;
	}
	long total = snprintf(out, sizeof out, "%.*s,\"chain\":\"%s\"}\n", (int)(n - 1), line, chain);
	int ok = write(fd, out, (size_t)total) == total ? 0 : -1;
	flock(fd, LOCK_UN);
	close(fd);
	return ok;
}

/* cell audit --verify, shim side: recompute the chain over a log file and
   print the verdict as JSON on stdout. Rules, matching the writer exactly:
   blank lines are skipped; a line ending in `,"chain":"<64hex>"}` is chained
   and must hash-match (prevchainhex + its text without the chain field),
   where prevchainhex is the chain of the nearest preceding chained line or
   64 zeros; unchained lines are counted and tolerated (legacy), but a file
   whose chained lines are continuous and correct verifies ok. */
static int cell_audit_verify(const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) {
		printf("{\"ok\":false,\"error\":\"cannot open %s\"}\n", path);
		return 1;
	}
	static char line[17000];
	char prev[65];
	memset(prev, '0', 64);
	prev[64] = 0;
	long lineno = 0, chained = 0, unchained = 0, bad = 0;
	while (fgets(line, (int)sizeof line, f)) {
		lineno++;
		long n = (long)strlen(line);
		while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
		if (n == 0) continue;
		if (n < 76) { unchained++; continue; }
		const char *marker = ",\"chain\":\"";
		const char *mc = line + n - 76;
		if (strncmp(mc, marker, 10) != 0) { unchained++; continue; }
		/* recompute over the text without the chain field */
		static char content[17000];
		snprintf(content, sizeof content, "%.*s}", (int)(n - 76), line);
		CELL_SHA256_CTX ctx;
		uint8_t hash[32];
		cell_sha256_init(&ctx);
		cell_sha256_update(&ctx, (const uint8_t *)prev, 64);
		cell_sha256_update(&ctx, (const uint8_t *)content, strlen(content));
		cell_sha256_final(&ctx, hash);
		char expect[65];
		for (int i = 0; i < 32; i++) snprintf(expect + i * 2, 3, "%02x", hash[i]);
		expect[64] = 0;
		if (strncmp(expect, mc + 10, 64) != 0) {
			if (!bad) bad = lineno;
		} else {
			memcpy(prev, mc + 10, 64);
			prev[64] = 0;
		}
		chained++;
	}
	fclose(f);
	if (bad)
		printf("{\"ok\":false,\"lines\":%ld,\"chained\":%ld,\"unchained\":%ld,\"first_bad_line\":%ld}\n",
			lineno, chained, unchained, bad);
	else
		printf("{\"ok\":true,\"lines\":%ld,\"chained\":%ld,\"unchained\":%ld,\"head\":\"%s\"}\n",
			lineno, chained, unchained, chained ? prev : "");
	return bad ? 1 : 0;
}

/* Write the audit record for one finished (or failed) launch.
 *   cg:       CELL_CG_* enforcement bitmask
 *   landlock: 0 off, 1 applied, 2 requested but unavailable
 *   proc:     1 fresh pid-ns proc, 2 bound outer proc (nested fallback)
 *   outcome:  exit status, or 256+sig for signaled, or -(stage) for setup fail
 *   dur_ms:   monotonic run duration
 */
static void cell_audit_write(int cg, int landlock, int proc_state, long outcome, long dur_ms) {
	if (cell_cfg.audit_path[0] == 0) return;

	static char buf[16384];
	long cap = (long)sizeof buf - 2;
	long n = 0;

	time_t t = time(NULL);
	struct tm tmv;
	gmtime_r(&t, &tmv);
	char ts[32];
	strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tmv);

	n += snprintf(buf + n, (size_t)(cap - n), "{\"type\":\"run\",\"ts\":\"%s\",\"v\":\"%s\",\"pid\":%ld,",
		ts, CELL_VERSION, (long)getpid());

	/* argv as a JSON array */
	n += snprintf(buf + n, (size_t)(cap - n), "\"argv\":[");
	for (int k = 0; k < cell_cfg.nargs; k++) {
		if (k) buf[n++] = ',';
		buf[n++] = '"';
		long e = cell_jesc(buf + n, cap - n, cell_cfg.argv[k]);
		if (e < 0) goto fail;
		n += e;
		buf[n++] = '"';
	}
	n += snprintf(buf + n, (size_t)(cap - n), "],");

	n += snprintf(buf + n, (size_t)(cap - n),
		"\"cwd\":\"%s\",\"net\":\"%s\",\"pids_max\":%ld,\"mem_max\":%ld,\"cpu_milli\":%ld,"
		"\"seccomp\":%s,\"strict_writes\":%s,",
		cell_cfg.workdir, cell_cfg.net == 2 ? "proxy" : cell_cfg.net ? "host" : "none",
		cell_cfg.pids_max, cell_cfg.mem_max, cell_cfg.cpu_milli,
		cell_cfg.seccomp ? "true" : "false",
		cell_cfg.strict_writes ? "true" : "false");

	/* binds array */
	n += snprintf(buf + n, (size_t)(cap - n), "\"binds\":[");
	for (int k = 0; k < cell_cfg.nbinds; k++) {
		struct cell_bind *b = &cell_cfg.binds[k];
		if (k) buf[n++] = ',';
		n += snprintf(buf + n, (size_t)(cap - n), "{\"src\":\"");
		long e = cell_jesc(buf + n, cap - n, b->src);
		if (e < 0) goto fail;
		n += e;
		n += snprintf(buf + n, (size_t)(cap - n), "\",\"dst\":\"");
		e = cell_jesc(buf + n, cap - n, b->dst);
		if (e < 0) goto fail;
		n += e;
		n += snprintf(buf + n, (size_t)(cap - n), "\",\"rw\":%s}", b->rw ? "true" : "false");
	}
	n += snprintf(buf + n, (size_t)(cap - n), "],");

	/* env key names only — values are the secret carrier and never recorded */
	n += snprintf(buf + n, (size_t)(cap - n), "\"env_keys\":[");
	for (int k = 0; k < cell_cfg.nenvs; k++) {
		if (k) buf[n++] = ',';
		buf[n++] = '"';
		for (const char *p = cell_cfg.envs[k]; *p && *p != '='; p++) {
			if (n >= cap) goto fail;
			buf[n++] = *p;
		}
		buf[n++] = '"';
	}
	n += snprintf(buf + n, (size_t)(cap - n), "],");

	/* enforcement outcomes, honestly */
	const char *cgs;
	if (!cell_cfg.cgroup) cgs = "disabled";
	else if (cg == CELL_CG_NONE) cgs = "unavailable";
	else {
		int want = 0;
		if (cell_cfg.pids_max > 0) want |= CELL_CG_PIDS;
		if (cell_cfg.mem_max > 0) want |= CELL_CG_MEM;
		if (cell_cfg.cpu_milli > 0) want |= CELL_CG_CPU;
		cgs = ((cg & want) == want) ? "enforced" : "partial";
	}
	const char *lls = landlock == 1 ? "applied" : landlock == 2 ? "unavailable" : "off";
	n += snprintf(buf + n, (size_t)(cap - n), "\"cgroup\":\"%s\",\"landlock\":\"%s\",\"proc\":\"%s\",",
		cgs, lls, proc_state == 2 ? "bound" : "fresh");

	if (cell_cfg.label[0]) {
		n += snprintf(buf + n, (size_t)(cap - n), "\"label\":\"");
		long e = cell_jesc(buf + n, cap - n, cell_cfg.label);
		if (e < 0) goto fail;
		n += e;
		n += snprintf(buf + n, (size_t)(cap - n), "\",");
	}

	char ph[24];
	snprintf(ph, sizeof ph, "%016llx", cell_policy_hash());
	n += snprintf(buf + n, (size_t)(cap - n), "\"policy\":\"%s\",\"duration_ms\":%ld,", ph, dur_ms);

	if (outcome < 0)
		n += snprintf(buf + n, (size_t)(cap - n), "\"outcome\":{\"stage_fail\":%ld}", -outcome);
	else if (outcome >= 256)
		n += snprintf(buf + n, (size_t)(cap - n), "\"outcome\":{\"signal\":%ld}", outcome - 256);
	else
		n += snprintf(buf + n, (size_t)(cap - n), "\"outcome\":{\"exit\":%ld}", outcome);

	if (n >= cap) goto fail;
	buf[n++] = '}';
	buf[n++] = '\n';

	buf[--n] = 0;  /* drop the trailing newline — the chained writer adds it */
	if (cell_audit_append_chained(buf) == 0) return;
	goto fail;

fail:
	if (!cell_cfg.quiet)
		fprintf(stderr, "cell: warning: audit record not written to %s\n", cell_cfg.audit_path);
}

/* Append one already-formed JSON line to the audit log — the egress proxy in
   machin uses this for per-connection records, so run and egress evidence
   share one file, one format, one write path. The line must not contain a
   newline; one is added. Returns 0, or -1 when auditing is off or the write
   failed — the caller decides whether that matters (it never should). */
static int cell_audit_line(const char *s) {
	return cell_audit_append_chained(s);
}
