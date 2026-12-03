/* update.h — self-update per cli-update-spec, adapted: GitHub releases is
 * the version endpoint. cell-sha256.txt is the hash sidecar; the content-hash
 * version is sha256[:12] of the running binary, identical bytes = identical
 * version. Download/verify/smoke-test/swap with .bak rollback.
 * curl or wget is required for THIS path only — the jail itself stays zero-dep. */

/* run a shell command, capture stdout into buf. returns exit status or -1. */
static long cell_capture(const char *cmd, char *buf, size_t cap) {
	FILE *p = popen(cmd, "r");
	if (!p) return -1;
	size_t n = fread(buf, 1, cap - 1, p);
	buf[n] = 0;
	int rc = pclose(p);
	return WIFEXITED(rc) ? WEXITSTATUS(rc) : -1;
}

/* sha256 of a file, hexified into out (65 bytes). reuses chain.h primitives. */
static int cell_sha256_file(const char *path, char *out) {
	int fd = open(path, O_RDONLY);
	if (fd < 0) return -1;
	CELL_SHA256_CTX cx;
	cell_sha256_init(&cx);
	unsigned char blk[8192];
	for (;;) {
		ssize_t n = read(fd, blk, sizeof blk);
		if (n < 0) { close(fd); return -1; }
		if (n == 0) break;
		cell_sha256_update(&cx, blk, (size_t)n);
	}
	close(fd);
	unsigned char dig[32];
	cell_sha256_final(&cx, dig);
	for (int i = 0; i < 32; i++) sprintf(out + i * 2, "%02x", dig[i]);
	out[64] = 0;
	return 0;
}

/* the update flow. kind: 0=update 1=check-only 2=force. prints JSON, returns exit code. */
static int cell_update_run(int kind) {
	char self[512];
	ssize_t sl = readlink("/proc/self/exe", self, sizeof self - 1);
	if (sl <= 0) { printf("{\"ok\":false,\"error\":\"cannot resolve /proc/self/exe\"}\n"); return 90; }
	self[sl] = 0;

	/* the spec forbids sudo games: never update a binary we cannot write */
	if (access(self, W_OK) != 0) {
		printf("{\"ok\":false,\"error\":\"binary not writable by this user\",\"path\":\"%s\","
			"\"why\":\"cell never escalates; install into a user-writable path (cell install)\"}\n", self);
		return 90;
	}

	char selfhash[65];
	if (cell_sha256_file(self, selfhash) != 0) {
		printf("{\"ok\":false,\"error\":\"cannot hash own binary\"}\n");
		return 90;
	}
	char localver[13];
	memcpy(localver, selfhash, 12);
	localver[12] = 0;

	/* fetch the sidecar hash through curl or wget — whichever exists */
	const char *url = "https://github.com/javimosch/cell/releases/latest/download/cell-sha256.txt";
	char cmd[1024], out[4096];
	snprintf(cmd, sizeof cmd,
		"curl -fsSL --max-time 10 '%s' 2>/dev/null || wget -q -T 10 -O - '%s' 2>/dev/null", url, url);
	if (cell_capture(cmd, out, sizeof out) != 0 || strlen(out) < 64) {
		printf("{\"ok\":false,\"error\":\"version endpoint unreachable\","
			"\"why\":\"needs curl or wget and network access to github.com\"}\n");
		return 5;
	}
	char remotehash[65];
	memcpy(remotehash, out, 64);
	remotehash[64] = 0;
	char remotever[13];
	memcpy(remotever, remotehash, 12);
	remotever[12] = 0;

	if (strcmp(localver, remotever) == 0 && kind != 2) {
		printf("{\"ok\":true,\"version\":\"%s\",\"status\":\"up-to-date\"}\n", localver);
		return 0;
	}
	if (kind == 1) {
		printf("{\"ok\":true,\"version\":\"%s\",\"latest\":\"%s\",\"status\":\"update-available\"}\n",
			localver, remotever);
		return 5;
	}

	/* download to a per-PID temp in the same directory (same filesystem for rename) */
char tmp[600], bak[600];
	snprintf(tmp, sizeof tmp, "%s.new.%d", self, getpid());
	snprintf(bak, sizeof bak, "%s.bak", self);
	snprintf(cmd, sizeof cmd,
		"curl -fsSL --max-time 60 -o '%s' "
		"'https://github.com/javimosch/cell/releases/latest/download/cell-linux-x86_64' 2>/dev/null"
		" || wget -q -T 60 -O '%s' "
		"'https://github.com/javimosch/cell/releases/latest/download/cell-linux-x86_64' 2>/dev/null",
		tmp, tmp);
	if (cell_capture(cmd, out, sizeof out) != 0) {
		unlink(tmp);
		printf("{\"ok\":false,\"error\":\"download failed\"}\n");
		return 100;
	}

	/* verify content hash — the only version identity the spec recognizes */
	char dlhash[65];
	if (cell_sha256_file(tmp, dlhash) != 0 || strcmp(dlhash, remotehash) != 0) {
		unlink(tmp);
		printf("{\"ok\":false,\"error\":\"hash mismatch — downloaded bytes are not the published bytes\"}\n");
		return 100;
	}
	chmod(tmp, 0755);

	/* smoke test: never skip it — a partial publish passes the hash but bricks the tool */
	snprintf(cmd, sizeof cmd, "'%s' version >/dev/null 2>&1", tmp);
	if (cell_capture(cmd, out, sizeof out) != 0) {
		unlink(tmp);
		printf("{\"ok\":false,\"error\":\"smoke test failed — new binary does not run\"}\n");
		return 100;
	}

	/* atomic swap with rollback path: current -> .bak, new -> in place */
	if (rename(self, bak) != 0 || rename(tmp, self) != 0) {
		rename(bak, self); /* best-effort rollback */
		unlink(tmp);
		printf("{\"ok\":false,\"error\":\"swap failed — original restored\"}\n");
		return 100;
	}
	printf("{\"ok\":true,\"version\":\"%s\",\"previous\":\"%s\",\"backup\":\"%s\",\"status\":\"updated\"}\n",
		remotever, localver, bak);
	return 0;
}
