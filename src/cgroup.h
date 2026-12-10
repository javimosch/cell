/* cgroup.h — best-effort cgroup v2 resource limits, included by shim.h.
 *
 * Rootless reality: an unprivileged user can only create cgroups inside a
 * delegated subtree (a systemd user slice on most desktops, nothing at all on
 * many servers). This probes the candidates, uses the first that actually
 * accepts a leaf mkdir, and reports honestly what got enforced. A limit that
 * could not be applied is a warning, never a silent claim.
 */

/* Result flags for the run report. */
#define CELL_CG_NONE 0
#define CELL_CG_PIDS 1
#define CELL_CG_MEM 2
#define CELL_CG_CPU 4

static char cell_cg_leaf[CELL_PATH]; /* host path of the created leaf, "" if none */

static int cell_cg_write(const char *leaf, const char *file, const char *val) {
	char path[CELL_PATH];
	snprintf(path, sizeof path, "%s/%s", leaf, file);
	int fd = open(path, O_WRONLY);
	if (fd < 0) return -1;
	int ok = write(fd, val, strlen(val)) > 0 ? 0 : -1;
	close(fd);
	return ok;
}

/* Create the leaf and apply the limits before the child starts. Returns the
   CELL_CG_* bitmask of what is actually enforced. */
static int cell_cgroup_setup(pid_t child, long pids_max, long mem_max, long cpu_milli, int quiet) {
	cell_cg_leaf[0] = 0;
	if (pids_max <= 0 && mem_max <= 0 && cpu_milli <= 0) return CELL_CG_NONE;

	char cand[4][CELL_PATH];
	int n = 0;
	snprintf(cand[n++], CELL_PATH, "/sys/fs/cgroup/user.slice/user-%d.slice/user@%d.service",
		(int)getuid(), (int)getuid());
	snprintf(cand[n++], CELL_PATH, "/sys/fs/cgroup/user.slice/user-%d.slice", (int)getuid());
	snprintf(cand[n++], CELL_PATH, "/sys/fs/cgroup/user.slice", (int)getuid());
	snprintf(cand[n++], CELL_PATH, "/sys/fs/cgroup");

	char leaf[CELL_PATH];
	int found = -1;
	for (int k = 0; k < n && found < 0; k++) {
		struct stat st;
		if (stat(cand[k], &st) != 0 || !S_ISDIR(st.st_mode)) continue;
		snprintf(leaf, sizeof leaf, "%s/cell-%d", cand[k], (int)getpid());
		if (mkdir(leaf, 0755) == 0) found = k;
		else if (errno == EEXIST) {
			/* a stale leaf from a killed cell: reuse is fine, it is empty */
			if (rmdir(leaf) == 0 && mkdir(leaf, 0755) == 0) found = k;
		}
	}
	if (found < 0) {
		if (!quiet)
			fprintf(stderr, "cell: warning: no writable cgroup delegation — no resource limits enforced\n");
		return CELL_CG_NONE;
	}
	snprintf(cell_cg_leaf, sizeof cell_cg_leaf, "%s", leaf);

	int enforced = CELL_CG_NONE;
	/* Enable the controllers in the parent if we are allowed to; on systemd
	   user slices this is normally already done. Failure is not fatal. */
	{
		char parent[CELL_PATH], sc[CELL_PATH];
		snprintf(parent, sizeof parent, "%s", leaf);
		char *slash = strrchr(parent, '/');
		if (slash) {
			*slash = 0;
			snprintf(sc, sizeof sc, "%s/cgroup.subtree_control", parent);
			int fd = open(sc, O_WRONLY);
			if (fd >= 0) {
				const char *en = cpu_milli > 0 ? "+pids +memory +cpu" : "+pids +memory";
				if (write(fd, en, strlen(en)) < 0) { /* already enabled or denied */ }
				close(fd);
			}
		}
	}

	char val[64];
	if (pids_max > 0) {
		snprintf(val, sizeof val, "%ld", pids_max);
		if (cell_cg_write(leaf, "pids.max", val) == 0) enforced |= CELL_CG_PIDS;
		else if (!quiet) fprintf(stderr, "cell: warning: pids controller unavailable — fork bomb protection off\n");
	}
	if (mem_max > 0) {
		snprintf(val, sizeof val, "%ld", mem_max);
		int ok = cell_cg_write(leaf, "memory.max", val) == 0;
		/* memory.max alone is not a hard cap on a host with swap: the kernel
		   reclaims into swap instead of invoking the OOM killer. The cap only
		   bites when swap is closed off as well. */
		if (ok && cell_cg_write(leaf, "memory.swap.max", "0") != 0) {
			if (!quiet) fprintf(stderr, "cell: warning: swap cap unavailable — memory limit may swap instead of killing\n");
		}
		if (ok) enforced |= CELL_CG_MEM;
		else if (!quiet) fprintf(stderr, "cell: warning: memory controller unavailable — no memory cap\n");
	}

	if (cpu_milli > 0) {
		/* quota per 100 ms period: 500 millicores = 50000 us */
		snprintf(val, sizeof val, "%ld 100000", cpu_milli * 100);
		if (cell_cg_write(leaf, "cpu.max", val) == 0) enforced |= CELL_CG_CPU;
		else if (!quiet) fprintf(stderr, "cell: warning: cpu controller unavailable (not delegated to this user) — no cpu cap\n");
	}

	/* The child and everything it spawns belong to the leaf. Writing before
	   the sync byte means the whole jail tree is accounted from its first
	   instruction. */
	snprintf(val, sizeof val, "%d", (int)child);
	if (cell_cg_write(leaf, "cgroup.procs", val) != 0) {
		if (!quiet) fprintf(stderr, "cell: warning: could not move child into cgroup\n");
		rmdir(leaf);
		cell_cg_leaf[0] = 0;
		return CELL_CG_NONE;
	}
	if (!quiet && enforced == CELL_CG_NONE)
		fprintf(stderr, "cell: warning: cgroup leaf created but no controller enforced anything\n");
	return enforced;
}

/* Did the kernel kill anything in this cell for memory? Read before cleanup:
   the counter goes away with the leaf. 0 when there is no leaf. */
static int cell_cgroup_oom(void) {
	if (!cell_cg_leaf[0]) return 0;
	char path[CELL_PATH + 32], buf[512];
	snprintf(path, sizeof path, "%s/memory.events", cell_cg_leaf);
	int fd = open(path, O_RDONLY);
	if (fd < 0) return 0;
	ssize_t n = read(fd, buf, sizeof buf - 1);
	close(fd);
	if (n <= 0) return 0;
	buf[n] = 0;
	const char *p = strstr(buf, "\noom_kill ");
	return p && atol(p + 10) > 0;
}

/* Best-effort removal. Dying processes can hold the leaf briefly, so retry. */
static void cell_cgroup_cleanup(void) {
	if (!cell_cg_leaf[0]) return;
	/* Dying processes can hold the leaf briefly. A couple of short retries
	   covers the common case; beyond that the leaf stays until the next run's
	   EEXIST reuse — it is empty and nearly free, and latency matters more. */
	for (int k = 0; k < 3; k++) {
		if (rmdir(cell_cg_leaf) == 0) break;
		usleep(3 * 1000);
	}
	cell_cg_leaf[0] = 0;
}
