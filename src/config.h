/* config.h — cell jail configuration: the struct every other header reads,
 * plus the FFI-facing option setters. Included first by shim.h; everything is
 * static in one translation unit, so include order is the dependency order.
 *
 * CELL_VERSION is duplicated in cell.src (the version command and feedback
 * payload live in machin, the audit record lives here). Keep them in sync.
 */
#define CELL_VERSION "1.0.0"

#define CELL_MAX_BINDS 64
#define CELL_MAX_ENVS 128
#define CELL_MAX_ARGS 256
#define CELL_PATH 4096

/* Error stages: the semantic exit codes the CLI maps onto 91..95. */
#define CELL_STAGE_MAP 1
#define CELL_STAGE_ROOTFS 2
#define CELL_STAGE_BIND 3
#define CELL_STAGE_PIVOT 4
#define CELL_STAGE_EXEC 5

struct cell_bind {
	char src[CELL_PATH];
	char dst[CELL_PATH];
	int rw;
};

static struct {
	int net;      /* 0 = isolated netns, 1 = share host net, 2 = isolated + parent CONNECT proxy */
	int proxy_port; /* loopback port the in-netns listener binds in proxy mode */
	int rinject_ports[8]; /* reverse-injection listener ports, loopback in-netns */
	int rinject_count;
	int seccomp;  /* 1 = install the blocklist (default) */
	int quiet;    /* 1 = no stderr diagnostics from the shim */
	int cgroup;   /* 1 = best-effort cgroup v2 limits (default) */
	int strict_writes; /* 1 = landlock write-area enforcement (opt-in) */
	long pids_max;
	long mem_max;
	long cpu_milli; /* cpu.max quota in millicores, 0 = none */
	long tmp_mib; /* size of the jail's /tmp tmpfs; 0 = default 64 */
	char hostname[256];
	char hosts_file[CELL_PATH]; /* "" = none; lines appended to the jail's /etc/hosts */
	char workdir[CELL_PATH];
	char rootdir[CELL_PATH]; /* staging dir, created pre-clone */
	char audit_path[CELL_PATH]; /* "" = no audit record */
	char statusfile_path[CELL_PATH]; /* "" = no synchronous status file */
	char label[128]; /* "" = unattributed; per-tenant evidence attribution */
	struct cell_bind binds[CELL_MAX_BINDS];
	int nbinds;
	char envs[CELL_MAX_ENVS][4096]; /* KEY=VALUE, putenv-owned */
	int nenvs;
	char *argv[CELL_MAX_ARGS + 1];
	int nargs;
} cell_cfg;

static void cell_reset(void) {
	memset(&cell_cfg, 0, sizeof cell_cfg);
	cell_cfg.seccomp = 1;
	cell_cfg.cgroup = 1;
	cell_cfg.pids_max = 512;
	strcpy(cell_cfg.hostname, "cell");
	strcpy(cell_cfg.workdir, "/");
	cell_cfg.proxy_port = 8118;
}

static void cell_opt_net(int mode) { cell_cfg.net = mode; }
static void cell_opt_seccomp(int on) { cell_cfg.seccomp = on; }
static void cell_opt_quiet(int on) { cell_cfg.quiet = on; }
static void cell_opt_cgroup(int on) { cell_cfg.cgroup = on; }
static void cell_opt_strict_writes(int on) { cell_cfg.strict_writes = on; }
static void cell_opt_pids(long n) { cell_cfg.pids_max = n; }
static void cell_opt_mem(long n) { cell_cfg.mem_max = n; }
static void cell_opt_cpu(long n) { cell_cfg.cpu_milli = n; }
static void cell_opt_tmp_mib(long n) { cell_cfg.tmp_mib = n; }
static void cell_opt_hosts_file(const char *s) {
	snprintf(cell_cfg.hosts_file, sizeof cell_cfg.hosts_file, "%s", s);
}
static void cell_opt_hostname(const char *s) {
	snprintf(cell_cfg.hostname, sizeof cell_cfg.hostname, "%s", s);
}
static void cell_opt_workdir(const char *s) {
	snprintf(cell_cfg.workdir, sizeof cell_cfg.workdir, "%s", s);
}
static void cell_opt_audit(const char *s) {
	snprintf(cell_cfg.audit_path, sizeof cell_cfg.audit_path, "%s", s);
}
static void cell_opt_statusfile(const char *s) {
	snprintf(cell_cfg.statusfile_path, sizeof cell_cfg.statusfile_path, "%s", s);
}
static void cell_opt_label(const char *s) {
	snprintf(cell_cfg.label, sizeof cell_cfg.label, "%s", s);
}
static void cell_opt_proxy_port(long n) { cell_cfg.proxy_port = (int)n; }

static int cell_add_bind(const char *src, const char *dst, int rw) {
	if (cell_cfg.nbinds >= CELL_MAX_BINDS) return -1;
	struct cell_bind *b = &cell_cfg.binds[cell_cfg.nbinds++];
	snprintf(b->src, sizeof b->src, "%s", src);
	snprintf(b->dst, sizeof b->dst, "%s", dst);
	b->rw = rw;
	return 0;
}

static int cell_add_env(const char *kv) {
	if (cell_cfg.nenvs >= CELL_MAX_ENVS) return -1;
	snprintf(cell_cfg.envs[cell_cfg.nenvs++], 4096, "%s", kv);
	return 0;
}

static int cell_add_arg(const char *arg) {
	if (cell_cfg.nargs >= CELL_MAX_ARGS) return -1;
	cell_cfg.argv[cell_cfg.nargs++] = strdup(arg);
	return 0;
}
