/* landlock.h — write-area enforcement, included by shim.h.
 *
 * Landlock is rootless-native (no caps needed once no_new_privs is set) and
 * stacks on top of the pivot_root isolation with a different guarantee: the
 * payload may WRITE only beneath explicitly declared paths — the scratch
 * areas (/tmp, /dev/shm, /home, /root, /work) and every rw bind. Everything
 * else in the jail (/etc, the root tmpfs, ro binds doubly so) denies writes,
 * so the payload cannot rearrange its own environment either.
 *
 * Reads and executes are deliberately out of scope: scoping them would break
 * every dynamically linked binary, and pivot_root already handles read-side
 * secrecy.
 *
 * Landlock has no deny-beneath primitive (rules in one layer are a union),
 * so exceptions inside writable trees are NOT expressible. The writable set
 * is the whole policy; keep it minimal.
 */

#ifndef LANDLOCK_CREATE_RULESET_VERSION
#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#endif

static const char *const cell_ll_fixed[] = {
	"/tmp", "/dev/shm", "/home", "/root", "/work", NULL
};

/* Compose the write-ish right set the kernel's ABI understands. */
static unsigned long long cell_ll_rights(int abi) {
	unsigned long long r =
		LANDLOCK_ACCESS_FS_WRITE_FILE |
		LANDLOCK_ACCESS_FS_REMOVE_DIR |
		LANDLOCK_ACCESS_FS_REMOVE_FILE |
		LANDLOCK_ACCESS_FS_MAKE_CHAR |
		LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		LANDLOCK_ACCESS_FS_MAKE_REG |
		LANDLOCK_ACCESS_FS_MAKE_SOCK |
		LANDLOCK_ACCESS_FS_MAKE_FIFO |
		LANDLOCK_ACCESS_FS_MAKE_SYM |
		LANDLOCK_ACCESS_FS_MAKE_DIR;
#ifdef LANDLOCK_ACCESS_FS_REFER
	if (abi >= 2) r |= LANDLOCK_ACCESS_FS_REFER;
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
	if (abi >= 3) r |= LANDLOCK_ACCESS_FS_TRUNCATE;
#endif
	return r;
}

static void cell_ll_allow(int ruleset, const char *path, unsigned long long rights) {
	int fd = open(path, O_PATH | O_CLOEXEC);
	if (fd < 0) return; /* absent paths need no rule */
	struct landlock_path_beneath_attr beneath;
	memset(&beneath, 0, sizeof beneath);
	beneath.allowed_access = rights;
	beneath.parent_fd = fd;
	if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH,
		&beneath, 0) != 0) {
		close(fd);
		cell_die(CELL_STAGE_PIVOT, errno, "landlock rule");
	}
	close(fd);
}

/* Apply the layer. Returns 1 when enforced, 0 when the kernel has no landlock
   (caller warns), dies through cell_die on real errors. Must run in the child
   after the pivot, before exec. */
static int cell_landlock_apply(void) {
	int abi = (int)syscall(SYS_landlock_create_ruleset, NULL, 0,
		LANDLOCK_CREATE_RULESET_VERSION);
	if (abi < 1) return 0;

	unsigned long long rights = cell_ll_rights(abi);
	struct landlock_ruleset_attr attr;
	memset(&attr, 0, sizeof attr);
	attr.handled_access_fs = rights;
	int ruleset = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof attr, 0);
	if (ruleset < 0) {
		if (errno == ENOSYS || errno == EOPNOTSUPP) return 0;
		cell_die(CELL_STAGE_PIVOT, errno, "landlock ruleset");
	}

	for (int k = 0; cell_ll_fixed[k]; k++)
		cell_ll_allow(ruleset, cell_ll_fixed[k], rights);
	for (int k = 0; k < cell_cfg.nbinds; k++)
		if (cell_cfg.binds[k].rw)
			cell_ll_allow(ruleset, cell_cfg.binds[k].dst, rights);

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		cell_die(CELL_STAGE_PIVOT, errno, "no_new_privs(landlock)");
	if (syscall(SYS_landlock_restrict_self, ruleset, 0) != 0)
		cell_die(CELL_STAGE_PIVOT, errno, "landlock restrict");
	close(ruleset);
	return 1;
}
