/* exec.h — cell exec: run a command inside a jail that is already running.
 *
 * The command joins the jail's namespaces (user first: from the jail's
 * user namespace we hold the capabilities to join the rest), its cgroup
 * (so its limits apply) and its root, then gets what every payload gets:
 * no_new_privs, the seccomp blocklist, default signals and the jail's
 * environment. One fork makes the joiner single-threaded (setns into a user
 * namespace requires it); a second puts the command inside the jail's pid
 * namespace. Landlock (--strict-writes) is not re-applied: the MFL side
 * refuses to enter such a jail.
 */
#include <sys/stat.h>

/* 1 when /proc/self/ns/NAME is the same namespace as the target's */
static int cell_same_ns(long long tpid, const char *name) {
	char a[96], b[96];
	struct stat sa, sb;
	snprintf(a, sizeof a, "/proc/self/ns/%s", name);
	snprintf(b, sizeof b, "/proc/%lld/ns/%s", tpid, name);
	if (stat(a, &sa) != 0 || stat(b, &sb) != 0) return 0;
	return sa.st_ino == sb.st_ino && sa.st_dev == sb.st_dev;
}

/* exit status of the command; 125 = cannot enter the jail */
static int cell_exec_into(long long tpid, const char *workdir_in, int sec) {
	char p[128];
	char *wd = strdup(workdir_in);
	char cgline[4096] = "";
	snprintf(p, sizeof p, "/proc/%lld/cgroup", tpid);
	FILE *f = fopen(p, "r");
	if (f) {
		if (!fgets(cgline, sizeof cgline, f)) cgline[0] = 0;
		fclose(f);
	}
	static char envbuf[1 << 20];
	size_t envn = 0;
	snprintf(p, sizeof p, "/proc/%lld/environ", tpid);
	int ef = open(p, O_RDONLY | O_CLOEXEC);
	if (ef >= 0) {
		ssize_t k;
		while (envn < sizeof envbuf - 1 && (k = read(ef, envbuf + envn, sizeof envbuf - 1 - envn)) > 0) envn += (size_t)k;
		close(ef);
	}
	envbuf[envn] = 0;
	const char *nss[] = {"user", "mnt", "ipc", "uts", "net", "pid", "cgroup"};
	int fds[7];
	for (int i = 0; i < 7; i++) {
		fds[i] = -1;
		if (cell_same_ns(tpid, nss[i])) continue;
		snprintf(p, sizeof p, "/proc/%lld/ns/%s", tpid, nss[i]);
		fds[i] = open(p, O_RDONLY | O_CLOEXEC);
	}
	snprintf(p, sizeof p, "/proc/%lld/root", tpid);
	int rootfd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fds[0] < 0 || fds[1] < 0 || rootfd < 0) {
		fprintf(stderr, "cell exec: cannot open the namespaces of pid %lld (not a jail of this user?)\n", tpid);
		return 125;
	}
	fflush(stdout);
	fflush(stderr);
	pid_t c = fork();
	if (c < 0) return 125;
	if (c == 0) {
		/* the jail's cgroup, by its host path, before leaving the host mounts */
		char *cp = strstr(cgline, "::");
		if (cp) {
			cp += 2;
			cp[strcspn(cp, "\n")] = 0;
			if (strcmp(cp, "/") != 0 && strstr(cp, "cell")) {
				char procs[4300];
				snprintf(procs, sizeof procs, "/sys/fs/cgroup%s/cgroup.procs", cp);
				int pf = open(procs, O_WRONLY | O_CLOEXEC);
				if (pf < 0 || dprintf(pf, "%d", (int)getpid()) < 0) {
					fprintf(stderr, "cell exec: cannot join the jail's cgroup %s: %s\n", cp, strerror(errno));
					_exit(125);
				}
				close(pf);
			}
		}
		for (int i = 0; i < 7; i++) {
			if (fds[i] >= 0 && setns(fds[i], 0) != 0) {
				fprintf(stderr, "cell exec: setns %s: %s\n", nss[i], strerror(errno));
				_exit(125);
			}
		}
		if (fchdir(rootfd) != 0 || chroot(".") != 0) {
			fprintf(stderr, "cell exec: entering the jail's root: %s\n", strerror(errno));
			_exit(125);
		}
		pid_t g = fork();
		if (g < 0) _exit(125);
		if (g > 0) {
			int st;
			while (waitpid(g, &st, 0) < 0 && errno == EINTR) {}
			_exit(WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
		}
		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(125);
		if (sec) cell_install_seccomp();
		struct sigaction dfl;
		memset(&dfl, 0, sizeof dfl);
		dfl.sa_handler = SIG_DFL;
		sigemptyset(&dfl.sa_mask);
		for (int s = 1; s < 32; s++) sigaction(s, &dfl, NULL);
		sigset_t none;
		sigemptyset(&none);
		sigprocmask(SIG_SETMASK, &none, NULL);
		clearenv();
		for (size_t o = 0; o < envn;) {
			char *e = envbuf + o;
			size_t l = strlen(e);
			if (l > 0) putenv(e);
			o += l + 1;
		}
		if (chdir(wd) != 0 && chdir("/") != 0) _exit(125);
		execvp(cell_cfg.argv[0], cell_cfg.argv);
		fprintf(stderr, "cell exec: %s: %s\n", cell_cfg.argv[0], strerror(errno));
		_exit(127);
	}
	for (int i = 0; i < 7; i++)
		if (fds[i] >= 0) close(fds[i]);
	close(rootfd);
	int st;
	while (waitpid(c, &st, 0) < 0 && errno == EINTR) {}
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}
