/* parent.h — the host-side half of the jail: uid/gid maps, signal forwarding,
 * spawn/wait split, reap, audit. Included last by shim.h.
 */
/* ---- the parent: maps, sync, reap ------------------------------------ */

static pid_t cell_host_child;
static volatile sig_atomic_t cell_sigseen;

/* Forward terminal signals to the jail init; kill is async-signal-safe.
   pid-namespace init processes are signal-protected by the kernel: a payload
   without a handler for the signal is unaffected — so the wait loop escalates
   to SIGKILL after a grace window. SIGKILL always lands on a namespace init,
   and its death makes the kernel kill every process in the namespace. */
static void cell_forward(int sig) {
	if (cell_host_child > 0 && cell_sigseen == 0) kill(-cell_host_child, sig);
	cell_sigseen++;
}

static int cell_write_map(pid_t pid, const char *file, int inner, int outer) {
	char path[128], line[64];
	snprintf(path, sizeof path, "/proc/%d/%s", pid, file);
	snprintf(line, sizeof line, "%d %d 1", inner, outer);
	int fd = open(path, O_WRONLY);
	if (fd < 0) return -1;
	int ok = write(fd, line, strlen(line)) > 0 ? 0 : -1;
	close(fd);
	return ok;
}

static int cell_enforced;      /* cgroup bitmask, captured at spawn for the audit */
static int cell_mapfail;       /* uid/gid map outcome, captured at spawn for the wait */
#include "dnsproxy.h"

static int cell_proxy_listener = -1; /* parent-held copy of the in-netns listener */
static int cell_rinject_fds[8]; /* parent-held reverse-injection listeners */
static int cell_dns_sockfd = -1; /* parent-held in-netns DNS udp socket */

/* Create the jail and start the payload. Returns 0 once the clone dance is
   done — the payload may still fail during rootfs assembly, which cell_wait
   reports — or -(stage) when not even the clone could happen. Split from the
   reap so the host can run the egress proxy concurrently with the payload. */
static long cell_spawn(void) {
	if (cell_cfg.nargs == 0) {
		fprintf(stderr, "cell: no command\n");
		return -100;
	}
	const char *tmpbase = getenv("TMPDIR");
	char base[CELL_PATH];
	snprintf(base, sizeof base, "%s", (tmpbase && *tmpbase) ? tmpbase : "/tmp");
	/* mkdtemp needs the template mutable in one buffer */
	char rootdir[CELL_PATH];
	snprintf(rootdir, sizeof rootdir, "%s/cell-XXXXXX", base);
	if (!mkdtemp(rootdir)) {
		fprintf(stderr, "cell: mkdtemp: %s\n", strerror(errno));
		return -100;
	}
	snprintf(cell_cfg.rootdir, sizeof cell_cfg.rootdir, "%s", rootdir);

	if (pipe(cell_syncpipe) != 0 || pipe(cell_errpipe) != 0) {
		fprintf(stderr, "cell: pipe: %s\n", strerror(errno));
		return -100;
	}
	if (cell_cfg.net == 2 && socketpair(AF_UNIX, SOCK_STREAM, 0, cell_fdpipe) != 0) {
		fprintf(stderr, "cell: socketpair: %s\n", strerror(errno));
		return -100;
	}
	fcntl(cell_errpipe[1], F_SETFD, FD_CLOEXEC);

	static char child_stack[2 * 1024 * 1024];
	int flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC |
		CLONE_NEWUTS | CLONE_NEWCGROUP | SIGCHLD;
	/* net 0 and net 2 both get a private network namespace; only host-mode
	   shares. Missing this in proxy mode once meant the payload had full
	   host network access and the proxy was decoration — the harness caught it. */
	if (cell_cfg.net != 1) flags |= CLONE_NEWNET;

	pid_t pid = clone(cell_child, child_stack + sizeof child_stack, flags, NULL);
	if (pid < 0) {
		fprintf(stderr, "cell: clone: %s (unprivileged user namespaces unavailable?)\n",
			strerror(errno));
		rmdir(rootdir);
		return -(CELL_STAGE_MAP);
	}
	close(cell_syncpipe[0]);

	cell_host_child = pid;
	cell_sigseen = 0;
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = cell_forward;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGQUIT, &sa, NULL);

	cell_enforced = CELL_CG_NONE;
	if (cell_cfg.cgroup)
		cell_enforced = cell_cgroup_setup(pid, cell_cfg.pids_max, cell_cfg.mem_max, cell_cfg.cpu_milli, cell_cfg.quiet);

	cell_mapfail = 0;
	char p[128];
	snprintf(p, sizeof p, "/proc/%d/setgroups", pid);
	int sg = open(p, O_WRONLY);
	if (sg >= 0) {
		if (write(sg, "deny", 4) < 0) cell_mapfail = 1;
		close(sg);
	}
	/* no setgroups file: pre-3.19 kernel semantics, nothing to deny */
	if (!cell_mapfail && cell_write_map(pid, "uid_map", 0, (int)getuid()) != 0) cell_mapfail = 1;
	if (!cell_mapfail && cell_write_map(pid, "gid_map", 0, (int)getgid()) != 0) cell_mapfail = 1;
	if (cell_mapfail) {
		kill(pid, SIGKILL);
		fprintf(stderr, "cell: uid/gid map failed\n");
	} else {
		if (write(cell_syncpipe[1], "x", 1) != 1) { /* child will die on read */ }
	}
	close(cell_syncpipe[1]);
	close(cell_errpipe[1]);

	if (cell_cfg.net == 2) {
		cell_proxy_listener = cell_recv_fd(cell_fdpipe[0]);
		for (int ri = 0; ri < cell_cfg.rinject_count; ri++)
			cell_rinject_fds[ri] = cell_recv_fd(cell_fdpipe[0]);
		cell_dns_sockfd = cell_recv_fd(cell_fdpipe[0]);
		close(cell_fdpipe[0]);
		if (cell_proxy_listener < 0 && !cell_cfg.quiet)
			fprintf(stderr, "cell: warning: no proxy listener from the jail — egress dead\n");
	}
	return 0;
}

/* The in-netns proxy listener, or -1. machin accepts on it directly: accept()
   does not care which process holds the fd, only the netns the socket lives in. */
static int cell_proxy_fd(void) { return cell_proxy_listener; }
static int cell_rinject_fd(int idx) { return (idx >= 0 && idx < 8) ? cell_rinject_fds[idx] : -1; }
static int cell_dns_fd(void) { return cell_dns_sockfd; }
static int cell_dns_policy_entry(const char *h) { return cell_dns_policy_add(h); }
static int cell_dns_begin(int fd) { return cell_dns_forwarder_start(fd); }
static int cell_add_rinject(int port) {
	if (cell_cfg.rinject_count >= 8) return -1;
	cell_cfg.rinject_ports[cell_cfg.rinject_count++] = port;
	return 0;
}

/* Reap the payload, write the audit record, return the outcome: exit status
   (0..255), 128+sig for a signaled payload, or -(stage) for a setup failure. */
static long cell_wait(void) {
	pid_t pid = cell_host_child;

	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);

	int status = 0;
	/* No signal in flight: a plain blocking waitpid, zero polling cost — the
	   common case stays as fast as v0.1. A forwarded signal interrupts it
	   (EINTR) and only then does the grace-then-SIGKILL escalation poll. */
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR && cell_sigseen == 0) { }
	if (cell_sigseen > 0) {
		int ticks = 0;
		for (;;) {
			pid_t w = waitpid(pid, &status, WNOHANG);
			if (w == pid || (w < 0 && errno != EINTR)) break;
			if (ticks++ >= 50) { /* ~1s grace at 20ms/tick */
				kill(pid, SIGKILL);
				while (waitpid(pid, &status, 0) < 0 && errno == EINTR) { }
				break;
			}
			usleep(20 * 1000);
		}
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	long dur_ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;

	char errbuf[160] = {0};
	ssize_t en = read(cell_errpipe[0], errbuf, sizeof errbuf - 1);
	close(cell_errpipe[0]);
	rmdir(cell_cfg.rootdir);
	int oom_killed = cell_cgroup_oom();
	cell_cgroup_cleanup();
	cell_host_child = 0;

	/* errpipe protocol: a leading letter is the pre-exec status byte (the
	   landlock state for the audit record); anything starting with a digit
	   is a cell_die failure message. EOF means exec succeeded. */
	int landlock_state = 0;
	int proc_state = 1;
	ssize_t pos = 0;
	if (en > 0 && (errbuf[0] == 'N' || errbuf[0] == 'A' || errbuf[0] == 'U')) {
		landlock_state = errbuf[0] == 'A' ? 1 : errbuf[0] == 'U' ? 2 : 0;
		pos = 1;
		if (en > 1 && (errbuf[1] == 'F' || errbuf[1] == 'B')) {
			proc_state = errbuf[1] == 'B' ? 2 : 1;
			pos = 2;
		}
	}

	long outcome;
	if (en > pos) {
		int stage = 0, err = 0;
		char what[128] = {0};
		sscanf(errbuf + pos, "%d:%d:%127s", &stage, &err, what);
		if (!cell_cfg.quiet)
			fprintf(stderr, "cell: setup failed at stage %d: %s: %s\n",
				stage, what, strerror(err));
		outcome = -(long)stage;
	} else if (cell_mapfail) {
		outcome = -(long)CELL_STAGE_MAP;
	} else if (WIFEXITED(status)) {
		outcome = (long)WEXITSTATUS(status);
	} else if (WIFSIGNALED(status)) {
		outcome = 256 + (long)WTERMSIG(status);
	} else {
		outcome = -100;
	}

	/* Synchronous status contract (--status-file): the one machine-readable
	   channel that distinguishes payload outcomes from cell failures, since
	   both share the process exit-code namespace. Written atomically
	   (tmp+rename) so a polling consumer never reads a partial record. */
	if (cell_cfg.statusfile_path[0]) {
		char tmp[CELL_PATH + 32];
		snprintf(tmp, sizeof tmp, "%s.celltmp%ld",
			cell_cfg.statusfile_path, (long)getpid());
		int sfd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (sfd >= 0) {
			char sbuf[256];
			int sn;
			if (outcome < 0 && outcome != -100)
				sn = snprintf(sbuf, sizeof sbuf,
					"{\"v\":1,\"outcome\":\"setup_failure\",\"stage\":%ld,\"duration_ms\":%ld}\n",
					-outcome, dur_ms);
			else if (outcome == -100)
				sn = snprintf(sbuf, sizeof sbuf,
					"{\"v\":1,\"outcome\":\"internal\",\"duration_ms\":%ld}\n",
					dur_ms);
			else if (outcome >= 256)
				sn = snprintf(sbuf, sizeof sbuf,
					"{\"v\":1,\"outcome\":\"signaled\",\"signal\":%ld,\"exit_code\":%ld,\"duration_ms\":%ld}\n",
					outcome - 256, 128 + (outcome - 256), dur_ms);
			else
				sn = snprintf(sbuf, sizeof sbuf,
					"{\"v\":1,\"outcome\":\"exit\",\"exit_code\":%ld,\"duration_ms\":%ld}\n",
					outcome, dur_ms);
			/* "oom": true, added only when the memory cap killed something
			   (a bare signal 9 cannot say that) */
			if (oom_killed && sn > 2 && sn + 12 < (int)sizeof sbuf)
				sn = sn - 2 + snprintf(sbuf + sn - 2, sizeof sbuf - (size_t)(sn - 2),
					",\"oom\":true}\n");
			if (write(sfd, sbuf, (size_t)sn) == sn)
				rename(tmp, cell_cfg.statusfile_path);
			close(sfd);
			unlink(tmp);
		}
	}

	cell_audit_write(cell_enforced, landlock_state, proc_state, outcome, dur_ms);

	if (outcome < 0) return outcome;
	if (outcome >= 256) return 128 + (outcome - 256);
	return outcome;
}

