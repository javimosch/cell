/* shim.h — cell jail: raw syscall choreography, bound from MFL as static fns.
 *
 * Architecture: one clone() creates the jailed child in fresh user/pid/mount/
 * ipc/uts/cgroup (and optionally net) namespaces. The host-side parent writes
 * the uid/gid maps, then the child assembles a minimal rootfs on a tmpfs,
 * pivot_roots into it, installs no_new_privs + a seccomp blocklist, scrubs
 * the environment and execs the payload. All strings handed over the FFI are
 * strdup'd: MFL memory is managed and the pointer is not valid after the call.
 */
#define _GNU_SOURCE
#include <sched.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/landlock.h>
#include <net/if.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define CELL_MAX_BINDS 64
#define CELL_MAX_ENVS 128
#define CELL_MAX_ARGS 256
#define CELL_PATH 4096

/* Error stages: the semantic exit codes the CLI maps onto 81..89. */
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
	int net;      /* 0 = isolated netns, 1 = share host net */
	int seccomp;  /* 1 = install the blocklist (default) */
	int quiet;    /* 1 = no stderr diagnostics from the shim */
	int cgroup;   /* 1 = best-effort cgroup v2 limits (default) */
	int strict_writes; /* 1 = landlock write-area enforcement (opt-in) */
	long pids_max;
	long mem_max;
	char hostname[256];
	char workdir[CELL_PATH];
	char rootdir[CELL_PATH]; /* staging dir, created pre-clone */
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
}

static void cell_opt_net(int mode) { cell_cfg.net = mode; }
static void cell_opt_seccomp(int on) { cell_cfg.seccomp = on; }
static void cell_opt_quiet(int on) { cell_cfg.quiet = on; }
static void cell_opt_cgroup(int on) { cell_cfg.cgroup = on; }
static void cell_opt_strict_writes(int on) { cell_cfg.strict_writes = on; }
static void cell_opt_pids(long n) { cell_cfg.pids_max = n; }
static void cell_opt_mem(long n) { cell_cfg.mem_max = n; }
static void cell_opt_hostname(const char *s) {
	snprintf(cell_cfg.hostname, sizeof cell_cfg.hostname, "%s", s);
}
static void cell_opt_workdir(const char *s) {
	snprintf(cell_cfg.workdir, sizeof cell_cfg.workdir, "%s", s);
}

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

/* ---- child-side helpers --------------------------------------------- */

static int cell_errpipe[2];
static int cell_syncpipe[2];

/* Report a setup failure to the host-side parent, then die. Never returns. */
static void cell_die(int stage, int err, const char *what) {
	char buf[160];
	int n = snprintf(buf, sizeof buf, "%d:%d:%s", stage, err, what);
	if (write(cell_errpipe[1], buf, (size_t)n) < 0) { /* parent gone */ }
	_exit(127);
}

/* mkdir -p for one path element deep inside the new root (no recursion needed:
   the jail root layout is flat by construction). */
static void cell_mkdir(const char *path, mode_t mode) {
	if (mkdir(path, mode) != 0 && errno != EEXIST)
		cell_die(CELL_STAGE_ROOTFS, errno, path);
}

static void cell_write_file(const char *path, const char *content) {
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) cell_die(CELL_STAGE_ROOTFS, errno, path);
	if (write(fd, content, strlen(content)) < 0) cell_die(CELL_STAGE_ROOTFS, errno, path);
	close(fd);
}

/* Bind-mount src onto dst inside the new root; ro binds get a remount because
   the read-only flag does not apply on the initial bind. */
static void cell_bind(const char *src, const char *dst, int rw) {
	if (mount(src, dst, NULL, MS_BIND | MS_REC, NULL) != 0)
		cell_die(CELL_STAGE_BIND, errno, src);
	if (!rw && mount(NULL, dst, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL) != 0)
		cell_die(CELL_STAGE_BIND, errno, dst);
}

/* /bin, /sbin, /lib, /lib64 are symlinks into /usr on most modern systems:
   replicate the symlink when they are, bind the directory when they are not. */
static void cell_bind_or_link(const char *host, const char *inner) {
	struct stat st;
	char inner_abs[CELL_PATH];
	snprintf(inner_abs, sizeof inner_abs, "%s%s", cell_cfg.rootdir, inner);
	if (lstat(host, &st) == 0 && S_ISLNK(st.st_mode)) {
		char target[CELL_PATH];
		ssize_t n = readlink(host, target, sizeof target - 1);
		if (n <= 0) cell_die(CELL_STAGE_BIND, errno, host);
		target[n] = 0;
		if (symlink(target, inner_abs) != 0 && errno != EEXIST)
			cell_die(CELL_STAGE_BIND, errno, inner_abs);
		return;
	}
	if (lstat(host, &st) == 0 && S_ISDIR(st.st_mode)) {
		cell_mkdir(inner_abs, 0755);
		cell_bind(host, inner_abs, 0);
	}
	/* absent on the host: skip (e.g. /lib64 on some musl systems) */
}

#include "seccomp.h"
#include "landlock.h"
#include "cgroup.h"

/* ---- the child: pid 1 of the jail ------------------------------------ */

static int cell_child(void *unused) {
	(void)unused;
	char byte;
	if (read(cell_syncpipe[0], &byte, 1) != 1)
		cell_die(CELL_STAGE_MAP, errno, "uid map sync");
	close(cell_syncpipe[0]);

	/* fd hygiene: the machin runtime holds host-side fds (epoll, eventfd),
	   and none of them may leak into the payload. Keep only 0/1/2 and the
	   error pipe, pinned at fd 3 so close_range can take everything above. */
	if (cell_errpipe[1] != 3) {
		if (dup2(cell_errpipe[1], 3) < 0)
			cell_die(CELL_STAGE_ROOTFS, errno, "dup2");
		fcntl(3, F_SETFD, FD_CLOEXEC); /* dup2 drops CLOEXEC; exec must close it */
	}
	close(cell_errpipe[0]);
	cell_errpipe[1] = 3;

	/* If the host parent dies without reaping us (SIGKILL, crash), the jail
	   must not leak: ask the kernel to kill us when the parent dies. The
	   parent-outlives-setup race is acceptable: the window is microseconds
	   and the only casualty is a jail that never starts. */
	prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

	/* Own session, own process group: signal forwarding targets the group,
	   so Ctrl-C semantics match a terminal — every process in the jail gets
	   the interrupt, not only pid 1. The host parent is not in this group. */
	setsid();

#ifdef SYS_close_range
	if (syscall(SYS_close_range, 4, ~0u, 0) != 0)
#endif
	{
		for (int fd = 4; fd < 1024; fd++) close(fd);
	}

	/* No mount event in here may ever propagate back to the host. */
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
		cell_die(CELL_STAGE_ROOTFS, errno, "MS_PRIVATE");

	/* The new root: a small tmpfs over the staging dir. tmpfs roots default
	   to mode 1777; the jail root is 0755 like a real one. */
	if (mount("tmpfs", cell_cfg.rootdir, "tmpfs", MS_NOSUID | MS_NODEV, "size=64m,mode=0755") != 0)
		cell_die(CELL_STAGE_ROOTFS, errno, "tmpfs root");

	char inner[CELL_PATH];
	#define CELL_INNER(p) (snprintf(inner, sizeof inner, "%s%s", cell_cfg.rootdir, p), inner)
	cell_mkdir(CELL_INNER("/proc"), 0555);
	cell_mkdir(CELL_INNER("/dev"), 0755);
	cell_mkdir(CELL_INNER("/tmp"), 01777);
	chmod(CELL_INNER("/tmp"), 01777);
	cell_mkdir(CELL_INNER("/etc"), 0755);
	cell_mkdir(CELL_INNER("/usr"), 0755);
	cell_mkdir(CELL_INNER("/work"), 0755);
	cell_mkdir(CELL_INNER("/home"), 0755);
	cell_mkdir(CELL_INNER("/root"), 0700);
	cell_mkdir(CELL_INNER("/.oldroot"), 0755);

	/* System binaries and libraries, read-only. */
	cell_bind("/usr", CELL_INNER("/usr"), 0);
	cell_bind_or_link("/bin", "/bin");
	cell_bind_or_link("/sbin", "/sbin");
	cell_bind_or_link("/lib", "/lib");
	cell_bind_or_link("/lib64", "/lib64");
	struct stat st;
	if (lstat("/etc/alternatives", &st) == 0 && S_ISDIR(st.st_mode)) {
		cell_mkdir(CELL_INNER("/etc/alternatives"), 0755);
		cell_bind("/etc/alternatives", CELL_INNER("/etc/alternatives"), 0);
	}

	/* A minimal, non-secret /etc. */
	cell_write_file(CELL_INNER("/etc/passwd"), "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n");
	cell_write_file(CELL_INNER("/etc/group"), "root:x:0:\nnogroup:x:65534:\n");
	cell_write_file(CELL_INNER("/etc/nsswitch.conf"), "passwd: files\ngroup: files\nshadow: files\nhosts: files\n");

	/* /dev: the safe subset, individually bound (mknod is impossible in a
	   user namespace, but bind-mounting the host's nodes is not). */
	static const char *const devs[] = {
		"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", NULL
	};
	for (int k = 0; devs[k]; k++) {
		char dst[CELL_PATH];
		snprintf(dst, sizeof dst, "%s%s", cell_cfg.rootdir, devs[k]);
		int fd = open(dst, O_WRONLY | O_CREAT | O_EXCL, 0666);
		if (fd >= 0) close(fd);
		cell_bind(devs[k], dst, 1);
	}

	/* User-requested binds. */
	for (int k = 0; k < cell_cfg.nbinds; k++) {
		struct cell_bind *b = &cell_cfg.binds[k];
		char dst[CELL_PATH];
		snprintf(dst, sizeof dst, "%s%s", cell_cfg.rootdir, b->dst);
		if (lstat(b->src, &st) != 0)
			cell_die(CELL_STAGE_BIND, errno, b->src);
		if (S_ISDIR(st.st_mode)) cell_mkdir(dst, 0755);
		else {
			int fd = open(dst, O_WRONLY | O_CREAT | O_EXCL, 0644);
			if (fd >= 0) close(fd);
		}
		cell_bind(b->src, dst, b->rw);
	}

	/* /proc reflects the new pid namespace, and only it. */
	if (mount("proc", CELL_INNER("/proc"), "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL) != 0)
		cell_die(CELL_STAGE_ROOTFS, errno, "/proc");
	/* Writable scratch space, noexec + nodev. */
	if (mount("tmpfs", CELL_INNER("/tmp"), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=64m") != 0)
		cell_die(CELL_STAGE_ROOTFS, errno, "/tmp");
	/* POSIX shared memory: plenty of legitimate payloads need it. */
	cell_mkdir(CELL_INNER("/dev/shm"), 01777);
	if (mount("tmpfs", CELL_INNER("/dev/shm"), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=64m,mode=1777") != 0)
		cell_die(CELL_STAGE_ROOTFS, errno, "/dev/shm");

	/* Pivot. The old root is parked on /.oldroot and detached, which is what
	   makes the host filesystem unreachable rather than merely hidden. */
	if (chdir(cell_cfg.rootdir) != 0)
		cell_die(CELL_STAGE_PIVOT, errno, "chdir");
	if (syscall(SYS_pivot_root, ".", ".oldroot") != 0)
		cell_die(CELL_STAGE_PIVOT, errno, "pivot_root");
	if (umount2("/.oldroot", MNT_DETACH) != 0)
		cell_die(CELL_STAGE_PIVOT, errno, "umount old root");
	rmdir("/.oldroot");

	sethostname(cell_cfg.hostname, strlen(cell_cfg.hostname));

	/* Loopback up in the isolated netns: localhost-only networking is safe
	   (the namespace is private) and countless payloads need it. */
	if (cell_cfg.net == 0) {
		int s = socket(AF_INET, SOCK_DGRAM, 0);
		if (s >= 0) {
			struct ifreq ifr;
			memset(&ifr, 0, sizeof ifr);
			snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "lo");
			if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
				ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
				ioctl(s, SIOCSIFFLAGS, &ifr);
			}
			close(s);
		}
	}

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		cell_die(CELL_STAGE_PIVOT, errno, "no_new_privs");
	if (cell_cfg.seccomp) cell_install_seccomp();

	if (cell_cfg.strict_writes) {
		if (!cell_landlock_apply() && !cell_cfg.quiet)
			fprintf(stderr, "cell: warning: kernel has no landlock — strict-writes off\n");
	}

	/* A payload must start with a sane signal environment no matter how cell
	   itself was invoked: ignored dispositions survive execve (shells run
	   background jobs with SIGINT/SIGQUIT ignored), and POSIX forbids a shell
	   from trapping a signal it inherited as ignored — a jail that skips this
	   silently breaks Ctrl-C handling for every payload. */
	{
		struct sigaction dfl;
		memset(&dfl, 0, sizeof dfl);
		dfl.sa_handler = SIG_DFL;
		sigemptyset(&dfl.sa_mask);
		for (int s = 1; s < 32; s++) sigaction(s, &dfl, NULL);
		sigset_t none;
		sigemptyset(&none);
		sigprocmask(SIG_SETMASK, &none, NULL);
	}

	clearenv();
	for (int k = 0; k < cell_cfg.nenvs; k++)
		putenv(cell_cfg.envs[k]);

	if (chdir(cell_cfg.workdir) != 0) chdir("/");

	close(cell_errpipe[0]);
	/* cell_errpipe[1] is O_CLOEXEC: reaching exec means success, and the
	   parent's read sees EOF. Any earlier failure reports through it. */
	execvp(cell_cfg.argv[0], cell_cfg.argv);
	cell_die(CELL_STAGE_EXEC, errno, cell_cfg.argv[0]);
	return 127; /* unreachable */
}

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

/* Run the jail. Blocks until the payload exits. Returns the payload's exit
   status (0..255), or -(stage) when the jail itself failed before exec; the
   child's error detail is printed to stderr in that case. */
static long cell_run(void) {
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
	fcntl(cell_errpipe[1], F_SETFD, FD_CLOEXEC);

	static char child_stack[2 * 1024 * 1024];
	int flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC |
		CLONE_NEWUTS | CLONE_NEWCGROUP | SIGCHLD;
	if (cell_cfg.net == 0) flags |= CLONE_NEWNET;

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

	int enforced = CELL_CG_NONE;
	if (cell_cfg.cgroup)
		enforced = cell_cgroup_setup(pid, cell_cfg.pids_max, cell_cfg.mem_max, cell_cfg.quiet);
	(void)enforced;

	int mapfail = 0;
	char p[128];
	snprintf(p, sizeof p, "/proc/%d/setgroups", pid);
	int sg = open(p, O_WRONLY);
	if (sg >= 0) {
		if (write(sg, "deny", 4) < 0) mapfail = 1;
		close(sg);
	}
	/* no setgroups file: pre-3.19 kernel semantics, nothing to deny */
	if (!mapfail && cell_write_map(pid, "uid_map", 0, (int)getuid()) != 0) mapfail = 1;
	if (!mapfail && cell_write_map(pid, "gid_map", 0, (int)getgid()) != 0) mapfail = 1;
	if (mapfail) {
		kill(pid, SIGKILL);
		fprintf(stderr, "cell: uid/gid map failed\n");
	} else {
		if (write(cell_syncpipe[1], "x", 1) != 1) { /* child will die on read */ }
	}
	close(cell_syncpipe[1]);
	close(cell_errpipe[1]);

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

	char errbuf[160] = {0};
	ssize_t en = read(cell_errpipe[0], errbuf, sizeof errbuf - 1);
	close(cell_errpipe[0]);
	rmdir(rootdir);
	cell_cgroup_cleanup();
	cell_host_child = 0;

	if (en > 0) {
		int stage = 0, err = 0;
		char what[128] = {0};
		sscanf(errbuf, "%d:%d:%127s", &stage, &err, what);
		if (!cell_cfg.quiet)
			fprintf(stderr, "cell: setup failed at stage %d: %s: %s\n",
				stage, what, strerror(err));
		return -stage;
	}
	if (mapfail) return -(CELL_STAGE_MAP);
	if (WIFEXITED(status)) return WEXITSTATUS(status);
	if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
	return -100;
}
