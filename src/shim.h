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
#include <netdb.h>
#include <pthread.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/file.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "config.h"

/* ---- child-side helpers --------------------------------------------- */

static int cell_errpipe[2];
static int cell_syncpipe[2];
static int cell_fdpipe[2]; /* unix socketpair: child passes the proxy listener fd */

#include "netproxy.h"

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

/* Locked mount flags of a bind target, read back from mountinfo. In a user
   namespace the kernel force-applies nosuid/nodev(/noexec) to binds of host
   filesystems and locks them: a remount that omits them is treated as an
   attempt to clear a locked flag and fails EPERM on kernels before the 6.6-era
   relaxation (found on Amazon Linux 6.1 — matrix-tested). util-linux survives
   this by copying the existing flags into the remount; so do we. */
static unsigned long cell_mount_flags_of(const char *target) {
	unsigned long flags = 0;
	FILE *f = fopen("/proc/self/mountinfo", "r");
	if (!f) return 0;
	char line[2048];
	size_t tl = strlen(target);
	while (fgets(line, sizeof line, f)) {
		/* field 5 is the mount point; cheap scan: " <target> " bounded by spaces */
		char *p = line;
		int field = 0;
		char *mp = NULL, *opts = NULL;
		while (*p && field < 9) {
			while (*p == ' ') p++;
			char *start = p;
			while (*p && *p != ' ') p++;
			field++;
			if (field == 5) mp = start;
			if (field == 6) { opts = start; char *e = p; if (*e) *e = 0; 
				if (mp && strncmp(mp, target, tl) == 0 && (mp[tl] == ' ' || mp[tl] == 0)) {
					if (strstr(opts, "nosuid")) flags |= MS_NOSUID;
					if (strstr(opts, "nodev")) flags |= MS_NODEV;
					if (strstr(opts, "noexec")) flags |= MS_NOEXEC;
					fclose(f);
					return flags;
				}
				break;
			}
			if (*p) p++;
		}
	}
	fclose(f);
	return 0;
}

/* Bind-mount src onto dst inside the new root; ro binds get a remount because
   the read-only flag does not apply on the initial bind. */
static void cell_bind(const char *src, const char *dst, int rw) {
	if (mount(src, dst, NULL, MS_BIND | MS_REC, NULL) != 0)
		cell_die(CELL_STAGE_BIND, errno, src);
	if (!rw) {
		unsigned long locked = cell_mount_flags_of(dst);
		if (mount(NULL, dst, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | locked, NULL) != 0)
			cell_die(CELL_STAGE_BIND, errno, dst);
	}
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
#include "chain.h"
#include "audit.h"
#include "update.h"
#include "doctor.h"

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

	/* Network setup must happen before close_range: the listener fd is
	   passed to the parent and then closed here, and the ioctl socket used
	   for loopback is disposable. In proxy mode a failure is fatal — the
	   user asked for egress and a silent fallback to no network would be a
	   dishonest enforcement claim. */
	if (cell_cfg.net != 1) cell_lo_up();
	if (cell_cfg.net == 2) {
		int lfd = socket(AF_INET, SOCK_STREAM, 0);
		if (lfd < 0) cell_die(CELL_STAGE_ROOTFS, errno, "proxy socket");
		int one = 1;
		setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
		struct sockaddr_in pa;
		memset(&pa, 0, sizeof pa);
		pa.sin_family = AF_INET;
		pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		pa.sin_port = htons((unsigned short)cell_cfg.proxy_port);
		if (bind(lfd, (struct sockaddr *)&pa, sizeof pa) != 0)
			cell_die(CELL_STAGE_ROOTFS, errno, "proxy bind");
		if (listen(lfd, 64) != 0)
			cell_die(CELL_STAGE_ROOTFS, errno, "proxy listen");
		if (cell_send_fd(cell_fdpipe[1], lfd) != 0)
			cell_die(CELL_STAGE_ROOTFS, errno, "proxy fd pass");
		close(lfd); /* the parent's copy keeps the socket object alive */
		/* reverse-injection listeners: same transport, one fd per configured
		   port, sent in order — the parent knows the count from its own argv. */
		for (int ri = 0; ri < cell_cfg.rinject_count; ri++) {
			int rfd = socket(AF_INET, SOCK_STREAM, 0);
			if (rfd < 0) cell_die(CELL_STAGE_ROOTFS, errno, "rinject socket");
			setsockopt(rfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
			struct sockaddr_in ra;
			memset(&ra, 0, sizeof ra);
			ra.sin_family = AF_INET;
			ra.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
			ra.sin_port = htons((unsigned short)cell_cfg.rinject_ports[ri]);
			if (bind(rfd, (struct sockaddr *)&ra, sizeof ra) != 0)
				cell_die(CELL_STAGE_ROOTFS, errno, "rinject bind");
			if (listen(rfd, 64) != 0)
				cell_die(CELL_STAGE_ROOTFS, errno, "rinject listen");
			if (cell_send_fd(cell_fdpipe[1], rfd) != 0)
				cell_die(CELL_STAGE_ROOTFS, errno, "rinject fd pass");
			close(rfd);
		}
		/* DNS shim: UDP listener on loopback:53, answered parent-side with
		   egress-aligned policy (dnsproxy.h). Resolution in a mediated netns
		   exists so direct-resolution preflights tell the truth quickly. */
		int dfd = socket(AF_INET, SOCK_DGRAM, 0);
		if (dfd < 0) cell_die(CELL_STAGE_ROOTFS, errno, "dns socket");
		struct sockaddr_in da;
		memset(&da, 0, sizeof da);
		da.sin_family = AF_INET;
		da.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		da.sin_port = htons(53);
		if (bind(dfd, (struct sockaddr *)&da, sizeof da) != 0)
			cell_die(CELL_STAGE_ROOTFS, errno, "dns bind");
		if (cell_send_fd(cell_fdpipe[1], dfd) != 0)
			cell_die(CELL_STAGE_ROOTFS, errno, "dns fd pass");
		close(dfd);
		close(cell_fdpipe[1]);
	}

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
	cell_mkdir(CELL_INNER("/run"), 0755);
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
	/* The public CA bundle: TLS payloads need it, and it is the one part of
	   /etc that is definitionally non-secret. certs/ symlinks point into
	   /usr/share/ca-certificates, already covered by the read-only /usr.
	   Distro layouts differ (multi-host matrix, aws/Amazon Linux): Debian
	   tools read /etc/ssl/certs, RHEL-family curl is compiled against
	   /etc/pki/tls/certs/ca-bundle.crt and never looks anywhere else. Expose
	   both public-CA paths when present — but never /etc/pki/tls/private,
	   which is exactly the kind of host secret the jail exists to hide. */
	if (lstat("/etc/ssl/certs", &st) == 0 && S_ISDIR(st.st_mode)) {
		cell_mkdir(CELL_INNER("/etc/ssl"), 0755);
		cell_mkdir(CELL_INNER("/etc/ssl/certs"), 0755);
		cell_bind("/etc/ssl/certs", CELL_INNER("/etc/ssl/certs"), 0);
	}
	if (lstat("/etc/pki/tls/certs", &st) == 0 && S_ISDIR(st.st_mode)) {
		cell_mkdir(CELL_INNER("/etc/pki"), 0755);
		cell_mkdir(CELL_INNER("/etc/pki/tls"), 0755);
		cell_mkdir(CELL_INNER("/etc/pki/tls/certs"), 0755);
		cell_bind("/etc/pki/tls/certs", CELL_INNER("/etc/pki/tls/certs"), 0);
	}
	if (lstat("/etc/pki/ca-trust", &st) == 0 && S_ISDIR(st.st_mode)) {
		cell_mkdir(CELL_INNER("/etc/pki/ca-trust"), 0755);
		cell_bind("/etc/pki/ca-trust", CELL_INNER("/etc/pki/ca-trust"), 0);
	}

	/* A minimal, non-secret /etc. */
	cell_write_file(CELL_INNER("/etc/passwd"), "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n");
	cell_write_file(CELL_INNER("/etc/group"), "root:x:0:\nnogroup:x:65534:\n");
	/* Synthetic localhost entries in every mode: non-secret, standard
	   container practice, and files-only nsswitch cannot answer "localhost"
	   without them. In host-net mode the host's own /etc/hosts is bound
	   over this file below. */
	cell_write_file(CELL_INNER("/etc/hosts"), "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n");
	/* hosts: dns only when the payload shares the host network — in the
	   isolated modes there is no route to any nameserver, so files-only
	   fails fast instead of hanging on unreachable DNS. */
	if (cell_cfg.net == 1)
		cell_write_file(CELL_INNER("/etc/nsswitch.conf"), "passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n");
	else if (cell_cfg.net == 2) {
		/* proxy mode: DNS exists — the in-netns shim answers on loopback:53,
		   resolved parent-side with egress policy applied (dnsproxy.h). This
		   is what lets direct-resolution clients fail fast and truthfully
		   instead of dying on a missing /etc/resolv.conf. */
		cell_write_file(CELL_INNER("/etc/nsswitch.conf"), "passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n");
		cell_write_file(CELL_INNER("/etc/resolv.conf"), "nameserver 127.0.0.1\n");
	}
	else
		cell_write_file(CELL_INNER("/etc/nsswitch.conf"), "passwd: files\ngroup: files\nshadow: files\nhosts: files\n");

	/* --net host: the payload already shares the host network wholesale, so
	   name resolution must behave the way it does on the host. Both files
	   are non-secret (nameserver addresses, local name overrides) and describe
	   a network the payload can already reach; bound read-only over the
	   synthetic defaults. systemd-resolved symlinks resolve through mount(2)
	   and the loopback stub at 127.0.0.53 is reachable because host mode
	   shares loopback too. */
	if (cell_cfg.net == 1 && !cell_cfg.hosts_file[0]) {
		if (lstat("/etc/hosts", &st) == 0)
			cell_bind("/etc/hosts", CELL_INNER("/etc/hosts"), 0);
	}
	/* --hosts-file: extra names for the payload (an orchestrator's service
	   names). The jail gets its own /etc/hosts, a plain file: the base entries
	   (the host's file in host-net mode, the synthetic localhost lines
	   otherwise) followed by the given file. Read here, pre-pivot, from the
	   host path; capped at 64 KiB in total. */
	if (cell_cfg.hosts_file[0]) {
		static char hb[65536];
		size_t n = 0;
		const char *srcs[2] = { cell_cfg.net == 1 ? "/etc/hosts" : 0, cell_cfg.hosts_file };
		if (!srcs[0]) {
			const char *d = "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n";
			n = strlen(d);
			memcpy(hb, d, n);
		}
		for (int k = 0; k < 2; k++) {
			if (!srcs[k]) continue;
			int fd = open(srcs[k], O_RDONLY | O_CLOEXEC);
			if (fd < 0) {
				if (k == 1) cell_die(CELL_STAGE_ROOTFS, errno, srcs[k]);
				continue;
			}
			ssize_t r;
			while (n < sizeof hb - 2 && (r = read(fd, hb + n, sizeof hb - 2 - n)) > 0) n += (size_t)r;
			close(fd);
			if (n > 0 && hb[n - 1] != '\n') hb[n++] = '\n';
		}
		hb[n] = 0;
		cell_write_file(CELL_INNER("/etc/hosts"), hb);
	}
	if (cell_cfg.net == 1) {
		if (lstat("/etc/resolv.conf", &st) == 0) {
			int fd = open(CELL_INNER("/etc/resolv.conf"), O_WRONLY | O_CREAT | O_EXCL, 0644);
			if (fd >= 0) close(fd);
			cell_bind("/etc/resolv.conf", CELL_INNER("/etc/resolv.conf"), 0);
		}
	}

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

	/* /proc reflects the new pid namespace, and only it. Nested containers
	   (docker masks /proc with locked over-mounts) forbid a fresh proc mount;
	   there the fallback is a recursive bind of the outer /proc, which keeps
	   the container's masks but leaks container-wide process visibility —
	   degraded, reported, never silent. */
	int proc_state = 1; /* 1 fresh pid-ns proc, 2 bound outer proc (nested fallback) */
	if (mount("proc", CELL_INNER("/proc"), "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL) != 0) {
		if (errno == EPERM &&
		    mount("/proc", CELL_INNER("/proc"), NULL, MS_BIND | MS_REC, NULL) == 0) {
			fprintf(stderr, "cell: warning: fresh /proc denied (nested container?) — bound outer /proc, process visibility is container-wide\n");
			proc_state = 2;
		} else {
			cell_die(CELL_STAGE_ROOTFS, errno, "/proc");
		}
	}
	/* Writable scratch space, noexec + nodev. */
	/* --tmp-mib: a bigger scratch /tmp (pages count against the jail's memory) */
	char tmpopt[32];
	snprintf(tmpopt, sizeof tmpopt, "size=%ldm", cell_cfg.tmp_mib > 0 ? cell_cfg.tmp_mib : 64L);
	if (mount("tmpfs", CELL_INNER("/tmp"), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, tmpopt) != 0)
		cell_die(CELL_STAGE_ROOTFS, errno, "/tmp");
	/* Pseudo-terminals: a private devpts instance (newinstance), so ptys made
	   in the jail are the jail's own and the host's /dev/pts stays out of
	   reach. Needed by `cell exec` with a TTY (script(1)) and by anything that
	   opens /dev/ptmx. Best effort: a kernel that refuses leaves no ptys. */
	cell_mkdir(CELL_INNER("/dev/pts"), 0755);
	if (mount("devpts", CELL_INNER("/dev/pts"), "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620") == 0) {
		if (symlink("pts/ptmx", CELL_INNER("/dev/ptmx")) != 0 && errno != EEXIST) { /* no ptys, not fatal */ }
	}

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

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		cell_die(CELL_STAGE_PIVOT, errno, "no_new_privs");
	if (cell_cfg.seccomp) cell_install_seccomp();

	/* Landlock status is evidence: the audit record must know whether the
	   write-area enforcement actually applied. 0 = off, 1 = applied,
	   2 = requested but the kernel has no landlock. */
	int landlock_state = 0;
	if (cell_cfg.strict_writes) {
		if (!cell_landlock_apply()) {
			if (!cell_cfg.quiet)
				fprintf(stderr, "cell: warning: kernel has no landlock — strict-writes off\n");
			landlock_state = 2;
		} else {
			landlock_state = 1;
		}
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
	/* Pre-exec status byte, part of the errpipe protocol: a single letter
	   ('N' off / 'A' applied / 'U' unavailable) reporting the landlock state
	   for the audit record. Failure messages from cell_die always start with
	   a digit, so the parent can tell them apart — and because cell_die is
	   fatal, a failure after this byte simply appends its message behind it. */
	{
		char sb[2];
		sb[0] = landlock_state == 1 ? 'A' : landlock_state == 2 ? 'U' : 'N';
		sb[1] = proc_state == 2 ? 'B' : 'F';
		if (write(cell_errpipe[1], sb, 2) < 0) { /* evidence lost, run continues */ }
	}
	/* cell_errpipe[1] is O_CLOEXEC: reaching exec means success, and the
	   parent's read sees EOF. Any earlier failure reports through it. */
	execvp(cell_cfg.argv[0], cell_cfg.argv);
	cell_die(CELL_STAGE_EXEC, errno, cell_cfg.argv[0]);
	return 127; /* unreachable */
}

#include "parent.h"
#include "exec.h"
