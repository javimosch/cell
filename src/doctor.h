#include <sys/utsname.h>
#include <sched.h>

/* doctor.h — cell doctor: diagnose WHY namespaces are unavailable on this
 * host. The definitive check is attempting unshare(CLONE_NEWUSER) itself —
 * errno distinguishes kernel-missing (EINVAL) from policy-blocked (EPERM).
 * Everything else is hint-gathering for the operator. Emits one JSON object
 * per the cli-output-spec: agents parse this to self-remediate.
 * Not silent, never partial: each check reports exactly what it found.
 */
static int cell_read_int_file(const char *path, long *out) {
	int fd = open(path, O_RDONLY);
	if (fd < 0) return -1;
	char buf[64] = {0};
	ssize_t n = read(fd, buf, sizeof buf - 1);
	close(fd);
	if (n <= 0) return -1;
	*out = atol(buf);
	return 0;
}

static void cell_doctor(void) {
	struct utsname un;
	uname(&un);

	/* container hints: dockerenv file, kubepods/docker in cgroup, container env */
	int in_docker = access("/.dockerenv", F_OK) == 0 ? 1 : 0;
	int in_container_env = getenv("container") != NULL ? 1 : 0;

	/* seccomp mode of this process: 0 off, 1 strict, 2 filter */
	long seccomp_mode = -1;
	{
		int fd = open("/proc/self/status", O_RDONLY);
		if (fd >= 0) {
			char buf[4096];
			ssize_t n = read(fd, buf, sizeof buf - 1);
			close(fd);
			if (n > 0) {
				buf[n < (ssize_t)sizeof buf ? n : (ssize_t)sizeof buf - 1] = 0;
				char *p = strstr(buf, "Seccomp:");
				if (p) seccomp_mode = atol(p + 8);
			}
		}
	}

	long userns_sysctl = -1; /* -1 absent (not a debian-family host or no restriction) */
	cell_read_int_file("/proc/sys/kernel/unprivileged_userns_clone", &userns_sysctl);
	long max_userns = -1;
	cell_read_int_file("/proc/sys/user/max_user_namespaces", &max_userns);

	/* the definitive test, in a fork so a successful namespace evaporates */
	int err = 0;
	pid_t pid = fork();
	if (pid == 0) {
		if (unshare(CLONE_NEWUSER) != 0) _exit(errno);
		_exit(0);
	}
	int st = 0;
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR) { }
	if (WIFEXITED(st)) err = WEXITSTATUS(st);
	else err = 254;

	const char *verdict, *why, *fix;
	if (err == 0) {
		verdict = "ok";
		why = "unprivileged user namespaces available";
		fix = "";
	} else if (err == EINVAL) {
		verdict = "unavailable";
		why = "kernel lacks user namespace support (CONFIG_USER_NS off or ancient kernel)";
		fix = "no user-space remedy — use a host with a namespace-capable kernel";
	} else if (err == EPERM) {
		verdict = "blocked";
		if (seccomp_mode == 2) {
			why = "a seccomp filter intercepts unshare — typical inside docker with the default profile";
			fix = "docker: add --security-opt seccomp=unconfined --security-opt apparmor=unconfined";
		} else if (userns_sysctl == 0) {
			why = "kernel.unprivileged_userns_clone=0 — debian-family sysctl disable";
			fix = "sysctl kernel.unprivileged_userns_clone=1";
		} else if (max_userns == 0) {
			why = "user.max_user_namespaces=0 — userns creation capped to zero";
			fix = "sysctl user.max_user_namespaces=<positive>";
		} else {
			why = "EPERM without a seccomp filter or sysctl disable — missing privilege in this context (unprivileged LXC without nesting=1 shows this)";
			fix = "LXC: set nesting=1 on the container; nested virtualization of namespaces requires the outer layer to permit them";
		}
	} else {
		verdict = "error";
		why = "unexpected probe outcome";
		fix = "cell feedback <message> --kind bug";
	}

	printf("{\"type\":\"doctor\",\"v\":\"%s\",\"kernel\":\"%s\",\"machine\":\"%s\","
		"\"userns_probe\":\"%s\",\"probe_errno\":%d,"
		"\"seccomp_mode\":%ld,\"userns_clone_sysctl\":%ld,\"max_user_namespaces\":%ld,"
		"\"in_docker\":%s,\"in_container_env\":%s,"
		"\"verdict\":\"%s\",\"why\":\"%s\",\"fix\":\"%s\"}\n",
		CELL_VERSION, un.release, un.machine,
		err == 0 ? "ok" : "failed", err,
		seccomp_mode, userns_sysctl, max_userns,
		in_docker ? "true" : "false", in_container_env ? "true" : "false",
		verdict, why, fix);
}
