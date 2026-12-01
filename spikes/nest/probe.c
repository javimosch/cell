// nest probe: which mount-namespace operations survive inside docker?
// builds static, runs variants in one shot, prints a matrix.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>

static void writef(const char *p, const char *v) {
    FILE *f = fopen(p, "w");
    if (f) { fputs(v, f); fclose(f); }
}

// enter fresh userns+mountns like cell does; return 0 ok
static int enter_ns(void) {
    uid_t uid = getuid(); gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) return -1;
    writef("/proc/self/setgroups", "deny");
    char b[64];
    snprintf(b, sizeof b, "0 %d 1", uid); writef("/proc/self/uid_map", b);
    snprintf(b, sizeof b, "0 %d 1", gid); writef("/proc/self/gid_map", b);
    return 0;
}

static void t(const char *name, int rc, int err) {
    printf("%-42s %s\n", name, rc == 0 ? "OK" : strerror(err));
    fflush(stdout);
}

int main(void) {
    // variant A: recursive MS_PRIVATE on / (what cell + unshare do)
    if (fork() == 0) {
        if (enter_ns() != 0) { t("A0 enter userns+mountns", -1, errno); _exit(0); }
        int rc = mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL);
        t("A  MS_REC|MS_PRIVATE /", rc, errno);
        _exit(0);
    }
    wait(NULL);

    // variant B: non-recursive MS_PRIVATE on /
    if (fork() == 0) {
        if (enter_ns() != 0) _exit(0);
        int rc = mount("none", "/", NULL, MS_PRIVATE, NULL);
        t("B  MS_PRIVATE / (non-rec)", rc, errno);
        _exit(0);
    }
    wait(NULL);

    // variant C: fresh tmpfs somewhere, then private on that
    if (fork() == 0) {
        if (enter_ns() != 0) _exit(0);
        mkdir("/tmp/cn", 0700);
        int rc1 = mount("none", "/tmp/cn", "tmpfs", 0, NULL);
        if (rc1 != 0) { t("C0 fresh tmpfs mount", rc1, errno); _exit(0); }
        int rc2 = mount("none", "/tmp/cn", NULL, MS_REC | MS_PRIVATE, NULL);
        t("C  tmpfs then rprivate on it", rc2, errno);
        _exit(0);
    }
    wait(NULL);

    // variant D: propagation change fails but does mounting itself propagate
    // OUT to the host? probe: make / private non-rec + each top-level mount
    if (fork() == 0) {
        if (enter_ns() != 0) _exit(0);
        // try MS_SLAVE recursive instead (weaker but maybe allowed)
        int rc = mount("none", "/", NULL, MS_REC | MS_SLAVE, NULL);
        t("D  MS_REC|MS_SLAVE /", rc, errno);
        _exit(0);
    }
    wait(NULL);
    return 0;
}
