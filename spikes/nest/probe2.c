// probe2: can a nested userns bind-mount the existing /proc in docker?
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void writef(const char *p, const char *v) {
    FILE *f = fopen(p, "w");
    if (f) { fputs(v, f); fclose(f); }
}

int main(void) {
    uid_t uid = getuid(); gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) { printf("enter: %s\n", strerror(errno)); return 1; }
    writef("/proc/self/setgroups", "deny");
    char b[64];
    snprintf(b, sizeof b, "0 %d 1", uid); writef("/proc/self/uid_map", b);
    snprintf(b, sizeof b, "0 %d 1", gid); writef("/proc/self/gid_map", b);

    mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL);
    mkdir("/tmp/probe", 0700);
    mount("tmpfs", "/tmp/probe", "tmpfs", 0, "size=16m");
    mkdir("/tmp/probe/proc", 0755);

    // variant 1: fresh proc mount (what cell does now)
    int rc1 = mount("proc", "/tmp/probe/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    printf("fresh proc mount:   %s\n", rc1 == 0 ? "OK" : strerror(errno));
    if (rc1 == 0) umount("/tmp/probe/proc");

    // variant 2: bind the existing container /proc (masks included)
    int rc2 = mount("/proc", "/tmp/probe/proc", NULL, MS_BIND | MS_REC, NULL);
    printf("bind existing /proc: %s\n", rc2 == 0 ? "OK" : strerror(errno));
    if (rc2 == 0) {
        // remount ro?
        int rc3 = mount(NULL, "/tmp/probe/proc", NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL);
        printf("remount ro:          %s\n", rc3 == 0 ? "OK" : strerror(errno));
    }
    return 0;
}
