/* seccomp.h — the cell syscall blocklist, included by shim.h.
 * Blocklist, not allowlist: dynamic linkers and language runtimes run
 * unchanged; the blocked set is escape machinery and kernel attack surface.
 */
/* ---- seccomp --------------------------------------------------------- */

/* Default-deny-dangerous blocklist: everything not named is allowed, so
   ordinary dynamically linked payloads run unchanged; the blocked set is
   kernel-attack surface and escape machinery that jailed code never needs.
   EPERM rather than kill: programs that merely probe keep working. */
static void cell_install_seccomp(void) {
	static const int blocked[] = {
#ifdef SYS_mount
		SYS_mount, SYS_umount2,
#endif
#ifdef SYS_pivot_root
		SYS_pivot_root,
#endif
#ifdef SYS_chroot
		SYS_chroot,
#endif
#ifdef SYS_swapon
		SYS_swapon, SYS_swapoff,
#endif
#ifdef SYS_reboot
		SYS_reboot,
#endif
#ifdef SYS_kexec_load
		SYS_kexec_load,
#endif
#ifdef SYS_kexec_file_load
		SYS_kexec_file_load,
#endif
#ifdef SYS_init_module
		SYS_init_module, SYS_finit_module, SYS_delete_module,
#endif
#ifdef SYS_bpf
		SYS_bpf,
#endif
#ifdef SYS_perf_event_open
		SYS_perf_event_open,
#endif
#ifdef SYS_setns
		SYS_setns,
#endif
#ifdef SYS_open_by_handle_at
		SYS_open_by_handle_at, SYS_name_to_handle_at,
#endif
#ifdef SYS_keyctl
		SYS_keyctl, SYS_add_key, SYS_request_key,
#endif
#ifdef SYS_userfaultfd
		SYS_userfaultfd,
#endif
#ifdef SYS_io_uring_setup
		SYS_io_uring_setup, SYS_io_uring_enter, SYS_io_uring_register,
#endif
#ifdef SYS_acct
		SYS_acct,
#endif
#ifdef SYS_syslog
		SYS_syslog,
#endif
#ifdef SYS_quotactl
		SYS_quotactl,
#endif
#ifdef SYS_move_mount
		SYS_move_mount, SYS_fsopen, SYS_fsconfig, SYS_fsmount,
		SYS_fspick, SYS_mount_setattr, SYS_open_tree,
#endif
#ifdef SYS_iopl
		SYS_iopl, SYS_ioperm,
#endif
#ifdef SYS_nfsservctl
		SYS_nfsservctl,
#endif
		-1
	};
	int n = 0;
	while (blocked[n] >= 0) n++;
	/* arch load+check (3) + nr load (1) + 2 per blocked syscall + final allow */
	int len = 5 + 2 * n;
	struct sock_filter *f = calloc((size_t)len, sizeof *f);
	if (!f) cell_die(CELL_STAGE_PIVOT, ENOMEM, "seccomp");
	int i = 0;
	f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
		offsetof(struct seccomp_data, arch));
	/* x86-64 only: anything else (incl. the x32 ABI, which renumbers the
	   syscalls and would bypass the blocklist) dies. */
	f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
		AUDIT_ARCH_X86_64, 1, 0);
	f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
	f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
		offsetof(struct seccomp_data, nr));
	for (int k = 0; k < n; k++) {
		f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
			(__u32)blocked[k], 0, 1);
		f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
			SECCOMP_RET_ERRNO | EPERM);
	}
	f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
	struct sock_fprog prog = { .len = (unsigned short)i, .filter = f };
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
		cell_die(CELL_STAGE_PIVOT, errno, "seccomp");
	free(f);
}

