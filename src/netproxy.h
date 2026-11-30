/* netproxy.h — the fd-passing transport for the egress proxy, plus resolution.
 * Included by shim.h after the pipe declarations.
 *
 * The architecture: the jailed child creates a TCP listener on loopback inside
 * the private netns and passes it to the host parent over a unix socketpair
 * (SCM_RIGHTS). The socket object lives in the jail's netns — connections from
 * the payload arrive there — but the parent accepts on it, so the CONNECT
 * proxy and its policy run outside the sandbox with no in-jail process at all.
 */
/* Pass one fd over a unix socketpair (SCM_RIGHTS). The kernel duplicates it
   into the receiver's table; both refer to the same socket object, which
   stays in the network namespace it was created in — no matter which process
   accepts on it. */
static int cell_send_fd(int sock, int fd) {
	char byte = 'F';
	struct iovec iov = { &byte, 1 };
	char cbuf[CMSG_SPACE(sizeof(int))];
	struct msghdr msg;
	memset(&msg, 0, sizeof msg);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof cbuf;
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	c->cmsg_level = SOL_SOCKET;
	c->cmsg_type = SCM_RIGHTS;
	c->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(c), &fd, sizeof fd);
	return sendmsg(sock, &msg, 0) == 1 ? 0 : -1;
}

static int cell_recv_fd(int sock) {
	char byte;
	struct iovec iov = { &byte, 1 };
	char cbuf[CMSG_SPACE(sizeof(int))];
	struct msghdr msg;
	memset(&msg, 0, sizeof msg);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof cbuf;
	if (recvmsg(sock, &msg, 0) <= 0) return -1;
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	if (!c || c->cmsg_len != CMSG_LEN(sizeof(int))) return -1;
	int fd = -1;
	memcpy(&fd, CMSG_DATA(c), sizeof fd);
	return fd;
}

/* Bring loopback up inside the private netns. Best-effort: a payload that
   needs localhost gets it, and the proxy listener depends on it. */
static void cell_lo_up(void) {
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

/* Resolve a hostname to its first IPv4 address, packed as (a<<24)|(b<<16)|(c<<8)|d,
   or -1. The egress proxy resolves once, checks the address against policy,
   then dials the literal — no second resolution, so DNS rebinding has no window. */
static long cell_lookup_ipv4(const char *host) {
	struct addrinfo hints;
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	struct addrinfo *res = NULL;
	if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
	struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;
	unsigned long ip = ntohl(sa->sin_addr.s_addr);
	freeaddrinfo(res);
	return (long)ip;
}
