/* dnsproxy.h — in-netns DNS shim for proxy mode (v0.7, cell-4dx).
 *
 * Why this exists: proxy-aware clients never need in-jail DNS (the proxy
 * resolves), but clients that resolve directly — even as a connectivity
 * preflight — failed misleadingly ("Offline") because /etc/resolv.conf did
 * not exist and no outbound route exists to serve it. The shim binds UDP
 * 127.0.0.1:53 inside the jail netns; the parent answers here in a dedicated
 * pthread.
 *
 * Policy alignment is not optional: an unrestricted forwarder is a covert
 * exfiltration channel (data encoded in query names crosses egress policy
 * unmetered). Resolution is therefore restricted exactly like egress:
 * with --egress-only, only listed names resolve (exact match, same semantics
 * as host_listed); without it, anything resolves — matching what the proxy
 * would dial anyway. Denied names get NXDOMAIN fast and honestly.
 *
 * Protocol scope: A queries answered with the first resolved address;
 * AAAA gets NODATA (the jail has no v6 route at all); anything else is
 * refused. Responses are minimal and stay far under the 512-byte UDP limit.
 */

static char cell_dns_only[16][256];
static int  cell_dns_only_count = 0;
static int  cell_dns_only_mode = 0; /* 0 = resolve anything (egress-unrestricted), 1 = listed only */

static int cell_dns_policy_add(const char *host) {
	if (cell_dns_only_count >= 16) return -1;
	strncpy(cell_dns_only[cell_dns_only_count], host, 255);
	cell_dns_only[cell_dns_only_count][255] = 0;
	cell_dns_only_count++;
	cell_dns_only_mode = 1;
	return 0;
}

/* parse a QNAME (length-prefixed labels) into dotted form; returns end offset or -1 */
static int cell_dns_qname(const unsigned char *pkt, int len, int off, char *out, int outsz) {
	int pos = 0;
	while (off < len) {
		int l = pkt[off++];
		if (l == 0) { if (pos > 0) out[pos-1] = 0; else out[0] = 0; return off; }
		if (l > 63 || pos + l + 1 >= outsz) return -1;
		memcpy(out + pos, pkt + off, l);
		pos += l;
		out[pos++] = '.';
		off += l;
	}
	return -1;
}

static int cell_dns_listed(const char *name) {
	if (!cell_dns_only_mode) return 1;
	for (int i = 0; i < cell_dns_only_count; i++)
		if (strcasecmp(cell_dns_only[i], name) == 0) return 1;
	return 0;
}

static void cell_dns_lowercase(char *s) { for (; *s; s++) if (*s >= 'A' && *s <= 'Z') *s += 32; }

static void *cell_dns_forwarder_main(void *arg) {
	int fd = (int)(long)arg;
	for (;;) {
		unsigned char pkt[512];
		struct sockaddr_in src;
		socklen_t sl = sizeof src;
		int n = recvfrom(fd, pkt, sizeof pkt, 0, (struct sockaddr *)&src, &sl);
		if (n < 12 + 5) continue; /* header + smallest question */

		int qd = (pkt[4] << 8) | pkt[5];
		if (qd < 1) continue;

		char name[256];
		int qend = cell_dns_qname(pkt, n, 12, name, sizeof name);
		if (qend < 0 || qend + 4 > n) continue;
		int qtype = (pkt[qend] << 8) | pkt[qend+1];
		cell_dns_lowercase(name);

		unsigned char resp[512];
		memcpy(resp, pkt, n);
		int rlen = n;
		resp[2] = 0x81; /* QR + RD */
		int denied = !cell_dns_listed(name);

		if (denied) {
			resp[3] = 0x83; /* RA + RCODE NXDOMAIN */
			resp[6] = resp[7] = 0; /* ANCOUNT 0 */
		} else if (qtype != 1) {
			/* non-A: NODATA — NOERROR, empty answer. AAAA in particular must
			   not carry real v6 addresses: the jail cannot route them anyway. */
			resp[3] = 0x80;
			resp[6] = resp[7] = 0;
		} else {
			struct addrinfo hints, *res = NULL;
			memset(&hints, 0, sizeof hints);
			hints.ai_family = AF_INET;
			hints.ai_socktype = SOCK_STREAM;
			int rc = getaddrinfo(name, NULL, &hints, &res);
			if (rc != 0 || !res) {
				resp[3] = 0x82; /* SERVFAIL — resolution genuinely failed */
				resp[6] = resp[7] = 0;
			} else {
				struct sockaddr_in *a = (struct sockaddr_in *)res->ai_addr;
				/* answer: compressed name ptr, A/IN, ttl 60, one address */
				unsigned char ans[] = {
					0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
					0x00, 0x00, 0x00, 0x3c, 0x00, 0x04
				};
				if (rlen + (int)sizeof ans + 4 <= (int)sizeof resp) {
					memcpy(resp + rlen, ans, sizeof ans);
					rlen += sizeof ans;
					memcpy(resp + rlen, &a->sin_addr, 4);
					rlen += 4;
					resp[6] = 0; resp[7] = 1; /* ANCOUNT 1 */
					resp[3] = 0x80;
				}
			}
			if (res) freeaddrinfo(res);
		}
		sendto(fd, resp, rlen, 0, (struct sockaddr *)&src, sl);
	}
	return NULL;
}

static int cell_dns_forwarder_start(int fd) {
	pthread_t th;
	if (pthread_create(&th, NULL, cell_dns_forwarder_main, (void *)(long)fd) != 0) return -1;
	pthread_detach(th);
	return 0;
}
