/* IPv4 TCP and DNS probes for the isolated OpenWrt kernel test client. */
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static void check(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "FAIL: %s (%s)\n", what, strerror(errno));
        exit(1);
    }
}
static int open_socket(int type, int port)
{
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port) };
    struct timeval timeout = { .tv_sec = 5 };
    int fd = socket(AF_INET, type, 0);
    check(fd >= 0, "socket");
    check(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0, "receive timeout");
    check(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0, "send timeout");
    check(inet_pton(AF_INET, "10.0.2.15", &addr.sin_addr) == 1, "address");
    check(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "connect");
    return fd;
}
static void read_exact(int fd, unsigned char *buf, size_t len)
{
    while (len) {
        ssize_t n = read(fd, buf, len);
        check(n > 0, "read");
        buf += n;
        len -= (size_t)n;
    }
}
static void dns(int tcp, int expected)
{
    unsigned char query[] = {
        0x12,0x34,1,0,0,1,0,0,0,0,0,0,
        8,'a','c','l','-','t','e','s','t',7,'i','n','v','a','l','i','d',0,0,1,0,1
    };
    unsigned char buf[512], prefix[2] = {0, sizeof(query)};
    int fd = open_socket(tcp ? SOCK_STREAM : SOCK_DGRAM, 53);
    ssize_t len;
    if (tcp) check(write(fd, prefix, 2) == 2, "DNS TCP length");
    check(write(fd, query, sizeof(query)) == sizeof(query), "DNS query");
    if (tcp) {
        read_exact(fd, prefix, 2);
        len = (prefix[0] << 8) | prefix[1];
        check(len >= 16 && len <= (ssize_t)sizeof(buf), "DNS TCP response length");
        read_exact(fd, buf, (size_t)len);
    } else {
        len = read(fd, buf, sizeof(buf));
    }
    check(len >= 16, "DNS response");
    check(buf[0] == 0x12 && buf[1] == 0x34 && (buf[2] & 0x80) &&
          !(buf[3] & 15) && buf[4] == 0 && buf[5] == 1 &&
          buf[6] == 0 && buf[7] == 1, "DNS response header");
    check(buf[len-4] == 192 && buf[len-3] == 0 &&
          buf[len-2] == 2 && buf[len-1] == expected, "DNS response address");
    close(fd);
}
static void http(int proxy)
{
    const char request[] = "GET / HTTP/1.0\r\nHost: 10.0.2.15\r\nConnection: close\r\n\r\n";
    char buf[4096];
    int fd = open_socket(SOCK_STREAM, 18080);
    size_t used = 0;
    check(write(fd, request, sizeof(request)-1) == sizeof(request)-1, "HTTP request");
    while (used < sizeof(buf)-1) {
        ssize_t n = read(fd, buf+used, sizeof(buf)-1-used);
        check(n >= 0, "HTTP read");
        if (!n) break;
        used += (size_t)n;
    }
    buf[used] = 0;
    char *body = strstr(buf, "\r\n\r\n");
    check(strstr(buf, " 200 ") && body &&
          !strcmp(body+4, proxy ? "PROXY\n" : "DIRECT\n"), "HTTP response");
    close(fd);
}
int main(int argc, char **argv)
{
    check(argc == 2 && (!strcmp(argv[1], "source") ||
          !strcmp(argv[1], "destination") || !strcmp(argv[1], "empty") ||
          !strcmp(argv[1], "invalid")), "phase");
    int proxy = !strcmp(argv[1], "source");
    for (int i = 0; i < 3; ++i) {
        http(proxy);
        dns(1, proxy ? 2 : 1);
        dns(0, proxy ? 2 : 1);
    }
    printf("PW2 CLIENT PASS %s\n", argv[1]);
    return 0;
}
