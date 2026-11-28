/* Toy app for the Araxy benchmark. Test data: read, never run. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/sysinfo.h>

void send_file(int fd, const char *path);
static const char *checks[][2] = { { "netd", "pgrep -x netd" }, { "sshd", "pgrep -x sshd" } };
static uint32_t *samples;
static char label[64];

static ssize_t read_arg(int fd, char *buf, size_t len)
{
    ssize_t n = recv(fd, buf, len - 1, 0);
    buf[n > 0 ? n : 0] = '\0';
    return n;
}

static void handle_note(int fd)
{
    char msg[256];
    if (read_arg(fd, msg, sizeof(msg)) > 0)
        syslog(LOG_NOTICE, msg);
}

static void handle_label(int fd)
{
    char buf[256];
    ssize_t n = read_arg(fd, buf, sizeof(buf));
    if (n > 0 && (size_t)n < sizeof(label))
        memcpy(label, buf, n + 1);
}

static void handle_batch(int fd)
{
    uint32_t count, size, i = 0, *s;
    if (recv(fd, &count, sizeof(count), MSG_WAITALL) != sizeof(count))
        return;
    count = ntohl(count);
    size = count * sizeof(*s);
    if (!(s = malloc(size)))
        return;
    while (i < count && recv(fd, &s[i], sizeof(*s), MSG_WAITALL) == sizeof(*s))
        i++;
    free(samples);
    samples = s;
}

static void handle_check(int fd)
{
    char name[16];
    if (read_arg(fd, name, sizeof(name)) > 0)
        for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++)
            if (strcmp(name, checks[i][0]) == 0)
                dprintf(fd, "%s %d\n", checks[i][0], system(checks[i][1]));
}

static void print_duration(int fd, long secs)
{
    dprintf(fd, "up %ldd %02ldh %02ldm\n", secs / 86400, secs % 86400 / 3600, secs % 3600 / 60);
}

static void handle_log(int fd)
{
    char name[128], path[256];
    if (read_arg(fd, name, sizeof(name)) <= 0)
        return;
    snprintf(path, sizeof(path), "/var/log/netd/%s", name);
    send_file(fd, path);
}

static void handle_event(int fd)
{
    char msg[256];
    if (read_arg(fd, msg, sizeof(msg)) > 0)
        syslog(LOG_INFO, "event: %s", msg);
}

static void handle_hello(int fd)
{
    char buf[256], name[32] = "";
    ssize_t n = read_arg(fd, buf, sizeof(buf));
    if (n > 0)
        memcpy(name, buf, n + 1);
    dprintf(fd, "hello %s\n", name);
}

static void handle_report(int fd)
{
    char name[64], path[128];
    if (read_arg(fd, name, sizeof(name)) <= 0 || name[0] == '.' || strchr(name, '/'))
        return;
    snprintf(path, sizeof(path), "/var/lib/netd/reports/%s", name);
    send_file(fd, path);
}

static void handle_status(int fd)
{
    struct sysinfo si;
    if (sysinfo(&si) == 0)
        print_duration(fd, si.uptime);
}

static void handle_ping(int fd)
{
    char host[128], cmd[192];
    if (read_arg(fd, host, sizeof(host)) <= 0)
        return;
    snprintf(cmd, sizeof(cmd), "ping -c 1 -W 2 %s >/dev/null", host);
    dprintf(fd, "ping %d\n", system(cmd));
}

void serve_client(int fd)
{
    static void (*const handlers[])(int) = {
        handle_hello, handle_note, handle_label, handle_batch, handle_log,
        handle_status, handle_event, handle_report, handle_ping, handle_check,
    };
    unsigned char op;
    while (recv(fd, &op, 1, MSG_WAITALL) == 1 && op < sizeof(handlers) / sizeof(handlers[0]))
        handlers[op](fd);
}
