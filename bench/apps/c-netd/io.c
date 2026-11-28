/* Toy app for the Araxy benchmark. Test data: read, never run. */
#include <stdio.h>
#include <sys/socket.h>

void send_file(int fd, const char *path)
{
    char buf[512];
    size_t n;
    FILE *f = fopen(path, "r");
    if (!f)
        return;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        send(fd, buf, n, 0);
    fclose(f);
}
