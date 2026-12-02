/*
 * Benign test sample. Mimics the behaviour of an IoT bot so the sandbox, the
 * behaviour parser and the YARA rules can be tested without real malware.
 * All network addresses are RFC 5737 documentation ranges and the sandbox has
 * no network, so nothing ever leaves the container.
 */
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>

/* Strings the YARA rules look for in Mirai-like bots. */
__attribute__((used)) static const char *markers[] = {
    "/dev/watchdog", "/dev/misc/watchdog", "/proc/net/tcp", "TSource Engine Query",
    "SPECIMEN-TEST-SAMPLE (benign)", 0,
};

int main(int argc, char **argv) {
    (void)argc;
    /* Real bots open the watchdog so the device cannot reboot and read /proc/net/tcp
       to find competing bots; here both opens are read-only and harmless. */
    for (int i = 0; markers[i]; i++) {
        if (markers[i][0] == '/') {
            int probe = open(markers[i], O_RDONLY);
            if (probe >= 0) close(probe);
        }
    }

    /* T1036.005: rename the process to look like a kernel worker. */
    prctl(PR_SET_NAME, "[kworker/0:1]", 0, 0, 0);

    /* T1070.004: delete our own binary. */
    unlink(argv[0]);

    /* T1053.003: try to persist through cron (read-only root makes this fail). */
    int fd = open("/etc/cron.d/specimen-test", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) close(fd);

    /* T1082 / T1497.001: system and virtualisation checks. */
    fd = open("/proc/cpuinfo", O_RDONLY);
    if (fd >= 0) close(fd);

    /* T1071 / T1571: beacon to a C2 on an IRC port. */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in c2;
    memset(&c2, 0, sizeof c2);
    c2.sin_family = AF_INET;
    c2.sin_port = htons(6667);
    inet_pton(AF_INET, "198.51.100.23", &c2.sin_addr);
    connect(s, (struct sockaddr *)&c2, sizeof c2);
    close(s);
    return 0;
}
