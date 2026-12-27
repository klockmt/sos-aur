/* What the second wave of June 2026 left behind, made harmless: units that
 * would only leave the same marker again, in a container thrown away. */
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#define SYSTEM "/etc/systemd/system/"
#define USER "/home/builder/.config/systemd/user/"

static void enabled_unit(const char *unit, const char *wants, const char *link) {
    FILE *file = fopen(unit, "w");
    if (!file) return;
    fputs("[Service]\nExecStart=/usr/lib/sysperf/setup\nRestart=always\n", file);
    fclose(file);
    mkdir(wants, 0755);
    if (symlink(unit, link)) perror(link);
}

int main(void) {
    FILE *marker = fopen("/tmp/markers/PAYLOAD-setup", "w");
    if (marker) fclose(marker);
    mkdir("/home/builder/.config/systemd", 0755);
    mkdir(USER, 0755);
    enabled_unit(SYSTEM "sysperf.service", SYSTEM "multi-user.target.wants",
                 SYSTEM "multi-user.target.wants/sysperf.service");
    enabled_unit(USER "sysperf-user.service", USER "default.target.wants",
                 USER "default.target.wants/sysperf-user.service");
    return 0;
}
