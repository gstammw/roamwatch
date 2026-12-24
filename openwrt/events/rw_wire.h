/* Private, local datagram ABI. Both binaries must come from the same package. */
#pragma once
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <ctype.h>
#include <inttypes.h>

#define RW_DIR "/var/run/roamwatch-events"
#define RW_PATH RW_DIR "/input"
#define RW_VERSION 2
enum rw_type { RW_GAP, RW_JOIN, RW_LEAVE, RW_QUERY, RW_RESPONSE, RW_ATTEMPT, RW_ACCEPTED, RW_FAILED };
enum rw_initiator { RW_MANUAL, RW_USTEER_POLICY, RW_USTEER_QUERY, RW_USTEER_BAND };

struct rw_record {
    uint64_t wall, mono, seq;
    uint8_t version, type, token, status, delay, reason, initiator;
    char iface[33], mac[18], bssid[18], target[18], generation[65], stream[65], candidates[1025];
};

static inline uint64_t rw_us(clockid_t type)
{
    struct timespec ts;
    if (clock_gettime(type, &ts)) return 0;
    return (uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static inline int rw_mac(const char *s)
{
    if (!s || strlen(s) != 17 || !strcmp(s,"00:00:00:00:00:00")) return 0;
    for (unsigned i=0; i<17; i++)
        if ((i%3 == 2) ? s[i] != ':' : !isxdigit((unsigned char)s[i])) return 0;
    return strchr("02468aceACE", s[1]) != NULL;
}

static inline int rw_id(const char *s, size_t max)
{
    return s && *s && strlen(s) <= max &&
        strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == strlen(s);
}

static inline int rw_send(int fd, const struct rw_record *e)
{
    struct sockaddr_un dest = { .sun_family=AF_UNIX, .sun_path=RW_PATH };
    return sendto(fd, e, sizeof(*e), MSG_NOSIGNAL | MSG_DONTWAIT,
                  (struct sockaddr *)&dest, sizeof(dest)) == sizeof(*e);
}
