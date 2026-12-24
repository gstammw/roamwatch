/* Include once in the existing usteer local_node.c translation unit. */
#pragma once
#include "rw_auto.h"
#include <libubox/blobmsg.h>
#include <libubox/uloop.h>
#include <sys/random.h>
#include <errno.h>

#define RW_CAP 32
#define RW_LINKS 128
struct rw_link { char mac[18], bssid[18], generation[65]; };
struct rw_state {
    struct rw_record queue[RW_CAP];
    struct rw_link links[RW_LINKS];
    unsigned front, used;
    uint64_t seed, epoch, assoc, btm, auto_requests, drops;
    int gap, fd;
    struct uloop_timeout timer;
};
static struct rw_state rw;

/* Invalidates all bindings, conservatively including the other radios. */
static void rw_reset(void)
{
    rw.used = rw.front = 0;
    rw.btm = rw.assoc = 0;
    rw.epoch++;
    rw.gap = 1;
    memset(rw.links, 0, sizeof(rw.links));
}

static void rw_lost(void)
{
    rw.drops += rw.used + 1;
    rw_reset();
}

static void rw_flush(struct uloop_timeout *t)
{
    for (unsigned i=0; i<4 && rw.used; i++) {
        if (!rw_send(rw.fd, &rw.queue[rw.front])) {
            rw.drops += rw.used;
            rw_reset();
            return;
        }
        rw.front = (rw.front + 1) % RW_CAP;
        rw.used--;
    }
    if (rw.used) uloop_timeout_set(t, 5);
}

static void rw_start(void)
{
    rw.fd=-1;
    if (getrandom(&rw.seed, sizeof(rw.seed), GRND_NONBLOCK) != sizeof(rw.seed)) return;
    rw.fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    rw.timer.cb = rw_flush;
    rw.epoch = 1;
}

static void rw_enqueue(const struct rw_record *e)
{
    rw.queue[(rw.front + rw.used) % RW_CAP] = *e;
    if (++rw.used == 1) uloop_timeout_set(&rw.timer, 1);
}

static void rw_push(struct rw_record *e)
{
    int btm = e->type == RW_QUERY || e->type == RW_RESPONSE;
    e->seq = btm ? ++rw.btm : ++rw.assoc;
    snprintf(e->stream, sizeof(e->stream), "%c-%016" PRIx64 "-%" PRIx64,
             btm ? 'b' : 'a', rw.seed, rw.epoch);
    rw_enqueue(e);
}

static unsigned rw_hex_byte(const char *s)
{
    const char *digits = "0123456789abcdef";
    return 16 * (strchr(digits, tolower((unsigned char)s[0])) - digits) +
        (strchr(digits, tolower((unsigned char)s[1])) - digits);
}

static int rw_nr_valid(const char *s, size_t len)
{
    if (len < 26 || len > 510 || len % 2 || strspn(s, "0123456789abcdefABCDEF") != len ||
        (rw_hex_byte(s) & 1) || !strncmp(s, "000000000000", 12)) return 0;
    /* A Neighbor Report starts with 13 fixed bytes, followed by subelements. */
    for (size_t pos = 26; pos < len;) {
        if (len - pos < 4) return 0;
        unsigned id = rw_hex_byte(s + pos);
        unsigned size = rw_hex_byte(s + pos + 2);
        pos += 4;
        if (2 * size > len - pos || (id == 3 && size != 1)) return 0;
        pos += 2 * size;
    }
    return 1;
}

static void rw_auto_candidates(struct rw_record *e, struct blob_attr *array)
{
    struct blob_attr *item;
    size_t rem, used = 0;
    if (!array) return;
    blobmsg_for_each_attr(item, array, rem) {
        if (blobmsg_type(item) != BLOBMSG_TYPE_STRING || !blobmsg_check_attr_len(item, false, rem))
            goto invalid;
        const char *s = blobmsg_get_string(item);
        size_t len = blobmsg_data_len(item) - 1;
        if (!rw_nr_valid(s, len) || used + 4 + len >= sizeof(e->candidates)) goto invalid;
        snprintf(e->candidates + used, 5, "34%02x", (unsigned)(len / 2));
        memcpy(e->candidates + used + 4, s, len);
        used += 4 + len;
    }
    if (rem) goto invalid;
    e->candidates[used] = 0;
    return;
invalid:
    e->candidates[0] = 0;
}

static int rw_auto_enqueue(struct rw_record *e)
{
    e->wall = rw_us(CLOCK_REALTIME);
    e->mono = rw_us(CLOCK_MONOTONIC);
    if (!e->wall || !e->mono || rw.used >= RW_CAP) {
        rw_lost();
        return 0;
    }
    rw_enqueue(e);
    return 1;
}

uint64_t rw_auto_begin(struct rw_record *e, const char *iface, const uint8_t *bssid,
                       struct blob_attr *msg, enum rw_initiator initiator)
{
    enum { ADDR, TOKEN, NEIGHBORS, NFIELDS };
    static const struct blobmsg_policy policy[NFIELDS] = {
        { "addr", BLOBMSG_TYPE_STRING }, { "dialog_token", BLOBMSG_TYPE_INT32 },
        { "neighbors", BLOBMSG_TYPE_ARRAY }
    };
    struct blob_attr *tb[NFIELDS];
    if (rw.fd < 0) return 0;
    if (rw.used >= RW_CAP || !rw_id(iface, 32) || !msg ||
        blobmsg_parse(policy, NFIELDS, tb, blob_data(msg), blob_len(msg)) || !tb[ADDR] || !tb[TOKEN] ||
        !rw_mac(blobmsg_get_string(tb[ADDR])) || blobmsg_get_u32(tb[TOKEN]) > UINT8_MAX) goto lost;
    snprintf(e->bssid, sizeof(e->bssid), "%02x:%02x:%02x:%02x:%02x:%02x",
             bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);
    if (!rw_mac(e->bssid)) goto lost;
    strcpy(e->iface, iface);
    strcpy(e->mac, blobmsg_get_string(tb[ADDR]));
    e->version = RW_VERSION;
    e->type = RW_ATTEMPT;
    e->initiator = initiator;
    e->token = blobmsg_get_u32(tb[TOKEN]);
    e->seq = 1;
    rw_auto_candidates(e, tb[NEIGHBORS]);
    snprintf(e->generation, sizeof(e->generation), "%016" PRIx64 "-%" PRIx64 "-%" PRIx64,
             rw.seed, rw.epoch, ++rw.auto_requests);
    snprintf(e->stream, sizeof(e->stream), "u-%.60s", e->generation);
    return rw_auto_enqueue(e) ? rw.epoch : 0;
lost:
    rw_lost();
    return 0;
}

void rw_auto_end(struct rw_record *e, uint64_t epoch, int status)
{
    /* The synchronous RPC may dispatch callbacks that change nodes or reset the queue. */
    if (rw.epoch != epoch) {
        rw.drops++;
        return;
    }
    e->type = status ? RW_FAILED : RW_ACCEPTED;
    e->seq = 2;
    rw_auto_enqueue(e);
}

/* A hostapd notification carries octets, in one consistent encoding.
 * Preserve the original blob for usteer. Never coerce arbitrary types. */
static int rw_octet(struct blob_attr *a, int width, uint8_t *out)
{
    if (!a || blobmsg_type(a) != width) return 0;
    if (width == BLOBMSG_TYPE_INT8 && blobmsg_data_len(a) == 1) {
        *out = blobmsg_get_u8(a);
        return 1;
    }
    if (width == BLOBMSG_TYPE_INT32 && blobmsg_data_len(a) == 4) {
        uint32_t v = blobmsg_get_u32(a);
        if (v > UINT8_MAX) return 0;
        *out = (uint8_t)v;
        return 1;
    }
    return 0;
}

static int rw_decode(struct rw_record *e, struct blob_attr *msg)
{
    enum { ADDR, TOKEN, STATUS, DELAY, REASON, TARGET, CAND, IFACE, NFIELDS };
    static const char *const names[NFIELDS] = {
        "address", "dialog-token", "status-code", "bss-termination-delay",
        "reason", "target-bssid", "candidate-list", "ifname"
    };
    struct blob_attr *tb[NFIELDS] = {0}, *part;
    unsigned rem;
    if (!msg || blob_len(msg) > 4096) return 0;
    /* Reject repeated keys, including duplicates of a different width. */
    blob_for_each_attr(part, msg, rem) {
        if (!blobmsg_check_attr_len(part, true, rem)) return 0;
        const char *key = blobmsg_name(part);
        if (strlen(key) != blobmsg_namelen((struct blobmsg_hdr *)blob_data(part))) return 0;
        for (int i=0; i<NFIELDS; i++) {
            if (strcmp(key, names[i])) continue;
            if (tb[i]) return 0;
            if (i == ADDR || i >= TARGET) {
                if (blobmsg_type(part) != BLOBMSG_TYPE_STRING ||
                    strlen(blobmsg_get_string(part))+1 != blobmsg_data_len(part)) return 0;
            }
            tb[i] = part;
            break;
        }
    }
    if (rem || !tb[ADDR] || !rw_mac(blobmsg_get_string(tb[ADDR]))) return 0;
    if (tb[IFACE] && strcmp(blobmsg_get_string(tb[IFACE]), e->iface)) return 0;
    strcpy(e->mac, blobmsg_get_string(tb[ADDR]));
    for (int i=0; i<17; i++) e->mac[i] = tolower((unsigned char)e->mac[i]);
    if (e->type == RW_JOIN || e->type == RW_LEAVE) return 1;
    if (!tb[TOKEN]) return 0;
    int width = blobmsg_type(tb[TOKEN]);
    if (!rw_octet(tb[TOKEN], width, &e->token)) return 0;
    if (e->type == RW_RESPONSE) {
        if (!rw_octet(tb[STATUS], width, &e->status) ||
            !rw_octet(tb[DELAY], width, &e->delay)) return 0;
        if (tb[TARGET]) {
            if (!rw_mac(blobmsg_get_string(tb[TARGET]))) return 0;
            strcpy(e->target, blobmsg_get_string(tb[TARGET]));
        }
    } else {
        if (!rw_octet(tb[REASON], width, &e->reason)) return 0;
    }
    if (tb[CAND]) {
        const char *s = blobmsg_get_string(tb[CAND]);
        size_t n = strlen(s);
        if (n >= sizeof(e->candidates) || n%2 || strspn(s,"0123456789abcdefABCDEF") != n) return 0;
        strcpy(e->candidates, s);
    }
    return 1;
}

static void rw_capture(const char *iface, const uint8_t *bssid, const char *method, struct blob_attr *msg)
{
    struct rw_record e = { .version = RW_VERSION };
    if (rw.fd < 0) return;
    if (!strcmp(method, "sta-authorized")) e.type=RW_JOIN;
    else if (!strcmp(method, "disassoc") || !strcmp(method, "deauth") ||
             !strcmp(method, "local-deauth") || !strcmp(method, "inactive-deauth")) e.type=RW_LEAVE;
    else if (!strcmp(method, "bss-transition-query")) e.type=RW_QUERY;
    else if (!strcmp(method, "bss-transition-response")) e.type=RW_RESPONSE;
    else return;
    if (!rw_id(iface,32)) goto lost;
    strcpy(e.iface, iface);
    snprintf(e.bssid, sizeof(e.bssid), "%02x:%02x:%02x:%02x:%02x:%02x",
             bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);
    if (!rw_mac(e.bssid) || !rw_decode(&e, msg) || rw.used + rw.gap >= RW_CAP) goto lost;
    e.wall = rw_us(CLOCK_REALTIME);
    e.mono = rw_us(CLOCK_MONOTONIC);
    if (!e.wall || !e.mono) goto lost;
    if (rw.gap) {
        struct rw_record gap = e;
        gap.type = RW_GAP;
        rw_push(&gap);
        rw.gap = 0;
    }
    if (e.type == RW_JOIN || e.type == RW_LEAVE) {
        struct rw_link *match = NULL, *empty = NULL;
        for (int i=0; i<RW_LINKS; i++) {
            struct rw_link *p = &rw.links[i];
            if (!p->mac[0]) empty=p;
            else if (!strcmp(e.mac,p->mac) && !strcmp(e.bssid,p->bssid)) { match=p; break; }
        }
        if (e.type == RW_JOIN) {
            if (!match) match=empty;
            if (!match) goto lost;
            strcpy(match->mac,e.mac);
            strcpy(match->bssid,e.bssid);
            snprintf(match->generation, sizeof(match->generation), "%016" PRIx64 "-%" PRIx64 "-%" PRIx64,
                     rw.seed, rw.epoch, rw.assoc + 1);
        } else if (!match) return;
        strcpy(e.generation, match->generation);
        if (e.type == RW_LEAVE) match->mac[0]=0;
    }
    rw_push(&e);
    return;
lost:
    rw_lost();
}
