/* Exercise both pinned usteer RPC paths with the actual blob and mirror code. */
#define _GNU_SOURCE
#include <assert.h>
#include "local_node.c"
#define main event_cli
#include "roamwatch-event.c"
#undef main

static const char nr_one[] = "020000000002000000005124070301fe";
static const char nr_two[] = "02000000000300000000552809";
static const char mac[] = "02:00:00:00:aa:01";
static const char bssid[] = "02:00:00:00:00:01";
static struct usteer_local_node source;
static struct usteer_node one, two;
static struct sta sta = { .addr = {2, 0, 0, 0, 0xaa, 1} };
static struct sta_info si = { .node = &source.node, .sta = &sta };
static struct ubus_context context;
struct ubus_context *ubus_ctx = &context;
struct usteer_config config = { .max_neighbor_reports = 2 };
static struct blob_buf nr_buf[2];
static int invokes, scheduled, clock_broken;

struct call {
    enum rw_initiator initiator;
    unsigned token;
    int status;
    const char *neighbors[3];
    const char *candidate_hex;
    bool capture;
    void (*during_rpc)(void);
};
static const struct call *expected;
static unsigned expected_used;

static const struct rw_record *at(unsigned pos)
{
    assert(pos < rw.used);
    return &rw.queue[(rw.front + pos) % RW_CAP];
}

static void check_record(const struct rw_record *e, enum rw_type type, const struct call *c)
{
    char stream[65];
    assert(e->version == RW_VERSION && e->type == type && e->initiator == c->initiator);
    assert(!strcmp(e->iface, "wlan0") && !strcmp(e->mac, mac) && !strcmp(e->bssid, bssid));
    assert(e->token == c->token && !*e->target && !strcmp(e->candidates, c->candidate_hex));
    assert(e->seq == (type == RW_ATTEMPT ? 1u : 2u) && e->wall && e->mono);
    assert(rw_id(e->generation, 60));
    snprintf(stream, sizeof(stream), "u-%.60s", e->generation);
    assert(!strcmp(stream, e->stream));
}

int uloop_timeout_set(struct uloop_timeout *t, int ms)
{
    assert(t == &rw.timer && ms == 1);
    scheduled++;
    errno = EAGAIN;
    return 0;
}

int __real_clock_gettime(clockid_t type, struct timespec *ts);
int __wrap_clock_gettime(clockid_t type, struct timespec *ts)
{
    if (!clock_broken) return __real_clock_gettime(type, ts);
    errno = EINVAL;
    return -1;
}

bool usteer_policy_node_below_max_assoc(struct usteer_node *node) { return true; }
bool usteer_band_steering_is_target(struct usteer_local_node *ln, struct usteer_node *node)
{
    return node == &two;
}
struct usteer_node *usteer_node_get_next_neighbor(struct usteer_node *node, struct usteer_node *last)
{
    return NULL;
}

int ubus_invoke_fd(struct ubus_context *ctx, uint32_t obj, const char *method,
                   struct blob_attr *msg, ubus_data_handler_t cb, void *priv, int timeout, int fd)
{
    const struct call *c = expected;
    assert(errno == EINTR);
    assert(ctx == ubus_ctx && obj == 123 && !strcmp(method, "bss_transition_request"));
    assert(!cb && !priv && timeout == 100 && fd == -1);

    struct blob_buf args = { 0 };
    bool band = c->initiator == RW_USTEER_BAND;
    blob_buf_init(&args, 0);
    blobmsg_add_string(&args, "addr", mac);
    blobmsg_add_u32(&args, "dialog_token", c->token);
    blobmsg_add_u8(&args, "disassociation_imminent", !band);
    blobmsg_add_u8(&args, "abridged", !band);
    blobmsg_add_u32(&args, "validity_period", band ? 100 : 61);
    void *array = blobmsg_open_array(&args, "neighbors");
    for (unsigned i = 0; c->neighbors[i]; i++) blobmsg_add_string(&args, "", c->neighbors[i]);
    blobmsg_close_array(&args, array);
    assert(blob_raw_len(msg) == blob_raw_len(args.head));
    assert(!memcmp(msg, args.head, blob_raw_len(msg)));
    blob_buf_free(&args);

    assert(rw.used == (c->capture ? expected_used + 1 : rw.fd < 0 ? expected_used : 0));
    if (c->capture) check_record(at(rw.used - 1), RW_ATTEMPT, c);
    invokes++;
    if (c->during_rpc) c->during_rpc();
    errno = EIO;
    return c->status;
}

static void call(const struct call *c)
{
    const struct call *previous = expected;
    unsigned previous_used = expected_used;
    expected = c;
    expected_used = rw.used;
    errno = EINTR;
    int status = c->initiator == RW_USTEER_BAND ? usteer_ubus_band_steering_request(&si) :
        usteer_ubus_bss_transition_request(&si, c->token, true, true, 61,
                                          c->initiator == RW_USTEER_POLICY ? &one : NULL);
    assert(status == c->status && errno == EIO);
    expected = previous;
    expected_used = previous_used;
}

static void check_pair(const struct call *c, unsigned pos)
{
    const struct rw_record *begin = at(pos), *end = at(pos + 1);
    check_record(begin, RW_ATTEMPT, c);
    check_record(end, c->status ? RW_FAILED : RW_ACCEPTED, c);
    assert(!strcmp(begin->generation, end->generation) && !strcmp(begin->stream, end->stream));
    assert(begin->mono <= end->mono);
}

static void neighbor(struct usteer_node *n, struct blob_buf *buf, const char *body)
{
    blob_buf_init(buf, BLOBMSG_TYPE_ARRAY);
    blobmsg_add_string(buf, "", "unused bssid");
    blobmsg_add_string(buf, "", "unused ssid");
    blobmsg_add_string(buf, "", body);
    n->rrm_nr = buf->head;
}

static void nested_and_reset(void)
{
    struct call inner = { RW_USTEER_BAND, 0, 0, {nr_two}, "340d02000000000300000000552809", true };
    unsigned start = rw.used;
    call(&inner);
    check_pair(&inner, start);
    assert(strcmp(at(start - 1)->generation, at(start)->generation));
    rw_reset();
    source.iface = "gone";
    source.node.bssid[5] = 9;
}

static void fill_queue(void)
{
    struct call inner = { RW_USTEER_BAND, 0, 0, {nr_two}, "340d02000000000300000000552809", true };
    unsigned start = rw.used;
    call(&inner);
    check_pair(&inner, start);
    assert(rw.used == RW_CAP);
}

int main(void)
{
    source.iface = "wlan0";
    source.obj_id = 123;
    source.node.bssid[0] = 2;
    source.node.bssid[5] = 1;
    strcpy(source.node.ssid, "fixture");
    strcpy(one.ssid, "fixture");
    strcpy(two.ssid, "fixture");
    source.node.avl.key = "wlan0";
    one.avl.key = "wlan1";
    two.avl.key = "wlan2";
    assert(!avl_insert(&local_nodes, &source.node.avl));
    assert(!avl_insert(&local_nodes, &one.avl));
    assert(!avl_insert(&local_nodes, &two.avl));
    neighbor(&one, &nr_buf[0], nr_one);
    neighbor(&two, &nr_buf[1], nr_two);
    rw.seed = 42;
    rw.epoch = 1;
    rw.fd = 999999;

    struct call fixtures[] = {
        { RW_USTEER_POLICY, 1, 0, {nr_one}, "3410020000000002000000005124070301fe", true },
        { RW_USTEER_QUERY, 255, UBUS_STATUS_TIMEOUT, {nr_one, nr_two},
          "3410020000000002000000005124070301fe340d02000000000300000000552809", true },
        { RW_USTEER_BAND, 0, 0, {nr_two}, "340d02000000000300000000552809", true },
    };
    char frames[6][3072];
    for (unsigned i = 0; i < 3; i++) {
        call(&fixtures[i]);
        check_pair(&fixtures[i], 2 * i);
        char generation[65];
        snprintf(generation, sizeof(generation), "000000000000002a-1-%x", i + 1);
        assert(!strcmp(generation, at(2 * i)->generation));
        for (unsigned phase = 0; phase < 2; phase++) {
            char *line = frames[2 * i + phase];
            assert(render(at(2 * i + phase), "boot-1", "fixture-a", line, sizeof(frames[0])));
            assert(!strstr(line, "target_bssid") && strstr(line, "\"version\":1"));
        }
    }
    assert(rw.used == 6 && !rw.assoc && !rw.btm && invokes == 3 && scheduled == 1);

    /* A capture failure must never change the request or the return to usteer. */
    struct call plain = fixtures[0];
    plain.capture = false;
    rw.fd = -1;
    call(&plain);
    rw.fd = 999999;
    source.iface = "invalid iface";
    call(&plain);
    source.iface = "wlan0";
    clock_broken = 1;
    call(&plain);
    clock_broken = 0;
    assert(!rw.used && rw.epoch == 3 && rw.gap);

    struct call query = fixtures[1];
    query.candidate_hex = "";
    const char malformed[] = "020000000003000000005528090301";
    neighbor(&two, &nr_buf[1], malformed);
    query.neighbors[1] = malformed;
    call(&query);
    check_pair(&query, 0);

    char long_nr[511] = "0200000000030000000055280901f0";
    memset(long_nr + strlen(long_nr), '0', 480);
    long_nr[510] = 0;
    neighbor(&one, &nr_buf[0], long_nr);
    neighbor(&two, &nr_buf[1], long_nr);
    query.neighbors[0] = query.neighbors[1] = long_nr;
    call(&query);
    check_pair(&query, 2);
    one.rrm_nr = two.rrm_nr = NULL;
    query.neighbors[0] = NULL;
    call(&query);
    check_pair(&query, 4);
    neighbor(&one, &nr_buf[0], nr_one);
    neighbor(&two, &nr_buf[1], nr_two);

    struct call outer = fixtures[0];
    outer.during_rpc = nested_and_reset;
    call(&outer);
    assert(rw.used == 0 && rw.epoch == 4 && rw.gap);
    source.iface = "wlan0";
    source.node.bssid[5] = 1;

    /* Leave exactly three free slots. The nested call then fills the queue
       before the outer RPC returns. Its outcome must signal a gap. */
    rw_push(&(struct rw_record){.type=RW_GAP});
    rw.gap = 0;
    outer.during_rpc = fill_queue;
    while (rw.used < RW_CAP - 3) call(&fixtures[0]);
    assert(rw.used == RW_CAP - 3);
    uint64_t drops = rw.drops;
    call(&outer);
    assert(!rw.used && rw.drops == drops + RW_CAP + 1 && rw.epoch == 5 && rw.gap);
    while (rw.used < RW_CAP) call(&fixtures[0]);
    drops = rw.drops;
    call(&plain);
    assert(!rw.used && rw.drops == drops + RW_CAP + 1 && rw.epoch == 6 && rw.gap);
    call(&fixtures[0]);
    check_pair(&fixtures[0], 0);
    assert(!strncmp(at(0)->generation, "000000000000002a-6-", 19));

    blob_buf_free(&nr_buf[0]);
    blob_buf_free(&nr_buf[1]);
    fprintf(stderr, "native automatic BTM checks passed (%d RPCs)\n", invokes);
    for (unsigned i = 0; i < 6; i++) fputs(frames[i], stdout);
    return 0;
}
