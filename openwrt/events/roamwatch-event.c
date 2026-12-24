/* Local single-purpose relay for the AP stunnel loopback service. */
#define _GNU_SOURCE
#include "rw_wire.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <signal.h>
#include <poll.h>

static int manual(char **a, struct rw_record *e)
{
    if (!strcmp(a[0],"attempt")) e->type=RW_ATTEMPT;
    else if (!strcmp(a[0],"accepted")) e->type=RW_ACCEPTED;
    else if (!strcmp(a[0],"failed")) e->type=RW_FAILED;
    else return 0;
    if (!rw_id(a[1],32) || !rw_mac(a[2]) || !rw_mac(a[3]) || !rw_mac(a[4]) ||
        !strcmp(a[3],a[4]) || !rw_id(a[7],60) || strlen(a[5])>3 ||
        strspn(a[5],"0123456789") != strlen(a[5])) return 0;
    int token = atoi(a[5]);
    if (token < 1 || token > 255) return 0;
    size_t nr=strlen(a[6]);
    if (nr<26 || nr>510 || (nr&1) || strspn(a[6],"0123456789abcdef")!=nr) return 0;
    for (unsigned i=0; i<12; ++i)
        if (a[6][i]!=a[4][i+i/2]) return 0;
    snprintf(e->candidates,sizeof(e->candidates),"34%02x%s",(unsigned)(nr/2),a[6]);
    e->version=RW_VERSION;
    e->initiator=RW_MANUAL;
    e->token=token;
    e->seq=e->type == RW_ATTEMPT ? 1 : 2;
    e->wall=rw_us(CLOCK_REALTIME);
    e->mono=rw_us(CLOCK_MONOTONIC);
    strcpy(e->iface,a[1]); strcpy(e->mac,a[2]); strcpy(e->bssid,a[3]);
    strcpy(e->target,a[4]); strcpy(e->generation,a[7]);
    snprintf(e->stream,sizeof(e->stream),"m-%s",a[7]);
    return 1;
}

#define APPEND(...) do { int n=snprintf(buf+used,cap-used,__VA_ARGS__); \
    if (n<0 || (size_t)n>=cap-used) return 0; \
    used+=(size_t)n; } while (0)

static size_t render(const struct rw_record *e, const char *boot, const char *host, char *buf, size_t cap)
{
    static const char *names[] = {"stream_gap","associated","disassociated","query",
                                  "response","attempt","accepted","failed"};
    static const char *initiators[] = {"manual", "usteer_policy", "usteer_query", "usteer_band"};
    size_t used=0;
    if (e->version != RW_VERSION || e->type > RW_FAILED || !e->seq ||
        !rw_id(host,63) || !rw_id(boot,64)) return 0;
#define TERM(field) (memchr(e->field,0,sizeof(e->field)) != NULL)
    if (!TERM(iface) || !TERM(mac) || !TERM(bssid) || !TERM(target) || !TERM(generation) ||
        !TERM(stream) || !TERM(candidates) || !rw_id(e->iface,32) || !rw_id(e->stream,64) ||
        !rw_mac(e->mac) || !rw_mac(e->bssid) || (*e->target && !rw_mac(e->target)) ||
        (*e->generation && !rw_id(e->generation,64)) ||
        strspn(e->candidates,"abcdefABCDEF0123456789") != strlen(e->candidates)) return 0;
    time_t at=e->wall/1000000;
    char date[32];
    struct tm tm;
    if (!gmtime_r(&at,&tm) || !strftime(date,sizeof(date),"%b %d %H:%M:%S",&tm)) return 0;
    APPEND("<30>%s %s wifi-monitor-telemetry: {\"kind\":\"%s\",\"version\":1,"
           "\"bss\":\"%s\",\"bssid\":\"%s\",\"mac\":\"%s\",\"event_type\":\"%s\","
           "\"boot_id\":\"%s\",\"stream_id\":\"%s\",\"seq\":%" PRIu64
           ",\"sent_us\":%" PRIu64 ",\"monotonic_us\":%" PRIu64,
           date,host,e->type>=RW_QUERY?"btm_event":"roam_event",
           e->iface,e->bssid,e->mac,names[e->type],boot,e->stream,e->seq,e->wall,e->mono);
    if (*e->generation) APPEND(",\"generation\":\"%s\"",e->generation);
    if (e->type==RW_JOIN) APPEND(",\"authorized\":true");
    if (e->type>=RW_QUERY) {
        APPEND(",\"token\":%u",e->token);
        if (e->type==RW_QUERY) APPEND(",\"reason\":%u",e->reason);
        if (e->type==RW_RESPONSE) APPEND(",\"status\":%u,\"delay\":%u",e->status,e->delay);
        if (e->type>=RW_ATTEMPT) {
            if (e->initiator > RW_USTEER_BAND) return 0;
            APPEND(",\"initiator\":\"%s\"",initiators[e->initiator]);
        }
        if (*e->target) APPEND(",\"target_bssid\":\"%s\"",e->target);
        if (*e->candidates) APPEND(",\"candidate_hex\":\"%s\"",e->candidates);
    }
    APPEND("}\n");
    return used;
}

static int forward(const char *buf, size_t len, uint16_t port)
{
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return 0;
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(port),.sin_addr={htonl(INADDR_LOOPBACK)}};
    int ready=connect(fd,(struct sockaddr *)&addr,sizeof(addr));
    if (ready<0 && errno==EINPROGRESS) {
        struct pollfd p={.fd=fd,.events=POLLOUT};
        ready=(poll(&p,1,100)>0 && p.revents==POLLOUT) ? 0 : -1;
    }
    int ok=!ready && send(fd,buf,len,MSG_NOSIGNAL)==(ssize_t)len;
    close(fd);
    return ok;
}

static int serve(const char *host)
{
    struct sockaddr_un addr={.sun_family=AF_UNIX,.sun_path=RW_PATH};
    struct stat st;
    char boot[65];
    FILE *f=fopen("/proc/sys/kernel/random/boot_id","r");
    if (!rw_id(host,63) || !f || fscanf(f,"%64s",boot)!=1 || !rw_id(boot,64)) return 1;
    fclose(f);
    umask(0077);
    if ((mkdir(RW_DIR,0700) && errno!=EEXIST) || lstat(RW_DIR,&st) ||
        !S_ISDIR(st.st_mode) || st.st_uid || st.st_gid || (st.st_mode&0777)!=0700) return 1;
    int lock=open(RW_DIR "/lock",O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
    if (lock<0 || flock(lock,LOCK_EX|LOCK_NB)) return 1;
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0);
    if (fd<0) return 1;
    if (!lstat(RW_PATH,&st) && (!S_ISSOCK(st.st_mode) || st.st_uid || unlink(RW_PATH))) return 1;
    if (bind(fd,(struct sockaddr *)&addr,sizeof(addr))) return 1;
    for (;;) {
        struct rw_record e;
        char buf[12288];
        size_t used=0;
        for (int i=0; i<4; i++) {
            ssize_t n=recv(fd,&e,sizeof(e),MSG_TRUNC|(i ? MSG_DONTWAIT : 0));
            if (n<0) {
                if (errno==EAGAIN || errno==EINTR) break;
                return 1;
            }
            if (n==sizeof(e)) used+=render(&e,boot,host,buf+used,sizeof(buf)-used);
        }
        if (used && !forward(buf,used,15516)) usleep(100000);
    }
}

int main(int argc, char **argv)
{
    if (argc==3 && !strcmp(argv[1],"serve")) return serve(argv[2]);
    struct rw_record e={0};
    if (argc!=10 || strcmp(argv[1],"manual") || !manual(argv+2,&e)) return 2;
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    return fd>=0 && rw_send(fd,&e) ? 0 : 1;
}
