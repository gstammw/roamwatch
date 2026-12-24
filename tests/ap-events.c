/* Compile the real, staged usteer callback, stubbing its policy and timer dependencies. */
#define _GNU_SOURCE
#include <assert.h>
#include "local_node.c"
#define main event_cli
#include "roamwatch-event.c"
#undef main
const char * const event_types[__EVENT_TYPE_MAX]={[EVENT_TYPE_PROBE]="probe",[EVENT_TYPE_AUTH]="auth",[EVENT_TYPE_ASSOC]="assoc"};
uint64_t current_time=123;
static int decisions, permit, scheduled;
void usteer_update_time(void) {}
void debug_msg(int level,const char *func,int line,const char *format,...) {}
int uloop_timeout_set(struct uloop_timeout *t,int ms) { scheduled++; return 0; }
bool usteer_handle_sta_event(struct usteer_node *n,const uint8_t *addr,enum usteer_event_type type,int freq,int signal)
{ decisions++; return permit; }
static unsigned lookups;
struct sta *usteer_sta_get(const uint8_t *a,bool create) { lookups++; return NULL; }
struct sta_info *usteer_sta_info_get(struct sta *s,struct usteer_node *n,bool *create) { return NULL; }
struct usteer_node *usteer_node_by_bssid(uint8_t *addr) { return NULL; }
struct usteer_measurement_report *usteer_measurement_report_add(struct sta *a,struct usteer_node *n,
                                  uint8_t rcpi,uint8_t rsni,uint64_t t) { return NULL; }

static struct usteer_local_node node;
static struct blob_buf data;
static void frame(unsigned v, int wrong)
{
    blob_buf_init(&data,0);
    blobmsg_add_string(&data,"address","02:00:00:00:aa:01");
    blobmsg_add_u8(&data,"dialog-token",v);
    if (wrong) blobmsg_add_u32(&data,"status-code",v);
    else blobmsg_add_u8(&data,"status-code",v);
    blobmsg_add_u8(&data,"reason",v);
    blobmsg_add_u8(&data,"bss-termination-delay",v);
}
static void compare(const char *method,int expected)
{
    int orig=usteer_handle_event(NULL,&node.ev.obj,NULL,method,data.head);
    int observed=rw_existing_callback(NULL,&node.ev.obj,NULL,method,data.head);
    if (orig!=expected || observed!=orig) fprintf(stderr,"%s orig=%d observed=%d expected=%d\n",method,orig,observed,expected);
    assert(orig==expected && observed==orig);
    if (!strcmp(method,"bss-transition-query")) {
        int count=0;
        struct usteer_bss_tm_query *entry, *next;
        list_for_each_entry_safe(entry,next,&node.bss_tm_queries,list) {
            count++; list_del(&entry->list); free(entry);
        }
        assert(count==2);
    }
}
static struct rw_record *last(void)
{
    assert(rw.used);
    return &rw.queue[(rw.front+rw.used-1)%RW_CAP];
}
static void output(struct rw_record *e)
{
    char line[3072];
    assert(render(e,"boot-1","fixture-a",line,sizeof(line)));
    fputs(line,stdout);
}
static void wide(unsigned token, unsigned status, unsigned delay)
{
    blob_buf_init(&data,0);
    blobmsg_add_string(&data,"address","02:00:00:00:aa:01");
    blobmsg_add_u32(&data,"dialog-token",token);
    blobmsg_add_u32(&data,"status-code",status);
    blobmsg_add_u32(&data,"bss-termination-delay",delay);
    blobmsg_add_string(&data,"target-bssid","02:00:00:00:00:02");
    blobmsg_add_string(&data,"candidate-list","3400");
}
static void widths(void)
{
    /* Pass a real U32 query to both callbacks. Stock usteer ignores it. */
    blob_buf_init(&data,0);
    blobmsg_add_string(&data,"address","02:00:00:00:aa:01");
    blobmsg_add_u32(&data,"dialog-token",255);
    blobmsg_add_u32(&data,"reason",7);
    assert(usteer_handle_event(NULL,&node.ev.obj,NULL,"bss-transition-query",data.head)==0);
    assert(rw_existing_callback(NULL,&node.ev.obj,NULL,"bss-transition-query",data.head)==0);
    assert(list_empty(&node.bss_tm_queries) && rw.used==1);
    assert(last()->type==RW_QUERY && last()->reason==7 && last()->token==255);
    char line[3072];
    assert(render(last(),"boot-1","fixture-a",line,sizeof(line)));
    assert(strstr(line,"\"token\":255,\"reason\":7"));
    for (unsigned v=0; v<=255; v++) {
        wide(v, 255-v, 13);
        struct rw_record tmp = {.type=RW_RESPONSE};
        assert(rw_decode(&tmp,data.head));
        assert(tmp.token==v && tmp.status==255-v && tmp.delay==13);
    }
    wide(0,7,9);
    lookups=0;
    compare("bss-transition-response",0);
    assert(!lookups && rw.used==2 && last()->token==0 && last()->status==7 && last()->delay==9);
    assert(!strcmp(last()->target,"02:00:00:00:00:02") && !strcmp(last()->candidates,"3400"));
    assert(render(last(),"boot-1","fixture-a",line,sizeof(line)));
    assert(strstr(line,"\"token\":0,\"status\":7,\"delay\":9"));
    assert(strstr(line,"\"target_bssid\":\"02:00:00:00:00:02\""));
    frame(7,0);
    compare("bss-transition-response",0);
    assert(lookups==2);
    struct rw_record tmp = {.type=RW_RESPONSE};
    wide(256,0,0); assert(!rw_decode(&tmp,data.head));
    wide(0,256,0); assert(!rw_decode(&tmp,data.head));
    wide(0,0,UINT32_MAX); assert(!rw_decode(&tmp,data.head));
    wide(1,1,1); blobmsg_add_u8(&data,"status-code",1); assert(!rw_decode(&tmp,data.head));
    wide(1,1,1); blobmsg_add_u32(&data,"dialog-token",1); assert(!rw_decode(&tmp,data.head));
    blob_buf_init(&data,0);
    blobmsg_add_string(&data,"address","02:00:00:00:aa:01");
    blobmsg_add_u32(&data,"dialog-token",255);
    tmp.type=RW_QUERY;
    assert(!rw_decode(&tmp,data.head));
    blobmsg_add_u32(&data,"reason",256); assert(!rw_decode(&tmp,data.head));
    blob_buf_init(&data,0);
    blobmsg_add_string(&data,"address","02:00:00:00:aa:01");
    blobmsg_add_u16(&data,"dialog-token",1);
    blobmsg_add_u16(&data,"reason",7); assert(!rw_decode(&tmp,data.head));
    memset(&rw,0,sizeof(rw)); scheduled=0;
    fprintf(stderr,"U32 response 0..255 OK; query ignored by upstream, mirrored; response lookups U32=0 U8=2; invalid fields rejected\n");
}

int main(void)
{
    node.iface="wlan0";
    node.node.bssid[0]=2; node.node.bssid[5]=1;
    INIT_LIST_HEAD(&node.bss_tm_queries);
    rw.seed=42; rw.epoch=1; rw.fd=999999;
    widths();
    rw.seed=42; rw.epoch=1; rw.fd=999999;
    frame(7,0);
    compare("bss-transition-query",1);
    output(last());
    blobmsg_add_u32(&data,"freq",5180);
    permit=0; compare("assoc",17);
    permit=1; compare("auth",0);
    assert(decisions==4 && rw.used==1);
    unsigned values[]={0,1,7,255};
    for (unsigned i=0;i<4;i++) {
        unsigned v=values[i];
        frame(v,0);
        if (v==7) {
            blobmsg_add_string(&data,"target-bssid","02:00:00:00:00:02");
            blobmsg_add_string(&data,"candidate-list","3400");
        }
        compare("bss-transition-response",0);
        assert(last()->token==v && last()->status==v && last()->delay==v);
        assert(!!last()->target[0]==(v==7));
        output(last());
    }
    frame(7,1);
    compare("bss-transition-response",0);
    assert(rw.gap && rw.used==0);
    frame(1,0);
    compare("sta-authorized",UBUS_STATUS_INVALID_ARGUMENT);
    assert(rw.used==2 && rw.queue[0].type==RW_GAP);
    output(&rw.queue[0]); output(last());
    struct rw_record first=*last();
    compare("sta-authorized",UBUS_STATUS_INVALID_ARGUMENT);
    assert(strcmp(first.generation,last()->generation));
    output(last());
    struct rw_record second=*last();
    compare("disassoc",UBUS_STATUS_INVALID_ARGUMENT);
    assert(!strcmp(second.generation,last()->generation));
    output(last());
    compare("sta-authorized",UBUS_STATUS_INVALID_ARGUMENT);
    rw_reset(); /* object loss */
    compare("disassoc",UBUS_STATUS_INVALID_ARGUMENT);
    assert(last()->type==RW_GAP && strcmp(first.stream,last()->stream));
    while (rw.used<RW_CAP) compare("bss-transition-response",0);
    compare("bss-transition-query",1);
    assert(!rw.used && rw.gap);
    compare("sta-authorized",UBUS_STATUS_INVALID_ARGUMENT);
    rw_flush(&rw.timer); /* no reader */
    assert(!rw.used && rw.gap && rw.drops>=RW_CAP+1 && scheduled);
    blobmsg_add_u32(&data,"freq",5180);
    compare("assoc",0);
    permit=0; compare("auth",17);
    assert(decisions==8);
    char *args[]={"attempt","wlan0","02:00:00:00:aa:01","02:00:00:00:00:01",
                  "02:00:00:00:00:02","255","020000000002000000005124070301fe","req-1"};
    struct rw_record m={0};
    assert(manual(args,&m)); output(&m);
    args[0]="accepted"; assert(manual(args,&m)); output(&m);
    args[5]="256"; assert(!manual(args,&m));
    args[5]="0"; assert(!manual(args,&m));
    blob_buf_free(&data);
    fprintf(stderr,"query=1/1 allowed=0/0 denied=17/17 overflow=ok reset=ok bad_type=blocked state_bytes=%zu\n",sizeof(rw));
    return 0;
}
