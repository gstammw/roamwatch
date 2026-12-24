"""Apply the opt-in lab integration to an unpacked, pinned SDK build directory."""
from pathlib import Path
import hashlib
import shutil
import sys


def verified(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit("Unexpected usteer input: " + path.name)
    return data.decode()


def insert(data, anchor, replacement):
    if data.count(anchor) != 1:
        raise SystemExit("Ambiguous integration point")
    return data.replace(anchor, replacement)


def stage(root):
    source = root / "local_node.c"
    rpc = root / "ubus.c"
    service = root / "openwrt/usteer/files/etc/init.d/usteer"
    code = verified(source, "4637d4227863369941a45367509b2c13b712fb8bb339a87c3befc54dabcf5f13")
    ubus = verified(rpc, "e6a697e8252e31a24040b4de00f56d3a31b9d7e265532fcbcd99ed714a0152a3")
    init = verified(service, "c20f0c56ea980179a9ffe7a85040d0d693baa9ca649e26a2c0b7ad99d9c6bc4b")
    code = insert(code, '#include "node.h"', '''#include "node.h"
/* Optional RoamWatch event mirror, modified 2026-12-14. */
#include "rw_capture.h"''')
    code = insert(code, 'static void\nusteer_local_node_assoc_update', '''static int
rw_existing_callback(struct ubus_context *ctx, struct ubus_object *obj,
                     struct ubus_request_data *req, const char *method, struct blob_attr *msg)
{
    struct usteer_local_node *ln = container_of(obj, struct usteer_local_node, ev.obj);
    int saved = errno;
    rw_capture(ln->iface, ln->node.bssid, method, msg);
    errno = saved;
    return usteer_handle_event(ctx, obj, req, method, msg);
}

static void
usteer_local_node_assoc_update''')
    code = insert(code, 'ln->ev.cb = usteer_handle_event;', 'ln->ev.cb = rw_existing_callback;')
    code = insert(code, 'usteer_register_events(ctx);', 'rw_start();\n\tusteer_register_events(ctx);')
    code = insert(code, 'ln->obj_id = id;', 'rw_reset();\n\tln->obj_id = id;')
    code = insert(code, 'ubus_unregister_subscriber(ctx, &ln->ev);',
                  'rw_reset();\n\tubus_unregister_subscriber(ctx, &ln->ev);')
    code = insert(code, 'ln->node.disabled = ssid_disabled;', 'rw_reset();\n\tln->node.disabled = ssid_disabled;')
    ubus = insert(ubus, '#include <sys/types.h>', '#include <errno.h>\n#include <sys/types.h>')
    ubus = insert(ubus, '#include "event.h"', '''#include "event.h"
/* Optional passive RoamWatch mirror of existing BTM calls. */
#include "rw_auto.h"''')
    ubus = insert(ubus, 'int usteer_ubus_bss_transition_request(', '''static int
rw_observe_btm(const struct usteer_local_node *ln, enum rw_initiator initiator)
{
\tstruct rw_record event = { 0 };
\tint saved = errno;
\tuint64_t epoch = rw_auto_begin(&event, ln->iface, ln->node.bssid, b.head, initiator);
\terrno = saved;
\tint result = ubus_invoke(ubus_ctx, ln->obj_id, "bss_transition_request", b.head, NULL, 0, 100);
\tsaved = errno;
\tif (epoch)
\t\trw_auto_end(&event, epoch, result);
\terrno = saved;
\treturn result;
}

int usteer_ubus_bss_transition_request(''')
    invoke = 'return ubus_invoke(ubus_ctx, ln->obj_id, "bss_transition_request", b.head, NULL, 0, 100);'
    ubus = insert(ubus, '\t}\n\t' + invoke + '\n}', '''\t}
\treturn rw_observe_btm(ln, target_node ? RW_USTEER_POLICY : RW_USTEER_QUERY);
}''')
    ubus = insert(ubus, '\tblobmsg_close_array(&b, c);\n\n\t' + invoke + '\n}', '''\tblobmsg_close_array(&b, c);

\treturn rw_observe_btm(ln, RW_USTEER_BAND);
}''')
    init = insert(init, 'service_started() {\n\tload_config\n}', '''# RoamWatch lab build, 2026-12-14. Reapply the same configuration on respawn.
extra_command "rw_apply" "Apply usteer settings after bus recovery"
rw_apply() {
    ENABLED="$(uci -q get usteer.@usteer[-1].enabled)"
    ENABLED="${ENABLED:-1}"
    load_config
}''')
    init = insert(init, 'procd_set_param command "$PROG"', '''procd_set_param command /usr/libexec/usteer-rw
    procd_set_param respawn 3600 5 5''')
    for name in ("rw_wire.h", "rw_capture.h", "rw_auto.h", "roamwatch-event.c"):
        shutil.copyfile(Path(__file__).with_name(name), root / name)
    source.write_text(code)
    rpc.write_text(ubus)
    service.write_text(init)


if __name__ == "__main__":
    stage(Path(sys.argv[1]))
