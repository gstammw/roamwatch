/* RPC hooks implemented alongside the existing capture queue in local_node.c. */
#pragma once
#include "rw_wire.h"

struct blob_attr;
uint64_t rw_auto_begin(struct rw_record *e, const char *iface, const uint8_t *bssid,
                       struct blob_attr *msg, enum rw_initiator initiator);
void rw_auto_end(struct rw_record *e, uint64_t epoch, int status);
