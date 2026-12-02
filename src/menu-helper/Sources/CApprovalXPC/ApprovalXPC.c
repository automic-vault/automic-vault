#include "include/ApprovalXPC.h"
#include <stdio.h>
#include <string.h>

void av_xpc_connection_set_empty_event_handler(xpc_connection_t connection) {
    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        if (xpc_get_type(event) != XPC_TYPE_DICTIONARY) return;
        const char *name = xpc_dictionary_get_string(event, "event");
        if (name != NULL && strcmp(name, "human-approval-required") == 0) {
            fputs("automic vault: human approval required\n", stderr);
            fflush(stderr);
        }
    });
}

int av_require_approval_service(xpc_connection_t connection) {
    xpc_object_t requirement = xpc_dictionary_create_empty();
    xpc_dictionary_set_int64(requirement, "validation-category", 6); // Developer ID
    xpc_dictionary_set_string(requirement, "team-identifier", "ZU76A67LGU");
    xpc_dictionary_set_string(requirement, "signing-identifier", "com.automicvault");
    int status = xpc_connection_set_peer_lightweight_code_requirement(connection, requirement);
    xpc_release(requirement);
    return status;
}
