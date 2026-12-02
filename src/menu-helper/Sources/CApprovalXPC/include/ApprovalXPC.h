#pragma once
#include <xpc/xpc.h>

// Install once on a fresh connection before activation. A nonzero result denies use.
int av_require_approval_service(xpc_connection_t connection);
