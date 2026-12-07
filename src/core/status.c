#include "qs/status.h"

const char *qs_rc_name(qs_rc rc) {
    switch (rc) {
    case QS_RC_OK: return "QS_RC_OK";
    case QS_RC_BAD_ARG: return "QS_RC_BAD_ARG";
    case QS_RC_RANGE: return "QS_RC_RANGE";
    case QS_RC_OVERFLOW: return "QS_RC_OVERFLOW";
    case QS_RC_NO_MEMORY: return "QS_RC_NO_MEMORY";
    case QS_RC_IO: return "QS_RC_IO";
    case QS_RC_NOT_FOUND: return "QS_RC_NOT_FOUND";
    case QS_RC_ACCESS: return "QS_RC_ACCESS";
    case QS_RC_SHARING: return "QS_RC_SHARING";
    case QS_RC_TOO_LARGE: return "QS_RC_TOO_LARGE";
    case QS_RC_NOT_FILE: return "QS_RC_NOT_FILE";
    case QS_RC_CRYPTO: return "QS_RC_CRYPTO";
    }
    return "QS_RC_UNKNOWN";
}
