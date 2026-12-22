/* The trusted DB signing key embedded in this build (SPEC §7, D31).
 * The build generates qs_db_pubkey.h with `qsdb-tool pubkey-header` (public key only) from either
 * the release key (-DQS_RELEASE_PUB, docs/RELEASE.md) or the DEV-ONLY key (Debug builds and
 * -DQS_EMBED_DEV_KEY=ON), never both. A build with neither trusts no key and refuses every DB. */
#ifndef QS_TRUSTED_KEY_H
#define QS_TRUSTED_KEY_H

#include <string.h>

#include "qs/sigdb.h"

#ifdef QS_HAVE_DB_PUBKEY
#include "qs_db_pubkey.h"
#endif

/* Returns the number of trusted keys written to keys[0..] (0 or 1). */
static unsigned qs_trusted_keys(qs_trusted_key *keys) {
#ifdef QS_HAVE_DB_PUBKEY
    keys[0].sig_alg = QS_SIGALG_ECDSA_P384_SHA384;
    keys[0].signer = QS_DB_SIGNER;
    memcpy(keys[0].pub, QS_DB_PUBKEY, sizeof keys[0].pub);
    return 1;
#else
    (void)keys;
    return 0;
#endif
}

#endif /* QS_TRUSTED_KEY_H */
