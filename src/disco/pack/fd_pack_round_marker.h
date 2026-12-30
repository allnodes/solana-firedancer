#ifndef HEADER_fd_src_disco_pack_fd_pack_round_marker_h
#define HEADER_fd_src_disco_pack_fd_pack_round_marker_h

/* PEBBLE round marker: a Pebble block is built in rounds (see
   fd_pebble.h).  So that who reads the block, or its shreds, can tell
   which round each transaction belongs to, the leader puts a marker
   transaction in the block when a round starts, before any transaction
   of the round: every transaction between a marker and the next one
   belongs to the round the first one names, or was pre-executed in the
   gap that follows it (such a transaction changes no account data, and
   so are the transactions before the first marker of the block).

   A round that starts with nothing it could schedule after its marker
   (no transaction pending, or no room left in the block) gets no
   marker and schedules nothing: it does not count as a round that ran.
   A marker can still be followed by no transaction of its round, if
   none of the pending ones could be scheduled.  A round runs without a
   marker, its transactions then following those of the previous round,
   in a slot where transactions v1 are not enabled, and past
   FD_PACK_ROUND_MARKER_PER_SLOT_MAX markers in the slot.

   A marker is a transaction v1 (SIMD-0385) with two accounts and no
   instruction:

     0  the leader's identity, fee payer and only signer
     1  the round account, read-only, used by nothing

   The round account names the round by its token: 8 random bytes the
   leader draws when it builds the marker (ChaCha20, keyed from the
   kernel when the pack tile starts), so that nobody can tell the
   token of a round before its marker is out.  Its address is

      9 bytes  05 b1 ac e4 ec 55 08 d7 c9
     15 bytes  zero, reserved
      8 bytes  the token

   The first FD_PACK_ROUND_ACCT_PREFIX_SZ bytes
   (FD_PACK_ROUND_ACCT_PREFIX) tell a round account.  With these
   first 9 bytes the address is 43 base58 characters starting with
   "PEBBLEround", whatever follows them.

   Any transaction may read a round account, so the account alone does
   not make a marker: a marker is a transaction of exactly this shape
   whose fee payer is the leader of the slot.  A transaction that reads
   the round account of a marker asks to run right after the round this
   marker opened, on the state it left: it takes part in the next round
   that runs, and in that one only, like a transaction reading the one
   round account (see fd_pebble.h).  Pack accepts it only while the token
   is the one of the last round that ran, and rejects it as expired
   otherwise: the token is older, or of another leader, or the last
   round ran without a marker.  The round can be in the next block, if
   the leader builds it on the block of the marker.  Once the leader
   builds on another block, the token is void and the transactions
   waiting for a round are dropped, the ones reading the one round
   account too.  A leader does not know the tokens of another one: a
   transaction cannot name the last round of the previous leader.  To
   take part in the first round that follows its blocks, a transaction
   reads FD_PACK_PEBBLE_FIRST_ROUND_ACCT instead (see fd_pebble.h).  No
   transaction may write a round account: pack rejects those that mark
   writable an address with the prefix, so that reading one never
   conflicts with anything.

   The recent blockhash of a marker is the blockhash of the parent
   block, so the markers of a block are unique to it.

   The marker has no instruction and requests no compute unit, the
   default of a transaction v1.

   - Until relax_fee_payer_constraint (SIMD-0290) is active, it has no
     priority fee, and requests FD_PACK_ROUND_MARKER_DATA_SZ bytes of
     loaded accounts data.  Its two accounts take 128 of them: the
     identity is a system account, and nobody can give data to a round
     account.  So it succeeds, and the identity pays the base fee
     (5000 lamports, half of it burned).
   - Once the feature is active, it has a priority fee of
     FD_PACK_ROUND_MARKER_NOOP_FEE lamports, which no account can pay,
     and requests no loaded accounts data, the default of a transaction
     v1: it is a no-op transaction, which lands, changes no account and
     pays nothing.

   It costs FD_PACK_ROUND_MARKER_FIXED_COST CUs (a signature and a write
   lock), and FD_PACK_ROUND_MARKER_DATA_COST more for the loaded
   accounts data the first variant requests (see
   fd_pack_round_marker_cost). */

#include "../../ballet/txn/fd_txn.h"

/* The most markers a slot gets.  The rounds past it get none. */
#define FD_PACK_ROUND_MARKER_PER_SLOT_MAX (999UL)

/* The address of a round account is FD_PACK_ROUND_ACCT_PREFIX followed
   by the 8 bytes of the token, see above. */
#define FD_PACK_ROUND_ACCT_PREFIX_SZ (24UL)
#define FD_PACK_ROUND_ACCT_PREFIX \
  "\x05\xb1\xac\xe4\xec\x55\x08\xd7\xc9\x00\x00\x00\x00\x00\x00\x00" \
  "\x00\x00\x00\x00\x00\x00\x00\x00"

/* Layout of a marker.  The message, which the identity signs, is at the
   start of the transaction and the signature follows it.  What the
   marker requests follows the accounts: 4 bytes, the loaded accounts
   data size, or for the no-op variant 8 bytes, the priority fee. */
#define FD_PACK_ROUND_MARKER_BLOCKHASH_OFF ( 8UL)
#define FD_PACK_ROUND_MARKER_PAYER_OFF     (42UL)
#define FD_PACK_ROUND_MARKER_ROUND_OFF     (74UL)
#define FD_PACK_ROUND_MARKER_CONFIG_OFF    (106UL)
#define FD_PACK_ROUND_MARKER_MSG_SZ        (110UL) /* pays the base fee */
#define FD_PACK_ROUND_MARKER_NOOP_MSG_SZ   (114UL) /* no-op */
#define FD_PACK_ROUND_MARKER_SZ_MAX        (FD_PACK_ROUND_MARKER_NOOP_MSG_SZ+FD_TXN_SIGNATURE_SZ)

/* The loaded accounts data size the paying variant requests: one page
   of the cost model, which costs as much as any smaller size. */
#define FD_PACK_ROUND_MARKER_DATA_SZ  (32768U)

#define FD_PACK_ROUND_MARKER_NOOP_FEE (1UL<<63)

/* What pack charges the block for a marker: FD_PACK_ROUND_MARKER_COST
   for the paying variant, the most, see fd_pack_round_marker_cost. */
#define FD_PACK_ROUND_MARKER_FIXED_COST (1020UL)
#define FD_PACK_ROUND_MARKER_DATA_COST  (   8UL)
#define FD_PACK_ROUND_MARKER_COST       (FD_PACK_ROUND_MARKER_FIXED_COST+FD_PACK_ROUND_MARKER_DATA_COST)

FD_PROTOTYPES_BEGIN

/* fd_pack_round_acct_has_prefix returns 1 if the address at acct starts
   like the address of a round account. */

FD_FN_PURE static inline int
fd_pack_round_acct_has_prefix( uchar const * acct ) {
  return !memcmp( acct, FD_PACK_ROUND_ACCT_PREFIX, FD_PACK_ROUND_ACCT_PREFIX_SZ );
}

/* fd_pack_round_acct writes at acct the address of the round account of
   the round of token token. */

static inline void
fd_pack_round_acct( uchar * acct,
                    ulong   token ) {
  memcpy( acct, FD_PACK_ROUND_ACCT_PREFIX, FD_PACK_ROUND_ACCT_PREFIX_SZ );
  FD_STORE( ulong, acct+FD_PACK_ROUND_ACCT_PREFIX_SZ, token );
}

/* fd_pack_round_acct_token returns the token of the round the address
   at acct names.  acct must be the address of a round account (see
   fd_pack_round_acct_has_prefix). */

FD_FN_PURE static inline ulong
fd_pack_round_acct_token( uchar const * acct ) {
  return FD_LOAD( ulong, acct+FD_PACK_ROUND_ACCT_PREFIX_SZ );
}

/* fd_pack_round_marker_msg writes at msg the message of the marker of
   the round of token token, paid by the 32 byte address at payer, with
   the 32 byte blockhash at blockhash, the no-op variant if noop is
   non-zero.  Returns the size of the message: the whole transaction is
   the message followed by the payer's signature of it
   (FD_TXN_SIGNATURE_SZ bytes).  msg must have room for
   FD_PACK_ROUND_MARKER_NOOP_MSG_SZ bytes. */

static inline ulong
fd_pack_round_marker_msg( uchar *       msg,
                          int           noop,
                          uchar const * blockhash,
                          uchar const * payer,
                          ulong         token ) {
  msg[ 0 ] = (uchar)(0x80|FD_TXN_V1);
  msg[ 1 ] = (uchar)1; /* signatures */
  msg[ 2 ] = (uchar)0; /* read-only signers */
  msg[ 3 ] = (uchar)1; /* read-only non-signers */
  FD_STORE( uint, msg+4UL, fd_uint_if( !!noop, 3U, 8U ) ); /* config mask: priority fee, or loaded accounts data size */
  memcpy( msg+FD_PACK_ROUND_MARKER_BLOCKHASH_OFF, blockhash, FD_TXN_BLOCKHASH_SZ );
  msg[ 40 ] = (uchar)0; /* instructions */
  msg[ 41 ] = (uchar)2; /* accounts */
  memcpy( msg+FD_PACK_ROUND_MARKER_PAYER_OFF, payer, FD_TXN_ACCT_ADDR_SZ );
  fd_pack_round_acct( msg+FD_PACK_ROUND_MARKER_ROUND_OFF, token );
  if( !noop ) {
    FD_STORE( uint, msg+FD_PACK_ROUND_MARKER_CONFIG_OFF, FD_PACK_ROUND_MARKER_DATA_SZ );
    return FD_PACK_ROUND_MARKER_MSG_SZ;
  }
  FD_STORE( ulong, msg+FD_PACK_ROUND_MARKER_CONFIG_OFF, FD_PACK_ROUND_MARKER_NOOP_FEE );
  return FD_PACK_ROUND_MARKER_NOOP_MSG_SZ;
}

/* fd_pack_round_marker_cost returns what pack charges the block for a
   marker, the no-op variant if noop is non-zero. */

FD_FN_CONST static inline ulong
fd_pack_round_marker_cost( int noop ) {
  return fd_ulong_if( !!noop, FD_PACK_ROUND_MARKER_FIXED_COST, FD_PACK_ROUND_MARKER_COST );
}

/* fd_pack_round_marker_msg_is returns 1 if the sz bytes at msg are
   exactly the message of a marker (either variant, any blockhash, any
   token) paid by the 32 byte address at payer, 0 otherwise. */

FD_FN_PURE static inline int
fd_pack_round_marker_msg_is( uchar const * msg,
                             ulong         sz,
                             uchar const * payer ) {
  if( (sz!=FD_PACK_ROUND_MARKER_MSG_SZ) & (sz!=FD_PACK_ROUND_MARKER_NOOP_MSG_SZ) ) return 0;
  if( !fd_pack_round_acct_has_prefix( msg+FD_PACK_ROUND_MARKER_ROUND_OFF ) ) return 0;
  uchar expected[ FD_PACK_ROUND_MARKER_NOOP_MSG_SZ ];
  ulong expected_sz = fd_pack_round_marker_msg( expected, sz==FD_PACK_ROUND_MARKER_NOOP_MSG_SZ,
                                                msg+FD_PACK_ROUND_MARKER_BLOCKHASH_OFF, payer,
                                                fd_pack_round_acct_token( msg+FD_PACK_ROUND_MARKER_ROUND_OFF ) );
  /* constant sizes: CBMC cannot bound a memcmp of sz bytes (make proof) */
  return (expected_sz==sz) && !( sz==FD_PACK_ROUND_MARKER_MSG_SZ ? memcmp( expected, msg, FD_PACK_ROUND_MARKER_MSG_SZ      )
                                                                 : memcmp( expected, msg, FD_PACK_ROUND_MARKER_NOOP_MSG_SZ ) );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_pack_fd_pack_round_marker_h */
