#ifndef HEADER_fd_src_disco_pack_fd_pebble_unwritable_h
#define HEADER_fd_src_disco_pack_fd_pebble_unwritable_h

#include "fd_pebble.h"
#include "fd_pack_unwritable.h"
#include "fd_pack_round_marker.h"

/* pebble_is_one_round_acct returns 1 if a is
   FD_PACK_PEBBLE_ONE_ROUND_ACCT. */
static inline int
pebble_is_one_round_acct( fd_acct_addr_t const * a ) {
  return !memcmp( a->b, FD_PACK_PEBBLE_ONE_ROUND_ACCT, FD_TXN_ACCT_ADDR_SZ );
}

/* pebble_is_first_round_acct returns 1 if a is
   FD_PACK_PEBBLE_FIRST_ROUND_ACCT. */
static inline int
pebble_is_first_round_acct( fd_acct_addr_t const * a ) {
  return !memcmp( a->b, FD_PACK_PEBBLE_FIRST_ROUND_ACCT, FD_TXN_ACCT_ADDR_SZ );
}

/* fd_pebble_unwritable_contains returns 1 if fd_pebble rejects the
   transactions that write the address at addr, and so tracks no use of
   it: the addresses of fd_pack_unwritable.h, the one round account
   (FD_PACK_PEBBLE_ONE_ROUND_ACCT), the first round account
   (FD_PACK_PEBBLE_FIRST_ROUND_ACCT), and the ones that start like a
   round account (see fd_pack_round_marker.h).  Transactions may read
   the last three to name a round, but not write them. */
static inline int
fd_pebble_unwritable_contains( fd_acct_addr_t const * addr ) {
  return fd_pack_unwritable_contains( addr ) || pebble_is_one_round_acct( addr ) ||
         pebble_is_first_round_acct( addr )  || fd_pack_round_acct_has_prefix( addr->b );
}

#endif /* HEADER_fd_src_disco_pack_fd_pebble_unwritable_h */
