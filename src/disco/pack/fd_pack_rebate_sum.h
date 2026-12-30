#ifndef HEADER_fd_src_disco_pack_fd_pack_rebate_sum_h
#define HEADER_fd_src_disco_pack_fd_pack_rebate_sum_h

#include "../fd_disco_base.h"
#include "fd_microblock.h"

/* Pack schedules transactions assuming they consume all the CUs they
   request in order to accommodate the worst case.  However,
   transactions frequently consume fewer CUs than they request.  If the
   bank tiles notify pack of how many CUs can be rebated, pack can use
   that information to schedule additional transactions.

   fd_pack_rebate_sum_t digests microblocks and produces
   fd_pack_rebate_t messages summarizing what rebates are needed.
   From the bank tiles's perspective, fd_pack_rebate_t is an opaque
   type, but pack reads its internals. */

FD_STATIC_ASSERT( MAX_TXN_PER_MICROBLOCK*FD_TXN_ACCT_ADDR_MAX<4096UL, map_size );

#define FD_PACK_REBATE_SUM_CAPACITY (8UL*1024UL)

/* PEBBLE: changed is 1 if a transaction of the microblock changed, or
   would have changed, the data of the account (its length or its
   bytes) as the next transactions see it: an account it left without
   lamports is deleted, its data emptied.  The nonce account of a
   durable nonce transaction never counts as changed.  Execle computes
   it (fd_pack_rebate_sum_mark_changed) in two cases only, it is 0
   otherwise:
   - a committed transaction of a microblock scheduled during a round:
     pack round-locks the account until the round ends (unless the
     rebate comes after it ended) and records the change for the
     pre-executions (see pebble_change_seq);
   - a pre-executed transaction that execle reverted because it would
     have changed the account (the same call tells execle to revert
     it): pack ignores it, pre-execution locks nothing.
   rebate_cus is a uint instead of a ulong so that changed fits and an
   entry stays 40 bytes, so pack reads no more cache lines per rebate.
   A uint is enough as long as the rebates of an entry are reported at
   least every UINT_MAX/FD_PACK_MAX_TXN_COST (about 2700) transactions,
   and execle reports them after every microblock or bundle. */
typedef struct {
  fd_acct_addr_t key; /* account address */
  uint rebate_cus;
  int changed; /* PEBBLE */
} fd_pack_rebate_entry_t;
FD_STATIC_ASSERT( sizeof(fd_pack_rebate_entry_t)==40UL, rebate_entry_sz );

#define FD_PACK_REBATE_SUM_MAP_FOOTPRINT (4UL*sizeof(ulong) + 16384UL*sizeof(fd_pack_rebate_entry_t))
#define FD_PACK_REBATE_SUM_MAP_ALIGN     (8UL)

struct fd_pack_rebate_sum_private {
  ulong total_cost_rebate;
  ulong data_bytes_rebate;
  ulong microblock_cnt_rebate;
  ulong alloc_rebate;
  /* PEBBLE: total_consumed is the sum of the CUs actually consumed by
     the transactions, it fits in a uint since it is below the block
     limit.  round_id is the Pebble round the microblock was scheduled
     in, or 0. */
  uint  total_consumed;
  uint  round_id;
  int   ib_result; /* -1: IB failed, 0: not an IB, 1: IB success */
  uint  writer_cnt;

  uchar map_mem[ FD_PACK_REBATE_SUM_MAP_FOOTPRINT ] __attribute__((aligned(FD_PACK_REBATE_SUM_MAP_ALIGN)));
  fd_pack_rebate_entry_t * map;
  fd_pack_rebate_entry_t * inserted[ FD_PACK_REBATE_SUM_CAPACITY ];
};
typedef struct fd_pack_rebate_sum_private fd_pack_rebate_sum_t;


struct fd_pack_rebate {
  ulong total_cost_rebate;
  ulong data_bytes_rebate;
  ulong microblock_cnt_rebate;
  ulong alloc_rebate;
  /* PEBBLE: total_consumed is the sum of the CUs actually consumed by
     the transactions, it fits in a uint since it is below the block
     limit.  round_id is the Pebble round the microblock was scheduled
     in, or 0. */
  uint  total_consumed;
  uint  round_id;
  int   ib_result; /* -1: IB failed, 0: not an IB, 1: IB success */
  uint  writer_cnt;

  fd_pack_rebate_entry_t writer_rebates[ 1UL ]; /* Actually writer_cnt, up to FD_PACK_REBATE_MAX_ENTRIES */
};
typedef struct fd_pack_rebate fd_pack_rebate_t;

/* At most one bundle's worth of writable accounts can be added between
   reports. */
#define FD_PACK_REBATE_MAX_ENTRIES (MAX_TXN_PER_MICROBLOCK*MAX_TX_ACCOUNT_LOCKS)

#define FD_PACK_REBATE_MIN_SZ (sizeof(fd_pack_rebate_t)-sizeof(fd_pack_rebate_entry_t))
#define FD_PACK_REBATE_MAX_SZ (sizeof(fd_pack_rebate_t)+(FD_PACK_REBATE_MAX_ENTRIES-1UL)*sizeof(fd_pack_rebate_entry_t))

FD_STATIC_ASSERT( FD_PACK_REBATE_MAX_SZ<USHORT_MAX, rebate_depth );


FD_FN_PURE static inline ulong fd_pack_rebate_sum_align    ( void ) { return alignof(fd_pack_rebate_sum_t); }
FD_FN_PURE static inline ulong fd_pack_rebate_sum_footprint( void ) { return sizeof (fd_pack_rebate_sum_t); }

FD_FN_PURE static inline fd_pack_rebate_sum_t * fd_pack_rebate_sum_join( void * mem ) { return (fd_pack_rebate_sum_t *)mem; }

/* fd_pack_rebate_sum_new creates a new rebate sum object.  `mem` must
   point to a region of memory with at least
   fd_pack_rebate_sum_footprint() bytes of capacity and an alignment of
   at least fd_pack_rebate_sum_align().  `seed` is the hash seed used by
   the writer rebate map and should be randomly generated. */
void *
fd_pack_rebate_sum_new( void * mem,
                        ulong  seed );

/* fd_pack_rebate_sum_add_txn adds rebate information from a bundle or
   microblock to the pending summary.  This reads the EXECUTE_SUCCESS
   flag and the execle_cu field, so those must be populated in the
   transactions before this is called.

   s must be a valid local join. txn will be indexed txn[i] for i in [0,
   txn_cnt), and each transaction must have the previously mentioned
   fields set.

   Additionally, if the transaction txn[i] loads writable accounts
   from one or more address lookup tables, addtl_writable[i] must
   either be NULL or point to the first writable account address that
   it loaded.  When not NULL, adtl_writable is indexed
   addtl_writable[i][j] for j in [0, TXN(txn[i])->addr_table_adtl_writable_cnt ).
   If adtl_writable[i] is NULL, ALT account rebates are skipped (this can
   happen if the transaction doesn't load any writable accounts from address
   lookup tables or if the resolved addresses are not available).
   txn_cnt must be in [0, MAX_TXN_PER_MICROBLOCK], where txn_cnt==0 is
   a no-op.  txn and adtl_writable can be NULL if txn_cnt==0.

   This function does not retain any read interest in txn or
   adtl_writable after returning.

   Returns the number of times fd_pack_rebate_sum_report must be called
   before the next call to add_txn with a non-zero txn_cnt. */
ulong
fd_pack_rebate_sum_add_txn( fd_pack_rebate_sum_t         * s,
                            fd_txn_p_t     const         * txn,
                            fd_acct_addr_t const * const * adtl_writable,
                            ulong                          txn_cnt );

/* PEBBLE: fd_pack_rebate_sum_mark_changed sets the changed flag
   of the rebate entry of each writable account the committable
   transaction txn_out changed, adding the entry if needed.  Pack locks
   these accounts for the rest of the round.  The nonce account of a
   durable nonce transaction (txn_out->accounts.nonce_idx_in_txn) never
   counts as changed.  An account left without lamports counts as
   empty, as fd_runtime_commit_txn deletes it.  Must be called before
   fd_runtime_commit_txn, as it compares the account data with
   prior_data.  It can be called before or after
   fd_pack_rebate_sum_add_txn for the same transaction.  Returns a
   bitmask of the changed accounts, bit j set if the account at index j
   of the txn's account list (static keys, then ALT loaded ones)
   changed.  0 if the txn failed. */
uint128
fd_pack_rebate_sum_mark_changed( fd_pack_rebate_sum_t       * s,
                                 fd_txn_out_t         const * txn_out );

/* fd_pack_rebate_sum_report generates a rebate report from the state of
   the current rebate information.  s must point to a valid local join.
   out must point to a region of memory with at least
   FD_PACK_REBATE_MAX_SZ bytes of capacity.  Returns the number of bytes
   that were written, which will be in [0, FD_PACK_REBATE_MAX_SZ].
   Updates the state of s so that subsequent calls to this function will
   write new information. */
ulong
fd_pack_rebate_sum_report( fd_pack_rebate_sum_t * s,
                           fd_pack_rebate_t     * out );

/* fd_pack_rebate_sum_clear clears the state of any pending rebates.
   Requires that s is a valid local join.  Given that, it's faster but
   equivalent to calling leave, delete, new, then join. */
void
fd_pack_rebate_sum_clear( fd_pack_rebate_sum_t * s );

/* PEBBLE: when an execle finishes a microblock, it writes the rebate of
   the microblock in its fd_pack_execle_rebate_t, then updates its busy
   fseq.  Pack sends no microblock to a busy execle, so the execle never
   overwrites a rebate pack has not read yet.  bank_seq is the bank of
   the microblock, pack ignores a rebate for another bank: a slot that
   switches parent (fast leader handover) goes on on a new bank, with
   its accounting reset.  sz is the size
   of rebate, 0 if there is nothing to rebate.  preexec_reverted is 1
   if the microblock was pre-executed and execle reverted its
   transaction, pack reads it whatever the bank (see
   fd_pebble_preexec_complete).  exec_ns is the time from the publication
   of the microblock by pack to the end of its execution, in ns, and
   exec_cus the CUs its transactions executed, counted as consumed CUs
   are (non-execution, execution and account data CUs), reverted ones
   included, 0 for a transaction that did not execute (it failed its
   checks) and for the transactions of a failed bundle.  Pack learns
   from them how long a pre-execution takes. */
struct fd_pack_execle_rebate {
  ulong bank_seq;
  ulong sz;
  ulong preexec_reverted;
  ulong exec_ns;
  ulong exec_cus;
  union {
    fd_pack_rebate_t rebate[1];
    uchar            footprint[ FD_PACK_REBATE_MAX_SZ ];
  };
};
typedef struct fd_pack_execle_rebate fd_pack_execle_rebate_t;

#endif /* HEADER_fd_src_disco_pack_fd_pack_rebate_sum_h */
