#define FD_UNALIGNED_ACCESS_STYLE 0
#include "fd_pebble.h"

#define SORT_NAME        fd_pack_writer_cost_sort
#define SORT_KEY_T       fd_pack_addr_use_t
#define SORT_BEFORE(a,b) (FD_PACK_TOP_WRITERS_SORT_BEFORE(a,b))
#define SORT_FN_ATTR     __attribute__((no_sanitize("address", "undefined"))) /* excessive ASan slowdown */
#include "../../util/tmpl/fd_sort.c"

#include "fd_pack_cost.h"
#include "fd_pack_bitset.h"
#include "fd_pebble_unwritable.h"
#include "fd_pack_round_marker.h"
#include "fd_chkdup.h"
#include "fd_pack_tip_prog_blacklist.h"
#include <math.h> /* for sqrt */
#include <stddef.h> /* for offsetof */
#include "../metrics/fd_metrics.h"
#include "../../util/fd_hash32.h"

#define FD_PACK_USE_NON_TEMPORAL_MEMCPY 1

#if FD_HAS_AVX512 && FD_PACK_USE_NON_TEMPORAL_MEMCPY
#include "../../util/simd/fd_nt_memcpy.h"
#define pack_memcpy_out  fd_memcpy_nt_nofence
#define pack_memcpy_fini() _mm_sfence()
#else
#define pack_memcpy_out  fd_memcpy
#define pack_memcpy_fini()
#endif

/* Declare a bunch of helper structs used for pack-internal data
   structures. */
typedef struct {
  fd_acct_addr_t key;
} wrapped_acct_t;

/* fd_pack_ord_txn_t: An fd_txn_p_t with information required to order
   it by priority. */
struct fd_pack_private_ord_txn {
  /* It's important that there be no padding here (asserted below)
     because the code casts back and forth from pointers to this element
     to pointers to the whole struct. */
  union {
    fd_txn_p_t   txn[1];  /* txn is an alias for txn_e->txnp */
    fd_txn_e_t   txn_e[1];
    fd_txn_e_t   _txn_e;  /* Non-array type needed for map_chain */
  };

  /* Since this struct can be in one of several trees, it's helpful to
     store which tree.  This should be one of the FD_ORD_TXN_ROOT_*
     values. */
  int root;

  /* The sig2txn map_chain fields */
  ushort sigmap_next;
  ushort sigmap_prev;

  /* Each transaction is inserted with an expiration "time."  This code
     doesn't care about the units (blocks, rdtsc tick, ns, etc.), and
     doesn't require transactions to be inserted in expiration date
     order. */
  ulong expires_at;
  /* expq_idx: When this object is part of one of the treaps, it's
     also in the expiration priority queue.  This field (which is
     manipulated behind the scenes by the fd_prq code) stores where so
     that if we delete this transaction, we can also delete it from the
     expiration priority queue. */
  ulong expq_idx;

  /* For nonce transactions, we store the provided expires_at value here
     for use by the noncemap comparison functionality.  The actual
     expires_at value for nonce transactions is rewritten */
  ulong  nonce_expires_at;

  /* The noncemap map_chain fields */
  ushort noncemap_next;
  ushort noncemap_prev;

  /* PEBBLE one round: these 2 fields are in the same cache line
     as root, and fit in what was padding before rewards.

     For a transaction reading FD_PACK_PEBBLE_ONE_ROUND_ACCT, or the
     round account of the last marker (see fd_pack_round_marker.h),
     pebble_round is the number of the only round it takes part in:
     the next one to run when it was inserted (see round_seq).  For one
     reading FD_PACK_PEBBLE_FIRST_ROUND_ACCT, it is round_first.  0 (no
     round has number 0) for other transactions.  These transactions
     are listed in round_list.  Once that round is over
     (pebble_round_over), the txns in that list with that pebble_round
     are deleted.
     pebble_round_idx is the position of this transaction in round_list,
     USHORT_MAX if it is not listed (no pebble_round), so that
     round_list_remove can be O(1). */
  uint   pebble_round;
  ushort pebble_round_idx;

  /* We want rewards*compute_est to fit in a ulong so that r1/c1 < r2/c2 can be
     computed as r1*c2 < r2*c1, with the product fitting in a ulong.
     compute_est has a small natural limit of mid-20 bits. rewards doesn't have
     a natural limit, so there is some argument to be made for raising the
     limit for rewards to 40ish bits. The struct has better packing with
     uint/uint though. */
  uint                __attribute__((aligned(64))) /* We want the treap fields and the bitsets
                                                       to be on the same double cache line pair */
               rewards;     /* in Lamports */
  uint         compute_est; /* in compute units */
  /* PEBBLE: prio_cost is the cost used for priority, i.e. the treaps
     sort transactions by rewards/prio_cost.  It is compute_est, with
     FD_PACK_PEBBLE_COST_PER_WRITABLE_ACCT instead of
     FD_PACK_COST_PER_WRITABLE_ACCT per writable account.
     It fits in what was padding before the bitsets. */
  uint         prio_cost;

  /* The treap fields */
  ushort left;
  ushort right;
  ushort parent;
  ushort prio;
  ushort prev;
  ushort next;

  /* skip: if we skip this transaction more than FD_PACK_SKIP_CNT times
     for reasons that won't go away until the end of the block, then we
     want to skip it very quickly.  If skip is in [1, FD_PACK_SKIP_CNT],
     then that means we have to skip it `skip` more times before taking
     any action.  If skip>FD_PACK_SKIP_CNT, then it is a compressed slot
     number during which it should be skipped, and we'll skip it until
     the compressed slot reaches a new value.  skip is never 0.
     PEBBLE: a transaction found to exceed a write cost, or for good the
     allocation left, gets the compressed slot number at once, without
     the FD_PACK_SKIP_CNT attempts, and goes to dead (see
     fd_pebble_schedule_impl): with Pebble, skip==compressed_slot_number
     marks the transactions in dead. */
  ushort skip;

  /* PEBBLE
     All Pebble-added fields below, on AVX-512 hosts, fit in what was
     padding before the bitsets. */

  /* Preexec: pebble_revert_slot is the compressed slot number
     (see skip) of the last pre-execution of this transaction, 0 if
     none.  If non-0, pebble_revert_seq is pack->pebble_change_seq at
     the revert: the transaction is not pre-executed again in the slot
     until an account it references changes (see preexec_unchanged),
     and counts as reverted again in each gap meanwhile (see
     pebble_lock_id). */
  ushort pebble_revert_slot;
  uint   pebble_revert_seq;

  /* pebble_slowpath has bit i set if account i of this transaction
     (transactions have at most FD_TXN_ACCT_ADDR_MAX, 96, accounts) has no conflict-tracking
     bit (FD_PACK_BITSET_SLOWPATH) because all bits were in use.  Bit i
     starts at 0 when this transaction is the first to reference the
     account (FD_PACK_BITSET_FIRST_INSTANCE, no bit needed yet).  It is
     set later if a second transaction referencing the account arrives
     and no bit is free (see bitset_assigned).  An account keeps
     FD_PACK_BITSET_SLOWPATH while referenced, even if this transaction
     becomes the only one referencing it again, so the mask stays
     accurate until the transaction leaves the treaps. */
  uint128 pebble_slowpath;

  /* PEBBLE: pebble_lock_id is the id of the round for which a scan of
     the slot with compressed slot number pebble_lock_slot (see skip)
     found an account it writes locked, 0 if none.  Locks only
     accumulate during a round, and fd_pebble_end_block clears them, so
     it stays locked until then: the next scans of the round only redo,
     in the same order, the write cost checks that come before the lock
     check, without the lookups of the accounts in use that they don't
     need (see fd_pebble_schedule_impl).
     PEBBLE preexec: or the id of the gap between rounds (see
     preexec_gap_id) in which it last counted as reverted (see
     pebble_revert_slot), which no round scan looks for. */
  uint   pebble_lock_id;
  ushort pebble_lock_slot;

  FD_PACK_BITSET_DECLARE( rw_bitset ); /* all accts this txn references */
  FD_PACK_BITSET_DECLARE(  w_bitset ); /* accts this txn write-locks    */

};
typedef struct fd_pack_private_ord_txn fd_pack_ord_txn_t;

/* We require that the payload starts at byte 0 of fd_pack_ord_txn_t,
   because we cast back and forth between fd_txn_p_t* and
   fd_pack_ord_txn_t*.
   GCC and Clang seem to disagree on the rules of offsetof. */
FD_STATIC_ASSERT( offsetof( fd_pack_ord_txn_t, txn          )==0UL, fd_pack_ord_txn_t );
#if FD_USING_CLANG
FD_STATIC_ASSERT( offsetof( fd_txn_p_t,             payload )==0UL, fd_pack_ord_txn_t );
#else
FD_STATIC_ASSERT( offsetof( fd_pack_ord_txn_t, txn->payload )==0UL, fd_pack_ord_txn_t );
FD_STATIC_ASSERT( offsetof( fd_pack_ord_txn_t, txn_e->txnp  )==0UL, fd_pack_ord_txn_t );
#endif
/* PEBBLE: the fields added to the treap fields stay in what was
   padding, the bitsets still start on the next cache line */
FD_STATIC_ASSERT( offsetof( fd_pack_ord_txn_t, rw_bitset )-offsetof( fd_pack_ord_txn_t, rewards )==64UL, fd_pack_ord_txn_t );

/* FD_ORD_TXN_ROOT is essentially a small union packed into an int.  The low
   byte is the "tag".  The higher 3 bytes depend on the low byte. */
#define FD_ORD_TXN_ROOT_TAG_MASK                    0xFF
#define FD_ORD_TXN_ROOT_FREE                        0
#define FD_ORD_TXN_ROOT_PENDING                     1
#define FD_ORD_TXN_ROOT_PENDING_BUNDLE              2
#define FD_ORD_TXN_ROOT_PENALTY( idx )             (3 | (idx)<<8)
#define FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE( idx ) (4 | (idx)<<8)
/* PEBBLE: 5 was FD_ORD_TXN_ROOT_NEXT_AUCTION, the transactions held
   during an auction.  Pack no longer holds any: the pack tile does not
   read new transactions during a Pebble round. */
/* PEBBLE park: a pending transaction dominated by a pending one of
   higher priority (a conflicting one that a scan always meets
   first, see the PEBBLE park section) and held in parked.  It keeps
   everything a pending transaction has (bitset references, maps,
   expiration queue).  Only full scans look at it (see
   fd_pebble_schedule_impl).  It is moved to pending again once nothing
   dominates it (see park_cand). */
#define FD_ORD_TXN_ROOT_PARKED                      7
/* PEBBLE preexec: a transaction scheduled with FD_PACK_SCHEDULE_PREEXEC
   stays in the pool while its microblock is in flight (in
   preexec_inflight array, in no treap and not in the expiration queue),
   so that it can be moved back in the pending treap if it reverts
   (see fd_pebble_preexec_complete).
   It keeps the signature and nonce map entries and holds no bitset
   reference. */
#define FD_ORD_TXN_ROOT_PREEXEC_INFLIGHT            8
/* PEBBLE: a pending transaction that exceeds a write cost or alloc
   cost for the block, held in dead until the end of the block. */
#define FD_ORD_TXN_ROOT_DEAD                        10

/* PEBBLE park: a flag in the bits of root above the tag and the index,
   only ever on FD_ORD_TXN_ROOT_PARKED.
   Means "candidate for unparking", not dominated anymore (park_dmask 0)
   and queued in park_cand until park_process_cands unparks it if it
   still isn't (see park_cand_push). */
#define FD_ORD_TXN_ROOT_CAND                        (1<<17)

/* PEBBLE park: the most transactions a scan finds dominated and
   records after it (see park_lazy_record).  The others are found again
   by the next scans.  It bounds the work added to a scan. */
#define FD_PACK_PARK_LAZY_MAX                       (256UL)

/* PEBBLE park: an upper bound of compute_est of the transactions in
   the orderings.  A scan with a cu_limit below it may skip one of them
   without blocking anything, so it looks at parked too (see
   fd_pebble_schedule_impl).
   Unlike for the allocation, and for writing costs per account,
   a transaction that exceeds the CUs left does not go to dead with a
   restart: the rebates of the microblocks in flight can give CUs back,
   so the skip is mostly not final, and the scans have to look
   at parked anyway.  Doing it only when final (against
   cumulative_consumed, which never decreases) would not pay: on
   mainnet, skipping the transactions that exceed cu_limit costs about
   0.1 ms per block, about what moving them to dead and back at the end
   of the block would.  And unlike the allocation, running out of CUs
   is the normal end of a block, that transactions only cause by paying
   for them: the full scans are only in the last
   FD_PACK_MAX_TXN_COST CUs of the block. */
#define FD_PACK_PARK_COST_MAX                       FD_PACK_MAX_TXN_COST

/* if root & TAG_MASK == PENALTY, then PENALTY_ACCT_IDX(root) gives the index
   in the transaction's list of account addresses of which penalty treap the
   transaction is in. */
#define FD_ORD_TXN_ROOT_PENALTY_ACCT_IDX( root )      (((root) & 0xFF00)>>8)
/* if root & TAG_MASK == PRE_ROTATION_BUNDLE, then
   PRE_ROTATION_BUNDLE_IDX(root) gives the index in
   pre_rotation_bundles of the bundle the transaction is in. */
#define FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE_IDX( root ) (((root) & 0xFF00)>>8)

#define FD_PACK_IN_USE_WRITABLE    (0x8000000000000000UL)
#define FD_PACK_IN_USE_BIT_CLEARED (0x4000000000000000UL)

/* Each non-empty microblock we schedule also has an overhead of 48
   bytes that counts towards shed limits.  That comes from the 32 byte
   hash, the hash count (8 bytes) and the transaction count (8 bytes).
   We don't have to pay this overhead if the microblock is empty, since
   those microblocks get dropped. */
#define MICROBLOCK_DATA_OVERHEAD 48UL

FD_STATIC_ASSERT( sizeof(fd_acct_addr_t)==sizeof(fd_pubkey_t), "" );

/* fd_pack_expq_t: An element of an fd_prq to sort the transactions by
   timeout.  This structure has several invariants for entries
   corresponding to pending transactions:
     expires_at == txn->expires_at
     txn->exp_prq_idx is the index of this structure
   Notice that prq is an array-based heap, which means the indexes of
   elements change.  The PRQ_TMP_ST macro is hijacked to keep that
   invariant up to date.

   Note: this could be easier if fd_heap supported deleting from the
   middle, but that's not possible with the current design of fd_heap,
   which omits a parent pointer for improved performance. */
struct fd_pack_expq {
  ulong               expires_at;
  fd_pack_ord_txn_t * txn;
};
typedef struct fd_pack_expq fd_pack_expq_t;


/* Returns 1 if x.rewards/x.compute < y.rewards/y.compute. Not robust. */
/* PEBBLE: prio_cost instead of compute_est.  The product fits in a ulong
   since prio_cost < 2^22 (asserted below) and rewards is a uint (clamped
   in fd_pack_estimate_rewards_and_compute). */
FD_STATIC_ASSERT( FD_PACK_MAX_TXN_COST+FD_TXN_ACCT_ADDR_MAX*(FD_PACK_PEBBLE_COST_PER_WRITABLE_ACCT-FD_PACK_COST_PER_WRITABLE_ACCT)<(1UL<<22), pebble_prio_cost );
#define COMPARE_WORSE(x,y) ( ((ulong)((x)->rewards)*(ulong)((y)->prio_cost)) < ((ulong)((y)->rewards)*(ulong)((x)->prio_cost)) )

/* PEBBLE park: COMPARE_WORSE, ties broken by address: of two
   transactions with the same priority, the one with the higher pool
   index is worse.  This makes the order of the treaps total, so that
   the order of a scan does not depend on the shape of the treaps.
   The park orderings (see fd_pebble.h), whose nodes are ordered by
   transaction index too, agree with it. */
#define COMPARE_WORSE_TOTAL(x,y) ( COMPARE_WORSE(x,y) || ( !COMPARE_WORSE(y,x) && ((x)>(y)) ) )

/* PEBBLE park: see fd_pebble.h.  For each account, its acct_to_bitset
   entry holds two treaps of fd_pack_park_node_t ordering the tracked
   (pending and parked) transactions referencing it by priority: park_r
   holds all of them, park_w the writers and the readers recorded as
   dominated through this account (see park_track).  Node
   i*FD_TXN_ACCT_ADDR_MAX+j of park_rnodes (resp. park_wnodes)
   represents account j of the transaction at pool index i.  A node
   holds a copy of the priority of its transaction.  prio is only used
   by the treap for balancing (its heap key, random, see parkt_seed);
   its 2 low bits are flags instead, at a negligible cost in randomness:
   bit 0 is 1 for a writer (in both), and bit 1 is 1 for a recorded
   reader in park_wnodes.  Both are set before the node is inserted and
   only change while it is out of its treap, as the treap requires.
   Nodes in the same park_r or park_w treap belong to different
   transactions, so the address order of nodes is the index order of
   their transactions, as for COMPARE_WORSE_TOTAL. */
struct fd_pack_park_node {
  uint rewards;
  uint prio_cost;
  uint parent;
  uint left;
  uint right;
  uint prio;
  uint prev;
  uint next;
};
typedef struct fd_pack_park_node fd_pack_park_node_t;

#define TREAP_T         fd_pack_park_node_t
#define TREAP_NAME      parkt
#define TREAP_QUERY_T   void *
#define TREAP_CMP(a,b)  (__extension__({ (void)(a); (void)(b); -1; }))
#define TREAP_IDX_T     uint
#define TREAP_OPTIMIZE_ITERATION 1
#define TREAP_LT        COMPARE_WORSE_TOTAL
#include "../../util/tmpl/fd_treap.c"

/* park_worse: 1 if the transaction at pool index t0 with priority
   r0/c0 is worse than t1 with r1/c1, consistent with
   COMPARE_WORSE_TOTAL. */
static inline int
park_worse( ulong r0, ulong c0, ulong t0,
            ulong r1, ulong c1, ulong t1 ) {
  ulong a = r0*c1;
  ulong b = r1*c0;
  return (a<b) | ((a==b) & (t0>t1));
}

/* fd_pack_bitset_acct_mapping_t: An element of an fd_map_dynamic that
   maps an account address to the number of transactions that are
   referencing it and the bit that is reserved to indicate it in the
   bitset, if any. */
struct __attribute__((aligned(8))) fd_pack_bitset_acct_mapping {
  fd_acct_addr_t key; /* account address */
  uint           hash;
  /* This part is laid out very carefully.  We need one bit to cache
     whether there's a penalty treap associated with this address, which
     is a big performance win.  We avoid allocating a bit for accounts
     that are referenced a single time, which means we need one bit to
     store whether that's the case, and when it's true, we need 16 bits
     to store the transaction pool index which references it and another
     bit to store whether that's a write or a read reference.
     In the general case where it's not the first, we need ~9 bits to
     store which bit in the bitset has been allocated (or none) and 16
     bits to store the ref_cnt.

     All that should be able to fit relatively easily in 32 bits, but
     it's kind of clunky to do so, and we can end up with a bunch of
     compiler-generated bit-twiddling code if we're not careful.  The
     operations we want to optimize for are extracting "bit" (where >
     MAX) is a no-op, and ref_cnt++/--.  In the x86-64 System V ABI,
     bitsets are laid out lsb to msb, which means that when is_first==1,
     bit is large, as desired, and can be extracted with just one right
     shift.  ref_cnt is ushort aligned, so it is also cheap to modify. */
  union {
    struct { ushort  penalty : 1; ushort _padding0 : 14;                      ushort is_first : 1;  ushort _padding1; };
    struct { ushort _penalty : 1; ushort bit       : 15;                                            ushort ref_cnt;   };
    struct { ushort _penalt0 : 1; ushort _padding2 : 13; ushort is_write : 1; ushort _is_first : 1; ushort pool_idx;  };
  };

  /* PEBBLE: first_instance_idx is the index of the account in the
     transaction at pool_idx while is_first (see bitset_assigned). */
  uchar               first_instance_idx;

  /* PEBBLE: blocked_scan is (scan_id<<1) | w, where scan_id is the id
     of the last scan during which a skipped txn referenced this
     account while it had bit FD_PACK_BITSET_SLOWPATH. w=1 if one
     of them writes it.  A scan_id other than the current one (0 for a
     new mapping) means not blocked, so nothing needs clearing between
     scans.  See slow_block_txn. */
  ulong               blocked_scan;

  /* PEBBLE park: the pending transactions referencing this account
     (park_r), and writing it or recorded as dominated through it
     (park_w), see fd_pack_park_node_t.  Empty unless parking is
     enabled. */
  parkt_t             park_r[1];
  parkt_t             park_w[1];
};
typedef struct fd_pack_bitset_acct_mapping fd_pack_bitset_acct_mapping_t;

/* PEBBLE: upstream's 40 bytes, then the Pebble fields */
FD_STATIC_ASSERT( offsetof( fd_pack_bitset_acct_mapping_t, first_instance_idx )==40UL, fd_pack_bitset_acct_mapping_t );

struct fd_pack_wcost_ele {
  fd_acct_addr_t key; /* account address */
  ulong          total_cost;
  /* PEBBLE: the id of the round during which this account was locked,
     0 if none: a transaction of that round changed the account (see
     fd_pebble_rebate_cus), and no other scan of the round schedules a
     transaction writing it.  Round ids are never reused within a
     block, and no later scan looks for the id of an ended round, so
     ending one releases all its locks at once, without clearing
     them. */
  uint           pebble_lock;
  /* PEBBLE preexec: pack->pebble_change_seq when a committed
     transaction last changed this account's data in this block, 0 if
     none.  See preexec_unchanged. */
  uint           pebble_change_seq;
  union {
    uint         map_next;
    uint         pool_next;
  };
  uint           map_prev;
  uint           dlist_next;
  uint           dlist_prev;
};
typedef struct fd_pack_wcost_ele fd_pack_wcost_ele_t;


/* pack maintains a small state machine related to initializer bundles.
   See the header file for more details about it, but it's
   also summarized here:
   * NOT_INITIALIZED: The starting state for each block
   * PENDING: an initializer bundle has been scheduled, but pack has
     not observed its result yet, so we don't know if it was successful
     or not.
   * FAILED: the most recently scheduled initializer bundle failed
     for reasons other than already being executed.  Most commonly, this
     could be because of a bug in the code that generated the
     initializer bundle, a lack of fee payer balance, or an expired
     blockhash.
   * READY: the most recently scheduled initialization bundle succeeded
     and normal bundles can be scheduled in this slot. */
#define FD_PACK_IB_STATE_NOT_INITIALIZED 0
#define FD_PACK_IB_STATE_PENDING         1
#define FD_PACK_IB_STATE_FAILED          2
#define FD_PACK_IB_STATE_READY           3



/* Declare all the data structures */


/* Define the big max-"heap" that we pull transactions off to schedule.
   The priority is given by reward/compute.  We may want to add in some
   additional terms at a later point.  In order to cheaply remove nodes,
   we actually use a treap.  */
#define POOL_NAME       trp_pool
#define POOL_T          fd_pack_ord_txn_t
#define POOL_IDX_T      ushort
#define POOL_NEXT       parent
#include "../../util/tmpl/fd_pool.c"

#define TREAP_T         fd_pack_ord_txn_t
#define TREAP_NAME      treap
#define TREAP_QUERY_T   void *                                         /* We don't use query ... */
#define TREAP_CMP(a,b)  (__extension__({ (void)(a); (void)(b); -1; })) /* which means we don't need to give a real
                                                                          implementation to cmp either */
#define TREAP_IDX_T     ushort
#define TREAP_OPTIMIZE_ITERATION 1
#define TREAP_LT        COMPARE_WORSE_TOTAL /* PEBBLE: was COMPARE_WORSE */
#include "../../util/tmpl/fd_treap.c"


#define MAP_NAME              sig2txn
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#define MAP_MULTI              1
#define MAP_ELE_T              fd_pack_ord_txn_t
#define MAP_PREV               sigmap_prev
#define MAP_NEXT               sigmap_next
#define MAP_IDX_T              ushort

#define MAP_KEY_T              fd_txn_e_t
#define MAP_KEY                _txn_e
#define TXNE_TO_SIG(ptr)       (__extension__({ fd_txn_p_t const * __p = (ptr)->txnp; __p->payload + TXN(__p)->signature_off;  }))
#define MAP_KEY_EQ(k0,k1)      (!memcmp( TXNE_TO_SIG(k0), TXNE_TO_SIG(k1), FD_TXN_SIGNATURE_SZ) )
#define MAP_KEY_HASH(key,seed) fd_hash( (seed), TXNE_TO_SIG(key), 64UL )
#include "../../util/tmpl/fd_map_chain.c"


/* noncemap: A map from (nonce account, nonce authority) to a durable
   nonce transaction containing it.  We only want to allow one
   transaction in the pool at a time with a given (nonce account, nonce
   authority) tuple value, keeping the one with the blockhash value
   derived from the newest blockhash, breaking ties by value.  The
   question is: can adding this limitation cause us to throw out
   potentially valuable transaction?  The answer is yes, but only very
   rarely, and the savings are worth it.  Suppose we have durable nonce
   transactions t1 and t2 that advance the same nonce account.

   If t1 and t2 have the same recent blockhash value:
   - If t1 lands on chain, then it will advance the nonce account, and
   t2 certainly cannot land on chain.
   - If t1 fails with AlreadyExecuted, that means the nonce account was
   advanced when t1 landed in a previous block, so t2 will certainly not
   land on chain either.
   - If t1 fails with BlockhashNotFound, then the nonce account was
   advanced in some previous transaction, so again, t2 will certainly
   not land on chain.
   - If t1 does not land on chain because of an issue with the fee
   payer, it's possible that t2 could land on chain if it used a
   different fee payer, but historical data shows this is unlikely.
   - If t1 does not land on chain because it is part of a bundle that
   fails for an unrelated reason, it's possible that t2 could land on
   chain, but again, historical data says this is rare.

   Otherwise, suppose t1's recent blockhash value is the value based on
   slot s1's blockhash (which is written to nonce accounts when
   executing in slot s1+1) and similarly for s2, and that s1<s2.
   Then we'll throw out t1 and only try to pack t2.

   The sender will only send t2 if they think the nonce account contains
   (or will contain) the value based on slot s2's blockhash, which means
   they think a transaction landed or will land in slot s2+1.
   If a transaction updating the nonce account did land in slot s2+1,
   then t1 can never land, so throwing it out is safe.
   It's possible, but seems unlikely, that the sender could be
   speculating and has only seen slot s2 but not s2+1 yet.  In that
   case, if we are leader for both s2+1, we could pack t1 in s2+1 and t2
   in a later slot.  Again, this is a case where we'll take the small
   hit in exchange for the simplification.

   We need to include the nonce authority in the hash to prevent one
   user from being able to DoS another user. */

typedef struct {
  fd_acct_addr_t const * nonce_acct;
  fd_acct_addr_t const * nonce_auth;
} noncemap_extract_t;

/* k must be a valid, durable nonce transaction.  No error checking is
   done. */
static inline void
noncemap_extract( fd_txn_e_t const   * k,
                  noncemap_extract_t * out ) {
  fd_txn_t const * txn = TXN(k->txnp);

  ulong nonce_idx = k->txnp->payload[ txn->instr[ 0 ].acct_off+0 ];
  ulong autho_idx = k->txnp->payload[ txn->instr[ 0 ].acct_off+2 ];

  ulong imm_cnt = fd_txn_account_cnt( txn, FD_TXN_ACCT_CAT_IMM );
  fd_acct_addr_t const * accts   = fd_txn_get_acct_addrs( txn, k->txnp->payload );
  out->nonce_acct = nonce_idx<imm_cnt ? accts+nonce_idx : k->alt_accts+(nonce_idx-imm_cnt);
  /* The nonce authority must be a signer, so it must be an immediate
     account. */
  out->nonce_auth = accts+autho_idx;
}

static inline int
noncemap_key_eq_internal( fd_txn_e_t const * k0,
                          fd_txn_e_t const * k1 ) {
  noncemap_extract_t e0[1], e1[1];
  noncemap_extract( k0, e0 );
  noncemap_extract( k1, e1 );

  if( FD_UNLIKELY( memcmp( e0->nonce_acct,       e1->nonce_acct,       32UL ) ) ) return 0;
  if( FD_UNLIKELY( memcmp( e0->nonce_auth,       e1->nonce_auth,       32UL ) ) ) return 0;
  return 1;
}

#if FD_HAS_INT128

/* unrolled xxHash3 */

static inline ulong
noncemap_key_hash_internal( ulong              seed,
                            fd_txn_e_t const * k ) {
  noncemap_extract_t e[1];
  noncemap_extract( k, e );

  ulong k0 = FD_LOAD( ulong, e->nonce_acct->b   + 0 );
  ulong k1 = FD_LOAD( ulong, e->nonce_acct->b   + 8 );
  ulong k2 = FD_LOAD( ulong, e->nonce_acct->b   +16 );
  ulong k3 = FD_LOAD( ulong, e->nonce_acct->b   +24 );
  ulong k4 = FD_LOAD( ulong, e->nonce_auth->b   + 0 );
  ulong k5 = FD_LOAD( ulong, e->nonce_auth->b   + 8 );
  ulong k6 = FD_LOAD( ulong, e->nonce_auth->b   +16 );
  ulong k7 = FD_LOAD( ulong, e->nonce_auth->b   +24 );

  ulong acc = 96 * 0x9E3779B185EBCA87ULL;
  acc += fd_xxh3_mix16b( k4, k5, 0xcb00c391bb52283cUL, 0xa32e531b8b65d088UL, seed );
  acc += fd_xxh3_mix16b( k6, k7, 0x4ef90da297486471UL, 0xd8acdea946ef1938UL, seed );
  acc += fd_xxh3_mix16b( k2, k3, 0x78e5c0cc4ee679cbUL, 0x2172ffcc7dd05a82UL, seed );
  acc += fd_xxh3_mix16b( k0, k1, 0xbe4ba423396cfeb8UL, 0x1cad21f72c81017cUL, seed );
  acc = acc ^ (acc >> 37);
  acc *= 0x165667919E3779F9ULL;
  acc = acc ^ (acc >> 32);
  return acc;
}

#else

static inline ulong
noncemap_key_hash_internal( ulong              seed,
                            fd_txn_e_t const * k ) {
  noncemap_extract_t e[1];
  noncemap_extract( k, e );

  uchar buf[ 64 ];
  memcpy( buf,      e->nonce_acct->b,     32UL );
  memcpy( buf+32UL, e->nonce_auth->b,     32UL );
  return fd_hash( seed, buf, 64UL );
}

#endif

#define MAP_NAME               noncemap
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#define MAP_MULTI              0
#define MAP_ELE_T              fd_pack_ord_txn_t
#define MAP_PREV               noncemap_prev
#define MAP_NEXT               noncemap_next
#define MAP_IDX_T              ushort
#define MAP_KEY_T              fd_txn_e_t
#define MAP_KEY                _txn_e
#define MAP_KEY_EQ(k0,k1)      noncemap_key_eq_internal( (k0), (k1) )
#define MAP_KEY_HASH(key,seed) noncemap_key_hash_internal( (seed), (key) )
#include "../../util/tmpl/fd_map_chain.c"


static const fd_acct_addr_t null_addr = { 0 };

#define MAP_NAME              acct_uses
#define MAP_T                 fd_pack_addr_use_t
#define MAP_KEY_T             fd_acct_addr_t
#define MAP_KEY_NULL          null_addr
#if FD_HAS_AVX
# define MAP_KEY_INVAL(k)     _mm256_testz_si256( wb_ldu( (k).b ), wb_ldu( (k).b ) )
#else
# define MAP_KEY_INVAL(k)     MAP_KEY_EQUAL(k, null_addr)
#endif
#define MAP_KEY_EQUAL(k0,k1)  (!memcmp((k0).b,(k1).b, FD_TXN_ACCT_ADDR_SZ))
#define MAP_KEY_EQUAL_IS_SLOW 1
#define MAP_MEMOIZE           0
#define MAP_KEY_HASH(key,s)   ((uint)fd_hash32( (key).b, (s) ))
#include "../../util/tmpl/fd_map_dynamic.c"

#define MAP_NAME              wcost_map
#define MAP_ELE_T             fd_pack_wcost_ele_t
#define MAP_KEY_T             fd_acct_addr_t
#define MAP_IDX_T             uint
#define MAP_NEXT              map_next
#define MAP_PREV              map_prev
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#define MAP_KEY_EQ(k0,k1)     (!memcmp((k0)->b,(k1)->b, FD_TXN_ACCT_ADDR_SZ))
#define MAP_KEY_HASH(key,s)   ((uint)fd_hash32( (key)->b, (s) ))
#include "../../util/tmpl/fd_map_chain.c"

#define POOL_NAME             wcost_pool
#define POOL_T                fd_pack_wcost_ele_t
#define POOL_IDX_T            uint
#define POOL_NEXT             pool_next
#include "../../util/tmpl/fd_pool.c"

#define DLIST_NAME            wcost_dlist
#define DLIST_ELE_T           fd_pack_wcost_ele_t
#define DLIST_IDX_T           uint
#define DLIST_NEXT            dlist_next
#define DLIST_PREV            dlist_prev
#include "../../util/tmpl/fd_dlist.c"

#define MAP_NAME              bitset_map
#define MAP_T                 fd_pack_bitset_acct_mapping_t
#define MAP_KEY_T             fd_acct_addr_t
#define MAP_KEY_NULL          null_addr
#if FD_HAS_AVX
# define MAP_KEY_INVAL(k)     _mm256_testz_si256( wb_ldu( (k).b ), wb_ldu( (k).b ) )
#else
# define MAP_KEY_INVAL(k)     MAP_KEY_EQUAL(k, null_addr)
#endif
#define MAP_KEY_EQUAL(k0,k1)  (!memcmp((k0).b,(k1).b, FD_TXN_ACCT_ADDR_SZ))
#define MAP_KEY_EQUAL_IS_SLOW 1
#define MAP_MEMOIZE           1
#define MAP_KEY_HASH(key,s)   ((uint)fd_hash32( (key).b, (s) ))
#include "../../util/tmpl/fd_map_dynamic.c"


#define MAP_NAME              acct_blocklist
#define MAP_T                 wrapped_acct_t
/* Add 1 to the slot cnt to ensure the map is sparse even at capacity */
#define MAP_LG_SLOT_CNT       (FD_PACK_ACCT_BLOCKLIST_LG_MAX+1)
#define MAP_KEY_T             fd_acct_addr_t
#define MAP_KEY_NULL          null_addr
#if FD_HAS_AVX
# define MAP_KEY_INVAL(k)     _mm256_testz_si256( wb_ldu( (k).b ), wb_ldu( (k).b ) )
#else
# define MAP_KEY_INVAL(k)     MAP_KEY_EQUAL(k, null_addr)
#endif
#define MAP_KEY_EQUAL(k0,k1)  (!memcmp((k0).b,(k1).b, FD_TXN_ACCT_ADDR_SZ))
/* It would be nice if this were seeded, but since fd_map doesn't have
   any auxiliary data, there's not a clear place to store the seed.
   It's okay though, because the insert process is trusted, since it
   comes from operator config. */
#define MAP_KEY_HASH(key)     ((uint)fd_ulong_hash( fd_ulong_load_8( (key).b ) ))
#define MAP_KEY_EQUAL_IS_SLOW 1
#define MAP_MEMOIZE           0
#define MAX_QUERY_OPT         2 /* rare hits */
#include "../../util/tmpl/fd_map.c"

/* Since transactions can also expire, we also maintain a parallel
   priority queue.  This means elements are simultaneously part of the
   treap (ordered by priority) and the expiration queue (ordered by
   expiration).  It's tempting to use the priority field of the treap
   for this purpose, but that can result in degenerate treaps in some
   cases. */
#define PRQ_NAME             expq
#define PRQ_T                fd_pack_expq_t
#define PRQ_TIMEOUT_T        ulong
#define PRQ_TIMEOUT          expires_at
#define PRQ_TMP_ST(p,t)      do {                                   \
                               (p)[0] = (t);                        \
                               t.txn->expq_idx = (ulong)((p)-heap); \
                             } while( 0 )
#include "../../util/tmpl/fd_prq.c"

/* With realistic traffic patterns, we often see many, many transactions
   competing for the same writable account.  Since only one of these can
   execute at a time, we sometimes waste lots of scheduling time going
   through them one at a time.  To combat that, when a transaction
   writes to an account with more than PENALTY_TREAP_THRESHOLD
   references (readers or writers), instead of inserting it into the
   main treap, we insert it into a penalty treap for that specific hot
   account address.  These transactions are not immediately available
   for scheduling.  Then, when a transaction that writes to the hot
   address completes, we move the most lucrative transaction from the
   penalty treap to the main treap, making it available for scheduling.
   This policy may slightly violate the price-time priority scheduling
   approach pack normally uses: if the most lucrative transaction
   competing for hot state arrives after PENALTY_TREAP_THRESHOLD has
   been hit, it may be scheduled second instead of first.  However, if
   the account is in use at the time the new transaction arrives, it
   will be scheduled next, as desired.  This minor difference seems
   reasonable to reduce complexity.

   fd_pack_penalty_treap is one account-specific penalty treap.  All the
   transactions in the penalty_treap treap write to key.

   penalty_map is the fd_map_dynamic that maps accounts to their
   respective penalty treaps. */
struct fd_pack_penalty_treap {
  fd_acct_addr_t key;
  treap_t penalty_treap[1];
};
typedef struct fd_pack_penalty_treap fd_pack_penalty_treap_t;

#define MAP_NAME              penalty_map
#define MAP_T                 fd_pack_penalty_treap_t
#define MAP_KEY_T             fd_acct_addr_t
#define MAP_KEY_NULL          null_addr
#if FD_HAS_AVX
# define MAP_KEY_INVAL(k)     _mm256_testz_si256( wb_ldu( (k).b ), wb_ldu( (k).b ) )
#else
# define MAP_KEY_INVAL(k)     MAP_KEY_EQUAL(k, null_addr)
#endif
#define MAP_KEY_EQUAL(k0,k1)  (!memcmp((k0).b,(k1).b, FD_TXN_ACCT_ADDR_SZ))
#define MAP_KEY_EQUAL_IS_SLOW 1
#define MAP_MEMOIZE           0
#define MAP_KEY_HASH(key,s)   ((uint)fd_hash32( (key).b, (s) ))
#include "../../util/tmpl/fd_map_dynamic.c"

/* PENALTY_TREAP_THRESHOLD: How many references to an account do we
   allow before subsequent transactions that write to the account go to
   the penalty treap. */
#define PENALTY_TREAP_THRESHOLD 64UL


/* FD_PACK_SKIP_CNT: How many times we'll skip a transaction (for
   reasons other than account conflicts) before we won't consider it
   until the next slot.  For performance reasons, this doesn't reset at
   the end of a slot, so e.g. we might skip twice in slot 1, then three
   times in slot 2, which would be enough to prevent considering it
   until slot 3.  The main reason this is not 1 is that some skips that
   seem permanent until the end of the slot can actually go away based
   on rebates. */
#define FD_PACK_SKIP_CNT 50UL

/* FD_PACK_PRE_ROTATION_BUNDLE_CAPACITY: the maximum number of the
   bundles that arrived before our leader rotation which we execute
   during our leader rotation.  Any extra pre-rotation bundles are
   dropped, in order of their declared tip. */
#define FD_PACK_PRE_ROTATION_BUNDLE_CAPACITY 16UL

/* fd_pack_pre_rotation_bundle represents a single pre-rotation bundle:
   its transactions, in bundle order, in treap, the declared tip, and
   the sequence number representing the order of insertion. */
struct fd_pack_pre_rotation_bundle {
  treap_t treap[1];
  ulong   tip;
  ulong   seq;
};
typedef struct fd_pack_pre_rotation_bundle fd_pack_pre_rotation_bundle_t;

/* Finally, we can now declare the main pack data structure */
struct fd_pebble_private {
  ulong      pack_depth;
  ulong      bundle_meta_sz; /* if 0, bundles are disabled */
  ulong      bank_tile_cnt;

  fd_pack_limits_t lim[1];

  ulong      pending_txn_cnt; /* Summed across all treaps */
  ulong      microblock_cnt; /* How many microblocks have we
                                generated in this block? */
  ulong      data_bytes_consumed; /* How much data is in this block so
                                     far ? */
  /* There's a limit on the total amount that transactions in a block
     can allocate.  How much of that limit have we consumed? */
  ulong      alloc_consumed;
  /* PEBBLE: alloc_inflight[i] is the pack_alloc of the microblock
     execle i has in flight, alloc_inflight_sum their sum.  The rebate
     of a microblock gives back the pack_alloc of its transactions that
     did not land, and is applied right before the microblock completes
     (see fd_pebble_microblock_complete), so
     alloc_consumed-alloc_inflight_sum, the pack_alloc of the
     transactions of this block that landed, never decreases within a
     block: a transaction with a pack_alloc above the rest of
     max_allocated_data_per_block cannot be scheduled in this block
     anymore (see fd_pebble_schedule_impl). */
  ulong      alloc_inflight[ FD_PACK_MAX_EXECLE_TILES ];
  ulong      alloc_inflight_sum;

  /* counters / gauge for schedule outcome enums */
  ulong      sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_CNT ];
  /* PEBBLE: subset of the conflict counts above, see TxnRoundLocked
     in metrics.xml. */
  ulong      round_locked_cnt;

  /* PEBBLE one round: round_seq numbers the rounds that ran.  A round
     runs when its marker is scheduled (fd_pebble_marker_schedule) or,
     without a marker, at its first call to
     fd_pebble_schedule_next_microblock.  A round that ends before either
     did not run: with nothing to schedule or no room for its marker,
     the pack tile ends it at once.  round_seq is the number of the last
     round that ran, never 0 once one did (see pebble_round_seq_next),
     and round_ran is 1 while that round is ongoing.
     PEBBLE round marker: round_token is the token of the marker of the
     last round that ran (see fd_pack_round_marker.h), and
     round_token_valid is 1 if a transaction can name it: 0 before the
     first marker, once fd_pebble_round_begin_block starts a window, and
     if the last round ran without a marker.
     PEBBLE first round: a window is a sequence of blocks of this leader,
     each built on the previous one.  fd_pebble_round_begin_block skips a
     round number when a window starts, so that the transactions that
     wait for the round after the last one of the previous window and
     the ones that wait for the first one of the new window have
     different numbers.  round_first is the number given to a transaction
     reading FD_PACK_PEBBLE_FIRST_ROUND_ACCT inserted now, 0 if it is too
     late for one.  Between two blocks, it is the number of the first
     round of a new window: if the next block continues the window
     instead, no round has that number next, and
     fd_pebble_round_begin_block drops these transactions.
     window_ran is 1 if a round ran in the current window. */
  uint       round_seq;
  uint       round_first;
  int        window_ran;
  int        round_ran;
  int        round_token_valid;
  ulong      round_token;
  /* PEBBLE: see BitsetSlowpathAssigned, BitsetFreeLowWater and
     TxnSlowpathSkipBlocked in metrics.xml.  bitset_avail_min is reset
     by fd_pebble_end_block. */
  ulong      bitset_slowpath_cnt;
  ulong      bitset_avail_min;
  ulong      slowpath_skip_blocked_cnt;

  /* PEBBLE: scan_id: incremented by each call to fd_pebble_schedule_impl,
     identifies the scan in blocked_scan.  Starts at 1, so the 0 given
     to new account mappings is never current. */
  ulong      scan_id;

  fd_rng_t * rng;

  ulong      cumulative_block_cost;

  /* expire_before: Any transactions with expires_at strictly less than
     the current expire_before are removed from the available pending
     transaction.  Here, "expire" is used as a verb: cause all
     transactions before this time to expire. */
  ulong      expire_before;

  /* outstanding_microblock_mask: a bitmask indicating which banking
     tiles have outstanding microblocks, i.e. fd_pack has generated a
     microblock for that banking tile and the banking tile has not yet
     notified fd_pack that it has completed it. */
  ulong      outstanding_microblock_mask;

  /* The actual footprint for the pool and maps is allocated
     in the same order in which they are declared immediately following
     the struct.  I.e. these pointers point to memory not far after the
     struct.  The trees are just pointers into the pool so don't take up
     more space. */

  fd_pack_ord_txn_t * pool;

  /* Treaps (sorted by priority) of pending transactions.  We store the
     transactions that come from bundles separately. */
  treap_t pending[1];
  treap_t pending_bundles[1];

  /* Bundles that arrived before our leader rotation has started are
     stored in pre_rotation_bundles, one bundle per treap.
     rotation_end_ns stores the timestamp, in ns, of the end of the
     last leader rotation, so that we can determine if a bundle arrived
     during the start of the leader rotation or not.
     pre_rotation_seq stores an incrementing sequence number, which we
     use to track the order in which the pre-rotation bundles arrived.

     We could use a more complex data structure to track the best and
     worse pre-rotation bundle, but since
     FD_PACK_PRE_ROTATION_BUNDLE_CAPACITY is so small it's not worth
     the added complexity. */
  fd_pack_pre_rotation_bundle_t pre_rotation_bundles[ FD_PACK_PRE_ROTATION_BUNDLE_CAPACITY ];
  ulong                         pre_rotation_bundle_cnt;
  ulong                         pre_rotation_seq;
  long                          rotation_end_ns;

  /* PEBBLE: auction_running is 1 while a Pebble round is ongoing (see
     fd_pebble_auction_begin).  New transactions are no longer held during
     it (next_auction): the pack tile does not read any then. */
  int     auction_running;

  /* penalty_treaps: an fd_map_dynamic mapping hotly contended account
     addresses to treaps of transactions that write to them.  We try not
     to allow more than roughly PENALTY_TREAP_THRESHOLD transactions in
     the main treap that write to each account, though this is not
     exact. */
  fd_pack_penalty_treap_t * penalty_treaps;

  /* initializer_bundle_state: The current state of the initialization
     bundle state machine.  One of the FD_PACK_IB_STATE_* values.  See
     the long comment in the header and the comments attached to the
     respective values for a discussion of what each state means and the
     transitions between them. */
  int   initializer_bundle_state;

  /* relative_bundle_idx: the number of bundles that have been inserted
     since the last time pending_bundles was empty.  See the long
     comment about encoding this index in the rewards field of each
     transaction in the bundle, and why it is important that this reset
     to 0 as frequently as possible. */
  ulong relative_bundle_idx;

  /* pending_smallest: keep a conservative estimate of the
     smallest transaction (by cost units and by bytes) in the pending
     treap.  Both CUs and bytes should be set to ULONG_MAX if the treap
     is empty. */
  fd_pack_smallest_t pending_smallest[1];

  /* PEBBLE: pebble is non-zero if the Pebble strategy is enabled, see
     fd_pebble_set_enabled.  round_id is the id of the ongoing round
     (auction_running), or of the last one.  sched_status is the
     FD_PACK_PEBBLE_SCHED_STATUS_* flags of the last call to
     fd_pebble_schedule_next_microblock, and sched_skipped_cus_min what
     fd_pebble_skipped_cus_min returns. */
  int   pebble;
  uint  round_id;
  int   sched_status;
  ulong sched_skipped_cus_min;

  /* PEBBLE: the purpose of the following fields is to avoid scans when
     we can know in advance that nothing will be scheduled.
     change_cnt counts the changes that can make a pending
     transaction schedulable: a transaction inserted in or deleted from
     the pending treaps (deleting one can unblock the lower priority
     transactions it blocked), accounts released, a rebate applied,
     limits changed, a round started or ended, the block ended.
     Scheduling a microblock is not one: it only takes accounts and
     budget.  With the same arguments, a scan finds the same
     transactions as long as change_cnt does not change, so
     noop_change_cnt is change_cnt at the last call to
     fd_pebble_schedule_next_microblock if it scheduled nothing (and
     dropped nothing, see park_lazy_push), ULONG_MAX otherwise, see
     fd_pebble_unchanged.
     noop_flags are the schedule_flags (FD_PACK_SCHEDULE_*) passed to
     last call.
     noop_cus_lo is the cu budget of that call (total_cus), capped by
     the CUs left in the block, and noop_cus_hi the smallest CU estimate of the
     transactions it skipped only because they did not fit in it
     (see sched_return_t), ULONG_MAX if none.
     With the same flags, a call with a budget in
     [noop_cus_lo,noop_cus_hi) schedules nothing either.
     - At noop_cus_hi or above: at least the smallest CU-skipped
       transaction now fits, so it may be scheduled.
     - Below noop_cus_lo: a transaction that used to fit, and was
       skipped for a conflict, might no longer fit. It would then stop
       blocking the lower-priority transactions it conflicts with, and
       one of them might be scheduled.  PEBBLE preexec: a pre-execution
       blocks nothing it skips, so noop_cus_lo is 0 after one.
     Inserting a transaction lowers noop_cus_hi to its CU estimate
     instead of being a change (see insert_change), deleting one at or
     above noop_cus_hi is no change: a call with a budget below it
     skips it before looking at its accounts, so it blocks nothing. */
  ulong change_cnt;
  ulong noop_change_cnt;
  int   noop_flags;
  ulong noop_cus_lo;
  ulong noop_cus_hi;

  /* PEBBLE preexec: see fd_pebble_preexec_complete.  preexec_inflight[i]
     is the pool index of the transaction pre-executed by bank tile i,
     ULONG_MAX if none, stored in case the transaction reverts.
     Transactions in preexec_inflight are tagged with
     FD_ORD_TXN_ROOT_PREEXEC_INFLIGHT.
     preexec_inflight_cnt is the number of such transactions, 0 during
     a round. */
  ulong  preexec_inflight[ FD_PACK_MAX_EXECLE_TILES ];
  ulong  preexec_inflight_cnt;

  /* See fd_pebble_preexec_set_deadline */
  long   preexec_deadline_tick;
  double preexec_cus_per_tick;

  /* Counters for the metrics */
  ulong  preexec_scheduled_cnt;
  ulong  preexec_reverted_cnt;
  ulong  preexec_unchanged_cnt;
  ulong  preexec_scan_aborted_cnt;

  /* pebble_change_seq is a sequence number incremented each time a
     committed transaction changed account data in this block (see
     fd_pack_wcost_ele_t pebble_change_seq).
     Used with the field of same name in writer_costs to avoid
     pre-executing a transaction again if none of its accounts has
     changed since the revert. */
  uint pebble_change_seq;

  /* PEBBLE: cumulative_consumed is the final cost (see fd_pack_cost.h)
     of the transactions of this block that landed, as reported by the
     rebates: unlike cumulative_block_cost, it does not count the
     estimates of the microblocks in flight, and it never decreases
     within a block. */
  ulong cumulative_consumed;

  /* expiration_q: At the same time that a transaction is in exactly one
     of the above treaps, it is also in the expiration queue, sorted by
     its expiration time.  This enables deleting all transactions that
     have expired, regardless of which treap they are in. */
  fd_pack_expq_t * expiration_q;

  /* acct_in_use: Map from account address to bitmask indicating which
     bank tiles are using the account and whether that use is read or
     write (msb). */
  fd_pack_addr_use_t   * acct_in_use;

  /* bitset_{w, rw}_in_use stores a subset of the information in
     acct_in_use using the compressed set format explained in
     fd_pack_bitset.h.  rw_in_use stores accounts in use for read or write
     while w_in_use stores only those in use for write. */
  FD_PACK_BITSET_DECLARE( bitset_rw_in_use );
  FD_PACK_BITSET_DECLARE( bitset_w_in_use  );

  /* writer_costs: Map (fd_map_chain) from account addresses to the sum
     of costs of transactions that write to the account.  Used for
     enforcing limits on the max write cost per account per block. */
  wcost_map_t   * writer_costs;

  /* written_list: At the end of every slot, we have to clear out
     writer_costs.  The map is large, but typically very sparsely
     populated.  As an optimization, we keep a doubly linked list of the
     elements actually used */
  wcost_dlist_t  written_list[1];

  /* writers: This is the fd_pool that backs writer_costs and
     written_list.  Each element is either in writers (as a fd_pool) OR
     in both writer_costs and written_list. */
  fd_pack_wcost_ele_t  * writers;

  /* top_writers: A simple max heap of the top 5 writers in the slot,
     used by downstream consumers for monitoring purposes. */
  fd_pack_addr_use_t top_writers[ FD_PACK_TOP_WRITERS_CNT ];

  /* At initialization time, the caller can configure a blocklist of
     accounts.  Any transaction that includes one of these accounts will
     be rejected.  This is an fd_map, and it's effectively const. */
  wrapped_acct_t        acct_blocklist[ 2*FD_PACK_ACCT_BLOCKLIST_MAX ];

  /* Noncemap is a map_chain that maps from tuples (nonce account,
     nonce authority) to a transaction.  This
     map stores exactly the transactions in pool that have the nonce
     flag set. */
  noncemap_t * noncemap;

  sig2txn_t * signature_map; /* Stores pointers into pool for deleting by signature */

  /* bundle_temp_map: A fd_map_dynamic (although it could be an fd_map)
     used during fd_pack_try_schedule_bundle to store information about
     what accounts are used by transactions in the bundle.  It's empty
     (in a map sense) outside of calls to try_schedule_bundle, and each
     call to try_schedule_bundle clears it after use.  If bundles are
     disabled, this is a valid fd_map_dynamic, but it's as small as
     convenient and remains empty. */
  fd_pack_addr_use_t * bundle_temp_map;


  /* use_by_bank: An array of size (max_txn_per_microblock *
     FD_TXN_ACCT_ADDR_MAX + 1) for each banking tile.  Addressed as
     use_by_bank[i][j] where i is in [0, bank_tile_cnt) and j is in
     [0, use_by_bank_cnt[i]).  Used to release account locks when a
     microblock finishes.

     use_by_bank_txn[i][j] stores the cumulative end offset in
     use_by_bank[i] for transaction j in the outstanding microblock.
     Indexed by i in [0, bank_tile_cnt) and j in
     [0, max_txn_per_microblock). */
  fd_pack_addr_use_t * use_by_bank    [ FD_PACK_MAX_EXECLE_TILES ];
  ulong                use_by_bank_cnt[ FD_PACK_MAX_EXECLE_TILES ];
  ulong *              use_by_bank_txn[ FD_PACK_MAX_EXECLE_TILES ];

  fd_histf_t txn_per_microblock[ 1 ];

  fd_histf_t scheduled_cus_per_block[ 1 ];
  fd_histf_t rebated_cus_per_block  [ 1 ];
  fd_histf_t net_cus_per_block      [ 1 ];
  fd_histf_t pct_cus_per_block      [ 1 ];
  ulong      cumulative_rebated_cus;


  /* compressed_slot_number: a number in (FD_PACK_SKIP_CNT, USHORT_MAX]
     that advances each time we start packing for a new slot. */
  ushort     compressed_slot_number;

  /* bitset_avail: a stack of which bits are not currently reserved and
     can be used to represent an account address.
     Indexed [0, bitset_avail_cnt].  Element 0 is fixed at
     FD_PACK_BITSET_SLOWPATH. */
  ushort bitset_avail[ 1UL+FD_PACK_BITSET_MAX ];
  ulong  bitset_avail_cnt;

  /* acct_to_bitset: an fd_map_dynamic that maps acct addresses to the
     reference count, which bit, etc. */
  fd_pack_bitset_acct_mapping_t * acct_to_bitset;

  /* chdkup: scratch memory chkdup needs for its internal processing */
  fd_chkdup_t chkdup[ 1 ];

  /* bundle_meta: an array, parallel to the pool, with each element
     having size bundle_meta_sz.  I.e. if pool[i] has an associated
     bundle meta, it's located at bundle_meta[j] for j in
     [i*bundle_meta_sz, (i+1)*bundle_meta_sz). */
  void * bundle_meta;

  /* PEBBLE park: see fd_pebble.h.  park is non-zero if parking is
     enabled. Parking is always enabled with Pebble, but to enable
     differential testing, we keep the option to disable parking from
     tests (fd_pebble_set_park_for_tests aside).
     A tracked transaction is in parked iff it is known to be dominated
     (its park_dmask is not 0): it writes an account and is not the
     first of that account's park_r, or it reads an account and is
     recorded there below a better writer.  A reader is recorded when it
     is inserted below a better writer (park_track), or when a scan finds
     it below a writer inserted after it (park_lazy_record).  Until
     then, it stays in pending, and a scan skips it as it would without
     parking (see park_dominated).
     park_rnodes and park_wnodes are the nodes of the per-account
     transaction orderings (see fd_pack_park_node_t),
     park_node_max elements each.
     park_cand, of pool size capacity, holds park_cand_cnt parked
     transactions not dominated anymore since a transaction left the
     orderings during a scan, to unpark after the scan (the
     FD_ORD_TXN_ROOT_CAND flag keeps them unique).
     park_lazy are the pending transactions a scan found dominated, to
     record and park after it (see park_lazy_record).
     park_dmask, of pool size capacity, holds for each tracked transaction
     a bit per account (bit j for account j): 1 if it is dominated
     through that account (see park_dmask_compute).  A tracked
     transaction is parked iff its mask is not 0.
     park_wbits has the bits of the accounts with a tracked writer.
     It is used as a fast filter in park_dominated. */
  int                   park;
  treap_t               parked[1];
  fd_pack_park_node_t * park_rnodes;
  fd_pack_park_node_t * park_wnodes;
  ulong                 park_node_max;
  ushort              * park_cand;
  ulong                 park_cand_cnt;
  ushort                park_lazy[ FD_PACK_PARK_LAZY_MAX ];
  ulong                 park_lazy_cnt;
  int                   park_lazy_dropped; /* see park_lazy_push */
  FD_PACK_BITSET_DECLARE( park_wbits );
  uint128             * park_dmask;
  fd_pebble_park_stats_t  park_stats[1];

  /* PEBBLE: dead holds the pending transactions that we know will not
     fit in the block because they exceed a write cost of the block or
     the allocation left in the block, out of the scans and of the park
     orderings until fd_pebble_end_block puts them back (see
     fd_pebble_schedule_impl).
     dead_found (dead_found_cnt elements, pool size) holds the ones a
     scan found, moved there after it (see dead_insert). */
  treap_t               dead[1];
  ushort              * dead_found;
  ulong                 dead_found_cnt;

  /* PEBBLE one round: round_list (round_list_cnt elements, pool size)
     holds the pool indices of the transactions of the pool inserted
     with a pebble_round, each at its pebble_round_idx, swept at the end
     of each round (see pebble_round_sweep).  A transaction leaving
     the pool leaves it (round_list_remove), so it is never full. */
  ushort              * round_list;
  ulong                 round_list_cnt;
};

typedef struct fd_pebble_private fd_pebble_t;

/* PEBBLE one round: the numbers of the rounds that ran (see
   round_seq) are never 0. */
static inline uint
pebble_round_seq_next( uint seq ) {
  return fd_uint_if( seq==UINT_MAX, 1U, seq+1U );
}

/* PEBBLE first round: pebble_next_window_round returns the number of the
   first round of the next window, when called between two blocks (see
   round_first). */
static inline uint
pebble_next_window_round( fd_pebble_t const * pack ) {
  return pebble_round_seq_next( pebble_round_seq_next( pack->round_seq ) );
}

FD_STATIC_ASSERT( offsetof(fd_pebble_t, pending_txn_cnt)==FD_PEBBLE_PENDING_TXN_CNT_OFF, txn_cnt_off );

/* Forward-declare some helper functions */
static ulong delete_transaction( fd_pebble_t * pack, fd_pack_ord_txn_t * txn, int delete_full_bundle, int move_from_penalty_treap );
static inline void insert_bundle_impl( fd_pebble_t * pack, ulong bundle_idx, ulong txn_cnt, fd_pack_ord_txn_t * * bundle, ulong expires_at );
static inline ulong insert_pre_rotation_bundle_impl( fd_pebble_t * pack, ulong txn_cnt, fd_pack_ord_txn_t * * bundle, ulong expires_at, ulong pre_rotation_tip );

FD_FN_PURE ulong
fd_pebble_footprint( ulong                    pack_depth,
                     ulong                    bundle_meta_sz,
                     ulong                    bank_tile_cnt,
                     fd_pack_limits_t const * limits         ) {
  if( FD_UNLIKELY( (bank_tile_cnt==0) | (bank_tile_cnt>FD_PACK_MAX_EXECLE_TILES) ) ) return 0UL;
  if( FD_UNLIKELY( pack_depth<4UL ) ) return 0UL;

  int enable_bundles = !!bundle_meta_sz;
  ulong l;
  ulong extra_depth        = fd_ulong_if( enable_bundles, 1UL+2UL*FD_PACK_MAX_TXN_PER_BUNDLE, 1UL ); /* space for use between init and fini */
  ulong max_acct_in_treap  = pack_depth * FD_TXN_ACCT_ADDR_MAX;
  ulong max_txn_per_mblk   = fd_ulong_max( limits->max_txn_per_microblock,
                                           fd_ulong_if( enable_bundles, FD_PACK_MAX_TXN_PER_BUNDLE, 0UL ) );
  ulong max_acct_in_flight = bank_tile_cnt * (FD_TXN_ACCT_ADDR_MAX * max_txn_per_mblk + 1UL);
  ulong max_txn_in_flight  = bank_tile_cnt * max_txn_per_mblk;

  ulong max_w_per_block    = fd_ulong_min( limits->max_cost_per_block / FD_PACK_COST_PER_WRITABLE_ACCT,
                                           max_txn_per_mblk * limits->max_microblocks_per_block * FD_TXN_ACCT_ADDR_MAX );
  ulong wcost_chain_cnt    = wcost_map_chain_cnt_est( max_w_per_block );
  ulong bundle_temp_accts  = fd_ulong_if( enable_bundles, FD_PACK_MAX_TXN_PER_BUNDLE*FD_TXN_ACCT_ADDR_MAX, 1UL );
  ulong sig_chain_cnt      = sig2txn_chain_cnt_est( pack_depth );
  ulong nonce_chain_cnt    = noncemap_chain_cnt_est( pack_depth );

  /* log base 2, but with a 2* so that the hash table stays sparse */
  int lg_uses_tbl_sz = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*max_acct_in_flight                        ) );
  int lg_acct_in_trp = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*max_acct_in_treap                         ) );
  int lg_penalty_trp = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*max_acct_in_treap/PENALTY_TREAP_THRESHOLD ) );
  int lg_bundle_temp = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*bundle_temp_accts                         ) );

  l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, FD_PACK_ALIGN,       sizeof(fd_pebble_t)                               );
  l = FD_LAYOUT_APPEND( l, trp_pool_align (),   trp_pool_footprint ( pack_depth+extra_depth   ) ); /* pool           */
  l = FD_LAYOUT_APPEND( l, penalty_map_align(), penalty_map_footprint( lg_penalty_trp         ) ); /* penalty_treaps */
  l = FD_LAYOUT_APPEND( l, expq_align     (),   expq_footprint     ( pack_depth               ) ); /* expiration prq */
  l = FD_LAYOUT_APPEND( l, acct_uses_align(),   acct_uses_footprint( lg_uses_tbl_sz           ) ); /* acct_in_use    */
  l = FD_LAYOUT_APPEND( l, wcost_map_align(),   wcost_map_footprint( wcost_chain_cnt          ) ); /* writer_costs   */
  l = FD_LAYOUT_APPEND( l, wcost_pool_align(),  wcost_pool_footprint( max_w_per_block         ) ); /* writers        */
  l = FD_LAYOUT_APPEND( l, noncemap_align (),   noncemap_footprint ( nonce_chain_cnt          ) ); /* noncemap       */
  l = FD_LAYOUT_APPEND( l, sig2txn_align  (),   sig2txn_footprint  ( sig_chain_cnt            ) ); /* signature_map  */
  l = FD_LAYOUT_APPEND( l, acct_uses_align(),   acct_uses_footprint( lg_bundle_temp           ) ); /* bundle_temp_map*/
  l = FD_LAYOUT_APPEND( l, 32UL,                sizeof(fd_pack_addr_use_t)*max_acct_in_flight   ); /* use_by_bank    */
  l = FD_LAYOUT_APPEND( l, 32UL,                sizeof(ulong)*max_txn_in_flight                 ); /* use_by_bank_txn*/
  l = FD_LAYOUT_APPEND( l, bitset_map_align(),  bitset_map_footprint( lg_acct_in_trp          ) ); /* acct_to_bitset */
  l = FD_LAYOUT_APPEND( l, 64UL,                (pack_depth+extra_depth)*bundle_meta_sz         ); /* bundle_meta */

  /* PEBBLE
     park: 2*FD_TXN_ACCT_ADDR_MAX nodes per pool element (6 KiB with
     96 accounts, 4 KiB with 64 before V1 transactions), 384 MiB at the
     pack tile's default and maximum depth, 65,524 */
  ulong park_node_max = (pack_depth+extra_depth)*FD_TXN_ACCT_ADDR_MAX;
  l = FD_LAYOUT_APPEND( l, 64UL,                park_node_max*sizeof(fd_pack_park_node_t)       ); /* park_rnodes */
  l = FD_LAYOUT_APPEND( l, 64UL,                park_node_max*sizeof(fd_pack_park_node_t)       ); /* park_wnodes */
  l = FD_LAYOUT_APPEND( l, 64UL,                (pack_depth+extra_depth)*sizeof(ushort)         ); /* park_cand */
  l = FD_LAYOUT_APPEND( l, 64UL,                (pack_depth+extra_depth)*sizeof(ushort)         ); /* dead_found */
  l = FD_LAYOUT_APPEND( l, 64UL,                (pack_depth+extra_depth)*sizeof(uint128)        ); /* park_dmask */
  l = FD_LAYOUT_APPEND( l, 64UL,                (pack_depth+extra_depth)*sizeof(ushort)         ); /* round_list */

  return FD_LAYOUT_FINI( l, FD_PACK_ALIGN );
}

void *
fd_pebble_new( void                   * mem,
               ulong                    pack_depth,
               ulong                    bundle_meta_sz,
               ulong                    bank_tile_cnt,
               fd_pack_limits_t const * limits,
               fd_acct_addr_t const *   acct_blocklist,
               ulong                    acct_blocklist_cnt,
               fd_rng_t               * rng           ) {

  int enable_bundles = !!bundle_meta_sz;
  ulong extra_depth        = fd_ulong_if( enable_bundles, 1UL+2UL*FD_PACK_MAX_TXN_PER_BUNDLE, 1UL );
  ulong max_acct_in_treap  = pack_depth * FD_TXN_ACCT_ADDR_MAX;
  ulong max_txn_per_mblk   = fd_ulong_max( limits->max_txn_per_microblock,
                                           fd_ulong_if( enable_bundles, FD_PACK_MAX_TXN_PER_BUNDLE, 0UL ) );
  ulong max_acct_in_flight = bank_tile_cnt * (FD_TXN_ACCT_ADDR_MAX * max_txn_per_mblk + 1UL);
  ulong max_txn_in_flight  = bank_tile_cnt * max_txn_per_mblk;

  ulong max_w_per_block    = fd_ulong_min( limits->max_cost_per_block / FD_PACK_COST_PER_WRITABLE_ACCT,
                                           max_txn_per_mblk * limits->max_microblocks_per_block * FD_TXN_ACCT_ADDR_MAX );
  ulong wcost_chain_cnt    = wcost_map_chain_cnt_est( max_w_per_block );
  ulong bundle_temp_accts  = fd_ulong_if( enable_bundles, FD_PACK_MAX_TXN_PER_BUNDLE*FD_TXN_ACCT_ADDR_MAX, 1UL );
  ulong sig_chain_cnt      = sig2txn_chain_cnt_est( pack_depth );
  ulong nonce_chain_cnt    = noncemap_chain_cnt_est( pack_depth );

  /* log base 2, but with a 2* so that the hash table stays sparse */
  int lg_uses_tbl_sz = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*max_acct_in_flight                        ) );
  int lg_acct_in_trp = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*max_acct_in_treap                         ) );
  int lg_penalty_trp = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*max_acct_in_treap/PENALTY_TREAP_THRESHOLD ) );
  int lg_bundle_temp = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*bundle_temp_accts                         ) );

  FD_SCRATCH_ALLOC_INIT( l, mem );
  fd_pebble_t * pack    = FD_SCRATCH_ALLOC_APPEND( l,  FD_PACK_ALIGN,       sizeof(fd_pebble_t)                             );
  /* The pool has one extra element that is used between insert_init and
     cancel/fini. */
  void * _pool        = FD_SCRATCH_ALLOC_APPEND( l,  trp_pool_align(),    trp_pool_footprint ( pack_depth+extra_depth ) );
  void * _penalty_map = FD_SCRATCH_ALLOC_APPEND( l,  penalty_map_align(), penalty_map_footprint( lg_penalty_trp       ) );
  void * _expq        = FD_SCRATCH_ALLOC_APPEND( l,  expq_align(),        expq_footprint     ( pack_depth             ) );
  void * _uses        = FD_SCRATCH_ALLOC_APPEND( l,  acct_uses_align(),   acct_uses_footprint( lg_uses_tbl_sz         ) );
  void * _writer_cost = FD_SCRATCH_ALLOC_APPEND( l,  wcost_map_align(),   wcost_map_footprint( wcost_chain_cnt        ) );
  void * _written_lst = FD_SCRATCH_ALLOC_APPEND( l,  wcost_pool_align(),  wcost_pool_footprint( max_w_per_block       ) );
  void * _noncemap    = FD_SCRATCH_ALLOC_APPEND( l,  noncemap_align(),    noncemap_footprint ( nonce_chain_cnt        ) );
  void * _sig_map     = FD_SCRATCH_ALLOC_APPEND( l,  sig2txn_align(),     sig2txn_footprint  ( sig_chain_cnt          ) );
  void * _bundle_temp = FD_SCRATCH_ALLOC_APPEND( l,  acct_uses_align(),   acct_uses_footprint( lg_bundle_temp         ) );
  void * _use_by_bank = FD_SCRATCH_ALLOC_APPEND( l,  32UL,                sizeof(fd_pack_addr_use_t)*max_acct_in_flight );
  void * _use_by_txn  = FD_SCRATCH_ALLOC_APPEND( l,  32UL,                sizeof(ulong)*max_txn_in_flight               );
  void * _acct_bitset = FD_SCRATCH_ALLOC_APPEND( l,  bitset_map_align(),  bitset_map_footprint( lg_acct_in_trp        ) );
  void * bundle_meta  = FD_SCRATCH_ALLOC_APPEND( l,  64UL,                (pack_depth+extra_depth)*bundle_meta_sz       );

  /* PEBBLE */
  ulong park_node_max = (pack_depth+extra_depth)*FD_TXN_ACCT_ADDR_MAX;
  void * _park_r      = FD_SCRATCH_ALLOC_APPEND( l,  64UL,                park_node_max*sizeof(fd_pack_park_node_t)     );
  void * _park_w      = FD_SCRATCH_ALLOC_APPEND( l,  64UL,                park_node_max*sizeof(fd_pack_park_node_t)     );
  /* */                 FD_SCRATCH_ALLOC_APPEND( l,  64UL,                (pack_depth+extra_depth)*sizeof(ushort)       ); /* park_cand */
  /* */                 FD_SCRATCH_ALLOC_APPEND( l,  64UL,                (pack_depth+extra_depth)*sizeof(ushort)       ); /* dead_found */
  void * _park_dmask  = FD_SCRATCH_ALLOC_APPEND( l,  64UL,                (pack_depth+extra_depth)*sizeof(uint128)      );
  /* */                 FD_SCRATCH_ALLOC_APPEND( l,  64UL,                (pack_depth+extra_depth)*sizeof(ushort)       ); /* round_list */

  pack->pack_depth                  = pack_depth;
  pack->bundle_meta_sz              = bundle_meta_sz;
  pack->bank_tile_cnt               = bank_tile_cnt;
  pack->lim[0]                      = *limits;
  pack->pending_txn_cnt             = 0UL;
  pack->microblock_cnt              = 0UL;
  pack->data_bytes_consumed         = 0UL;
  pack->alloc_consumed              = 0UL;
  memset( pack->sched_results, 0, sizeof(pack->sched_results) );
  pack->rng                         = rng;
  pack->cumulative_block_cost       = 0UL;
  pack->expire_before               = 0UL;
  pack->outstanding_microblock_mask = 0UL;
  pack->cumulative_rebated_cus      = 0UL;
  pack->initializer_bundle_state    = FD_PACK_IB_STATE_NOT_INITIALIZED;
  pack->relative_bundle_idx         = 1UL;

  /* PEBBLE */
  memset( pack->alloc_inflight, 0, sizeof(pack->alloc_inflight) );
  pack->alloc_inflight_sum          = 0UL;
  pack->round_locked_cnt            = 0UL;
  pack->round_seq                   = 0U;
  pack->round_first                 = pebble_next_window_round( pack );
  pack->window_ran                  = 0;
  pack->round_ran                   = 0;
  pack->round_token_valid           = 0;
  pack->round_token                 = 0UL;
  pack->bitset_slowpath_cnt         = 0UL;
  pack->bitset_avail_min            = FD_PACK_BITSET_MAX;
  pack->slowpath_skip_blocked_cnt   = 0UL;
  pack->scan_id                     = 1UL;
  pack->cumulative_consumed         = 0UL;
  pack->pebble                      = 0;
  pack->round_id                    = 0U;
  pack->sched_status                = 0;
  pack->sched_skipped_cus_min       = ULONG_MAX;
  pack->change_cnt                  = 0UL;
  pack->noop_change_cnt             = ULONG_MAX;
  pack->noop_flags                  = 0;
  pack->noop_cus_lo                 = ULONG_MAX;
  pack->noop_cus_hi                 = 0UL;
  for( ulong i=0UL; i<FD_PACK_MAX_EXECLE_TILES; i++ ) pack->preexec_inflight[ i ] = ULONG_MAX;
  pack->preexec_inflight_cnt        = 0UL;
  pack->preexec_scheduled_cnt       = 0UL;
  pack->preexec_reverted_cnt        = 0UL;
  pack->pebble_change_seq           = 0U;
  pack->preexec_unchanged_cnt       = 0UL;
  pack->preexec_scan_aborted_cnt    = 0UL;
  pack->preexec_deadline_tick       = LONG_MAX;
  pack->preexec_cus_per_tick        = 0.;

  acct_blocklist_new( pack->acct_blocklist );
  int ins_failed = acct_blocklist_cnt>FD_PACK_ACCT_BLOCKLIST_MAX;
  for( ulong i=0UL; (!ins_failed) & (i<acct_blocklist_cnt); i++ ) {
    ins_failed |= acct_blocklist_key_inval( acct_blocklist[i] ) ||
                  (NULL==acct_blocklist_insert( pack->acct_blocklist, acct_blocklist[i] ));
  }
  if( FD_UNLIKELY( ins_failed ) ) {
    FD_LOG_WARNING(( "constructing the account blocklist failed.  Ensure the list contains no more than %lu "
                     "entries, and does not contain duplicates or the System Program (11...111)", FD_PACK_ACCT_BLOCKLIST_MAX ));
    return NULL;
  }

  trp_pool_new(  _pool,        pack_depth+extra_depth );

  fd_pack_ord_txn_t * pool = trp_pool_join( _pool );
  treap_seed( pool, pack_depth+extra_depth, fd_rng_ulong( rng ) );
  for( ulong i=0UL; i<pack_depth+extra_depth; i++ ) pool[i].root = FD_ORD_TXN_ROOT_FREE;

  (void)trp_pool_leave( pool );

  penalty_map_new( _penalty_map, lg_penalty_trp, fd_rng_ulong( rng ) );

  /* These treaps can have at most pack_depth elements at any moment,
     but they come from a pool of size pack_depth+extra_depth. */
  treap_new( (void*)pack->pending,         pack_depth+extra_depth );
  treap_new( (void*)pack->pending_bundles, pack_depth+extra_depth );
  for( ulong i=0UL; i<FD_PACK_PRE_ROTATION_BUNDLE_CAPACITY; i++ ) {
    treap_new( (void*)pack->pre_rotation_bundles[ i ].treap, pack_depth+extra_depth );
  }

  pack->pre_rotation_bundle_cnt = 0UL;
  pack->pre_rotation_seq        = 0UL;
  pack->rotation_end_ns         = 0L;
  pack->auction_running         = 0;

  pack->pending_smallest->cus         = ULONG_MAX;
  pack->pending_smallest->bytes       = ULONG_MAX;

  expq_new( _expq, pack_depth );

  FD_PACK_BITSET_CLEAR( pack->bitset_rw_in_use );
  FD_PACK_BITSET_CLEAR( pack->bitset_w_in_use  );

  acct_uses_new( _uses,        lg_uses_tbl_sz, fd_rng_ulong( rng ) );
  acct_uses_new( _bundle_temp, lg_bundle_temp, fd_rng_ulong( rng ) );

  wcost_map_new  ( _writer_cost, wcost_chain_cnt, fd_rng_ulong( rng ) );
  wcost_dlist_new( pack->written_list                                 );
  wcost_pool_new ( _written_lst, max_w_per_block                      );

  noncemap_new( _noncemap, nonce_chain_cnt, fd_rng_ulong( rng ) );

  sig2txn_new( _sig_map, sig_chain_cnt, fd_rng_ulong( rng ) );

  fd_pack_addr_use_t * use_by_bank     = (fd_pack_addr_use_t *)_use_by_bank;
  ulong *              use_by_bank_txn = (ulong *)_use_by_txn;
  for( ulong i=0UL; i<bank_tile_cnt; i++ ) {
    pack->use_by_bank    [i] = use_by_bank + i*(FD_TXN_ACCT_ADDR_MAX*max_txn_per_mblk+1UL);
    pack->use_by_bank_cnt[i] = 0UL;
    pack->use_by_bank_txn[i] = use_by_bank_txn + i*max_txn_per_mblk;
    pack->use_by_bank_txn[i][0] = 0UL;
  }
  for( ulong i=bank_tile_cnt; i<FD_PACK_MAX_EXECLE_TILES; i++ ) {
    pack->use_by_bank    [i] = NULL;
    pack->use_by_bank_cnt[i] = 0UL;
    pack->use_by_bank_txn[i] = NULL;
  }

  fd_histf_new( pack->txn_per_microblock, FD_MHIST_MIN( PACK, TXN_PER_MICROBLOCK ),
                                          FD_MHIST_MAX( PACK, TXN_PER_MICROBLOCK ) );

  fd_histf_new( pack->scheduled_cus_per_block, FD_MHIST_MIN( PACK, COST_SCHEDULED_PER_BLOCK ),
                                               FD_MHIST_MAX( PACK, COST_SCHEDULED_PER_BLOCK ) );
  fd_histf_new( pack->rebated_cus_per_block,   FD_MHIST_MIN( PACK, CU_REBATED_PER_BLOCK     ),
                                               FD_MHIST_MAX( PACK, CU_REBATED_PER_BLOCK     ) );
  fd_histf_new( pack->net_cus_per_block,       FD_MHIST_MIN( PACK, COST_NET_PER_BLOCK       ),
                                               FD_MHIST_MAX( PACK, COST_NET_PER_BLOCK       ) );
  fd_histf_new( pack->pct_cus_per_block,       FD_MHIST_MIN( PACK, COST_PER_BLOCK_PCT       ),
                                               FD_MHIST_MAX( PACK, COST_PER_BLOCK_PCT       ) );

  pack->compressed_slot_number = (ushort)(FD_PACK_SKIP_CNT+1);

  pack->bitset_avail[ 0 ] = FD_PACK_BITSET_SLOWPATH;
  for( ulong i=0UL; i<FD_PACK_BITSET_MAX; i++ ) pack->bitset_avail[ i+1UL ] = (ushort)i;
  pack->bitset_avail_cnt = FD_PACK_BITSET_MAX;

  bitset_map_new( _acct_bitset, lg_acct_in_trp, fd_rng_ulong( rng ) );

  fd_chkdup_new( pack->chkdup, rng );

  pack->bundle_meta = bundle_meta;

  /* PEBBLE */
  pack->park               = 0;
  treap_new( (void*)pack->parked, pack_depth+extra_depth );
  pack->park_node_max      = park_node_max;
  parkt_seed( (fd_pack_park_node_t *)_park_r, park_node_max, fd_rng_ulong( rng ) );
  parkt_seed( (fd_pack_park_node_t *)_park_w, park_node_max, fd_rng_ulong( rng ) );
  memset( _park_dmask, 0, (pack_depth+extra_depth)*sizeof(uint128) );
  pack->park_cand_cnt      = 0UL;
  pack->park_lazy_cnt      = 0UL;
  pack->park_lazy_dropped  = 0;
  treap_new( (void*)pack->dead, pack_depth+extra_depth ); /* PEBBLE */
  pack->dead_found_cnt     = 0UL;
  FD_PACK_BITSET_CLEAR( pack->park_wbits );
  pack->round_list_cnt     = 0UL;
  memset( pack->park_stats, 0, sizeof(fd_pebble_park_stats_t) );

  return mem;
}

fd_pebble_t *
fd_pebble_join( void * mem ) {
  FD_SCRATCH_ALLOC_INIT( l, mem );
  fd_pebble_t * pack  = FD_SCRATCH_ALLOC_APPEND( l, FD_PACK_ALIGN, sizeof(fd_pebble_t) );

  int enable_bundles = !!pack->bundle_meta_sz;
  ulong pack_depth             = pack->pack_depth;
  ulong extra_depth            = fd_ulong_if( enable_bundles, 1UL+2UL*FD_PACK_MAX_TXN_PER_BUNDLE, 1UL );
  ulong bank_tile_cnt          = pack->bank_tile_cnt;
  ulong max_txn_per_microblock = fd_ulong_max( pack->lim->max_txn_per_microblock,
                                               fd_ulong_if( enable_bundles, FD_PACK_MAX_TXN_PER_BUNDLE, 0UL ) );

  ulong max_acct_in_treap  = pack_depth * FD_TXN_ACCT_ADDR_MAX;
  ulong max_acct_in_flight = bank_tile_cnt * (FD_TXN_ACCT_ADDR_MAX * max_txn_per_microblock + 1UL);
  ulong max_txn_in_flight  = bank_tile_cnt * max_txn_per_microblock;
  ulong max_w_per_block    = fd_ulong_min( pack->lim->max_cost_per_block / FD_PACK_COST_PER_WRITABLE_ACCT,
                                           max_txn_per_microblock * pack->lim->max_microblocks_per_block * FD_TXN_ACCT_ADDR_MAX );
  ulong wcost_chain_cnt    = wcost_map_chain_cnt_est( max_w_per_block );
  ulong bundle_temp_accts  = fd_ulong_if( enable_bundles, FD_PACK_MAX_TXN_PER_BUNDLE*FD_TXN_ACCT_ADDR_MAX, 1UL );
  ulong sig_chain_cnt      = sig2txn_chain_cnt_est( pack_depth );
  ulong nonce_chain_cnt    = noncemap_chain_cnt_est( pack_depth );

  int lg_uses_tbl_sz = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*max_acct_in_flight                        ) );
  int lg_acct_in_trp = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*max_acct_in_treap                         ) );
  int lg_penalty_trp = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*max_acct_in_treap/PENALTY_TREAP_THRESHOLD ) );
  int lg_bundle_temp = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*bundle_temp_accts                         ) );


  pack->pool          = trp_pool_join(   FD_SCRATCH_ALLOC_APPEND( l, trp_pool_align(),   trp_pool_footprint   ( pack_depth+extra_depth  ) ) );
  pack->penalty_treaps= penalty_map_join(FD_SCRATCH_ALLOC_APPEND( l, penalty_map_align(),penalty_map_footprint( lg_penalty_trp          ) ) );
  pack->expiration_q  = expq_join    (   FD_SCRATCH_ALLOC_APPEND( l, expq_align(),       expq_footprint       ( pack_depth              ) ) );
  pack->acct_in_use   = acct_uses_join(  FD_SCRATCH_ALLOC_APPEND( l, acct_uses_align(),  acct_uses_footprint  ( lg_uses_tbl_sz          ) ) );
  pack->writer_costs  = wcost_map_join(  FD_SCRATCH_ALLOC_APPEND( l, wcost_map_align(),  wcost_map_footprint  ( wcost_chain_cnt         ) ) );
  pack->writers       = wcost_pool_join( FD_SCRATCH_ALLOC_APPEND( l, wcost_pool_align(), wcost_pool_footprint( max_w_per_block          ) ) );
  pack->noncemap      = noncemap_join(   FD_SCRATCH_ALLOC_APPEND( l, noncemap_align(),   noncemap_footprint   ( nonce_chain_cnt         ) ) );
  pack->signature_map = sig2txn_join(    FD_SCRATCH_ALLOC_APPEND( l, sig2txn_align(),    sig2txn_footprint    ( sig_chain_cnt           ) ) );
  pack->bundle_temp_map=acct_uses_join(  FD_SCRATCH_ALLOC_APPEND( l, acct_uses_align(),  acct_uses_footprint  ( lg_bundle_temp          ) ) );
  /* */                                  FD_SCRATCH_ALLOC_APPEND( l, 32UL,               sizeof(fd_pack_addr_use_t)*max_acct_in_flight      );
  /* */                                  FD_SCRATCH_ALLOC_APPEND( l, 32UL,               sizeof(ulong)*max_txn_in_flight                    );
  pack->acct_to_bitset= bitset_map_join( FD_SCRATCH_ALLOC_APPEND( l, bitset_map_align(), bitset_map_footprint( lg_acct_in_trp           ) ) );
  /* */                                  FD_SCRATCH_ALLOC_APPEND( l, 64UL,               (pack_depth+extra_depth)*pack->bundle_meta_sz      );

  /* PEBBLE */
  pack->park_rnodes   = (fd_pack_park_node_t *)FD_SCRATCH_ALLOC_APPEND( l, 64UL, pack->park_node_max*sizeof(fd_pack_park_node_t) );
  pack->park_wnodes   = (fd_pack_park_node_t *)FD_SCRATCH_ALLOC_APPEND( l, 64UL, pack->park_node_max*sizeof(fd_pack_park_node_t) );
  pack->park_cand     = (ushort *)             FD_SCRATCH_ALLOC_APPEND( l, 64UL, (pack_depth+extra_depth)*sizeof(ushort)          );
  pack->dead_found    = (ushort *)             FD_SCRATCH_ALLOC_APPEND( l, 64UL, (pack_depth+extra_depth)*sizeof(ushort)          );
  pack->park_dmask    = (uint128 *)            FD_SCRATCH_ALLOC_APPEND( l, 64UL, (pack_depth+extra_depth)*sizeof(uint128)         );
  pack->round_list    = (ushort *)             FD_SCRATCH_ALLOC_APPEND( l, 64UL, (pack_depth+extra_depth)*sizeof(ushort)          );

  wcost_dlist_join( pack->written_list );

  FD_MGAUGE_SET( PACK, TXN_PENDING_CAPACITY, pack->pack_depth );
  memset( pack->top_writers, 0, sizeof(pack->top_writers) );

  return pack;
}


/* Returns 0 on failure, 1 on success. */
static int
fd_pack_estimate_rewards_and_compute( fd_txn_e_t             * txne,
                                      fd_pack_ord_txn_t      * out,
                                      fd_pack_limits_t const * lim ) {
  fd_txn_t * txn = TXN(txne->txnp);
  ulong sig_rewards = FD_PACK_FEE_PER_SIGNATURE * txn->signature_cnt; /* Easily in [5000, 635000] */

  ulong requested_execution_cus;
  ulong priority_rewards;
  ulong precompile_sigs;
  ulong requested_loaded_accounts_data_cost;
  ulong allocated_data;
  ulong cost_estimate = fd_pack_compute_cost( txn, txne->txnp->payload, &requested_execution_cus, &priority_rewards, &precompile_sigs, &requested_loaded_accounts_data_cost, &allocated_data );

  if( FD_UNLIKELY( !cost_estimate ) ) return 0;

  sig_rewards += FD_PACK_FEE_PER_SIGNATURE * precompile_sigs;
  sig_rewards = sig_rewards * FD_PACK_TXN_FEE_BURN_PCT / 100UL;

  /* No fancy CU estimation in this version of pack
  for( ulong i=0UL; i<(ulong)txn->instr_cnt; i++ ) {
    uchar prog_id_idx = txn->instr[ i ].program_id;
    fd_acct_addr_t const * acct_addr = fd_txn_get_acct_addrs( txn, txnp->payload ) + (ulong)prog_id_idx;
  }
  */
  out->rewards                              = (priority_rewards < (UINT_MAX - sig_rewards)) ? (uint)(sig_rewards + priority_rewards) : UINT_MAX;
  out->compute_est                          = (uint)cost_estimate;
  out->prio_cost                            = (uint)cost_estimate; /* PEBBLE: see fd_pebble_insert_txn_fini */
  out->txn->pack_cu.requested_exec_plus_acct_data_cus = (uint)(requested_execution_cus + requested_loaded_accounts_data_cost);
  out->txn->pack_cu.non_execution_cus       = (uint)(cost_estimate - requested_execution_cus - requested_loaded_accounts_data_cost);
  out->txn->pack_alloc                      = (uint)allocated_data;

  /* If a transaction allocates a lot, we want to treat it as if it
     requests more CUs.  However, we use compute_est in the block
     limit calculations, so we can't touch it.  To have the same
     effect, we decrease rewards.
     divisor is 1 unless
            allocated_data                       cost_estimate
      ----------------------------    >=       ------------------
      max_allocated_data_per_block             max_cost_per_block

     0       <=allocated_data      <=20 * 1024^2
     50*10^6 <= max_cost_per_block < 2^32
     1020    <= cost_estimate      < 1.6 * 10^6
     50*10^6 <= max_allocated_data_per_block <= 100 * 1000^2
                (changes with the slot time duration)
     So the numerator (<2^57) and denominator (<2^48) can't overflow.
     Both cost_estimate and max_allocated_data_per_block non-zero,
     so the denominator is never zero.
     */
  ulong divisor = 1UL + (allocated_data * lim->max_cost_per_block) / (cost_estimate * lim->max_allocated_data_per_block);
  out->rewards /= (uint)divisor;

  return 1;
}

/* Returns 0 on failure, 1 if not a durable nonce transaction, and 2 if
   it is.  FIXME: These return codes are set to harmonize with
   estimate_rewards_and_compute but -1/0/1 makes a lot more sense to me.
   */
static int
fd_pack_validate_durable_nonce( fd_txn_e_t * txne ) {
  fd_txn_t const * txn = TXN(txne->txnp);

  /* First instruction invokes system program with 4 bytes of
     instruction data with the little-endian value 4.  It also has 3
     accounts: the nonce account, recent blockhashes sysvar, and the
     nonce authority.  It seems like technically the nonce authority may
     not need to be passed in, but we disallow that.  We also allow
     trailing data and trailing accounts.  We want to organize the
     checks somewhat to minimize cache misses. */
  if( FD_UNLIKELY( txn->instr_cnt==0            ) ) return 1;
  if( FD_UNLIKELY( txn->instr[ 0 ].data_sz<4UL  ) ) return 1;
  if( FD_UNLIKELY( txn->instr[ 0 ].acct_cnt<3UL ) ) return 1; /* It seems like technically 2 is allowed, but never used */
  if( FD_LIKELY  ( fd_uint_load_4( txne->txnp->payload + txn->instr[ 0 ].data_off )!=4U ) ) return 1;
  /* The program has to be a static account */
  fd_acct_addr_t const * accts = fd_txn_get_acct_addrs( txn, txne->txnp->payload );
  if( FD_UNLIKELY( !fd_memeq( accts[ txn->instr[ 0 ].program_id ].b, null_addr.b, 32UL       ) ) ) return 1;
  /* SIMD-0242 requires the nonce account to be static. */
  if( FD_UNLIKELY( txne->txnp->payload[ txn->instr[ 0 ].acct_off ]>=txn->acct_addr_cnt ) ) return 1;
  if( FD_UNLIKELY( !fd_txn_is_writable( txn, txne->txnp->payload[ txn->instr[ 0 ].acct_off ] ) ) ) return 1;
  if( FD_UNLIKELY( !fd_txn_is_signer( txn, txne->txnp->payload[ txn->instr[ 0 ].acct_off+2 ] ) ) ) return 0;
  /* We could check recent blockhash, but it's not necessary */
  return 2;
}

/* Can the fee payer afford to pay a transaction with the specified
   price?  Returns 1 if so, 0 otherwise.  This is just a stub that
   always returns 1 for now, and the real check is deferred to the bank
   tile.  In general, this function can't be totally accurate, because
   the transactions immediately prior to this one can affect the balance
   of this fee payer, but a simple check here may be helpful for
   reducing spam. */
static int
fd_pack_can_fee_payer_afford( fd_acct_addr_t const * acct_addr,
                              ulong                  price /* in lamports */) {
  (void)acct_addr;
  (void)price;
  return 1;
}





fd_txn_e_t *
fd_pebble_insert_txn_init( fd_pebble_t * pack ) {
  fd_pack_ord_txn_t * ord = trp_pool_ele_acquire( pack->pool );
  /* fini clears the bitsets; nothing on the way there touches those
     lines and a just-evicted element has them cold.  The two sets are
     adjacent and span at most two lines, whatever the bitset mode. */
  __builtin_prefetch( &ord->rw_bitset,                                         1, 3 );
  __builtin_prefetch( (uchar const *)&ord->w_bitset+sizeof(ord->w_bitset)-1UL, 1, 3 );
  return ord->txn_e;
}
void         fd_pebble_insert_txn_cancel( fd_pebble_t * pack, fd_txn_e_t * txn ) { trp_pool_ele_release( pack->pool, (fd_pack_ord_txn_t*)txn ); }

#define REJECT( reason ) do {                                       \
                           trp_pool_ele_release( pack->pool, ord ); \
                           return FD_PACK_INSERT_REJECT_ ## reason; \
                         } while( 0 )

/* These require txn, accts, and alt to be defined as per usual */
#define ACCT_IDX_TO_PTR( idx ) (__extension__( {                                               \
      ulong __idx = (ulong)(idx);                                                              \
      ulong __imm = fd_txn_account_cnt( txn, FD_TXN_ACCT_CAT_IMM );                            \
      __idx<__imm ? accts+__idx : alt+(__idx-__imm);                                           \
      }))
#define ACCT_ITER_TO_PTR( iter ) ACCT_IDX_TO_PTR( fd_txn_acct_iter_idx( iter ) )


/* Tries to find the worst transaction in any treap in pack.  If that
   transaction's score is worse than or equal to threshold_score, it
   initiates a delete and returns the number of deleted transactions
   (potentially more than 1 for a bundle).  If it's higher than
   threshold_score, it returns 0.  To force this function to delete the
   worst transaction if there are any eligible ones, pass FLT_MAX as
   threshold_score. */
static inline ulong
delete_worst( fd_pebble_t * pack,
              float       threshold_score ) {
  /* If the tree is full, we want to see if this is better than the
     worst element in the pool before inserting.  If the new transaction
     is better than that one, we'll delete it and insert the new
     transaction. Otherwise, we'll throw away this transaction.

     We want to bias the definition of "worst" here to provide better
     quality of service.  For example, if the pool is filled with
     transactions that all write to the same account, we want to bias
     towards treating one of those transactions as the worst, even if
     they pay slightly higher fees per computer unit, since we know we
     won't actually be able to schedule them all.

     This is a tricky task, however.  All our notions of priority and
     better/worse are based on static information about the transaction,
     and there's not an easy way to take into account global
     information, for example, how many other transactions contend with
     this one.  One idea is to build a heap (not a treap, since we only
     need pop-min, insert, and delete) with one element for each element
     in the pool, with a "delete me" score that's related but not
     identical to the normal score.  This would allow building in some
     global information.  The downside is that the global information
     that gets integrated is static.  E.g. if you bias a transaction's
     "delete me" score to make it more likely to be deleted because
     there are many conflicting transactions in the pool, the score
     stays biased, even if the global conditions change (unless you come
     up with some complicated re-scoring scheme).  This can work, since
     when the pool is full, the global bias factors are unlikely to
     change significantly at the relevant timescales.

     However, rather than this, we implement a simpler probabilistic
     scheme.  We'll sample M transactions, find the worst transaction in
     each of the M treaps, compute a "delete me" score for those <= M
     transactions, and delete the worst.  If one penalty treap is
     starting to get big, then it becomes very likely that the random
     sample will find it and choose to delete a transaction from it.

     The exact formula for the "delete me" score should be the matter of
     some more intense quantitative research.  For now, we'll just use
     this:

     Treap with N transactions        Scale Factor
     Pending                      1.0
     Next auction                 same as pending
     Penalty treap                1.0 at <= 100 transactions, then sqrt(100/N)
     Pending bundles              inf (since the rewards value is fudged)

     We'll also use M=8.
     PEBBLE: the score uses prio_cost, consistent with the order of the
     treaps. */

  float worst_score = FLT_MAX;
  fd_pack_ord_txn_t * worst = NULL;
  uint  pool_max = (uint)trp_pool_max( pack->pool );
  ulong samples[ 8UL ];
  for( ulong i=0UL; i<8UL; i++ ) {
    /* Roll all 8 first so the root loads (8 cold lines) overlap */
    samples[ i ] = fd_rng_uint_roll( pack->rng, pool_max );
    __builtin_prefetch( &pack->pool[ samples[ i ] ].root, 0, 3 );
  }
  for( ulong i=0UL; i<8UL; i++ ) {
    ulong sample_i = samples[ i ];

    fd_pack_ord_txn_t * sample = &pack->pool[ sample_i ];
    /* Presumably if we're calling this, the pool is almost entirely
       full, so the probability of choosing a free one is small.  If
       it does happen, find the first one that isn't free. */
    while( FD_UNLIKELY( sample->root==FD_ORD_TXN_ROOT_FREE ) ) sample = &pack->pool[ (++sample_i)%pool_max ];

    int       root_idx   = sample->root;
    float     multiplier = 0.0f; /* The smaller this is, the more biased we'll be to deleting it */
    treap_t * treap;
    switch( root_idx & FD_ORD_TXN_ROOT_TAG_MASK ) {
      default:
      case FD_ORD_TXN_ROOT_FREE: {
        FD_LOG_CRIT(( "Double free detected" ));
        return ULONG_MAX; /* Can't be hit */
      }
      case FD_ORD_TXN_ROOT_PENDING: {
        treap = pack->pending;
        multiplier = 1.0f;
        break;
      }
      case FD_ORD_TXN_ROOT_PENDING_BUNDLE: {
        /* We don't have a way to tell how much these actually pay in
           rewards, so we just assume they are very high. */
        treap = pack->pending_bundles;
        /* We cap rewards at UINT_MAX lamports for estimation, and min
           CUs is about 1000, which means rewards/compute < 5e6.
           FLT_MAX is around 3e38. That means, 1e20*rewards/compute is
           much less than FLT_MAX, so we won't have any issues with
           overflow.  On the other hand, if rewards==1 lamport and
           compute is 2 million CUs, 1e20*1/2e6 is still higher than any
           normal transaction. */
        multiplier = 1e20f;
        break;
      }
      case FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE( 0 ): {
        treap      = pack->pre_rotation_bundles[ FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE_IDX( root_idx ) ].treap;
        multiplier = 1e20f;
        break;
      }

      /* PEBBLE */
      case FD_ORD_TXN_ROOT_PARKED: {
        treap      = pack->parked;
        multiplier = 1.0f;
        break;
      }
      case FD_ORD_TXN_ROOT_DEAD: {
        treap      = pack->dead;
        multiplier = 1.0f;
        break;
      }
      case FD_ORD_TXN_ROOT_PREEXEC_INFLIGHT: {
        /* preexec: never evicted, see fd_pebble_preexec_complete */
        continue;
      }

      case FD_ORD_TXN_ROOT_PENALTY( 0 ): {
        fd_txn_t * txn = TXN( sample->txn );
        fd_acct_addr_t const * accts   = fd_txn_get_acct_addrs( txn, sample->txn->payload );
        fd_acct_addr_t const * alt     = sample->txn_e->alt_accts;
        fd_acct_addr_t penalty_acct = *ACCT_IDX_TO_PTR( FD_ORD_TXN_ROOT_PENALTY_ACCT_IDX( root_idx ) );
        fd_pack_penalty_treap_t * q = penalty_map_query( pack->penalty_treaps, penalty_acct, NULL );
        FD_TEST( q );
        ulong cnt = treap_ele_cnt( q->penalty_treap );
        treap = q->penalty_treap;

        multiplier = sqrtf( 100.0f / (float)fd_ulong_max( 100UL, cnt ) );
        break;
      }
    }
    /* Get the worst from the sampled treap */
    treap_fwd_iter_t _cur=treap_fwd_iter_init( treap, pack->pool );
    FD_TEST( !treap_fwd_iter_done( _cur ) ); /* It can't be empty because we just sampled an element from it. */
    sample = treap_fwd_iter_ele( _cur, pack->pool );
    /* PEBBLE: pending, parked and dead together are what pending is
       without parking and dead. */
    if( FD_UNLIKELY( (treap==pack->pending) | (treap==pack->parked) | (treap==pack->dead) ) ) {
      treap_t * all[ 3 ] = { pack->pending, pack->parked, pack->dead };
      for( ulong j=0UL; j<3UL; j++ ) {
        treap_fwd_iter_t o = treap_fwd_iter_init( all[ j ], pack->pool );
        if( !treap_fwd_iter_done( o ) && COMPARE_WORSE_TOTAL( pack->pool+o, sample ) ) sample = pack->pool+o;
      }
    }

    float score = multiplier * (float)sample->rewards / (float)sample->prio_cost;
    worst = fd_ptr_if( score<worst_score, sample, worst );
    worst_score = fd_float_if( worst_score<score, worst_score, score );
  }

  if( FD_UNLIKELY( !worst                      ) ) return 0;
  if( FD_UNLIKELY( threshold_score<worst_score ) ) return 0;

  /* The next eviction most likely takes worst's in-order successor;
     warm what delete_transaction reads of it: the treap node, the
     payload's account addresses, the metadata and the parsed txn. */
  treap_fwd_iter_t nxt = treap_fwd_iter_next( (treap_fwd_iter_t)treap_idx_fast( worst, pack->pool ), pack->pool );
  if( FD_LIKELY( !treap_fwd_iter_done( nxt ) ) ) {
    fd_pack_ord_txn_t const * n = pack->pool + nxt;
    __builtin_prefetch( &n->root,              0, 3 );
    __builtin_prefetch( &n->rewards,           0, 3 );
    __builtin_prefetch( n->txn->payload+ 64UL, 0, 3 );
    __builtin_prefetch( n->txn->payload+128UL, 0, 3 );
    __builtin_prefetch( &n->txn->payload_sz,   0, 3 );
    __builtin_prefetch( TXN( n->txn ),         0, 3 );
  }

  return delete_transaction( pack, worst, 1, 1 );
}

/* PEBBLE: round ids are never 0, and never have PREEXEC_GAP_BIT (see
   preexec_gap_id).  */
#define PREEXEC_GAP_BIT (1U<<31)

static inline uint
pebble_round_id_next( uint id ) {
  return fd_uint_if( id>=PREEXEC_GAP_BIT-1U, 1U, id+1U );
}

/* PEBBLE one round: pebble_round_over is called to test if the
   only round a transaction takes part in is over.  This round is the
   next one to run when the transaction is inserted, which the pack
   tile does not do during a round.  So the round is not over iff it is
   the next to run, or it is ongoing.
   PEBBLE first round: between two blocks, round_first is the one after
   the next.  It becomes the next one if the next block starts a window.
   If not, the transaction is too late, and this returns 1 as it should.
   Must not be called for these transactions between two blocks. */
static inline int
pebble_round_over( fd_pebble_t const * pack,
                   uint              round ) {
  return !( ( round==pebble_round_seq_next( pack->round_seq ) ) |
            ( (round==pack->round_seq) & pack->round_ran ) );
}

/* PEBBLE one round: pebble_round_run is called when the ongoing round
   runs (see round_seq), once per round. */
static inline void
pebble_round_run( fd_pebble_t * pack ) {
  pack->round_seq   = pebble_round_seq_next( pack->round_seq );
  pack->round_ran   = 1;
  pack->window_ran  = 1;  /* PEBBLE first round */
  pack->round_first = 0U; /* PEBBLE first round */
}

/* PEBBLE one round: round_list_remove removes ord from round_list if it
   is listed, moving the last entry to its place.  Called where a
   transaction leaves the pool. */
static inline void
round_list_remove( fd_pebble_t         * pack,
                   fd_pack_ord_txn_t * ord ) {
  ulong i = ord->pebble_round_idx;
  if( FD_LIKELY( i==USHORT_MAX ) ) return;
  ushort last = pack->round_list[ --pack->round_list_cnt ];
  pack->round_list[ i ]               = last;
  pack->pool[ last ].pebble_round_idx = (ushort)i;
  ord->pebble_round_idx               = USHORT_MAX;
}

static inline int
validate_transaction( fd_pebble_t               * pack,
                      fd_pack_ord_txn_t       * ord,
                      fd_txn_t          const * txn,
                      fd_acct_addr_t    const * accts,
                      fd_acct_addr_t    const * alt,
                      int                       check_bundle_blacklist,
                      int                       in_bundle ) { /* PEBBLE one round */
  int writes_to_sysvar    = 0;
  int writes_one_round    = 0; /* PEBBLE, or the first round account */
  int writes_round        = 0; /* PEBBLE round marker */
  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
    writes_to_sysvar |= fd_pebble_unwritable_contains( ACCT_ITER_TO_PTR( iter ) );
    writes_one_round |= pebble_is_one_round_acct( ACCT_ITER_TO_PTR( iter ) );
    writes_one_round |= pebble_is_first_round_acct( ACCT_ITER_TO_PTR( iter ) );
    writes_round     |= fd_pack_round_acct_has_prefix( ACCT_ITER_TO_PTR( iter )->b );
  }

  int bundle_blacklist = 0;
  int acct_blocklist   = 0;
  int one_round        = 0; /* PEBBLE  */
  int first_round      = 0; /* PEBBLE first round */
  int names_round      = 0; /* PEBBLE round marker */
  int round_stale      = !pack->round_token_valid;
  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_ALL );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
    one_round        |= pebble_is_one_round_acct( ACCT_ITER_TO_PTR( iter ) );
    first_round      |= pebble_is_first_round_acct( ACCT_ITER_TO_PTR( iter ) );
    int is_round      = fd_pack_round_acct_has_prefix( ACCT_ITER_TO_PTR( iter )->b );
    names_round      |= is_round;
    round_stale      |= is_round && fd_pack_round_acct_token( ACCT_ITER_TO_PTR( iter )->b )!=pack->round_token;
    bundle_blacklist |= (3==fd_pack_tip_prog_check_blacklist( ACCT_ITER_TO_PTR( iter ) ));
    /* querying for the inval key is a violation of the fd_map
       contract, even though it's actually fine... */
    acct_blocklist   |= (!acct_blocklist_key_inval( *ACCT_ITER_TO_PTR( iter ) )) &&
                        !!acct_blocklist_query( pack->acct_blocklist, *ACCT_ITER_TO_PTR( iter ), NULL );
  }

  fd_chkdup_t * chkdup = pack->chkdup;
  ulong imm_cnt = fd_txn_account_cnt( txn, FD_TXN_ACCT_CAT_IMM );
  ulong alt_cnt = fd_txn_account_cnt( txn, FD_TXN_ACCT_CAT_ALT );

  /* Throw out transactions ... */
  /*           ... that are unfunded */
  if( FD_UNLIKELY( !fd_pack_can_fee_payer_afford( accts, ord->rewards    ) ) ) return FD_PACK_INSERT_REJECT_UNAFFORDABLE;
  /*           ... that are so big they'll never run */
  if( FD_UNLIKELY( ord->compute_est >= pack->lim->max_cost_per_block       ) ) return FD_PACK_INSERT_REJECT_TOO_LARGE;
  /*           ... that load too many accounts */
  ulong acct_lock_limit = fd_ulong_if( txn->transaction_version==FD_TXN_V1, pack->lim->max_v1_account_locks, MAX_TX_ACCOUNT_LOCKS_V0 );
  if( FD_UNLIKELY( fd_txn_account_cnt( txn, FD_TXN_ACCT_CAT_ALL )>acct_lock_limit ) ) return FD_PACK_INSERT_REJECT_ACCOUNT_CNT;
  /*           ... that duplicate an account address */
  if( FD_UNLIKELY( fd_chkdup_check( chkdup, accts, imm_cnt, alt, alt_cnt ) ) ) return FD_PACK_INSERT_REJECT_DUPLICATE_ACCT;
  /*           ... PEBBLE: that write the one round account or the first
                   round account, which fd_pebble_unwritable_contains
                   covers too, so before the sysvars to return a
                   meaningful error code */
  if( FD_UNLIKELY( writes_one_round                                        ) ) return FD_PACK_INSERT_REJECT_ONE_ROUND_WRITABLE;
  /*           ... PEBBLE round marker: that write a round account,
                   which fd_pebble_unwritable_contains covers too, so
                   before the sysvars as well.  Reading one is fine:
                   that is how a transaction names a round. */
  if( FD_UNLIKELY( writes_round                                            ) ) return FD_PACK_INSERT_REJECT_ROUND_WRITABLE;
  /*           ... that try to write to a sysvar */
  if( FD_UNLIKELY( writes_to_sysvar                                        ) ) return FD_PACK_INSERT_REJECT_WRITES_SYSVAR;
  /*           ... that use an account that violates bundle rules */
  if( FD_UNLIKELY( bundle_blacklist & !!check_bundle_blacklist             ) ) return FD_PACK_INSERT_REJECT_BUNDLE_BLACKLIST;
  /*           ... PEBBLE: that read the one round account, the first
                   round account or a round account in a bundle, so that
                   round_list holds them all */
  if( FD_UNLIKELY( ( one_round | first_round | names_round ) & !!in_bundle ) ) return FD_PACK_INSERT_REJECT_BUNDLE_BLACKLIST;
  /*           ... PEBBLE round marker: that read a round account which
                   is not the one of the marker of the last round that
                   ran: the round that followed the one it names already
                   ran, or pack knows no round of that token.  Two round
                   accounts cannot both pass.  With the first round
                   account, only that one counts. */
  if( FD_UNLIKELY( names_round & round_stale & !first_round                ) ) return FD_PACK_INSERT_REJECT_EXPIRED;
  /*           ... PEBBLE first round: that want the first round of the
                   window, which already ran */
  if( FD_UNLIKELY( first_round & !pack->round_first                        ) ) return FD_PACK_INSERT_REJECT_EXPIRED;
  /*           ... that use a blocklisted account */
  if( FD_UNLIKELY( acct_blocklist                                          ) ) return FD_PACK_INSERT_REJECT_ACCT_BLOCKLIST;

  /* PEBBLE one round: it takes part in the next round to run only,
     which for a round account is the one that follows the round it
     names.  PEBBLE first round: or in round_first only.
     fd_pebble_insert_txn_fini lists it (see round_list). */
  ord->pebble_round      = fd_uint_if( one_round | names_round, pebble_round_seq_next( pack->round_seq ), 0U );
  if( FD_UNLIKELY( first_round ) ) ord->pebble_round = pack->round_first;
  ord->pebble_round_idx  = USHORT_MAX;
  return 0;
}



/* PEBBLE: bitset_assigned is called once q, the mapping of an account
   referenced so far by a single transaction (at pool index pool_idx,
   which the bit overwrote in q), was just given a bit because a second
   transaction references it.  If
   no bit was free, q->bit is FD_PACK_BITSET_SLOWPATH: the account's
   conflicts can then only be found on the slow path, so it sets the
   account's bit in the first instance's pebble_slowpath mask (the
   caller sets it in the new transaction's), which slow_block_txn and
   slow_blocked rely on.  It also updates the BitsetFreeLowWater and
   BitsetSlowpathAssigned metrics. */
static inline void
bitset_assigned( fd_pebble_t                     * pack,
                 fd_pack_bitset_acct_mapping_t * q,
                 ulong                           pool_idx ) {
  pack->bitset_avail_min = fd_ulong_min( pack->bitset_avail_min, pack->bitset_avail_cnt );
  if( FD_UNLIKELY( q->bit==FD_PACK_BITSET_SLOWPATH ) ) {
    pack->bitset_slowpath_cnt++;
    pack->pool[ pool_idx ].pebble_slowpath |= ((uint128)1)<<q->first_instance_idx;
  }
}

/* returns cumulative penalty "points", i.e. the sum of the populated
   section of penalties (which also tells the caller how much of the
   array is populated. */
static inline ulong
populate_bitsets( fd_pebble_t         * pack,
                  fd_pack_ord_txn_t * ord,
                  ushort              penalties  [ static FD_TXN_ACCT_ADDR_MAX ],
                  uchar               penalty_idx[ static FD_TXN_ACCT_ADDR_MAX ] ) {
  FD_PACK_BITSET_CLEAR( ord->rw_bitset );
  FD_PACK_BITSET_CLEAR( ord->w_bitset  );
  ord->pebble_slowpath = 0;

  fd_txn_t * txn   = TXN(ord->txn);
  uchar * payload  = ord->txn->payload;

  fd_acct_addr_t const * accts   = fd_txn_get_acct_addrs( txn, payload );
  fd_acct_addr_t const * alt     = ord->txn_e->alt_accts;

  ulong  cumulative_penalty = 0UL;
  ulong  penalty_i          = 0UL;

  /* Scheduling this transaction looks every account up in acct_in_use,
     whose slot for a fresh account is a cold line; warm them now. */
  {
    ulong uses_seed = acct_uses_seed( pack->acct_in_use );
    ulong uses_mask = acct_uses_slot_cnt( pack->acct_in_use )-1UL;
    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE|FD_TXN_ACCT_CAT_READONLY );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
      ulong slot = acct_uses_key_hash( *ACCT_ITER_TO_PTR( iter ), uses_seed ) & uses_mask;
      __builtin_prefetch( pack->acct_in_use+slot, 0, 2 );
    }
  }

  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
    fd_acct_addr_t acct = *ACCT_ITER_TO_PTR( iter );
    fd_pack_bitset_acct_mapping_t * q = bitset_map_query( pack->acct_to_bitset, acct, NULL );
    ulong ref_cnt = 0UL; /* the pre-increment ref_cnt */
    if( FD_UNLIKELY( q==NULL ) ) {
      q = bitset_map_insert( pack->acct_to_bitset, acct );
      q->penalty  = 0;
      q->bit      = FD_PACK_BITSET_FIRST_INSTANCE_WRITE; /* sets is_first=1, is_write=1 */
      q->pool_idx = (ushort)(ord - pack->pool);

      /* PEBBLE */
      q->first_instance_idx = (uchar)fd_txn_acct_iter_idx( iter );
      q->blocked_scan       = 0UL;
      parkt_new( q->park_r, pack->park_node_max );
      parkt_new( q->park_w, pack->park_node_max );
    } else if( FD_UNLIKELY( q->is_first ) ) {
      ushort is_write = q->is_write;
      ushort pool_idx = q->pool_idx;
      q->bit = 0x7FFFU & pack->bitset_avail[ pack->bitset_avail_cnt ];
      pack->bitset_avail_cnt = fd_ulong_if( !!pack->bitset_avail_cnt, pack->bitset_avail_cnt-1UL, 0UL );
      ref_cnt    = 1UL;
      q->ref_cnt = 2;

      /* PEBBLE */
      bitset_assigned( pack, q, pool_idx );
      /* The first instance may be a tracked writer */
      if( FD_UNLIKELY( parkt_ele_cnt( q->park_w ) ) ) FD_PACK_BITSET_SETN( pack->park_wbits, q->bit );

      FD_PACK_BITSET_SETN( pack->pool[ pool_idx ].rw_bitset, q->bit );
      if( is_write ) FD_PACK_BITSET_SETN( pack->pool[ pool_idx ].w_bitset, q->bit );
    } else {
      ref_cnt = q->ref_cnt++;
    }
    ord->pebble_slowpath |= fd_uint128_if( q->bit==FD_PACK_BITSET_SLOWPATH, ((uint128)1)<<fd_txn_acct_iter_idx( iter ), (uint128)0 ); /* PEBBLE */
    ulong penalty = fd_ulong_max( ref_cnt, PENALTY_TREAP_THRESHOLD )-PENALTY_TREAP_THRESHOLD;
    if( FD_UNLIKELY( penalty ) ) {
      penalties  [ penalty_i ] = (ushort)penalty;
      penalty_idx[ penalty_i ] = (uchar )fd_txn_acct_iter_idx( iter );
      penalty_i++;
      cumulative_penalty += penalty;
    }

    FD_PACK_BITSET_SETN( ord->rw_bitset, q->bit );
    FD_PACK_BITSET_SETN( ord->w_bitset , q->bit );
  }

  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {

    fd_acct_addr_t acct = *ACCT_ITER_TO_PTR( iter );
    if( FD_UNLIKELY( fd_pebble_unwritable_contains( &acct ) ) ) continue;

    fd_pack_bitset_acct_mapping_t * q = bitset_map_query( pack->acct_to_bitset, acct, NULL );
    if( FD_UNLIKELY( q==NULL ) ) {
      q = bitset_map_insert( pack->acct_to_bitset, acct );
      q->penalty  = 0;
      q->bit      = FD_PACK_BITSET_FIRST_INSTANCE; /* sets is_first=1, is_write=0 */
      q->pool_idx = (ushort)(ord - pack->pool);

      /* PEBBLE */
      q->first_instance_idx = (uchar)fd_txn_acct_iter_idx( iter );
      q->blocked_scan       = 0UL;
      parkt_new( q->park_r, pack->park_node_max );
      parkt_new( q->park_w, pack->park_node_max );
    } else if( FD_UNLIKELY( q->is_first ) ) {
      ushort is_write = q->is_write;
      ushort pool_idx = q->pool_idx;
      q->bit = 0x7FFFU & pack->bitset_avail[ pack->bitset_avail_cnt ];
      pack->bitset_avail_cnt = fd_ulong_if( !!pack->bitset_avail_cnt, pack->bitset_avail_cnt-1UL, 0UL );
      q->ref_cnt = 2;

      /* PEBBLE */
      bitset_assigned( pack, q, pool_idx );
      /* The first instance may be a tracked writer */
      if( FD_UNLIKELY( parkt_ele_cnt( q->park_w ) ) ) FD_PACK_BITSET_SETN( pack->park_wbits, q->bit );

      FD_PACK_BITSET_SETN( pack->pool[ pool_idx ].rw_bitset, q->bit );
      if( is_write ) FD_PACK_BITSET_SETN( pack->pool[ pool_idx ].w_bitset, q->bit );
    } else {
      q->ref_cnt++;
    }
    ord->pebble_slowpath |= fd_uint128_if( q->bit==FD_PACK_BITSET_SLOWPATH, ((uint128)1)<<fd_txn_acct_iter_idx( iter ), (uint128)0 ); /* PEBBLE */

    FD_PACK_BITSET_SETN( ord->rw_bitset, q->bit );
  }
  return cumulative_penalty;
}

/* PEBBLE SPECIFIC -----------------------------------------------------

   See fd_pebble.h.  A pending transaction x is dominated if a pending
   transaction y of higher priority (in the COMPARE_WORSE_TOTAL order)
   conflicts with it: y writes an account x references, or x writes an
   account y reads.  Per account, with the orderings of
   fd_pack_park_node_t, x is dominated through account a iff x writes a
   and is not the first of park_r, or x reads a and the best writer of a
   is better than x.

   Parked transactions are dominated, but a dominated transaction may
   be in pending: a scan skips it then, since what dominates it comes
   first, and is either scheduled or skipped, blocking its accounts, or
   is parked, which the scan checks (see park_dominated).  This bounds
   the parking work:
   - a writer is parked as soon as it is dominated through an account
     it writes: only the first of park_r of an account changes when a
     transaction enters or leaves the orderings, so this is O(1) per
     account;
   - a reader is parked through an account it reads once it is
     recorded there: its node of park_wnodes is in park_w, below the
     best writer (the first of park_w is always a writer).  It is
     recorded when it enters the orderings below a better writer, or
     after a scan that found it dominated (see park_lazy_record), and
     leaves when no writer above it remains.  A writer entering the
     orderings records no reader, and one leaving them visits only the
     readers recorded below it that it frees, each recorded once.  So
     the work is O(1) per account, amortized, however many readers an
     account has: a writer of a widely read account replaced again and
     again (a durable nonce transaction, say) costs as much as any
     other.
   "Tracked" transactions are the ones in the orderings: all of pending
   and parked. */

static inline int
park_tracked( fd_pebble_t const * pack, fd_pack_ord_txn_t const * ord ) {
  int tag = ord->root & FD_ORD_TXN_ROOT_TAG_MASK;
  return pack->park & ( (tag==FD_ORD_TXN_ROOT_PENDING) | (tag==FD_ORD_TXN_ROOT_PARKED) );
}

static inline void
park_move_to_parked( fd_pebble_t * pack, fd_pack_ord_txn_t * ord ) {
  treap_ele_remove( pack->pending, ord, pack->pool );
  ord->root = FD_ORD_TXN_ROOT_PARKED;
  treap_ele_insert( pack->parked,  ord, pack->pool );
  pack->park_stats->parks++;
  pack->park_stats->parked++;
  pack->change_cnt++;
}

static inline void
park_move_to_pending( fd_pebble_t * pack, fd_pack_ord_txn_t * ord ) {
  treap_ele_remove( pack->parked,  ord, pack->pool );
  ord->root = FD_ORD_TXN_ROOT_PENDING;
  treap_ele_insert( pack->pending, ord, pack->pool );
  pack->park_stats->unparks++;
  pack->park_stats->parked--;
  pack->change_cnt++;
}

/* park_demote parks ord if it is a tracked transaction of pending.
   The caller knows ord is dominated. */
static inline void
park_demote( fd_pebble_t * pack, fd_pack_ord_txn_t * ord ) {
  if( (ord->root & FD_ORD_TXN_ROOT_TAG_MASK)==FD_ORD_TXN_ROOT_PENDING ) park_move_to_parked( pack, ord );
}

/* park_cand_push queues the transaction at pool index ti for
   park_process_cands if it is parked and not queued yet. */
static inline void
park_cand_push( fd_pebble_t * pack, ulong ti ) {
  fd_pack_ord_txn_t * x = pack->pool + ti;
  if( (x->root & (FD_ORD_TXN_ROOT_TAG_MASK|FD_ORD_TXN_ROOT_CAND))!=FD_ORD_TXN_ROOT_PARKED ) return;
  x->root |= FD_ORD_TXN_ROOT_CAND;
  pack->park_cand[ pack->park_cand_cnt++ ] = (ushort)ti;
}

/* park_dmask_set notes that the transaction of node it is dominated
   through the account of that node, and parks it if it was in
   pending. */
static inline void
park_dmask_set( fd_pebble_t * pack, ulong it ) {
  pack->park_dmask[ it/FD_TXN_ACCT_ADDR_MAX ] |= ((uint128)1)<<(it%FD_TXN_ACCT_ADDR_MAX);
  park_demote( pack, pack->pool + it/FD_TXN_ACCT_ADDR_MAX );
}

/* park_dmask_clear notes that the transaction of node it is not
   dominated through the account of that node anymore, and queues it
   for park_process_cands if it is not dominated at all. */
static inline void
park_dmask_clear( fd_pebble_t * pack, ulong it ) {
  ulong ti = it/FD_TXN_ACCT_ADDR_MAX;
  uint128 m = pack->park_dmask[ ti ];
  uint128 b = ((uint128)1)<<(it%FD_TXN_ACCT_ADDR_MAX);
  pack->park_dmask[ ti ] = m & ~b;
  if( !(m & ~b) && !!(m & b) ) park_cand_push( pack, ti );
}

/* park_node_in returns 1 if node n of nodes is in treap t: going
   up from n, each parent points back to its child, up to the root of
   t.  Only used by fd_pebble_verify. */
static int
park_node_in( parkt_t             const * t,
              ulong                       n,
              fd_pack_park_node_t const * nodes,
              ulong                       node_max ) {
  for( ulong depth=0UL; depth<node_max; depth++ ) {
    ulong p = (ulong)nodes[ n ].parent;
    if( parkt_idx_is_null( p ) ) return n==(ulong)t->root;
    if( ((ulong)nodes[ p ].left!=n) & ((ulong)nodes[ p ].right!=n) ) return 0;
    n = p;
  }
  return 0;
}

/* park_dmask_compute returns the domination mask the tracked
   transaction ord must have (see park_dmask): for an account it
   writes, whether it is not the first of park_r; for an account it
   reads, whether it is recorded there.  It sets *err to the line of a
   failed check if the orderings are inconsistent with ord: a node
   missing from park_r or park_w, a reader recorded below no better
   writer, a first of park_w that is not a writer.  Only used by
   fd_pebble_verify, the masks are kept up to date by park_track,
   park_untrack and park_lazy_record. */
static uint128
park_dmask_compute( fd_pebble_t const * pack, fd_pack_ord_txn_t const * ord, int * err ) {
  fd_txn_t const *            txn   = TXN( ord->txn );
  fd_acct_addr_t const *      accts = fd_txn_get_acct_addrs( txn, ord->txn->payload );
  fd_acct_addr_t const *      alt   = ord->txn_e->alt_accts;
  fd_pack_park_node_t const * R     = pack->park_rnodes;
  fd_pack_park_node_t const * W     = pack->park_wnodes;
  ulong                       ti    = (ulong)(ord - pack->pool);
  ulong                       base  = ti*FD_TXN_ACCT_ADDR_MAX;
  uint128                     mask  = 0;
  ulong                       max   = pack->park_node_max;
  *err = 0;

  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
    ulong n = base+fd_txn_acct_iter_idx( iter );
    fd_pack_bitset_acct_mapping_t const * q = bitset_map_query( pack->acct_to_bitset, *ACCT_ITER_TO_PTR( iter ), NULL );
    if( FD_UNLIKELY( !(R[ n ].prio & 1U) || (W[ n ].prio & 3U)!=1U ) ) *err = __LINE__;
    if( FD_UNLIKELY( !park_node_in( q->park_r, n, R, max ) || !park_node_in( q->park_w, n, W, max ) ) ) *err = __LINE__;
    if( parkt_rev_iter_init( q->park_r, R )!=n ) mask |= ((uint128)1)<<fd_txn_acct_iter_idx( iter );
  }
  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
    fd_acct_addr_t const * acct = ACCT_ITER_TO_PTR( iter );
    if( FD_UNLIKELY( fd_pebble_unwritable_contains( acct ) ) ) continue;
    ulong n = base+fd_txn_acct_iter_idx( iter );
    fd_pack_bitset_acct_mapping_t const * q = bitset_map_query( pack->acct_to_bitset, *acct, NULL );
    if( FD_UNLIKELY( (R[ n ].prio & 1U) || (W[ n ].prio & 1U) || !park_node_in( q->park_r, n, R, max ) ) ) *err = __LINE__;
    ulong w1 = parkt_rev_iter_init( q->park_w, W );
    if( FD_UNLIKELY( !parkt_rev_iter_done( w1 ) && !(W[ w1 ].prio & 1U) ) ) *err = __LINE__;
    if( W[ n ].prio & 2U ) {
      mask |= ((uint128)1)<<fd_txn_acct_iter_idx( iter );
      if( FD_UNLIKELY( !park_node_in( q->park_w, n, W, max ) ) ) *err = __LINE__;
      if( FD_UNLIKELY( parkt_rev_iter_done( w1 ) ||
                       !park_worse( ord->rewards, ord->prio_cost, ti, W[ w1 ].rewards, W[ w1 ].prio_cost, w1/FD_TXN_ACCT_ADDR_MAX ) ) ) *err = __LINE__;
    }
  }
  return mask;
}

/* park_record records the reader node n of ord, which reads the
   account of q, as dominated through that account: n enters park_w,
   below the best writer of the account, which must be better than ord.
   The caller sets the bit of ord's mask. */
static inline void
park_record( fd_pebble_t                     * pack,
             fd_pack_bitset_acct_mapping_t * q,
             fd_pack_ord_txn_t const       * ord,
             ulong                           n ) {
  fd_pack_park_node_t * W = pack->park_wnodes;
  W[ n ].rewards   = ord->rewards;
  W[ n ].prio_cost = ord->prio_cost;
  W[ n ].prio      = (W[ n ].prio & ~3U) | 2U;
  parkt_idx_insert( q->park_w, n, W );
}

/* park_first_freed: the first of park_r of the account of q changed to
   a node that was not the first before.  If it is a writer, it is not
   dominated through this account anymore.  Returns the nodes visited. */
static inline ulong
park_first_freed( fd_pebble_t                           * pack,
                  fd_pack_bitset_acct_mapping_t const * q ) {
  fd_pack_park_node_t const * R = pack->park_rnodes;
  ulong top = parkt_rev_iter_init( q->park_r, R );
  if( parkt_rev_iter_done( top ) || !(R[ top ].prio & 1U) ) return 0UL;
  park_dmask_clear( pack, top );
  return 1UL;
}

/* park_track adds the transaction ord, whose accounts are in
   acct_to_bitset, to the orderings, sets its domination mask, and
   returns 1 if ord is dominated.  A reader is recorded through an
   account whose best writer is better.  A writer that ord makes
   dominated, the former first of park_r of an account, is parked if it
   was in pending.  The readers ord dominates as a writer are not
   recorded (see above). */
static int
park_track( fd_pebble_t * pack, fd_pack_ord_txn_t * ord ) {
  fd_txn_t const *       txn   = TXN( ord->txn );
  fd_acct_addr_t const * accts = fd_txn_get_acct_addrs( txn, ord->txn->payload );
  fd_acct_addr_t const * alt   = ord->txn_e->alt_accts;
  fd_pack_ord_txn_t    * pool  = pack->pool;
  fd_pack_park_node_t  * R     = pack->park_rnodes;
  fd_pack_park_node_t  * W     = pack->park_wnodes;
  ulong                  ti    = (ulong)(ord - pool);
  ulong                  base  = ti*FD_TXN_ACCT_ADDR_MAX;
  ulong                  walk  = 0UL;
  uint128                mask  = 0;

  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
    ulong n = base+fd_txn_acct_iter_idx( iter );
    fd_pack_bitset_acct_mapping_t * q = bitset_map_query( pack->acct_to_bitset, *ACCT_ITER_TO_PTR( iter ), NULL );
    R[ n ].rewards = ord->rewards; R[ n ].prio_cost = ord->prio_cost; R[ n ].prio |= 1U;
    W[ n ].rewards = ord->rewards; W[ n ].prio_cost = ord->prio_cost; W[ n ].prio = (W[ n ].prio & ~3U) | 1U;

    ulong top = parkt_rev_iter_init( q->park_r, R );
    parkt_idx_insert( q->park_r, n, R );
    parkt_idx_insert( q->park_w, n, W );
    FD_PACK_BITSET_SETN( pack->park_wbits, q->bit );
    /* ord is dominated through this account unless it is the first of
       park_r.  If it is, the former first, if a writer, is not the
       first anymore. */
    if( parkt_rev_iter_init( q->park_r, R )!=n ) {
      mask |= ((uint128)1)<<fd_txn_acct_iter_idx( iter );
    } else if( !parkt_rev_iter_done( top ) && (R[ top ].prio & 1U) ) {
      walk++;
      park_dmask_set( pack, top );
    }
  }
  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
    fd_acct_addr_t const * acct = ACCT_ITER_TO_PTR( iter );
    if( FD_UNLIKELY( fd_pebble_unwritable_contains( acct ) ) ) continue;
    ulong n = base+fd_txn_acct_iter_idx( iter );
    fd_pack_bitset_acct_mapping_t * q = bitset_map_query( pack->acct_to_bitset, *acct, NULL );
    R[ n ].rewards = ord->rewards; R[ n ].prio_cost = ord->prio_cost; R[ n ].prio &= ~1U;
    W[ n ].prio &= ~3U; /* not recorded */

    ulong top = parkt_rev_iter_init( q->park_r, R );
    parkt_idx_insert( q->park_r, n, R );
    /* The former first, if a writer, is not the first anymore */
    if( parkt_rev_iter_init( q->park_r, R )==n && !parkt_rev_iter_done( top ) && (R[ top ].prio & 1U) ) {
      walk++;
      park_dmask_set( pack, top );
    }

    /* Recorded below the best writer if it is better */
    ulong w1 = parkt_rev_iter_init( q->park_w, W );
    if( !parkt_rev_iter_done( w1 ) &&
        park_worse( ord->rewards, ord->prio_cost, ti, W[ w1 ].rewards, W[ w1 ].prio_cost, w1/FD_TXN_ACCT_ADDR_MAX ) ) {
      park_record( pack, q, ord, n );
      mask |= ((uint128)1)<<fd_txn_acct_iter_idx( iter );
    }
  }
  pack->park_dmask[ ti ] = mask;
  pack->park_stats->walk_nodes += walk;
  return !!mask;
}

/* park_untrack removes the tracked transaction ord from the orderings,
   while its accounts are still in acct_to_bitset, updates the
   domination masks of the transactions not dominated through some
   account a anymore, and queues the parked ones whose mask became 0
   (see park_process_cands).  These are:
   - if ord writes a and is the best writer of a: the readers recorded
     below it down to the next writer, which leave park_w,
   - if ord is the first of park_r of a: the next one, if a writer. */
static void
park_untrack( fd_pebble_t * pack, fd_pack_ord_txn_t const * ord ) {
  fd_txn_t const *       txn   = TXN( ord->txn );
  fd_acct_addr_t const * accts = fd_txn_get_acct_addrs( txn, ord->txn->payload );
  fd_acct_addr_t const * alt   = ord->txn_e->alt_accts;
  fd_pack_park_node_t  * R     = pack->park_rnodes;
  fd_pack_park_node_t  * W     = pack->park_wnodes;
  ulong                  ti    = (ulong)(ord - pack->pool);
  ulong                  base  = ti*FD_TXN_ACCT_ADDR_MAX;
  ulong                  walk  = 0UL;

  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
    ulong n = base+fd_txn_acct_iter_idx( iter );
    fd_pack_bitset_acct_mapping_t * q = bitset_map_query( pack->acct_to_bitset, *ACCT_ITER_TO_PTR( iter ), NULL );
    if( parkt_rev_iter_init( q->park_w, W )==n ) {
      ulong it = parkt_rev_iter_next( n, W );
      while( !parkt_rev_iter_done( it ) && !(W[ it ].prio & 1U) ) {
        ulong next = parkt_rev_iter_next( it, W );
        walk++;
        parkt_idx_remove( q->park_w, it, W );
        W[ it ].prio &= ~2U;
        park_dmask_clear( pack, it );
        it = next;
      }
    }
    int first = parkt_rev_iter_init( q->park_r, R )==n;
    parkt_idx_remove( q->park_r, n, R );
    parkt_idx_remove( q->park_w, n, W );
    if( !parkt_ele_cnt( q->park_w ) ) FD_PACK_BITSET_CLEARN( pack->park_wbits, q->bit ); /* no writer left */
    if( first ) walk += park_first_freed( pack, q );
  }
  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
    fd_acct_addr_t const * acct = ACCT_ITER_TO_PTR( iter );
    if( FD_UNLIKELY( fd_pebble_unwritable_contains( acct ) ) ) continue;
    ulong n = base+fd_txn_acct_iter_idx( iter );
    fd_pack_bitset_acct_mapping_t * q = bitset_map_query( pack->acct_to_bitset, *acct, NULL );
    int first = parkt_rev_iter_init( q->park_r, R )==n;
    parkt_idx_remove( q->park_r, n, R );
    if( W[ n ].prio & 2U ) {
      parkt_idx_remove( q->park_w, n, W );
      W[ n ].prio &= ~2U;
    }
    if( first ) walk += park_first_freed( pack, q );
  }
  pack->park_dmask[ ti ] = 0;
  pack->park_stats->walk_nodes += walk;
}

/* park_lazy_record: a scan found the pending transaction ord dominated
   through an account it reads, by a tracked writer of higher priority,
   skipped by the scan or parked (see fd_pebble_schedule_impl).  ord is
   recorded through each account it reads whose best writer is better,
   and parked.  It may have left pending since (deleted after the
   scan), or be recorded through no account if the writer left the
   orderings since: it then stays as it is.  This is no change for
   fd_pebble_unchanged, ord could not be scheduled. */
static void
park_lazy_record( fd_pebble_t * pack, fd_pack_ord_txn_t * ord ) {
  if( FD_UNLIKELY( (ord->root & FD_ORD_TXN_ROOT_TAG_MASK)!=FD_ORD_TXN_ROOT_PENDING ) ) return;
  fd_txn_t const *       txn   = TXN( ord->txn );
  fd_acct_addr_t const * accts = fd_txn_get_acct_addrs( txn, ord->txn->payload );
  fd_acct_addr_t const * alt   = ord->txn_e->alt_accts;
  fd_pack_park_node_t  * W     = pack->park_wnodes;
  ulong                  ti    = (ulong)(ord - pack->pool);
  ulong                  base  = ti*FD_TXN_ACCT_ADDR_MAX;
  uint128                mask  = 0;

  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
    fd_acct_addr_t const * acct = ACCT_ITER_TO_PTR( iter );
    if( FD_UNLIKELY( fd_pebble_unwritable_contains( acct ) ) ) continue;
    ulong n = base+fd_txn_acct_iter_idx( iter );
    fd_pack_bitset_acct_mapping_t * q = bitset_map_query( pack->acct_to_bitset, *acct, NULL );
    ulong w1 = parkt_rev_iter_init( q->park_w, W );
    if( !parkt_rev_iter_done( w1 ) &&
        park_worse( ord->rewards, ord->prio_cost, ti, W[ w1 ].rewards, W[ w1 ].prio_cost, w1/FD_TXN_ACCT_ADDR_MAX ) ) {
      park_record( pack, q, ord, n );
      mask |= ((uint128)1)<<fd_txn_acct_iter_idx( iter );
    }
  }
  if( FD_UNLIKELY( !mask ) ) return;
  pack->park_dmask[ ti ] = mask;
  treap_ele_remove( pack->pending, ord, pack->pool );
  ord->root = FD_ORD_TXN_ROOT_PARKED;
  treap_ele_insert( pack->parked,  ord, pack->pool );
  pack->park_stats->parks++;
  pack->park_stats->parked++;
  pack->park_stats->lazy++;
}

/* park_lazy_push queues ord, a pending transaction a scan skipped, for
   park_lazy_record, if there is room.  The next scans find the others
   again, so the call to fd_pebble_schedule_next_microblock does not count
   as scheduling nothing then (see fd_pebble_unchanged): one left
   pending may be dominated by a parked writer, whose deletion does not
   count as a change. */
static inline void
park_lazy_push( fd_pebble_t * pack, fd_pack_ord_txn_t const * ord ) {
  if( FD_LIKELY( pack->park_lazy_cnt<FD_PACK_PARK_LAZY_MAX ) ) pack->park_lazy[ pack->park_lazy_cnt++ ] = (ushort)(ord - pack->pool);
  else                                                          pack->park_lazy_dropped = 1;
}

/* park_dominated returns 1 if the pending tracked transaction ord
   reads an account whose best writer is better than it.  A scan
   looking at pending only calls it for the transactions with no
   conflict so far: such a writer is then parked, since a pending one
   would have been looked at first, and scheduled (the account is then
   in use) or skipped (blocking the account).  Without parking, that
   writer would have been looked at and skipped, blocking the account,
   so ord must be skipped too, and it can be recorded.  The accounts
   with a bit are looked up only if park_wbits says one of those ord
   reads has a writer. */
static int
park_dominated( fd_pebble_t const * pack, fd_pack_ord_txn_t const * ord ) {
  int   bits   = !FD_PACK_BITSET_INTERSECT_EXCEPT_EMPTY( ord->rw_bitset, pack->park_wbits, ord->w_bitset );
  uint128 slow_m = ord->pebble_slowpath;
  if( FD_LIKELY( !bits && !slow_m ) ) return 0;

  fd_txn_t const *            txn   = TXN( ord->txn );
  fd_acct_addr_t const *      accts = fd_txn_get_acct_addrs( txn, ord->txn->payload );
  fd_acct_addr_t const *      alt   = ord->txn_e->alt_accts;
  fd_pack_park_node_t const * W     = pack->park_wnodes;
  ulong                       ti    = (ulong)(ord - pack->pool);
  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
    if( !bits && !(slow_m & (((uint128)1)<<fd_txn_acct_iter_idx( iter ))) ) continue; /* only the ones without a bit */
    fd_acct_addr_t const * acct = ACCT_ITER_TO_PTR( iter );
    if( FD_UNLIKELY( fd_pebble_unwritable_contains( acct ) ) ) continue;
    fd_pack_bitset_acct_mapping_t const * q = bitset_map_query( pack->acct_to_bitset, *acct, NULL );
    ulong w1 = parkt_rev_iter_init( q->park_w, W );
    if( !parkt_rev_iter_done( w1 ) &&
        park_worse( ord->rewards, ord->prio_cost, ti, W[ w1 ].rewards, W[ w1 ].prio_cost, w1/FD_TXN_ACCT_ADDR_MAX ) ) return 1;
  }
  return 0;
}

/* park_process_cands unparks the queued transactions that are still
   not dominated (their mask is still 0). */
static void
park_process_cands( fd_pebble_t * pack ) {
  for( ulong i=0UL; i<pack->park_cand_cnt; i++ ) {
    fd_pack_ord_txn_t * x = pack->pool + pack->park_cand[ i ];
    if( (x->root & FD_ORD_TXN_ROOT_TAG_MASK)!=FD_ORD_TXN_ROOT_PARKED ) continue; /* left meanwhile */
    x->root &= ~FD_ORD_TXN_ROOT_CAND;
    pack->park_stats->candidates++;
    if( !pack->park_dmask[ pack->park_cand[ i ] ] ) park_move_to_pending( pack, x );
  }
  pack->park_cand_cnt = 0UL;
}

/* dead_insert moves ord, found by a scan to exceed a write cost or an
   alloc cost for the block (skip==compressed_slot_number), from pending
   or parked to dead.  No scan looks at it until the end of the block,
   so it blocks nothing.  It leaves the orderings: the transactions it
   dominated may be unparked (see park_process_cands). */
static void
dead_insert( fd_pebble_t * pack, fd_pack_ord_txn_t * ord ) {
  if( park_tracked( pack, ord ) ) park_untrack( pack, ord );
  if( (ord->root & FD_ORD_TXN_ROOT_TAG_MASK)==FD_ORD_TXN_ROOT_PARKED ) {
    treap_ele_remove( pack->parked,  ord, pack->pool );
    pack->park_stats->parked--;
  } else {
    treap_ele_remove( pack->pending, ord, pack->pool );
  }
  ord->root = FD_ORD_TXN_ROOT_DEAD;
  treap_ele_insert( pack->dead, ord, pack->pool );
}

/* dead_revive puts ord, just taken out of dead at the end of the
   block, back in pending, or in parked if it is dominated, as
   insert_txn does. */
static void
dead_revive( fd_pebble_t * pack, fd_pack_ord_txn_t * ord ) {
  ord->root = FD_ORD_TXN_ROOT_PENDING;
  pack->pending_smallest->cus   = fd_ulong_min( pack->pending_smallest->cus,   ord->compute_est      );
  pack->pending_smallest->bytes = fd_ulong_min( pack->pending_smallest->bytes, ord->txn->payload_sz );
  if( pack->park && park_track( pack, ord ) ) {
    ord->root = FD_ORD_TXN_ROOT_PARKED;
    treap_ele_insert( pack->parked, ord, pack->pool );
    pack->park_stats->parks++;
    pack->park_stats->parked++;
    return;
  }
  treap_ele_insert( pack->pending, ord, pack->pool );
}

/* park_full_regime returns 1 if the next scan of pending might have to
   look at the parked transactions too, see fd_pebble_schedule_impl.
   PEBBLE preexec: pre-execution scans always do, and they can happen
   whenever no round is ongoing.  A scan of pending that finds a
   tracked transaction exceeding the allocation left restarts as a full
   scan.  The transaction then goes to dead, unless transactions in
   flight could still give back their allocation: only then can it
   happen again in the next scans. */
static inline int
park_full_regime( fd_pebble_t const * pack ) {
  fd_pack_limits_t const * lim = pack->lim;
  return (pack->pebble & !pack->auction_running) |
         (lim->max_txn_per_microblock!=1UL) |
         (pack->cumulative_block_cost+FD_PACK_PARK_COST_MAX       >lim->max_cost_per_block          ) |
         ((pack->alloc_inflight_sum!=0UL) &
          (pack->alloc_consumed+FD_PACK_MAX_TXN_ALLOC             >lim->max_allocated_data_per_block)) |
         (pack->data_bytes_consumed  +FD_TXN_MTU+MICROBLOCK_DATA_OVERHEAD>lim->max_data_bytes_per_block);
}

/* preexec_gap_id returns the id of the ongoing gap between rounds
   (see pebble_lock_id): the id of the last round with PREEXEC_GAP_BIT
   set, which round ids never have. */

static inline uint
preexec_gap_id( fd_pebble_t const * pack ) {
  return pack->round_id | PREEXEC_GAP_BIT;
}

/* preexec_unchanged returns 1 if ord, which execle
   reverted when it was last pre-executed in this slot (see
   pebble_revert_slot), references no account whose data a committed
   transaction changed since.  Pre-executing it again would run on the
   same data, so it would most likely be reverted again (only lamports,
   owner and executable flags, which are not data changes for Pebble,
   may differ).  The accounts written in this block are all in
   writer_costs until the end of the block (a changed one is never
   removed by a rebate).  All the accounts of ord
   count, readonly ones included: their data may change its outcome.
   A transaction conflicting with ord runs strictly before or after it,
   so a change made by one running after it has a higher
   pebble_change_seq than pebble_revert_seq.
   No account has a pebble_change_seq above pack->pebble_change_seq,
   so nothing changed if pebble_revert_seq is pack->pebble_change_seq,
   and once the accounts were checked unchanged, pebble_revert_seq can
   be raised to it: the next calls are O(1) until a data change. */
static int
preexec_unchanged( fd_pebble_t   const * pack,
                   fd_pack_ord_txn_t * ord ) {
  if( FD_LIKELY( ord->pebble_revert_seq==pack->pebble_change_seq ) ) return 1;
  fd_txn_t const *       txn   = TXN(ord->txn);
  fd_acct_addr_t const * accts = fd_txn_get_acct_addrs( txn, ord->txn->payload );
  fd_acct_addr_t const * alt   = ord->txn_e->alt_accts;
  for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_ALL );
      iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
    fd_pack_wcost_ele_t const * w = wcost_map_ele_query_const( pack->writer_costs, ACCT_ITER_TO_PTR( iter ), NULL, pack->writers );
    if( FD_UNLIKELY( w && w->pebble_change_seq>ord->pebble_revert_seq ) ) return 0;
  }
  ord->pebble_revert_seq = pack->pebble_change_seq;
  return 1;
}

/* END OF PEBBLE SPECIFIC-------------------------------------------- */


/* PEBBLE: insert_change accounts for ord entering the orderings, as
   fd_pebble_unchanged sees them.  The last call to
   fd_pebble_schedule_next_microblock, which scheduled nothing, would
   schedule nothing either with a budget in [noop_cus_lo,noop_cus_hi).
   A scan with a budget below ord's CU estimate skips ord before
   looking at its accounts (the transactions skipped for their CUs block
   nothing, see fd_pebble_schedule_impl), so the same holds with ord in a
   budget in [noop_cus_lo,min(noop_cus_hi,compute_est)).  If ord fits
   in noop_cus_lo, that range is empty: it counts as a change.  Without
   Pebble, nothing reads these. */
static inline void
insert_change( fd_pebble_t * pack, fd_pack_ord_txn_t const * ord ) {
  pack->noop_cus_hi = fd_ulong_min( pack->noop_cus_hi, ord->compute_est );
}

/* insert_txn inserts ord in the treap it belongs to.  PEBBLE: never
   held for the next round, see auction_running. */
static void
insert_txn( fd_pebble_t         * pack,
            fd_pack_ord_txn_t * ord ) {
  fd_txn_t *             txn     = TXN( ord->txn );
  fd_acct_addr_t const * accts   = fd_txn_get_acct_addrs( txn, ord->txn->payload );
  fd_acct_addr_t const * alt     = ord->txn_e->alt_accts;

  /* Since the pool uses ushorts, the size of the pool is < USHORT_MAX.
     Each transaction can reference an account at most once, which means
     that the total number of references for an account is < USHORT_MAX.
     If these were ulongs, the array would be 768B, which is kind of a
     lot to zero out.*/
  ushort penalties[ FD_TXN_ACCT_ADDR_MAX ] = {0};
  uchar  penalty_idx[ FD_TXN_ACCT_ADDR_MAX ];
  ulong cumulative_penalty = populate_bitsets( pack, ord, penalties, penalty_idx );

  treap_t * insert_into = pack->pending;

  /* PEBBLE: no penalty treaps. */
  if( FD_UNLIKELY( cumulative_penalty && !pack->pebble ) ) { /* Optimize for high parallelism case */
    /* Compute a weighted random choice */
    ulong roll = (ulong)fd_rng_uint_roll( pack->rng, (uint)cumulative_penalty ); /* cumulative_penalty < USHORT_MAX*FD_TXN_ACCT_ADDR_MAX < UINT_MAX */
    ulong i = 0UL;
    /* Find the right one.  This can be done in O(log N), but I imagine
       N is normally so small that doesn't matter. */
    while( roll>=penalties[i] ) roll -= (ulong)penalties[i++];

    fd_acct_addr_t penalty_acct = *ACCT_IDX_TO_PTR( penalty_idx[i] );
    fd_pack_penalty_treap_t * q = penalty_map_query( pack->penalty_treaps, penalty_acct, NULL );
    if( FD_UNLIKELY( q==NULL ) ) {
      q = penalty_map_insert( pack->penalty_treaps, penalty_acct );
      treap_new( q->penalty_treap, trp_pool_max( pack->pool ) );
      bitset_map_query( pack->acct_to_bitset, penalty_acct, NULL )->penalty = 1;
    }
    insert_into = q->penalty_treap;
    ord->root = FD_ORD_TXN_ROOT_PENALTY( penalty_idx[i] );
  } else {
    ord->root = FD_ORD_TXN_ROOT_PENDING;

    pack->pending_smallest->cus   = fd_ulong_min( pack->pending_smallest->cus,   ord->compute_est      );
    pack->pending_smallest->bytes = fd_ulong_min( pack->pending_smallest->bytes, ord->txn->payload_sz );

    /* PEBBLE park: pending_smallest covers parked too, since full
       scans look at both.  A transaction parked right away, that parks
       no other one, changes nothing for a scan of pending (but it can
       be scheduled by a full scan). */
    if( pack->park ) {
      if( park_track( pack, ord ) ) {
        ord->root = FD_ORD_TXN_ROOT_PARKED;
        treap_ele_insert( pack->parked, ord, pack->pool );
        pack->park_stats->parks++;
        pack->park_stats->parked++;
        if( park_full_regime( pack ) ) insert_change( pack, ord );
        return;
      }
    }
  }

  treap_ele_insert( insert_into, ord, pack->pool );
  insert_change( pack, ord ); /* PEBBLE */
}

int
fd_pebble_insert_txn_fini( fd_pebble_t  * pack,
                           fd_txn_e_t * txne,
                           ulong        expires_at,
                           ulong      * delete_cnt ) {
  *delete_cnt = 0UL;

  fd_pack_ord_txn_t * ord = (fd_pack_ord_txn_t *)txne;

  fd_txn_t * txn   = TXN(txne->txnp);
  uchar * payload  = txne->txnp->payload;

  fd_acct_addr_t const * accts   = fd_txn_get_acct_addrs( txn, payload );
  fd_acct_addr_t const * alt     = ord->txn_e->alt_accts;

  int est_result = fd_pack_estimate_rewards_and_compute( txne, ord, pack->lim );
  if( FD_UNLIKELY( !est_result ) ) REJECT( ESTIMATION_FAIL );

  /* PEBBLE: transactions are sorted with
     FD_PACK_PEBBLE_COST_PER_WRITABLE_ACCT per writable account.  Must
     be done before the comparisons below (nonce replacement,
     delete_worst). */
  if( FD_LIKELY( pack->pebble ) ) {
    ulong w_cnt = fd_txn_account_cnt( txn, FD_TXN_ACCT_CAT_WRITABLE );
    ord->prio_cost = (uint)(ord->compute_est + w_cnt*(FD_PACK_PEBBLE_COST_PER_WRITABLE_ACCT-FD_PACK_COST_PER_WRITABLE_ACCT));
  }

  int nonce_result = fd_pack_validate_durable_nonce( txne );
  if( FD_UNLIKELY( !nonce_result ) ) REJECT( INVALID_NONCE );
  int is_durable_nonce = nonce_result==2;
  ord->txn->flags &= ~FD_TXN_P_FLAGS_DURABLE_NONCE;
  ord->txn->flags |= fd_uint_if( is_durable_nonce, FD_TXN_P_FLAGS_DURABLE_NONCE, 0U );

  int validation_result = validate_transaction( pack, ord, txn, accts, alt, !!pack->bundle_meta_sz, 0 );
  if( FD_UNLIKELY( validation_result ) ) {
    trp_pool_ele_release( pack->pool, ord );
    return validation_result;
  }

  /* Reject any transactions that have already expired */
  if( FD_UNLIKELY( (!is_durable_nonce) & (expires_at<pack->expire_before )) ) REJECT( EXPIRED          );

  ord->nonce_expires_at = fd_ulong_if( is_durable_nonce, expires_at, 0UL );

  int replaces = 0;
  /* If it's a durable nonce and we already have one, delete one or the
     other. */
  if( FD_UNLIKELY( is_durable_nonce ) ) {
    fd_pack_ord_txn_t * same_nonce = noncemap_ele_query( pack->noncemap, txne, NULL, pack->pool );
    if( FD_LIKELY( same_nonce ) ) { /* Seems like most nonce transactions are effectively duplicates */
      /* PEBBLE preexec: a transaction in flight can't be deleted */
      if( FD_LIKELY( same_nonce->root == FD_ORD_TXN_ROOT_PENDING_BUNDLE || (same_nonce->root & FD_ORD_TXN_ROOT_TAG_MASK) == FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE( 0 ) ||
            same_nonce->root == FD_ORD_TXN_ROOT_PREEXEC_INFLIGHT ||
            same_nonce->nonce_expires_at>expires_at ||
            (same_nonce->nonce_expires_at==expires_at && COMPARE_WORSE( ord, same_nonce ) ) ) ) REJECT( NONCE_PRIORITY );
      ulong _delete_cnt = delete_transaction( pack, same_nonce, 0, 0 ); /* Not a bundle, so delete_full_bundle is 0 */
      *delete_cnt += _delete_cnt;
      replaces = 1;
    }
    /* Replace the expires_at value with a synthetic one to give nonce
       transactions a finite lifetime. */
    expires_at = pack->expire_before + FD_PACK_NONCE_SYNTHETIC_LIFETIME;
  }

  ord->expires_at = expires_at;

  if( FD_UNLIKELY( pack->pending_txn_cnt == pack->pack_depth ) ) {
    float threshold_score = (float)ord->rewards/(float)ord->prio_cost; /* PEBBLE: use prio_cost instead of compute_est */
    ulong _delete_cnt = delete_worst( pack, threshold_score );
    *delete_cnt += _delete_cnt;
    if( FD_UNLIKELY( !_delete_cnt ) ) REJECT( PRIORITY );
    replaces = 1;
  }

  ord->txn->flags &= ~(FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_INITIALIZER_BUNDLE);
  ord->skip = FD_PACK_SKIP_CNT;
  ord->pebble_revert_slot = 0;
  ord->pebble_lock_id     = 0U;

  /* At this point, we know we have space to insert the transaction and
     we've committed to insert it. */

  insert_txn( pack, ord );

  /* PEBBLE one round: see round_list, which can't be full */
  if( FD_UNLIKELY( ord->pebble_round ) ) {
    ord->pebble_round_idx = (ushort)pack->round_list_cnt;
    pack->round_list[ pack->round_list_cnt++ ] = (ushort)(ord-pack->pool);
  }

  pack->pending_txn_cnt++;

  sig2txn_ele_insert( pack->signature_map, ord, pack->pool );

  if( FD_UNLIKELY( is_durable_nonce ) ) noncemap_ele_insert( pack->noncemap, ord, pack->pool );

  fd_pack_expq_t temp[ 1 ] = {{ .expires_at = expires_at, .txn = ord }};
  expq_insert( pack->expiration_q, temp );

  return (replaces<<1) | (is_durable_nonce<<2);
}
#undef REJECT

fd_txn_e_t * const *
fd_pebble_insert_bundle_init( fd_pebble_t          * pack,
                              fd_txn_e_t *       * bundle,
                              ulong                txn_cnt ) {
  FD_TEST( txn_cnt<=FD_PACK_MAX_TXN_PER_BUNDLE  );
  FD_TEST( trp_pool_free( pack->pool )>=txn_cnt );
  for( ulong i=0UL; i<txn_cnt; i++ ) bundle[ i ] = trp_pool_ele_acquire( pack->pool )->txn_e;
  return bundle;
}

void
fd_pebble_insert_bundle_cancel( fd_pebble_t          * pack,
                                fd_txn_e_t * const * bundle,
                                ulong                txn_cnt ) {
  /* There's no real reason these have to be released in reverse, but it
     seems fitting to release them in the opposite order they were
     acquired. */
  for( ulong i=0UL; i<txn_cnt; i++ ) trp_pool_ele_release( pack->pool, (fd_pack_ord_txn_t*)bundle[ txn_cnt-1UL-i ] );
}

/* Explained below */
#define BUNDLE_L_PRIME 37896771UL
#define BUNDLE_N       311843UL
#define RC_TO_REL_BUNDLE_IDX( r, c ) (BUNDLE_N - ((ulong)(r) * 1UL<<32)/((ulong)(c) * BUNDLE_L_PRIME))

/* bundle_txn_declared_tip returns the tip that this transaction sends
   to the tip accounts using top-level System program transfers.

   This does not include tips paid during CPI calls. */
static ulong
bundle_txn_declared_tip( fd_pack_ord_txn_t const * ord ) {
  fd_txn_t       const * txn     = TXN( ord->txn );
  uchar          const * payload = ord->txn->payload;
  fd_acct_addr_t const * accts   = fd_txn_get_acct_addrs( txn, payload );
  fd_acct_addr_t const * alt     = ord->txn_e->alt_accts;

  ulong tip = 0UL;
  for( ulong i=0UL; i<(ulong)txn->instr_cnt; i++ ) {
    fd_txn_instr_t const * instr = txn->instr+i;
    uchar          const * data  = payload + instr->data_off;
    if( FD_LIKELY( (instr->data_sz<12) | (instr->acct_cnt<2) || FD_LOAD( uint, data )!=2U ) ) continue;
    if( FD_LIKELY( memcmp( accts[ instr->program_id ].b, &(uchar[32]){ 0 }, FD_TXN_ACCT_ADDR_SZ ) ) ) continue;
    if( fd_pack_tip_is_tip_account( ACCT_IDX_TO_PTR( payload[ instr->acct_off+1UL ] ) ) ) tip = fd_ulong_sat_add( tip, FD_LOAD( ulong, data+4UL ) );
  }
  return tip;
}

/* pre_rotation_bundle_worse returns 1 if bundle x has a smaller tip,
   or the same tip but arrived later.  */
static inline int
pre_rotation_bundle_worse( fd_pack_pre_rotation_bundle_t const * x,
                           fd_pack_pre_rotation_bundle_t const * y ) {
  return (x->tip<y->tip) | ((x->tip==y->tip) & (x->seq>y->seq));
}

static inline ulong
pre_rotation_best_bundle_idx( fd_pebble_t const * pack ) {
  ulong best = ULONG_MAX;
  for( ulong i=0UL; i<FD_PACK_PRE_ROTATION_BUNDLE_CAPACITY; i++ ) {
    if( !treap_ele_cnt( pack->pre_rotation_bundles[ i ].treap ) ) continue;
    if( best==ULONG_MAX || pre_rotation_bundle_worse( pack->pre_rotation_bundles+best, pack->pre_rotation_bundles+i ) ) {
      best = i;
    }
  }
  return best;
}

static inline ulong
pre_rotation_worst_bundle_idx( fd_pebble_t const * pack ) {
  ulong worst = ULONG_MAX;
  for( ulong i=0UL; i<FD_PACK_PRE_ROTATION_BUNDLE_CAPACITY; i++ ) {
    if( !treap_ele_cnt( pack->pre_rotation_bundles[ i ].treap ) ) continue;
    if( worst==ULONG_MAX || pre_rotation_bundle_worse( pack->pre_rotation_bundles+i, pack->pre_rotation_bundles+worst ) ) {
      worst = i;
    }
  }
  return worst;
}

static inline void
pre_rotation_bundle_remove( fd_pebble_t                     * pack,
                            fd_pack_pre_rotation_bundle_t * pre_rotation_bundle,
                            ulong                           idx ) {
  treap_idx_remove( pre_rotation_bundle->treap, idx, pack->pool );
  if( !treap_ele_cnt( pre_rotation_bundle->treap ) ) {
    pack->pre_rotation_bundle_cnt--;
  }
}

int
fd_pebble_insert_bundle_fini( fd_pebble_t          * pack,
                              fd_txn_e_t * const * bundle,
                              ulong                txn_cnt,
                              ulong                expires_at,
                              int                  initializer_bundle,
                              void         const * bundle_meta,
                              ulong              * delete_cnt ) {

  int err = 0;
  *delete_cnt = 0UL;

  ulong pending_b_txn_cnt = treap_ele_cnt( pack->pending_bundles );
  int is_pre_rotation     = (bundle[ 0 ]->txnp->scheduler_arrival_time_nanos>=pack->rotation_end_ns) & (!initializer_bundle);
    /* We want to prevent bundles from consuming the whole treap, but in
       general, we assume bundles are lucrative.  We'll set the policy
       on capping bundles at half of the pack depth.  We assume that the
       bundles are coming in a pre-prioritized order, so it doesn't make
       sense to drop an earlier bundle for this one.  That means that
       really, the best thing to do is drop this one. */
  if( FD_UNLIKELY( (!initializer_bundle)&(pending_b_txn_cnt+txn_cnt>pack->pack_depth/2UL) ) ) err = FD_PACK_INSERT_REJECT_PRIORITY;

  if( FD_UNLIKELY( expires_at<pack->expire_before                                         ) ) err = FD_PACK_INSERT_REJECT_EXPIRED;

  /* Before evicting a transaction in favour of a pre-rotation
     bundle, check that the bundle will actually be inserted into the
     pre-rotation treap: it's valid and has a high enough tip.

     Otherwise, we could end up discarding a transaction with a
     duplicate nonce, but because the conflicting bundle didn't
     actually make it into the pre-rotation treap we would have
     discarded the transaction unnecessarily. */
  ulong pre_rotation_tip = 0UL;
  fd_pack_pre_rotation_bundle_t cand[ 1 ] = {{ .tip = 0UL, .seq = pack->pre_rotation_seq }};
  if( FD_UNLIKELY( is_pre_rotation & !err ) ) {
    for( ulong i=0UL; i<txn_cnt; i++ ) {
      pre_rotation_tip = fd_ulong_sat_add( pre_rotation_tip, bundle_txn_declared_tip( (fd_pack_ord_txn_t *)bundle[ i ] ) );
    }
    cand->tip = pre_rotation_tip;
    if( FD_UNLIKELY( pack->pre_rotation_bundle_cnt>=FD_PACK_PRE_ROTATION_BUNDLE_CAPACITY ) ) {
      /* If we have to evict a pre-rotation bundle from the treap,
         check that the new bundle we are inserting does in fact have a
         higher tip than the lowest already in the treap. */
      ulong worst = pre_rotation_worst_bundle_idx( pack );
      if( FD_UNLIKELY( !pre_rotation_bundle_worse( pack->pre_rotation_bundles+worst, cand ) ) ) {
        FD_MCNT_INC( PACK, PRE_ROTATION_BUNDLE_REJECTED, 1UL );
        err = FD_PACK_INSERT_REJECT_PRIORITY;
      }
    }
  }

  int   replaces      = 0;
  ulong nonce_txn_cnt = 0UL;

  /* Collect nonce hashes to detect duplicate nonces.
     Use a constant-time duplicate-detection algorithm -- Vacant entries
     have the MSB set, occupied entries are the noncemap hash, with the
     MSB set to 0. */
  ulong nonce_hash63[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  for( ulong i=0UL; i<FD_PACK_MAX_TXN_PER_BUNDLE; i++ ) {
    nonce_hash63[ i ] = ULONG_MAX-i;
  }

  for( ulong i=0UL; (i<txn_cnt) && !err; i++ ) {
    fd_pack_ord_txn_t * ord = (fd_pack_ord_txn_t *)bundle[ i ];

    fd_txn_t const * txn     = TXN(bundle[ i ]->txnp);
    uchar    const * payload = bundle[ i ]->txnp->payload;

    fd_acct_addr_t const * accts   = fd_txn_get_acct_addrs( txn, payload );
    fd_acct_addr_t const * alt     = ord->txn_e->alt_accts;

    int est_result = fd_pack_estimate_rewards_and_compute( bundle[ i ], ord, pack->lim );
    if( FD_UNLIKELY( est_result==0 ) ) { err = FD_PACK_INSERT_REJECT_ESTIMATION_FAIL;  break; }
    int nonce_result = fd_pack_validate_durable_nonce( ord->txn_e );
    if( FD_UNLIKELY( !nonce_result ) ) { err = FD_PACK_INSERT_REJECT_INVALID_NONCE;    break; }
    /* The expires_at field is interpreted differently for nonce vs.
       non-nonce transactions, but bundles are required to have the same
       value for that field, so we've lost the value we would put in
       nonce_expires_at.  Turns out, that's never read for bundles
       though.  So for now, we just use the incorrect expires_at.
       If you're already getting revert protection from being a bundle,
       it seems dumb to use a durable nonce as another form of revert
       protection anyway.  We're expecting the sender of the bundles to
       do the nonce filtering anyway. */
    int is_durable_nonce = nonce_result==2;
    nonce_txn_cnt += !!is_durable_nonce;

    bundle[ i ]->txnp->flags |= FD_TXN_P_FLAGS_BUNDLE;
    bundle[ i ]->txnp->flags &= ~(FD_TXN_P_FLAGS_INITIALIZER_BUNDLE | FD_TXN_P_FLAGS_DURABLE_NONCE);
    bundle[ i ]->txnp->flags |= fd_uint_if( initializer_bundle, FD_TXN_P_FLAGS_INITIALIZER_BUNDLE, 0U );
    bundle[ i ]->txnp->flags |= fd_uint_if( is_durable_nonce,   FD_TXN_P_FLAGS_DURABLE_NONCE,      0U );
    ord->skip       = FD_PACK_SKIP_CNT;
    ord->pebble_revert_slot = 0;
    ord->pebble_lock_id     = 0U;
    ord->expires_at = expires_at;

    if( FD_UNLIKELY( is_durable_nonce ) ) {
      ord->nonce_expires_at = expires_at;
      nonce_hash63[ i ] = noncemap_key_hash( ord->txn_e, pack->noncemap->seed ) & 0x7FFFFFFFFFFFFFFFUL;
      fd_pack_ord_txn_t * same_nonce = noncemap_ele_query( pack->noncemap, ord->txn_e, NULL, pack->pool );
      if( FD_LIKELY( same_nonce ) ) {
        /* bundles take priority over non-bundles, and bundles that run
           sooner take priority over bundles that run later.

           Fresh bundles take priority over pre-rotation bundles, and
           pre-rotation bundles with higher tips take priority over
           pre-rotation bundles with lower tips. */
        int holder_root     = same_nonce->root & FD_ORD_TXN_ROOT_TAG_MASK;
        int holder_is_fresh = holder_root==FD_ORD_TXN_ROOT_PENDING_BUNDLE;
        int holder_is_pre   = holder_root==FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE( 0 );
        int holder_out_tips = (is_pre_rotation & holder_is_pre) && !pre_rotation_bundle_worse( pack->pre_rotation_bundles + FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE_IDX( same_nonce->root ), cand );
        if( FD_UNLIKELY( holder_is_fresh | (holder_is_pre & holder_out_tips) ) ) {
          err = FD_PACK_INSERT_REJECT_NONCE_PRIORITY;
          break;
        } else {
          ulong _delete_cnt = delete_transaction( pack, same_nonce, 1, 0 );
          *delete_cnt += _delete_cnt;
          replaces = 1;
        }
      }
    }

    int validation_result = validate_transaction( pack, ord, txn, accts, alt, !initializer_bundle, 1 );
    if( FD_UNLIKELY( validation_result ) ) { err = validation_result; break; }
  }

  if( FD_UNLIKELY( err ) ) {
    fd_pebble_insert_bundle_cancel( pack, bundle, txn_cnt );
    return err;
  }

  if( FD_UNLIKELY( initializer_bundle && pending_b_txn_cnt>0UL ) ) {
    treap_rev_iter_t _cur=treap_rev_iter_init( pack->pending_bundles, pack->pool );
    FD_TEST( !treap_rev_iter_done( _cur ) );
    fd_pack_ord_txn_t * cur = treap_rev_iter_ele( _cur, pack->pool );
    int is_ib = !!(cur->txn->flags & FD_TXN_P_FLAGS_INITIALIZER_BUNDLE);

    /* Delete the previous IB if there is one */
    if( FD_UNLIKELY( is_ib && 0UL==RC_TO_REL_BUNDLE_IDX( cur->rewards, cur->compute_est ) ) ) {
      ulong _delete_cnt = delete_transaction( pack, cur, 1, 0 );
      *delete_cnt += _delete_cnt;
    }
  }

  while( FD_UNLIKELY( pack->pending_txn_cnt+txn_cnt > pack->pack_depth ) ) {
    ulong _delete_cnt = delete_worst( pack, FLT_MAX );
    *delete_cnt += _delete_cnt;
    if( FD_UNLIKELY( !_delete_cnt ) ) {
      fd_pebble_insert_bundle_cancel( pack, bundle, txn_cnt );
      return FD_PACK_INSERT_REJECT_PRIORITY;
    }
    replaces = 1;
  }

  if( FD_UNLIKELY( !pending_b_txn_cnt ) ) {
    pack->relative_bundle_idx = 1UL;
  }

  if( FD_LIKELY( bundle_meta ) ) {
    memcpy( (uchar *)pack->bundle_meta + (ulong)((fd_pack_ord_txn_t *)bundle[0]-pack->pool)*pack->bundle_meta_sz, bundle_meta, pack->bundle_meta_sz );
  }

  if( FD_UNLIKELY( nonce_txn_cnt>1UL ) ) {
    /* Do a ILP-friendly duplicate detect, naive O(n^2) algo.  With max
       5 txns per bundle, this requires 10 comparisons.  ~ 25 cycle.  */
    uint conflict_detected = 0u;
    for( ulong i=0UL; i<FD_PACK_MAX_TXN_PER_BUNDLE-1; i++ ) {
      for( ulong j=i+1; j<FD_PACK_MAX_TXN_PER_BUNDLE; j++ ) {
        ulong const ele_i = nonce_hash63[ i ];
        ulong const ele_j = nonce_hash63[ j ];
        conflict_detected |= (ele_i==ele_j);
      }
    }
    if( FD_UNLIKELY( conflict_detected ) ) {
      fd_pebble_insert_bundle_cancel( pack, bundle, txn_cnt );
      return FD_PACK_INSERT_REJECT_NONCE_CONFLICT;
    }
  }

  /* If the bundle is a pre-rotation bundle, insert it into the
     pre-rotation treap. */
  if( FD_UNLIKELY( is_pre_rotation ) ) {
    ulong evicted = insert_pre_rotation_bundle_impl( pack, txn_cnt, (fd_pack_ord_txn_t * *)bundle, expires_at, pre_rotation_tip );
    *delete_cnt += evicted;
    replaces    |= evicted>0UL;
    return (0) | (replaces<<1) | ((!!nonce_txn_cnt)<<2);
  }

  /* We put bundles in a treap just like all the other transactions, but
     we actually want to sort them in a very specific order; the order
     within the bundle is determined at bundle creation time, and the
     order among the bundles is FIFO.  However, it's going to be a pain
     to use a different sorting function for this treap, since it's
     fixed as part of the treap creation for performance.  Don't fear
     though; we can pull a cool math trick out of the bag to shoehorn
     the order we'd like into the sort function we need, and to get even
     more.

     Recall that the sort function is r_i/c_i, smallest to largest,
     where r_i is the rewards and c_i is the cost units.  r_i and c_i
     are both uints, and the comparison is done by cross-multiplication
     as ulongs.  We actually use the c_i value for testing if
     transactions fit, etc.  so let's assume that's fixed, and we know
     it's in the range [1020, 1,560,914].

     This means, if c_0, c_1, ... c_4 are the CU costs of the
     transactions in the first bundle, we require r_0/c_0 > r_1/c_1 >
     ... > r_4/c_4.  Then, if c_5, ... c_9 are the CU costs of the
     transactions in the second bundle, we also require that r_4/c_4 >
     r_5/c_5.  For convenience, we'll impose a slightly stronger
     constraint: we want the kth bundle to obey L*(N-k) <= r_i/c_i <
     L*(N+1-k), for fixed constants L and N, real and integer,
     respectively, that we'll determine. For example, this means r_4/c_4
     >= L*N > r_5/c_5.  This enables us to group the transactions in the
     same bundle more easily.

     For convenience in the math below, we'll set j=N-k and relabel the
     transactions from the jth bundle c_0, ... c_4.
     From above, we know that Lj <= r_4/c_4.  We'd like to make it as
     close as possible given that r_4 is an integers.  Thus, put
     r_4 = ceil( c_4 * Lj ).  r_4 is clearly an integer, and it satisfies
     the required inequality because:
            r_4/c_4 = ceil( c_4 * Lj)/c_4 >= c_4*Lj / c_4 >= Lj.

     Following in the same spirit, put r_3 = ceil( c_3 * (r_4+1)/c_4 ).
     Again, r_3 is clearly an integer, and
                r_3/c_3  = ceil(c_3*(r_4+1)/c_4)/c_3
                        >= (c_3*(r_4+1))/(c_3 * c_4)
                        >= r_4/c_4 + 1/c_4
                        >  r_4/c_4.
     Following the pattern, we put
                r_2 = ceil( c_2 * (r_3+1)/c_3 )
                r_1 = ceil( c_1 * (r_2+1)/c_2 )
                r_0 = ceil( c_0 * (r_1+1)/c_1 )
     which work for the same reason that as r_3.

     We now need for r_0 to satisfy the final inequality with L, and
     we'll use this to guide our choice of L.  Theoretically, r_0 can be
     expressed in terms of L, j, and c_0, ... c_4, but that's a truly
     inscrutible expression.  Instead, we need some bounds so we can get
     rid of all the ceil using the property that x <= ceil(x) < x+1.
                     c_4 * Lj <= r_4 < c_4 * Lj + 1
     The lower bound on r_3 is easy:
         r_3 >= c_3 * (c_4 * Lj + 1)/c_4 = c_3 * Lj + c_3/c_4
     For the upper bound,
         r_3 < 1 + c_3*(r_4+1)/c_4 < 1 + c_3*(c_4*Lj+1 + 1)/c_4
                                   = 1 + c_3 * Lj + 2*c_3/c_4
     Continuing similarly gives
       c_2*Lj +                     c_2/c_3 + c_2/c_4 <= r_2
       c_1*Lj +           c_1/c_2 + c_1/c_c + c_1/c_4 <= r_1
       c_0*Lj + c_0/c_1 + c_0/c_2 + c_0/c_3 + c_0/c_4 <= r_0
     and
       r_2 < 1 + c_2*Lj +                       2c_2/c_3 + 2c_2/c_4
       r_1 < 1 + c_1*Lj +            2c_1/c_2 + 2c_1/c_3 + 2c_1/c_4
       r_0 < 1 + c_0*Lj + 2c_0/c_1 + 2c_0/c_2 + 2c_0/c_3 + 2c_0/c_4.

     Setting L(j+1)>=(1 + c_0*Lj+2c_0/c_1+2c_0/c_2+2c_0/c_3+2c_0/c_4)/c_0
     is then sufficient to ensure the whole sequence of 5 fits between Lj
     and L(j+1).  Simplifying gives
              L<= 1/c_0 + 2/c_1 + 2/c_2 + 2/c_3 + 2/c_4
     but L must be a constant and not depend on individual values of c_i,
     so, given that c_i >= 1020, we set L = 9/1020.

     Now all that remains is to determine N.  It's a bit unfortunate
     that we require N, since it limits our capacity, but it's necessary
     in any system that tries to compute priorities to enforce a FIFO
     order.  If we've inserted more than N bundles without ever having
     the bundle treap go empty, we renumber the pending bundles to make
     room, since bundles can't share an ordinal.

     Thus, we'd like to make N as big as possible, avoiding overflow.
     r_0, ..., r_4 are all uints, and taking the bounds from above,
     given that for any i, i' c_i/c_{i'} <= 1560914/1020 < 1531, we have
               r_i < 1 + 1560914 * Lj + 8*1531.
     To avoid overflow, we assert the right-hand side is < 2^32, which
     implies N <= 311843.

     We want to use a fixed point representation for L so that the
     entire computation can be done with integer arithmetic.  We can do
     the arithmetic as ulongs, which means defining L' >= L * 2^s, and
     we compute ceil( c_4*Lj ) as floor( (c_4 * L' * j + 2^s - 1)/2^s ),
     so c_4 * L' * j + 2^s should fit in a ulong.  With j<=N, this gives
     s<=32, so we set s=32, which means L' = 37896771 >= 9/1020 * 2^32.
     Note that 1 + 1560914 * L' * N + 8*1531 + 2^32 is approximately
     2^63.999992.

     Note that this is all checked by a proof of the code translated
     into Z3.  Unfortunately CBMC was too slow to prove this code
     directly. */
     FD_STATIC_ASSERT( FD_PACK_MIN_TXN_COST==   1020UL, adjust_constants );
     FD_STATIC_ASSERT( FD_PACK_MAX_TXN_COST==1560914UL, adjust_constants );
#define BUNDLE_L_PRIME 37896771UL
#define BUNDLE_N       311843UL

  if( FD_UNLIKELY( pack->relative_bundle_idx>BUNDLE_N ) ) {
    /* Walk worst to best, which is last to first within each bundle.
       Only an initializer bundle has ordinal 0, and it keeps it. */
    ulong new_ordinal = pack->relative_bundle_idx = pending_b_txn_cnt+1UL;
    ulong old_ordinal = ULONG_MAX;
    ulong prev_reward = 0UL;
    ulong prev_cost   = 0UL;
    for( treap_fwd_iter_t _cur=treap_fwd_iter_init( pack->pending_bundles, pack->pool );
        !treap_fwd_iter_done( _cur ); _cur=treap_fwd_iter_next( _cur, pack->pool ) ) {
      fd_pack_ord_txn_t * cur = treap_fwd_iter_ele( _cur, pack->pool );
      ulong this_ordinal = RC_TO_REL_BUNDLE_IDX( cur->rewards, cur->compute_est );
      if( this_ordinal!=old_ordinal ) {
        old_ordinal = this_ordinal;
        prev_reward = BUNDLE_L_PRIME * (BUNDLE_N - (this_ordinal ? --new_ordinal : 0UL)) - 1UL;
        prev_cost   = 1UL<<32;
      }
      cur->rewards = (uint)(((ulong)cur->compute_est * (prev_reward + 1UL) + prev_cost-1UL)/prev_cost);
      prev_reward  = cur->rewards;
      prev_cost    = cur->compute_est;
    }
  }
  ulong bundle_idx = fd_ulong_if( initializer_bundle, 0UL, pack->relative_bundle_idx );
  insert_bundle_impl( pack, bundle_idx, txn_cnt, (fd_pack_ord_txn_t * *)bundle, expires_at );
  /* if IB this is max( 1, x ), which is x.  Otherwise, this is max(x,
     x+1) which is x++ */
  pack->relative_bundle_idx = fd_ulong_max( bundle_idx+1UL, pack->relative_bundle_idx );

  return (0) | (replaces<<1) | ((!!nonce_txn_cnt)<<2);
}
static inline void
insert_bundle_impl( fd_pebble_t           * pack,
                    ulong                 bundle_idx,
                    ulong                 txn_cnt,
                    fd_pack_ord_txn_t * * bundle,
                    ulong                 expires_at ) {
  ulong prev_reward = ((BUNDLE_L_PRIME * (BUNDLE_N - bundle_idx))) - 1UL;
  ulong prev_cost = 1UL<<32;

  /* Assign last to first */
  for( ulong i=0UL; i<txn_cnt; i++ ) {
    fd_pack_ord_txn_t * ord = bundle[ txn_cnt-1UL - i ];
    ord->rewards = (uint)(((ulong)ord->compute_est * (prev_reward + 1UL) + prev_cost-1UL)/prev_cost);
    ord->root    = FD_ORD_TXN_ROOT_PENDING_BUNDLE;
    prev_reward = ord->rewards;
    prev_cost   = ord->compute_est;

    /* The penalty information isn't used for bundles. */
    ushort penalties  [ FD_TXN_ACCT_ADDR_MAX ];
    uchar  penalty_idx[ FD_TXN_ACCT_ADDR_MAX ];
    populate_bitsets( pack, ord, penalties, penalty_idx );

    treap_ele_insert( pack->pending_bundles, ord, pack->pool );
    pack->pending_txn_cnt++;

    if( FD_UNLIKELY( ord->txn->flags & FD_TXN_P_FLAGS_DURABLE_NONCE ) ) noncemap_ele_insert( pack->noncemap, ord, pack->pool );
    sig2txn_ele_insert( pack->signature_map, ord, pack->pool );

    fd_pack_expq_t temp[ 1 ] = {{ .expires_at = expires_at, .txn = ord }};
    expq_insert( pack->expiration_q, temp );
  }

}

/* insert_pre_rotation_bundle_impl is like insert_bundle_impl, but puts
   the bundle in a free entry of pre_rotation_bundles.  If none is
   free, it first evicts the worst bundle.  Returns the number of txns
   evicted. */
static inline ulong
insert_pre_rotation_bundle_impl( fd_pebble_t           * pack,
                                 ulong                 txn_cnt,
                                 fd_pack_ord_txn_t * * bundle,
                                 ulong                 expires_at,
                                 ulong                 pre_rotation_tip ) {
  /* Evict from the pre-rotation treap if we have reached the limit */
  ulong evicted = 0UL;
  if( FD_UNLIKELY( pack->pre_rotation_bundle_cnt>=FD_PACK_PRE_ROTATION_BUNDLE_CAPACITY ) ) {
    treap_t           * worst_treap = pack->pre_rotation_bundles[ pre_rotation_worst_bundle_idx( pack ) ].treap;
    fd_pack_ord_txn_t * worst       = treap_fwd_iter_ele( treap_fwd_iter_init( worst_treap, pack->pool ), pack->pool );
    evicted = delete_transaction( pack, worst, 1, 0 );
    FD_MCNT_INC( PACK, PRE_ROTATION_BUNDLE_EVICTED, 1UL );
  }

  ulong pre_rotation_bundle_idx = 0UL;
  while( treap_ele_cnt( pack->pre_rotation_bundles[ pre_rotation_bundle_idx ].treap ) ) {
    pre_rotation_bundle_idx++;
  }
  fd_pack_pre_rotation_bundle_t * pre_rotation_bundle = pack->pre_rotation_bundles + pre_rotation_bundle_idx;
  pre_rotation_bundle->tip = pre_rotation_tip;
  pre_rotation_bundle->seq = pack->pre_rotation_seq++;

  ulong prev_reward = ((BUNDLE_L_PRIME * (BUNDLE_N - 1UL))) - 1UL;
  ulong prev_cost   = 1UL<<32;

  /* Assign last to first */
  for( ulong i=0UL; i<txn_cnt; i++ ) {
    fd_pack_ord_txn_t * ord = bundle[ txn_cnt-1UL - i ];
    ord->rewards = (uint)(((ulong)ord->compute_est * (prev_reward + 1UL) + prev_cost-1UL)/prev_cost);
    ord->root    = FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE( (int)pre_rotation_bundle_idx );
    prev_reward  = ord->rewards;
    prev_cost    = ord->compute_est;

    /* The penalty information isn't used for bundles. */
    ushort penalties  [ FD_TXN_ACCT_ADDR_MAX ];
    uchar  penalty_idx[ FD_TXN_ACCT_ADDR_MAX ];
    populate_bitsets( pack, ord, penalties, penalty_idx );

    treap_ele_insert( pre_rotation_bundle->treap, ord, pack->pool );
    pack->pending_txn_cnt++;

    if( FD_UNLIKELY( ord->txn->flags & FD_TXN_P_FLAGS_DURABLE_NONCE ) ) noncemap_ele_insert( pack->noncemap, ord, pack->pool );
    sig2txn_ele_insert( pack->signature_map, ord, pack->pool );

    fd_pack_expq_t temp[ 1 ] = {{ .expires_at = expires_at, .txn = ord }};
    expq_insert( pack->expiration_q, temp );
  }

  pack->pre_rotation_bundle_cnt++;
  FD_MCNT_INC( PACK, PRE_ROTATION_BUNDLE_INSERTED, 1UL );
  return evicted;
}

void const *
fd_pebble_peek_bundle_meta( fd_pebble_t const * pack ) {
  int ib_state = pack->initializer_bundle_state;
  if( FD_UNLIKELY( (ib_state==FD_PACK_IB_STATE_PENDING) | (ib_state==FD_PACK_IB_STATE_FAILED) ) ) return NULL;

  treap_rev_iter_t _cur=treap_rev_iter_init( pack->pending_bundles, pack->pool );
  /* If there are no normal bundles, the pre-rotation bundles will
     be scheduled. */
  if( FD_UNLIKELY( treap_rev_iter_done( _cur ) ) ) {
    ulong best = pre_rotation_best_bundle_idx( pack );
    if( FD_UNLIKELY( best==ULONG_MAX ) ) return NULL;
    _cur = treap_rev_iter_init( pack->pre_rotation_bundles[ best ].treap, pack->pool );
  }
  if( FD_UNLIKELY( treap_rev_iter_done( _cur ) ) ) return NULL; /* empty */

  fd_pack_ord_txn_t * cur = treap_rev_iter_ele( _cur, pack->pool );
  int is_ib = !!(cur->txn->flags & FD_TXN_P_FLAGS_INITIALIZER_BUNDLE);
  if( FD_UNLIKELY( is_ib ) ) return NULL;

  return (void const *)((uchar const *)pack->bundle_meta + (ulong)_cur * pack->bundle_meta_sz);
}

void
fd_pebble_set_initializer_bundles_ready( fd_pebble_t * pack ) {
  pack->initializer_bundle_state = FD_PACK_IB_STATE_READY;
  pack->change_cnt++; /* PEBBLE */
}

void
fd_pebble_set_rotation_end_ns( fd_pebble_t * pack,
                               long        end_ns ) {
  pack->rotation_end_ns = end_ns;
}

void
fd_pebble_metrics_write( fd_pebble_t const * pack ) {
  /* PEBBLE: pre-executed transactions are counted as regular */
  ulong pending_regular      = treap_ele_cnt( pack->pending         ) + treap_ele_cnt( pack->parked ) + treap_ele_cnt( pack->dead ) /* PEBBLE */
                             + pack->preexec_inflight_cnt; /* PEBBLE preexec */
  ulong pending_bundle       = treap_ele_cnt( pack->pending_bundles );
  for( ulong i=0UL; i<FD_PACK_PRE_ROTATION_BUNDLE_CAPACITY; i++ ) {
    pending_bundle += treap_ele_cnt( pack->pre_rotation_bundles[ i ].treap );
  }
  ulong pending_pre_rotation = pack->pre_rotation_bundle_cnt;
  ulong conflicting          = pack->pending_txn_cnt - pending_regular - pending_bundle;
  ulong smallest_cost        = fd_ulong_if( pack->pending_smallest->cus==ULONG_MAX, 0UL, pack->pending_smallest->cus );
  FD_MGAUGE_SET( PACK, TXN_PENDING_USED_REGULAR,      pending_regular             );
  FD_MGAUGE_SET( PACK, TXN_PENDING_USED_VOTE,         0UL                         );
  FD_MGAUGE_SET( PACK, TXN_PENDING_USED_CONFLICTING,  conflicting                 );
  FD_MGAUGE_SET( PACK, TXN_PENDING_USED_BUNDLE,       pending_bundle              );
  FD_MGAUGE_SET( PACK, TXN_PENDING_USED_NEXT_AUCTION, 0UL                         ); /* PEBBLE: none held */
  FD_MGAUGE_SET( PACK, PRE_ROTATION_BUNDLE_PENDING,   pending_pre_rotation        );
  FD_MGAUGE_SET( PACK, TXN_PENDING_SMALLEST_COST,     smallest_cost               );
  FD_MGAUGE_SET( PACK, BLOCK_COST,                    pack->cumulative_block_cost );

  FD_MCNT_ENUM_COPY( PACK, TXN_SCHEDULE_ATTEMPTED, pack->sched_results );

  /* PEBBLE */
  FD_MCNT_SET( PACK, TXN_ROUND_LOCKED,          pack->round_locked_cnt          );
  FD_MCNT_SET( PACK, BITSET_SLOWPATH_ASSIGNED,  pack->bitset_slowpath_cnt       );
  FD_MCNT_SET( PACK, TXN_SLOWPATH_SKIP_BLOCKED, pack->slowpath_skip_blocked_cnt );
  FD_MGAUGE_SET( PACK, BITSET_FREE_LOW_WATER,   pack->bitset_avail_min          );
  FD_MCNT_SET( PACK, TXN_PREEXEC_SCHEDULED,     pack->preexec_scheduled_cnt     );
  FD_MCNT_SET( PACK, TXN_PREEXEC_REVERTED,      pack->preexec_reverted_cnt      );
  FD_MCNT_SET( PACK, TXN_PREEXEC_UNCHANGED,     pack->preexec_unchanged_cnt     );
  FD_MCNT_SET( PACK, PREEXEC_SCAN_ABORTED,      pack->preexec_scan_aborted_cnt  );
}

void
fd_pebble_get_sched_metrics( fd_pebble_t const * pack, ulong * metrics ) {
  fd_memcpy( metrics, pack->sched_results, sizeof(pack->sched_results) );
}

typedef struct {
  ushort clear_rw_bit;
  ushort clear_w_bit;
  uchar  has_penalty;
} release_result_t;

static inline release_result_t
release_bit_reference( fd_pebble_t            * pack,
                       fd_acct_addr_t const * acct ) {

  fd_pack_bitset_acct_mapping_t * q = bitset_map_query( pack->acct_to_bitset, *acct, NULL );
  FD_TEST( q ); /* q==NULL not be possible */

  uchar has_penalty = q->penalty;
  q->ref_cnt--; /* if is_first, this trashes pool_idx, but we don't care */

  if( FD_UNLIKELY( (!!q->is_first) | (q->ref_cnt==0UL) ) ) {
    ushort bit = q->bit;
    bitset_map_remove( pack->acct_to_bitset, q );
    if( FD_LIKELY( bit<FD_PACK_BITSET_MAX ) ) pack->bitset_avail[ ++(pack->bitset_avail_cnt) ] = bit;

    /* Much of the deleting happens when we aren't leader so we don't
       have any accounts in use. */
    fd_pack_addr_use_t * use = acct_uses_key_cnt( pack->acct_in_use ) ? acct_uses_query( pack->acct_in_use,  *acct, NULL ) : NULL;
    if( FD_LIKELY( use ) ) {
      use->in_use_by |= FD_PACK_IN_USE_BIT_CLEARED;
      release_result_t ret = { .clear_rw_bit = bit,
                               .clear_w_bit = fd_ushort_if( !!(use->in_use_by & FD_PACK_IN_USE_WRITABLE), bit, FD_PACK_BITSET_MAX ),
                               .has_penalty = has_penalty };
      return ret;
    }
  }
  release_result_t ret = { .clear_rw_bit = FD_PACK_BITSET_MAX, .clear_w_bit = FD_PACK_BITSET_MAX, .has_penalty = has_penalty };
  return ret;
}

typedef struct {
  ulong cus_scheduled;
  ulong txns_scheduled;
  ulong bytes_scheduled;
  ulong alloc_scheduled;
  /* PEBBLE: the smallest CU estimate of the transactions the scan
     skipped because they exceeded cu_limit, or of the treap if it did
     not scan because of it, ULONG_MAX if none.  A scan that scheduled
     nothing schedules nothing either with a cu_limit from its own to
     this one (excluded): every transaction is on the same side of
     it. */
  ulong skipped_cus_min;
} sched_return_t;

FD_STATIC_ASSERT( FD_TXN_ACCT_ADDR_MAX<=128UL, slowpath_mask ); /* PEBBLE: also park_dmask */ /* PEBBLE: see fd_pack_ord_txn_t pebble_slowpath */

/* PEBBLE: slow_block_txn marks as blocked during the ongoing scan the
   accounts without a bit referenced by cur, a transaction skipped
   during that scan, by setting their blocked_scan.  Only the accounts
   in cur->pebble_slowpath are looked up. */
static void
slow_block_txn( fd_pebble_t               * pack,
                fd_pack_ord_txn_t const * cur ) {
  fd_txn_t const *       txn   = TXN(cur->txn);
  fd_acct_addr_t const * accts = fd_txn_get_acct_addrs( txn, cur->txn->payload );
  fd_acct_addr_t const * alt   = cur->txn_e->alt_accts;
  ulong                  stamp = pack->scan_id<<1;

  for( uint128 m=cur->pebble_slowpath; m; m=fd_uint128_pop_lsb( m ) ) {
    ulong idx = (ulong)fd_uint128_find_lsb( m );
    fd_pack_bitset_acct_mapping_t * q = bitset_map_query( pack->acct_to_bitset, *ACCT_IDX_TO_PTR( idx ), NULL );
    if( FD_UNLIKELY( !q ) ) continue; /* can't happen */

    ulong w = (ulong)fd_txn_is_writable( txn, (ushort)idx );
    if( (q->blocked_scan>>1)!=pack->scan_id ) q->blocked_scan = stamp;
    q->blocked_scan |= w;
  }
}

/* PEBBLE: slow_blocked returns 1 if cur writes an account marked
   blocked during the ongoing scan by slow_block_txn, or reads one
   that a skipped transaction writes, and 0 otherwise.  Only accounts
   without a bit can be marked, so only the accounts in
   cur->pebble_slowpath are looked up. */
static int
slow_blocked( fd_pebble_t const         * pack,
              fd_pack_ord_txn_t const * cur ) {
  fd_txn_t const *       txn   = TXN(cur->txn);
  fd_acct_addr_t const * accts = fd_txn_get_acct_addrs( txn, cur->txn->payload );
  fd_acct_addr_t const * alt   = cur->txn_e->alt_accts;

  for( uint128 m=cur->pebble_slowpath; m; m=fd_uint128_pop_lsb( m ) ) {
    ulong idx = (ulong)fd_uint128_find_lsb( m );
    fd_pack_bitset_acct_mapping_t const * q = bitset_map_query( pack->acct_to_bitset, *ACCT_IDX_TO_PTR( idx ), NULL );
    /* A writer conflicts with any blocked stamp, a reader only with
       a written one. */
    ulong min = (pack->scan_id<<1) | (ulong)!fd_txn_is_writable( txn, (ushort)idx );
    if( FD_UNLIKELY( q && q->blocked_scan>=min ) ) return 1;
  }
  return 0;
}

/* Always inlined: returning the struct through memory causes a store
   forwarding stall. */
static inline __attribute__((always_inline)) sched_return_t
fd_pebble_schedule_impl( fd_pebble_t          * pack,
                         treap_t            * sched_from,
                         ulong                cu_limit,
                         ulong                txn_limit,
                         ulong                byte_limit,
                         ulong                alloc_limit,
                         ulong                bank_tile,
                         fd_pack_smallest_t * smallest_in_treap,
                         ulong              * use_by_bank_txn,
                         fd_txn_e_t         * out,
                         /* PEBBLE: lock id of the scan: the ongoing
                            round's id, or 0 (no round is ongoing,
                            or not Pebble).  Transactions writing an
                            account it locks are skipped. */
                         uint                 lock_id,
                         /* PEBBLE park: 0 for a treap without parking, 1
                            for pending with parking, 2 for pending and
                            parked together (a "full" scan, see below).
                            *restart is set to 1 if the caller must scan
                            again, never by a full scan. */
                         int                  park_mode,
                         int                * restart,
                         /* PEBBLE preexec: 1 if the transaction is
                            pre-executed, it then stays in the pool, see
                            fd_pebble_preexec_complete.  Requires
                            txn_limit==1. */
                         int                  preexec ) {
  *restart = 0;
  if( FD_UNLIKELY( (cu_limit<smallest_in_treap->cus) | (txn_limit==0UL) | (byte_limit<smallest_in_treap->bytes) ) ) {
    sched_return_t to_return = { .skipped_cus_min = fd_ulong_if( cu_limit<smallest_in_treap->cus, smallest_in_treap->cus, ULONG_MAX ) };
    return to_return;
  }

  /* PEBBLE park: a parked transaction is dominated by a tracked
     transaction of higher priority, which a scan looks at first: it is
     scheduled, or skipped and blocks its accounts.  Either way the
     parked one could not be scheduled, so when one transaction at most
     is scheduled (scheduling one changes cu_limit etc. for the next
     ones), looking only at pending schedules the same transaction as
     looking at both pending and parked in priority order, as without
     parking.  A pending transaction dominated by a parked one is
     skipped as that one would have made it (see park_dominated).
     Except when the dominating transaction is skipped without blocking
     anything:
     - compute_est>cu_limit or payload_sz>byte_limit: no transaction of
       the orderings can exceed a cu_limit of FD_PACK_PARK_COST_MAX or a
       byte_limit of FD_TXN_MTU.  Below either, both are looked at
       ("full" scan, the end of the block mostly).
     - a write cost, or pack_alloc>alloc_limit: a scan of pending stops
       and the caller scans again, full (*restart), which finds all the
       others in one pass, however many there are.  The transaction
       leaves the orderings for dead, final for the block, unless the
       microblocks in flight could give enough allocation back (see
       alloc_inflight).  Comparing alloc_limit with a bound of
       pack_alloc instead, as cu_limit is, would make every scan full
       for the rest of the block once a few transactions allocated
       enough, failed ones included, the allocation being counted from
       the instructions.
     The transactions a skipped one dominates in pending (they can be
     there, see park_track) are looked at anyway, as without parking.
     PEBBLE preexec: a pre-execution scan does not block the accounts of
     the transactions it skips (see block_skipped), so a parked
     transaction may be schedulable: it is always a full scan. */

  int park = park_mode!=0;
  int full = ( park & ( preexec | (park_mode==2) | !( (txn_limit==1UL) & (cu_limit>=FD_PACK_PARK_COST_MAX) & (byte_limit>=FD_TXN_MTU) ) ) );
  pack->park_stats->full_scans += (ulong)(park & full);
  treap_t * parked = pack->parked;

  fd_pack_ord_txn_t   * pool         = pack->pool;
  fd_pack_addr_use_t  * acct_in_use  = pack->acct_in_use;
  wcost_map_t         * writer_costs = pack->writer_costs;
  fd_pack_wcost_ele_t * writers      = pack->writers;
  wcost_dlist_t       * written_list = pack->written_list;

  FD_PACK_BITSET_DECLARE( bitset_rw_in_use );
  FD_PACK_BITSET_DECLARE( bitset_w_in_use  );
  FD_PACK_BITSET_COPY( bitset_rw_in_use, pack->bitset_rw_in_use );
  FD_PACK_BITSET_COPY( bitset_w_in_use,  pack->bitset_w_in_use  );

  /* PEBBLE: accounts in use by an execle, or referenced by a
     transaction skipped earlier in this scan.  With Pebble, a
     transaction is not scheduled if it conflicts with a higher
     priority transaction that was skipped during the same scan.  The
     bitsets track the accounts with a bit.  blocked_scan in the account
     mappings tracks the others (see slow_block_txn).  slow_blocked_any
     is 1 once an account without a bit has been marked during this
     scan.
     PEBBLE preexec: not when pre-executing.  This rule keeps a lower
     priority transaction from changing an account before a higher
     priority one it conflicts with, but a pre-executed transaction
     changes no account data (execle reverts it if it would), and moves
     lamports or advances its nonce at most.  Blocking would keep a
     skipped (locked, in use) transaction's whole neighborhood from
     being pre-executed. */
  int block_skipped = pack->pebble & !preexec;
  FD_PACK_BITSET_DECLARE( bitset_rw_blocked );
  FD_PACK_BITSET_DECLARE( bitset_w_blocked  );
  FD_PACK_BITSET_COPY( bitset_rw_blocked, pack->bitset_rw_in_use );
  FD_PACK_BITSET_COPY( bitset_w_blocked,  pack->bitset_w_in_use  );
  int   slow_blocked_any        = 0;

  /* PEBBLE park: the accounts written by the transactions skipped
     during this scan, which are all tracked when parking (see
     park_lazy_record).  Unlike bitset_w_blocked, it does not have the
     accounts in use: the transactions using them left the orderings.
     The blocked_scan stamps of the accounts without a bit (see
     slow_block_txn) only come from skipped transactions too. */
  FD_PACK_BITSET_DECLARE( bitset_w_skipped );
  FD_PACK_BITSET_CLEAR( bitset_w_skipped );

#define BLOCK_ACCOUNTS( cur ) do {                                              \
    if( FD_LIKELY( block_skipped ) ) {                                          \
      FD_PACK_BITSET_OR( bitset_rw_blocked, (cur)->rw_bitset );                 \
      FD_PACK_BITSET_OR( bitset_w_blocked,  (cur)->w_bitset  );                 \
      FD_PACK_BITSET_OR( bitset_w_skipped,  (cur)->w_bitset  );                 \
      if( FD_UNLIKELY( (cur)->pebble_slowpath ) ) {                             \
        slow_block_txn( pack, (cur) );                                          \
        slow_blocked_any = 1;                                                   \
      }                                                                         \
    }                                                                           \
  } while(0)

  pack->scan_id++;

  ulong slowpath_skip_blocked_c = 0UL;
  ulong pebble_locked_c         = 0UL;

  /* End of PEBBLE section */

  fd_pack_addr_use_t * use_by_bank     = pack->use_by_bank    [bank_tile];
  ulong                use_by_bank_cnt = pack->use_by_bank_cnt[bank_tile];

  ulong max_write_cost_per_acct = pack->lim->max_write_cost_per_acct;

  ushort compressed_slot_number = pack->compressed_slot_number;

  ulong txns_scheduled  = 0UL;
  ulong cus_scheduled   = 0UL;
  ulong bytes_scheduled = 0UL;
  ulong alloc_scheduled = 0UL;

  ulong bank_tile_mask = 1UL << bank_tile;

  ulong fast_path     = 0UL;
  ulong slow_path     = 0UL;
  ulong cu_limit_c    = 0UL;
  ulong byte_limit_c  = 0UL;
  ulong alloc_limit_c = 0UL;
  ulong write_limit_c = 0UL;
  ulong skip_c        = 0UL;
  ulong preexec_unchanged_c = 0UL; /* PEBBLE preexec */

  /* PEBBLE preexec: see fd_pebble_preexec_set_deadline */
  int   timed     = preexec & (pack->preexec_deadline_tick!=LONG_MAX);
  ulong looked_c  = 0UL;

  ulong min_cus   = ULONG_MAX;
  ulong min_bytes = ULONG_MAX;
  ulong skipped_cus_min = ULONG_MAX; /* PEBBLE: see sched_return_t */

  /* PEBBLE park: im iterates over sched_from, ip over parked for a
     full scan (merged in priority order). */
  treap_rev_iter_t im = treap_rev_iter_init( sched_from, pool );
  treap_rev_iter_t ip = (park & full) ? treap_rev_iter_init( parked, pool ) : treap_idx_null();
  for(;;) {
    int im_done = treap_rev_iter_done( im );
    int ip_done = treap_rev_iter_done( ip );
    if( FD_UNLIKELY( im_done & ip_done ) ) break;

    /* PEBBLE preexec: the time left shrinks while the scan goes.  Once
       the CU limit is below the smallest CU estimate, every transaction
       left would be skipped for it: stop.  The scan is not complete, so
       smallest_in_treap is not updated below. */
    if( FD_UNLIKELY( timed && !((++looked_c)&0xFUL) ) ) {
      double cap = (double)( pack->preexec_deadline_tick-fd_tickcount() )*pack->preexec_cus_per_tick;
      if( cap<(double)cu_limit ) cu_limit = cap>0. ? (ulong)cap : 0UL;
      if( FD_UNLIKELY( cu_limit<smallest_in_treap->cus ) ) {
        skipped_cus_min = fd_ulong_min( skipped_cus_min, smallest_in_treap->cus );
        pack->preexec_scan_aborted_cnt++;
        break;
      }
    }

    int from_parked = !ip_done && ( im_done || COMPARE_WORSE_TOTAL( pool+im, pool+ip ) );
    treap_rev_iter_t _cur = from_parked ? ip : im;
    /* Capture next so that we can delete while we iterate. */
    if( from_parked ) ip = treap_rev_iter_next( ip, pool );
    else              im = treap_rev_iter_next( im, pool );
    treap_rev_iter_t prev = from_parked ? ip : im;

#   if FD_HAS_X86
    if( !treap_rev_iter_done( prev ) ) _mm_prefetch( &(pool[ prev ].prev),      _MM_HINT_T0 );
#   endif

    fd_pack_ord_txn_t * cur = treap_rev_iter_ele( _cur, pool );
    pack->park_stats->full_considered += (ulong)from_parked;

    min_cus   = fd_ulong_min( min_cus,   cur->compute_est     );
    min_bytes = fd_ulong_min( min_bytes, cur->txn->payload_sz );

    /* PEBBLE preexec: reverted in this slot, and nothing it references
       changed since, so it would be reverted again: it is not
       pre-executed again, and counts as reverted again, once per gap
       (see pebble_lock_id), even if the checks below would skip it.  A
       pre-execution scan blocks nothing it skips. */
    if( FD_UNLIKELY( preexec && cur->pebble_revert_slot==compressed_slot_number && preexec_unchanged( pack, cur ) ) ) {
      uint gap_id = preexec_gap_id( pack );
      if( FD_UNLIKELY( (cur->pebble_lock_id!=gap_id) | (cur->pebble_lock_slot!=compressed_slot_number) ) ) {
        cur->pebble_lock_id   = gap_id;
        cur->pebble_lock_slot = compressed_slot_number;
        pack->preexec_reverted_cnt++;
      }
      preexec_unchanged_c++;
      continue;
    }

    ulong conflicts = 0UL;

    if( FD_UNLIKELY( cur->compute_est>cu_limit ) ) {
      /* Too big to be scheduled at the moment, but might be okay for
         the next microblock, so we don't want to delay it. */
      cu_limit_c++;
      skipped_cus_min = fd_ulong_min( skipped_cus_min, cur->compute_est ); /* PEBBLE */
      continue;
    }

    if( FD_UNLIKELY( cur->txn->pack_alloc>alloc_limit ) ) {
      /* We don't want to consider this until the next block, but
         checking alloc is as cheap as checking cur->skip, so there's
         not a big difference. */
      alloc_limit_c++;
      /* PEBBLE: it blocks nothing.  If it exceeds the allocation left
         even once every microblock in flight gave its allocation back
         (see alloc_inflight), that is final for the block: as for a
         write cost below, it goes to dead.  PEBBLE park: either way,
         when looking at pending only, the transactions it dominates
         must be looked at: scan again, full. */
      if( FD_LIKELY( pack->pebble ) ) {
        ulong landed = fd_ulong_sat_sub( pack->alloc_consumed, pack->alloc_inflight_sum );
        if( cur->txn->pack_alloc>fd_ulong_sat_sub( pack->lim->max_allocated_data_per_block, landed ) ) {
          cur->skip = compressed_slot_number;
          pack->dead_found[ pack->dead_found_cnt++ ] = (ushort)(cur-pool);
        }
        if( park_tracked( pack, cur ) & !full ) { *restart = 1; break; }
      }
      continue;
    }

    /* Likely? Unlikely?  PEBBLE: bitset_*_blocked is a superset of
       bitset_*_in_use. */
    if( FD_LIKELY( !FD_PACK_BITSET_INTERSECT4_EMPTY( bitset_rw_blocked, bitset_w_blocked, cur->w_bitset, cur->rw_bitset ) ) ) {
      fast_path++;
      /* PEBBLE park: it reads an account written by a skipped
         transaction of higher priority (writing one, it would be
         parked already), which dominates it.  See park_lazy_record. */
      if( FD_UNLIKELY( park & !from_parked ) &&
          !FD_PACK_BITSET_INTERSECT4_EMPTY( bitset_w_skipped, bitset_w_skipped, cur->rw_bitset, cur->rw_bitset ) ) park_lazy_push( pack, cur );
      BLOCK_ACCOUNTS( cur );
      continue;
    }

    /* PEBBLE: same as above, for the accounts without a bit.  Counted
       as a slow-path conflict. */
    if( FD_UNLIKELY( (!!cur->pebble_slowpath) & slow_blocked_any ) ) {
      if( slow_blocked( pack, cur ) ) {
        slow_path++;
        slowpath_skip_blocked_c++;
        if( FD_UNLIKELY( park & !from_parked ) ) park_lazy_push( pack, cur ); /* PEBBLE park: as above */
        BLOCK_ACCOUNTS( cur );
        continue;
      }
    }

    /* PEBBLE park: dominated by a parked writer that this scan does not
       look at (it only looks at pending), see park_dominated.  Where
       the other conflicts are found, as without parking. */
    if( FD_UNLIKELY( park & block_skipped & !full ) && park_dominated( pack, cur ) ) {
      fast_path++;
      park_lazy_push( pack, cur );
      BLOCK_ACCOUNTS( cur );
      continue;
    }

    /* Without Pebble, it exceeded a write cost earlier in this slot.
       PEBBLE: never with Pebble, such a transaction is in dead (see
       dead_insert). */
    if( FD_UNLIKELY( cur->skip==compressed_slot_number ) ) {
      skip_c++;
      continue;
    }

    /* If skip>FD_PACK_SKIP_CNT but not compressed_slot_number, it means
       it's the compressed slot number of a previous slot.  We don't
       care unless we're going to update the value though, so we don't
       need to eagerly reset it to FD_PACK_SKIP_CNT.
       compressed_slot_number is a ushort, so it's possible for it to
       roll over, but the transaction lifetime is much shorter than
       that, so it won't be a problem. */

    if( FD_UNLIKELY( cur->txn->payload_sz>byte_limit ) ) {
      byte_limit_c++;
      continue;
    }


    fd_txn_t const * txn = TXN(cur->txn);
    fd_acct_addr_t const * accts   = fd_txn_get_acct_addrs( txn, cur->txn->payload );
    fd_acct_addr_t const * alt     = cur->txn_e->alt_accts;
    /* Check conflicts between this transaction's writable accounts and
       current readers.
       PEBBLE: check also the write costs, and the accounts the scan's
       lock id locks (round-locked).
       */
    int pebble_locked = 0; /* PEBBLE */
    /* PEBBLE: if an earlier scan with this lock id in this slot found it
       locked, an account it writes is still locked, so the loop below
       ends at the latest on that account, write-dead or locked.  Then
       the accounts in use only matter for the write cost check, and are
       only looked up when the write cost is exceeded.  If it ever went
       through all the accounts, it is checked again in full (retry). */
    int stamped = (!!lock_id) & (cur->pebble_lock_id==lock_id) & (cur->pebble_lock_slot==compressed_slot_number);
  retry:
    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {

      fd_acct_addr_t acct = *ACCT_ITER_TO_PTR( iter );

      fd_pack_wcost_ele_t const * in_wcost_table = wcost_map_ele_query_const( writer_costs, &acct, NULL, writers );
      int                         over_wcost     = in_wcost_table && in_wcost_table->total_cost+cur->compute_est > max_write_cost_per_acct; /* PEBBLE */
      fd_pack_addr_use_t        * use            = ( (!stamped) | over_wcost ) ? acct_uses_query( acct_in_use, acct, NULL ) : NULL;

      /* PEBBLE: the write cost is only checked for an account not in
         use.  Its write cost can then only go down with the rebate of a
         microblock writing it, and no such microblock is in flight:
         rebates are applied when pack sees the microblock complete,
         before it releases its accounts.  So exceeding it is final for
         the block.  An account in use is a conflict, the microblock
         using it may still lower its write cost. */
      if( FD_UNLIKELY( !use && over_wcost ) ) {
        /* Can't be scheduled until the next block */
        conflicts = ULONG_MAX;
        break;
      }

       /* PEBBLE: the scan's lock id locks this account: a transaction
          of this round changed it (see pebble_lock). */
      if( FD_UNLIKELY( lock_id && in_wcost_table && in_wcost_table->pebble_lock==lock_id ) ) {
        pebble_locked = 1;
        break;
      }

      if( FD_UNLIKELY( use ) ) conflicts |= use->in_use_by; /* break? */
    }
    if( FD_UNLIKELY( stamped & (!pebble_locked) & (conflicts!=ULONG_MAX) ) ) { /* PEBBLE: never expected */
      stamped   = 0;
      conflicts = 0UL;
      goto retry;
    }
    if( FD_UNLIKELY( pebble_locked ) ) { /* PEBBLE: see pebble_lock_id */
      cur->pebble_lock_id   = lock_id;
      cur->pebble_lock_slot = compressed_slot_number;
    }

    if( FD_UNLIKELY( conflicts==ULONG_MAX ) ) {
      /* PEBBLE: exceeding the write cost of an account not in use is
         final for the block (see above), so the transaction is skipped
         for the rest of the slot right away.  Upstream skips it
         FD_PACK_SKIP_CNT times first, because its rebates arrive on a
         link and can lower the write cost after the microblock that
         wrote the account completed; here they are applied at the
         completion.  Bundles still count down (fd_pack_try_schedule_bundle),
         their limits include CU limits that any rebate can lift. */
      cur->skip = compressed_slot_number;
      write_limit_c++;
      /* PEBBLE: with Pebble, it leaves pending or parked for dead after
         the scan (see dead_insert), so it blocks nothing.  PEBBLE park:
         when looking at pending only, the transactions it dominates
         must be looked at: scan again (nothing was scheduled yet, since
         one transaction at most is), full this time. */
      if( FD_LIKELY( pack->pebble ) ) {
        pack->dead_found[ pack->dead_found_cnt++ ] = (ushort)(cur-pool);
        if( park_tracked( pack, cur ) & !full ) { *restart = 1; break; }
      }
      continue;
    }

    if( FD_UNLIKELY( pebble_locked ) ) { /* PEBBLE */
      slow_path++;
      pebble_locked_c++;
      BLOCK_ACCOUNTS( cur );
      continue;
    }

    if( FD_UNLIKELY( conflicts ) ) {
      slow_path++;
      BLOCK_ACCOUNTS( cur );
      continue;
    }

    /* Check conflicts between this transaction's readonly accounts and
       current writers */
    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {

      fd_acct_addr_t const * acct = ACCT_ITER_TO_PTR( iter );
      if( fd_pebble_unwritable_contains( acct ) ) continue; /* No need to track sysvars because they can't be writable */

      fd_pack_addr_use_t * use = acct_uses_query( acct_in_use,  *acct, NULL );
      if( use ) conflicts |= (use->in_use_by & FD_PACK_IN_USE_WRITABLE) ? use->in_use_by : 0UL;
    }

    if( FD_UNLIKELY( conflicts ) ) {
      slow_path++;
      BLOCK_ACCOUNTS( cur );
      continue;
    }

    /* Include this transaction in the microblock! */
    FD_PACK_BITSET_OR( bitset_rw_in_use,  cur->rw_bitset );
    FD_PACK_BITSET_OR( bitset_w_in_use,   cur->w_bitset  );
    FD_PACK_BITSET_OR( bitset_rw_blocked, cur->rw_bitset ); /* PEBBLE */
    FD_PACK_BITSET_OR( bitset_w_blocked,  cur->w_bitset  ); /* PEBBLE */

    fd_txn_p_t * out_txnp = out->txnp;
    if( FD_LIKELY( cur->txn->payload_sz>=1024UL ) ) pack_memcpy_out( out_txnp->payload, cur->txn->payload, cur->txn->payload_sz );
    else                                            fd_memcpy      ( out_txnp->payload, cur->txn->payload, cur->txn->payload_sz );

    out_txnp->payload_sz                                = cur->txn->payload_sz;
    out_txnp->pack_cu.requested_exec_plus_acct_data_cus = cur->txn->pack_cu.requested_exec_plus_acct_data_cus;
    out_txnp->pack_cu.non_execution_cus                 = cur->txn->pack_cu.non_execution_cus;
    out_txnp->pack_alloc                                = cur->txn->pack_alloc;
    out_txnp->scheduler_arrival_time_nanos              = cur->txn->scheduler_arrival_time_nanos;
    out_txnp->first_seen_nanos                          = cur->txn->first_seen_nanos;
    out_txnp->source_tpu                                = cur->txn->source_tpu;
    out_txnp->source_ipv4                               = cur->txn->source_ipv4;
    out_txnp->flags                                     = cur->txn->flags;
    fd_memcpy( TXN(out_txnp), txn, fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );

    /* Copy the ALT accounts from the source fd_txn_e_t */
    ulong alt_acct_cnt = (ulong)txn->addr_table_adtl_cnt;
    if( FD_UNLIKELY( alt_acct_cnt ) ) pack_memcpy_out( out->alt_accts, cur->txn_e->alt_accts, alt_acct_cnt*sizeof(fd_acct_addr_t) );
    out++;

    /* PEBBLE park: leave the orderings while the accounts are still in
       acct_to_bitset.  The transactions it dominated are unparked after
       the scan: moving them now would disturb the iteration. */
    if( park_tracked( pack, cur ) ) park_untrack( pack, cur );

    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
      fd_acct_addr_t acct_addr = *ACCT_ITER_TO_PTR( iter );

      fd_pack_wcost_ele_t * in_wcost_table = wcost_map_ele_query( writer_costs, &acct_addr, NULL, writers );
      if( !in_wcost_table ) {
        in_wcost_table = wcost_pool_ele_acquire( writers );
        in_wcost_table->key                 = acct_addr;
        in_wcost_table->total_cost          = 0UL;
        in_wcost_table->pebble_lock         = 0U; /* PEBBLE */
        in_wcost_table->pebble_change_seq   = 0U; /* PEBBLE */
        wcost_map_ele_insert     ( writer_costs, in_wcost_table, writers );
        wcost_dlist_ele_push_tail( written_list, in_wcost_table, writers );
      }
      in_wcost_table->total_cost += cur->compute_est;

      fd_pack_addr_use_t * use = acct_uses_insert( acct_in_use, acct_addr );
      use->in_use_by = bank_tile_mask | FD_PACK_IN_USE_WRITABLE;

      use_by_bank[use_by_bank_cnt++] = *use;

      /* If there aren't any more references to this account in the
         heap, it can't cause any conflicts.  That means we actually
         don't need to record that we are using it, which is good
         because we want to release the bit. */
      release_result_t ret = release_bit_reference( pack, &acct_addr );
      FD_PACK_BITSET_CLEARN( bitset_rw_in_use, ret.clear_rw_bit );
      FD_PACK_BITSET_CLEARN( bitset_w_in_use,  ret.clear_w_bit  );
      /* PEBBLE: no need to clear the blocked bitsets, a released bit is
         not reused during this scan. */
    }
    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {

      fd_acct_addr_t acct_addr = *ACCT_ITER_TO_PTR( iter );

      if( fd_pebble_unwritable_contains( &acct_addr ) ) continue; /* No need to track sysvars because they can't be writable */

      fd_pack_addr_use_t * use = acct_uses_query( acct_in_use,  acct_addr, NULL );
      if( !use ) { use = acct_uses_insert( acct_in_use, acct_addr ); use->in_use_by = 0UL; }

      if( !(use->in_use_by & bank_tile_mask) ) use_by_bank[use_by_bank_cnt++] = *use;
      use->in_use_by |= bank_tile_mask;
      use->in_use_by &= ~FD_PACK_IN_USE_BIT_CLEARED;


      release_result_t ret = release_bit_reference( pack, &acct_addr );
      FD_PACK_BITSET_CLEARN( bitset_rw_in_use, ret.clear_rw_bit );
      FD_PACK_BITSET_CLEARN( bitset_w_in_use,  ret.clear_w_bit  );
    }

    txns_scheduled  += 1UL;                      txn_limit       -= 1UL;
    cus_scheduled   += cur->compute_est;         cu_limit        -= cur->compute_est;
    bytes_scheduled += cur->txn->payload_sz;     byte_limit      -= cur->txn->payload_sz;
    alloc_scheduled += cur->txn->pack_alloc;     alloc_limit     -= cur->txn->pack_alloc;

    *(use_by_bank_txn++) = use_by_bank_cnt;

    pack->park_stats->parked -= (ulong)from_parked; /* PEBBLE park */
    expq_remove( pack->expiration_q, cur->expq_idx );
    treap_idx_remove( from_parked ? parked : sched_from, _cur, pool ); /* PEBBLE park */
    if( FD_UNLIKELY( preexec ) ) {
      /* PEBBLE preexec: keep it, with its signature and nonce, until
         its microblock completes. */
      cur->root = FD_ORD_TXN_ROOT_PREEXEC_INFLIGHT;
      cur->pebble_revert_slot = compressed_slot_number;
      pack->preexec_inflight[ bank_tile ] = _cur;
      pack->preexec_inflight_cnt++;
      pack->preexec_scheduled_cnt++;
    } else {
      if( FD_UNLIKELY( cur->txn->flags & FD_TXN_P_FLAGS_DURABLE_NONCE ) ) noncemap_ele_remove_fast( pack->noncemap, cur, pack->pool );
      sig2txn_ele_remove_fast( pack->signature_map, cur, pool );
      cur->root = FD_ORD_TXN_ROOT_FREE;
      round_list_remove( pack, cur ); /* PEBBLE one round */
      trp_pool_idx_release( pool, _cur );
      pack->pending_txn_cnt--;
    }

    if( FD_UNLIKELY( (cu_limit<smallest_in_treap->cus) | (txn_limit==0UL) | (byte_limit<smallest_in_treap->bytes) ) ) break;
  }

  pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_TAKEN_IDX               ] += txns_scheduled;
  pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CU_LIMIT_IDX            ] += cu_limit_c;
  pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_FAST_IDX       ] += fast_path;
  pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_BYTE_LIMIT_IDX          ] += byte_limit_c;
  pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_ALLOC_LIMIT_IDX         ] += alloc_limit_c;
  pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_IDX          ] += write_limit_c;
  pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_SLOW_IDX       ] += slow_path;
  pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_DEFERRED_IDX ] += skip_c;

  /* PEBBLE */
  pack->preexec_unchanged_cnt += preexec_unchanged_c;
  pack->round_locked_cnt          += pebble_locked_c;
  pack->slowpath_skip_blocked_cnt += slowpath_skip_blocked_c;

  /* If we scanned the whole treap and didn't break early, we now have a
     better estimate of the smallest.
     PEBBLE park: the estimate covers parked too. */
  if( FD_UNLIKELY( treap_rev_iter_done( im ) & treap_rev_iter_done( ip ) & (!*restart) &
                   ( (!park) | full | (!treap_ele_cnt( parked )) ) ) ) {
    smallest_in_treap->cus   = min_cus;
    smallest_in_treap->bytes = min_bytes;
  }

  /* PEBBLE: the transactions that exceeded a write cost, or the
     allocation left for good, go to dead
     PEBBLE park: the ones found dominated are recorded and parked, then
     the ones not dominated anymore are unparked. */
  for( ulong i=0UL; i<pack->dead_found_cnt; i++ ) dead_insert( pack, pool + pack->dead_found[ i ] );
  pack->dead_found_cnt = 0UL;
  if( park ) {
    for( ulong i=0UL; i<pack->park_lazy_cnt; i++ ) park_lazy_record( pack, pool + pack->park_lazy[ i ] );
    pack->park_lazy_cnt = 0UL;
    park_process_cands( pack );
  }

  pack->use_by_bank_cnt[bank_tile] = use_by_bank_cnt;
  FD_PACK_BITSET_COPY( pack->bitset_rw_in_use, bitset_rw_in_use );
  FD_PACK_BITSET_COPY( pack->bitset_w_in_use,  bitset_w_in_use  );

  sched_return_t to_return = { .cus_scheduled=cus_scheduled,     .txns_scheduled=txns_scheduled,
                               .bytes_scheduled=bytes_scheduled, .alloc_scheduled=alloc_scheduled,
                               .skipped_cus_min=skipped_cus_min };
  return to_return;

#undef BLOCK_ACCOUNTS
}

int
fd_pebble_microblock_complete( fd_pebble_t * pack,
                               ulong       bank_tile ) {
  /* If the account is in use writably, and it's in use by this banking
     tile, then this banking tile must be the sole writer to it, so it's
     always okay to clear the writable bit. */
  ulong clear_mask = ~((1UL<<bank_tile) | FD_PACK_IN_USE_WRITABLE);

  /* PEBBLE: its rebate, if any, was applied (see alloc_inflight) */
  pack->alloc_inflight_sum         -= pack->alloc_inflight[ bank_tile ];
  pack->alloc_inflight[ bank_tile ] = 0UL;

  /* If nothing outstanding, bail quickly */
  if( FD_UNLIKELY( !(pack->outstanding_microblock_mask & (1UL<<bank_tile)) ) ) return 0;

  pack->change_cnt++; /* PEBBLE */

  FD_PACK_BITSET_DECLARE( bitset_rw_in_use );
  FD_PACK_BITSET_DECLARE( bitset_w_in_use  );
  FD_PACK_BITSET_COPY( bitset_rw_in_use, pack->bitset_rw_in_use );
  FD_PACK_BITSET_COPY( bitset_w_in_use,  pack->bitset_w_in_use  );

  fd_pack_addr_use_t * base = pack->use_by_bank[bank_tile];

  fd_pack_ord_txn_t       * best         = NULL;
  fd_pack_penalty_treap_t * best_penalty = NULL;
  ulong                     txn_cnt      = 0UL;

  for( ulong i=0UL; i<pack->use_by_bank_cnt[bank_tile]; i++ ) {
    fd_pack_addr_use_t * use = acct_uses_query( pack->acct_in_use, base[i].key, NULL );
    FD_TEST( use );
    use->in_use_by &= clear_mask;

    /* In order to properly bound the size of bitset_map, we need to
       release the "reference" to the account when we schedule it.
       However, that poses a bit of a problem here, because by the time
       we complete the microblock, that account could have been assigned
       a different bit in the bitset.  The scheduling step tells us if
       that is the case, and if so, we know that the bits in
       bitset_w_in_use and bitset_rw_in_use were already cleared as
       necessary.

       Note that it's possible for BIT_CLEARED to be set and then unset
       by later uses, but then the account would be in use on other
       banks, so we wouldn't try to observe the old value.  For example:
       Suppose bit 0->account A, bit 1->account B, and we have two
       transactions that read A, B.  We schedule a microblock to bank 0,
       taking both transactions, which sets the counts for A, B to 0,
       and releases the bits, clearing bits 0 and 1, and setting
       BIT_CLEARED.  Then we get two more transactions that read
       accounts C, D, A, B, and they get assigned 0->C, 1->D, 2->A,
       3->B.  We try to schedule a microblock to bank 1 that takes one
       of those transactions.  This unsets BIT_CLEARED for A, B.
       Finally, the first microblock completes.  Even though the bitset
       map has the new bits for A and B which are "wrong" compared to
       when the transaction was initially scheduled, those bits have
       already been cleared and reset properly in the bitset as needed.
       A and B will still be in use by bank 1, so we won't clear any
       bits.  If, on the other hand, the microblock scheduled to bank 1
       completes first, bits 0 and 1 will be cleared for accounts C and
       D, while bits 2 and 3 will remain set, which is correct.  Then
       when bank 0 completes, bits 2 and 3 will be cleared. */
    if( FD_LIKELY( !use->in_use_by ) ) { /* if in_use_by==0, doesn't include BIT_CLEARED */
      fd_pack_bitset_acct_mapping_t * q = bitset_map_query( pack->acct_to_bitset, base[i].key, NULL );
      FD_TEST( q );
      FD_PACK_BITSET_CLEARN( bitset_w_in_use,  q->bit );
      FD_PACK_BITSET_CLEARN( bitset_rw_in_use, q->bit );

      /* Because this account is no longer in use, it might be possible
         to schedule a transaction that writes to it.  Check its
         penalty treap if it has one, and potentially move it to the
         main treap. */
      fd_pack_penalty_treap_t * p_trp = penalty_map_query( pack->penalty_treaps, base[i].key, NULL );
      if( FD_UNLIKELY( p_trp ) ) {
        fd_pack_ord_txn_t * best_in_trp = treap_rev_iter_ele( treap_rev_iter_init( p_trp->penalty_treap, pack->pool ), pack->pool );
        if( FD_UNLIKELY( !best || COMPARE_WORSE( best, best_in_trp ) ) ) {
          best         = best_in_trp;
          best_penalty = p_trp;
        }
      }
    }

    if( FD_LIKELY( !(use->in_use_by & ~FD_PACK_IN_USE_BIT_CLEARED) ) ) acct_uses_remove( pack->acct_in_use, use );

    /* Bundle transactions can have empty account groups. */
    while( pack->use_by_bank_txn[ bank_tile ][ txn_cnt ]<i+1UL ) txn_cnt++;
    if( FD_UNLIKELY( i+1UL==pack->use_by_bank_txn[ bank_tile ][ txn_cnt ] ) ) {
      txn_cnt++;
      if( FD_LIKELY( best ) ) {
        /* move best to the main treap */
        treap_ele_remove( best_penalty->penalty_treap, best, pack->pool );
        best->root = FD_ORD_TXN_ROOT_PENDING;
        treap_ele_insert( pack->pending,               best, pack->pool );

        pack->pending_smallest->cus   = fd_ulong_min( pack->pending_smallest->cus,   best->compute_est             );
        pack->pending_smallest->bytes = fd_ulong_min( pack->pending_smallest->bytes, best->txn_e->txnp->payload_sz );

        if( FD_UNLIKELY( !treap_ele_cnt( best_penalty->penalty_treap ) ) ) {
          /* Update the cache */
          bitset_map_query( pack->acct_to_bitset, best_penalty->key, NULL )->penalty = 0;
          treap_delete( treap_leave( best_penalty->penalty_treap ) );
          /* Removal invalidates any pointers we got from
             penalty_map_query, but we immediately set these to NULL, so
             we're not keeping any pointers around. */
          penalty_map_remove( pack->penalty_treaps, best_penalty );
        }
        best         = NULL;
        best_penalty = NULL;
      }
    }
  }

  pack->use_by_bank_cnt[bank_tile] = 0UL;

  FD_PACK_BITSET_COPY( pack->bitset_rw_in_use, bitset_rw_in_use );
  FD_PACK_BITSET_COPY( pack->bitset_w_in_use,  bitset_w_in_use  );

  /* outstanding_microblock_mask never has the writable bit set, so we
     don't care about clearing it here either. */
  pack->outstanding_microblock_mask &= clear_mask;
  return 1;
}

#define TRY_BUNDLE_NO_READY_BUNDLES      0
#define TRY_BUNDLE_HAS_CONFLICTS       (-1)
#define TRY_BUNDLE_DOES_NOT_FIT        (-2)
#define TRY_BUNDLE_SUCCESS(n)          ( n) /* schedule bundle with n transactions */
static inline int
fd_pack_try_schedule_bundle( fd_pebble_t  * pack,
                             ulong        bank_tile,
                             fd_txn_e_t * out ) {
  int state = pack->initializer_bundle_state;
  if( FD_UNLIKELY( (state==FD_PACK_IB_STATE_PENDING) | (state==FD_PACK_IB_STATE_FAILED ) ) ) return TRY_BUNDLE_NO_READY_BUNDLES;

  fd_pack_ord_txn_t * pool    = pack->pool;
  treap_t           * bundles = pack->pending_bundles;

  int require_ib;
  if( FD_UNLIKELY( state==FD_PACK_IB_STATE_NOT_INITIALIZED ) ) { require_ib = 1; }
  if( FD_LIKELY  ( state==FD_PACK_IB_STATE_READY           ) ) { require_ib = 0; }

  treap_rev_iter_t _cur  = treap_rev_iter_init( bundles, pool );
  ulong bundle_idx = ULONG_MAX;

  /* Skip any that we've marked as won't fit in this block */
  while( FD_UNLIKELY( !treap_rev_iter_done( _cur ) && treap_rev_iter_ele( _cur, pool )->skip==pack->compressed_slot_number ) ) {
    _cur = treap_rev_iter_next( _cur, pool );
    pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_DEFERRED_IDX ]++;
  }

  /* If there are no normal bundles to run, then fall back to the
     pre-rotation treap. This is because fresh bundles usually don't
     arrive exactly at the start of our leader rotation, so whilst we
     are waiting for fresh bundles we should try the pre-rotation ones. */
  int                             is_pre_rotation     = 0;
  fd_pack_pre_rotation_bundle_t * pre_rotation_bundle = NULL;
  if( FD_UNLIKELY( treap_rev_iter_done( _cur ) ) ) {
    if( FD_UNLIKELY( require_ib ) ) return TRY_BUNDLE_NO_READY_BUNDLES;
    is_pre_rotation = 1;
    ulong best = pre_rotation_best_bundle_idx( pack );
    if( FD_UNLIKELY( best==ULONG_MAX ) ) return TRY_BUNDLE_NO_READY_BUNDLES;
    pre_rotation_bundle = pack->pre_rotation_bundles + best;
    _cur                = treap_rev_iter_init( pre_rotation_bundle->treap, pool );
  }

  if( FD_UNLIKELY( treap_rev_iter_done( _cur ) ) ) return TRY_BUNDLE_NO_READY_BUNDLES;

  treap_rev_iter_t   _txn0 = _cur;
  fd_pack_ord_txn_t * txn0 = treap_rev_iter_ele( _txn0, pool );
  int is_ib = !!(txn0->txn->flags & FD_TXN_P_FLAGS_INITIALIZER_BUNDLE);
  bundle_idx = RC_TO_REL_BUNDLE_IDX( txn0->rewards, txn0->compute_est );

  if( FD_UNLIKELY( require_ib & !is_ib ) ) return TRY_BUNDLE_NO_READY_BUNDLES;

  /* At this point, we have our candidate bundle, so we'll schedule it
     if we can.  If we can't, we won't schedule anything. */


  fd_pack_addr_use_t * bundle_temp_inserted[ FD_PACK_MAX_TXN_PER_BUNDLE * FD_TXN_ACCT_ADDR_MAX ];
  ulong bundle_temp_inserted_cnt = 0UL;

  ulong bank_tile_mask = 1UL << bank_tile;

  int doesnt_fit   = 0;
  int has_conflict = 0;
  ulong txn_cnt = 0UL;

  ulong cu_limit         = pack->lim->max_cost_per_block           - pack->cumulative_block_cost;
  ulong byte_limit       = pack->lim->max_data_bytes_per_block     - pack->data_bytes_consumed;
  ulong microblock_limit = pack->lim->max_microblocks_per_block    - pack->microblock_cnt;
  ulong alloc_limit      = pack->lim->max_allocated_data_per_block - pack->alloc_consumed;

  FD_PACK_BITSET_DECLARE( bitset_rw_in_use );
  FD_PACK_BITSET_DECLARE( bitset_w_in_use  );
  FD_PACK_BITSET_COPY( bitset_rw_in_use, pack->bitset_rw_in_use );
  FD_PACK_BITSET_COPY( bitset_w_in_use,  pack->bitset_w_in_use  );

  /* last_use_in_txn_cnt[i+1] Keeps track of the number of accounts that
     have their last reference in transaction i of the bundle.  This
     esoteric value is important for computing use_by_bank_txn.
     last_use_in_txn_cnt[0] is garbage. */
  ulong last_use_in_txn_cnt[ 1UL+FD_PACK_MAX_TXN_PER_BUNDLE ] = { 0UL };

  fd_pack_addr_use_t   null_use[1]    = {{{{ 0 }}, { 0 }}};
  fd_pack_wcost_ele_t  null_wcost[1]  = { 0 };

  while( !(doesnt_fit | has_conflict) & !treap_rev_iter_done( _cur ) ) {
    fd_pack_ord_txn_t * cur = treap_rev_iter_ele( _cur, pool );
    ulong this_bundle_idx = RC_TO_REL_BUNDLE_IDX( cur->rewards, cur->compute_est );
    if( FD_UNLIKELY( this_bundle_idx!=bundle_idx ) ) break;

    if( FD_UNLIKELY( cur->compute_est>cu_limit ) ) {
      doesnt_fit = 1;
      pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CU_LIMIT_IDX ]++;
      break;
    }
    cu_limit -= cur->compute_est;

    /* Each transaction in a bundle turns into a microblock */
    if( FD_UNLIKELY( microblock_limit==0UL ) ) {
      doesnt_fit = 1;
      FD_MCNT_INC( PACK, BLOCK_MICROBLOCK_LIMIT_REACHED, 1UL );
      break;
    }
    microblock_limit--;

    if( FD_UNLIKELY( cur->txn->payload_sz+MICROBLOCK_DATA_OVERHEAD>byte_limit ) ) {
      doesnt_fit = 1;
      pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_BYTE_LIMIT_IDX ]++;
      break;
    }
    byte_limit -= cur->txn->payload_sz + MICROBLOCK_DATA_OVERHEAD;

    if( FD_UNLIKELY( cur->txn->pack_alloc>alloc_limit ) ) {
      doesnt_fit = 1;
      pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_ALLOC_LIMIT_IDX ]++;
      break;
    }
    alloc_limit -= cur->txn->pack_alloc;

    if( FD_UNLIKELY( !FD_PACK_BITSET_INTERSECT4_EMPTY( pack->bitset_rw_in_use, pack->bitset_w_in_use, cur->w_bitset, cur->rw_bitset ) ) ) {
      has_conflict = 1;
      pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_FAST_IDX ]++;
      break;
    }

    /* Don't update the actual in-use bitset, because the transactions
       in the bundle are allowed to conflict with each other. */
    FD_PACK_BITSET_OR( bitset_rw_in_use, cur->rw_bitset );
    FD_PACK_BITSET_OR( bitset_w_in_use,  cur->w_bitset  );


    fd_txn_t const * txn = TXN(cur->txn);
    fd_acct_addr_t const * accts   = fd_txn_get_acct_addrs( txn, cur->txn->payload );
    fd_acct_addr_t const * alt     = cur->txn_e->alt_accts;

    /* Check conflicts between this transaction's writable accounts and
       current readers */
    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {

      fd_acct_addr_t acct = *ACCT_ITER_TO_PTR( iter );

      fd_pack_addr_use_t * in_bundle_temp = acct_uses_query          ( pack->bundle_temp_map, acct, null_use                  );
      ulong current_cost                  = wcost_map_ele_query_const( pack->writer_costs,   &acct, null_wcost, pack->writers )->total_cost;
      ulong carried_cost                  = (ulong)in_bundle_temp->carried_cost;
      if( FD_UNLIKELY( current_cost + carried_cost + cur->compute_est > pack->lim->max_write_cost_per_acct ) ) {
        doesnt_fit = 1;
        pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_IDX ]++;
        break;
      }

      if( FD_LIKELY( in_bundle_temp==null_use ) ) { /* Not in temp bundle table yet */
        in_bundle_temp    = acct_uses_insert( pack->bundle_temp_map, acct );
        in_bundle_temp->_ = 0UL;
        bundle_temp_inserted[ bundle_temp_inserted_cnt++ ] = in_bundle_temp;
      }
      in_bundle_temp->carried_cost += (uint)cur->compute_est; /* < 2^21, but >0 */
      in_bundle_temp->ref_cnt++;
      last_use_in_txn_cnt[ in_bundle_temp->last_use_in ]--;
      in_bundle_temp->last_use_in = (ushort)(txn_cnt+1UL);
      last_use_in_txn_cnt[ in_bundle_temp->last_use_in ]++;

      if( FD_UNLIKELY( acct_uses_query( pack->acct_in_use, acct, null_use )->in_use_by ) ) {
        has_conflict = 1;
        pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_SLOW_IDX ]++;
        break;
      }
    }
    if( has_conflict | doesnt_fit ) break;

    /* Check conflicts between this transaction's readonly accounts and
       current writers */
    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {

      fd_acct_addr_t const * acct = ACCT_ITER_TO_PTR( iter );
      if( fd_pebble_unwritable_contains( acct ) ) continue; /* No need to track sysvars because they can't be writable */

      fd_pack_addr_use_t * in_bundle_temp = acct_uses_query( pack->bundle_temp_map, *acct, null_use );
      if( FD_LIKELY( in_bundle_temp==null_use ) ) { /* Not in temp bundle table yet */
        in_bundle_temp = acct_uses_insert( pack->bundle_temp_map, *acct );
        in_bundle_temp->_ = 0UL;
        bundle_temp_inserted[ bundle_temp_inserted_cnt++ ] = in_bundle_temp;
      }
      in_bundle_temp->ref_cnt++;
      last_use_in_txn_cnt[ in_bundle_temp->last_use_in ]--;
      in_bundle_temp->last_use_in = (ushort)(txn_cnt+1UL);
      last_use_in_txn_cnt[ in_bundle_temp->last_use_in ]++;

      if( FD_UNLIKELY( acct_uses_query( pack->acct_in_use,  *acct, null_use )->in_use_by & FD_PACK_IN_USE_WRITABLE ) ) {
        has_conflict = 1;
        pack->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_SLOW_IDX ]++;
        break;
      }
    }

    if( has_conflict | doesnt_fit ) break;

    txn_cnt++;
    _cur = treap_rev_iter_next( _cur, pool );
  }
  int retval = fd_int_if( doesnt_fit, TRY_BUNDLE_DOES_NOT_FIT,
                                      fd_int_if( has_conflict, TRY_BUNDLE_HAS_CONFLICTS, TRY_BUNDLE_SUCCESS( (int)txn_cnt ) ) );

  if( FD_UNLIKELY( retval<=0 ) ) {
    for( ulong i=0UL; i<bundle_temp_inserted_cnt; i++ ) {
      acct_uses_remove( pack->bundle_temp_map, bundle_temp_inserted[ bundle_temp_inserted_cnt-i-1UL ] );
    }
    FD_TEST( acct_uses_key_cnt( pack->bundle_temp_map )==0UL );

    if( FD_UNLIKELY( retval==TRY_BUNDLE_DOES_NOT_FIT ) ) {
      /* Decrement the skip count for the bundle we just tried. */

      for( _cur=_txn0; !treap_rev_iter_done( _cur ); _cur=treap_rev_iter_next( _cur, pool ) ) {
        fd_pack_ord_txn_t * cur = treap_rev_iter_ele( _cur, pool );
        ulong this_bundle_idx = RC_TO_REL_BUNDLE_IDX( cur->rewards, cur->compute_est );
        if( FD_UNLIKELY( this_bundle_idx!=bundle_idx ) ) break;

        /* See fd_pebble_schedule_impl for this line */
        cur->skip = (ushort)(1+fd_ushort_min( (ushort)(pack->compressed_slot_number-1),
              (ushort)(fd_ushort_min( cur->skip, FD_PACK_SKIP_CNT )-2) ) );
      }
    }
    return retval;
  }

  /* This bundle passed validation, so now we'll take it! */
  pack->outstanding_microblock_mask |= bank_tile_mask;
  FD_MCNT_INC( PACK, PRE_ROTATION_BUNDLE_SCHEDULED, (ulong)is_pre_rotation );

  treap_rev_iter_t   _end  = _cur;
  treap_rev_iter_t   _next;

  /* We'll carefully incrementally construct use_by_bank and
     use_by_bank_txn based on the contents of bundle_temp and
     last_use_in_txn_cnt. */
  fd_pack_addr_use_t * use_by_bank     = pack->use_by_bank    [bank_tile];
  ulong              * use_by_bank_txn = pack->use_by_bank_txn[bank_tile];
  ulong cum_sum = 0UL;
  for( ulong k=0UL; k<txn_cnt; k++ ) { use_by_bank_txn[k] = cum_sum; cum_sum += last_use_in_txn_cnt[ k+1UL ]; }
  pack->use_by_bank_cnt[bank_tile] = cum_sum;


  for( _cur=_txn0; _cur!=_end; _cur=_next ) {
    _next = treap_rev_iter_next( _cur, pool );

    fd_pack_ord_txn_t * cur = treap_rev_iter_ele( _cur, pool );
    fd_txn_t const    * txn = TXN(cur->txn);
    fd_txn_p_t        * out_txnp = out->txnp;
    if( FD_LIKELY( cur->txn->payload_sz>=1024UL ) ) pack_memcpy_out( out_txnp->payload, cur->txn->payload, cur->txn->payload_sz );
    else                                            fd_memcpy      ( out_txnp->payload, cur->txn->payload, cur->txn->payload_sz );
    fd_memcpy( TXN(out_txnp),     txn,               fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );
    out_txnp->payload_sz                      = cur->txn->payload_sz;
    out_txnp->pack_cu.requested_exec_plus_acct_data_cus = cur->txn->pack_cu.requested_exec_plus_acct_data_cus;
    out_txnp->pack_cu.non_execution_cus       = cur->txn->pack_cu.non_execution_cus;
    out_txnp->pack_alloc                      = cur->txn->pack_alloc;
    out_txnp->scheduler_arrival_time_nanos    = cur->txn->scheduler_arrival_time_nanos;
    out_txnp->first_seen_nanos                = cur->txn->first_seen_nanos;
    out_txnp->source_tpu                      = cur->txn->source_tpu;
    out_txnp->source_ipv4                     = cur->txn->source_ipv4;
    out_txnp->flags                           = cur->txn->flags;
    /* Copy the ALT accounts from the source fd_txn_e_t */
    ulong alt_acct_cnt = (ulong)txn->addr_table_adtl_cnt;
    if( FD_UNLIKELY( alt_acct_cnt ) ) pack_memcpy_out( out->alt_accts, cur->txn_e->alt_accts, alt_acct_cnt*sizeof(fd_acct_addr_t) );
    out++;

    pack->cumulative_block_cost += cur->compute_est;
    pack->data_bytes_consumed   += cur->txn->payload_sz + MICROBLOCK_DATA_OVERHEAD;
    pack->alloc_consumed        += cur->txn->pack_alloc;
    pack->alloc_inflight[ bank_tile ] += cur->txn->pack_alloc; /* PEBBLE */
    pack->alloc_inflight_sum          += cur->txn->pack_alloc; /* PEBBLE */
    pack->microblock_cnt        += 1UL;

    if( FD_UNLIKELY( cur->txn->flags & FD_TXN_P_FLAGS_DURABLE_NONCE ) ) noncemap_ele_remove_fast( pack->noncemap, cur, pack->pool );
    sig2txn_ele_remove_fast( pack->signature_map, cur, pack->pool );

    cur->root = FD_ORD_TXN_ROOT_FREE;
    expq_remove( pack->expiration_q, cur->expq_idx );
    if( FD_UNLIKELY( is_pre_rotation ) ) pre_rotation_bundle_remove( pack, pre_rotation_bundle, _cur );
    else                                 treap_idx_remove( pack->pending_bundles, _cur, pack->pool );
    trp_pool_idx_release( pack->pool, _cur );
    pack->pending_txn_cnt--;
  }


  for( ulong i=0UL; i<bundle_temp_inserted_cnt; i++ ) {
    /* In order to clear bundle_temp_map with the typical trick, we need
       to iterate through bundle_temp_inserted backwards. */
    fd_pack_addr_use_t * addr_use = bundle_temp_inserted[ bundle_temp_inserted_cnt-i-1UL ];

    int any_writers = addr_use->carried_cost>0U; /* Did any transaction in this bundle write lock this account address? */

    if( FD_LIKELY( any_writers ) ) { /* UNLIKELY? */
      fd_pack_wcost_ele_t * in_wcost_table = wcost_map_ele_query( pack->writer_costs, &addr_use->key, NULL, pack->writers );
      if( !in_wcost_table ) {
        in_wcost_table = wcost_pool_ele_acquire( pack->writers );
        in_wcost_table->key                 = addr_use->key;
        in_wcost_table->total_cost          = 0UL;
        in_wcost_table->pebble_lock         = 0U; /* PEBBLE */
        in_wcost_table->pebble_change_seq   = 0U; /* PEBBLE */
        wcost_map_ele_insert     ( pack->writer_costs, in_wcost_table, pack->writers );
        wcost_dlist_ele_push_tail( pack->written_list, in_wcost_table, pack->writers );
      }
      in_wcost_table->total_cost += (ulong)addr_use->carried_cost;
    }

    /* in_use_by must be set before releasing the bit reference */
    fd_pack_addr_use_t * use = acct_uses_query( pack->acct_in_use, addr_use->key, NULL );
    if( !use ) { use = acct_uses_insert( pack->acct_in_use, addr_use->key ); use->in_use_by = 0UL; }
    use->in_use_by |= bank_tile_mask | fd_ulong_if( any_writers, FD_PACK_IN_USE_WRITABLE, 0UL );
    use->in_use_by &= ~FD_PACK_IN_USE_BIT_CLEARED;

    use_by_bank[ use_by_bank_txn[ addr_use->last_use_in-1UL ]++ ] = *use;

    for( ulong k=0UL; k<(ulong)addr_use->ref_cnt; k++ ) {
      release_result_t ret = release_bit_reference( pack, &(addr_use->key) );
      FD_PACK_BITSET_CLEARN( bitset_rw_in_use, ret.clear_rw_bit );
      FD_PACK_BITSET_CLEARN( bitset_w_in_use,  ret.clear_w_bit  );
    }

    acct_uses_remove( pack->bundle_temp_map, addr_use );
  }

  FD_PACK_BITSET_COPY( pack->bitset_rw_in_use, bitset_rw_in_use );
  FD_PACK_BITSET_COPY( pack->bitset_w_in_use,  bitset_w_in_use  );

  if( FD_UNLIKELY( is_ib ) ) {
    pack->initializer_bundle_state = FD_PACK_IB_STATE_PENDING;
  }
  pack_memcpy_fini();
  return retval;
}


ulong
fd_pebble_schedule_next_microblock( fd_pebble_t *  pack,
                                    ulong        total_cus,
                                    ulong        bank_tile,
                                    int          schedule_flags,
                                    fd_txn_e_t * out ) {

  /* PEBBLE: if we try to schedule transactions and the block
     is full, there is nothing left to do. */
  pack->sched_status = fd_int_if( !!(schedule_flags & FD_PACK_SCHEDULE_TXN), FD_PACK_PEBBLE_SCHED_STATUS_EXHAUSTED, 0 );
  pack->sched_skipped_cus_min = ULONG_MAX;
  pack->park_lazy_dropped = 0;

  /* PEBBLE one round: the round runs without a marker (see round_seq):
     no transaction can name it, nor the previous one anymore.  With
     round markers this is a safeguard, normally dead code: the pack
     tile schedules the marker of a round before anything else, so the
     round already ran (fd_pebble_marker_schedule).  It is the normal
     path without them. */
  if( FD_UNLIKELY( pack->auction_running & !pack->round_ran ) ) {
    pebble_round_run( pack );
    pack->round_token_valid = 0;
  }

  /* TODO: Decide if these are exactly how we want to handle limits */
  total_cus = fd_ulong_min( total_cus, pack->lim->max_cost_per_block - pack->cumulative_block_cost );

  if( FD_UNLIKELY( (pack->microblock_cnt>=pack->lim->max_microblocks_per_block) ) ) {
    FD_MCNT_INC( PACK, BLOCK_MICROBLOCK_LIMIT_REACHED, 1UL );
    return 0UL;
  }
  if( FD_UNLIKELY( pack->data_bytes_consumed+MICROBLOCK_DATA_OVERHEAD+FD_TXN_MIN_SERIALIZED_SZ>pack->lim->max_data_bytes_per_block) ) {
    FD_MCNT_INC( PACK, BLOCK_BYTE_LIMIT_REACHED, 1UL );
    return 0UL;
  }

  ulong * use_by_bank_txn = pack->use_by_bank_txn[ bank_tile ];

#if FD_HAS_X86
  /* out is a cold dcache chunk.  Its payload is streamed, but the
     metadata and TXN() lines are regular stores; start those reads for
     ownership under the scheduling work. */
  _mm_prefetch( (uchar *)out+FD_TPU_MTU,       _MM_HINT_ET0 );
  _mm_prefetch( (uchar *)out+FD_TPU_MTU+ 64UL, _MM_HINT_ET0 );
  _mm_prefetch( (uchar *)out+FD_TPU_MTU+128UL, _MM_HINT_ET0 );
#endif

  ulong cu_limit    = total_cus;
  ulong txn_limit   = pack->lim->max_txn_per_microblock;
  ulong scheduled   = 0UL;
  ulong byte_limit  = pack->lim->max_data_bytes_per_block - pack->data_bytes_consumed - MICROBLOCK_DATA_OVERHEAD;
  ulong alloc_limit = pack->lim->max_allocated_data_per_block - pack->alloc_consumed;

  sched_return_t status = {0};
  ulong skipped_cus_min = ULONG_MAX; /* PEBBLE: see fd_pebble_unchanged */

  if( FD_UNLIKELY( schedule_flags & FD_PACK_SCHEDULE_BUNDLE ) ) {
    int bundle_result = fd_pack_try_schedule_bundle( pack, bank_tile, out );
    if( FD_UNLIKELY( bundle_result>0                         ) ) return (ulong)bundle_result;
    if( FD_UNLIKELY( bundle_result==TRY_BUNDLE_HAS_CONFLICTS ) ) return 0UL;
    /* in the NO_READY_BUNDLES or DOES_NOT_FIT case, we schedule like
       normal. */
    /* We have the early returns here because try_schedule_bundle does
       the bookkeeping internally, since the calculations are a bit
       different in that case. */
  }


  /* Fill the microblock with transactions. */
  pack->sched_status = 0; /* PEBBLE */
  if( FD_LIKELY( (schedule_flags & FD_PACK_SCHEDULE_TXN) && txn_limit>0UL ) ) {
    uint pebble_round_id = fd_uint_if( pack->pebble & pack->auction_running, pack->round_id, 0U );
    /* PEBBLE park: see fd_pebble_schedule_impl for restart.  The scan
       after a restart looks at pending and parked together, which
       never restarts: two scans at most, however many transactions
       exceed a write cost. */
    int restart;
    int park_mode = pack->park;
    do {
      status = fd_pebble_schedule_impl( pack, pack->pending, cu_limit, txn_limit, byte_limit, alloc_limit, bank_tile,
          pack->pending_smallest, use_by_bank_txn, out+scheduled, pebble_round_id, park_mode, &restart, 0 );
      pack->park_stats->restarts += (ulong)restart;
      skipped_cus_min = fd_ulong_min( skipped_cus_min, status.skipped_cus_min );
      park_mode = fd_int_if( pack->park, 2, 0 );
    } while( FD_UNLIKELY( restart ) );

    scheduled                         += status.txns_scheduled;
    pack->cumulative_block_cost       += status.cus_scheduled;
    pack->data_bytes_consumed         += status.bytes_scheduled;
    pack->alloc_consumed              += status.alloc_scheduled;
    pack->alloc_inflight[ bank_tile ] += status.alloc_scheduled;
    pack->alloc_inflight_sum          += status.alloc_scheduled;

    pack->sched_status = fd_int_if( !!status.txns_scheduled, FD_PACK_PEBBLE_SCHED_STATUS_SCHEDULED, FD_PACK_PEBBLE_SCHED_STATUS_EXHAUSTED );
  }

  /* PEBBLE preexec: out of round, one pending transaction alone in
     its microblock, not subject to locks. */
  if( FD_UNLIKELY( (schedule_flags & FD_PACK_SCHEDULE_PREEXEC) && pack->pebble && !pack->auction_running &&
                   !scheduled && txn_limit>0UL ) ) {
    FD_TEST( pack->preexec_inflight[ bank_tile ]==ULONG_MAX );
    int restart;
    do {
      status = fd_pebble_schedule_impl( pack, pack->pending, cu_limit, 1UL, byte_limit, alloc_limit, bank_tile,
          pack->pending_smallest, use_by_bank_txn, out, 0U, pack->park, &restart, 1 );
      pack->park_stats->restarts += (ulong)restart;
      skipped_cus_min = fd_ulong_min( skipped_cus_min, status.skipped_cus_min );
    } while( FD_UNLIKELY( restart ) );

    scheduled                   += status.txns_scheduled;
    pack->cumulative_block_cost += status.cus_scheduled;
    pack->data_bytes_consumed   += status.bytes_scheduled;
    pack->alloc_consumed        += status.alloc_scheduled;
    pack->alloc_inflight[ bank_tile ] += status.alloc_scheduled; /* PEBBLE */
    pack->alloc_inflight_sum          += status.alloc_scheduled; /* PEBBLE */
  }

  ulong nonempty = (ulong)(scheduled>0UL);
  pack->microblock_cnt              += nonempty;
  pack->outstanding_microblock_mask |= nonempty << bank_tile;
  pack->data_bytes_consumed         += nonempty * MICROBLOCK_DATA_OVERHEAD;

  fd_histf_sample( pack->txn_per_microblock, scheduled );

  /* PEBBLE: see fd_pebble_unchanged.  total_cus is capped by
     the CUs left in the block here.  A smaller one is not covered: a
     transaction too big for it would not block the lower priority ones
     it conflicts with, which could then be scheduled.  Except for a
     pre-execution, which blocks nothing it skips: a smaller one only
     skips more. */
  pack->noop_change_cnt = fd_ulong_if( !scheduled & !pack->park_lazy_dropped, pack->change_cnt, ULONG_MAX );
  pack->noop_flags      = schedule_flags;
  pack->noop_cus_lo     = fd_ulong_if( schedule_flags==FD_PACK_SCHEDULE_PREEXEC, 0UL, total_cus );
  pack->noop_cus_hi     = skipped_cus_min;
  pack->sched_skipped_cus_min = skipped_cus_min;

  pack_memcpy_fini();
  return scheduled;
}

ulong fd_pebble_bank_tile_cnt       ( fd_pebble_t const * pack ) { return pack->bank_tile_cnt;         }
ulong fd_pebble_current_block_cost  ( fd_pebble_t const * pack ) { return pack->cumulative_block_cost; }
ulong fd_pebble_current_consumed    ( fd_pebble_t const * pack ) { return pack->cumulative_consumed;   } /* PEBBLE */
ulong fd_pebble_writer_cnt          ( fd_pebble_t const * pack ) { return wcost_pool_max( pack->writers )-wcost_pool_free( pack->writers ); } /* PEBBLE */
int   fd_pebble_auction_running     ( fd_pebble_t const * pack ) { return pack->auction_running;       }

/* PEBBLE preexec: preexec_free deletes ord, a transaction in flight,
   which holds no bitset reference and is in no treap. */
static void
preexec_free( fd_pebble_t         * pack,
              fd_pack_ord_txn_t * ord ) {
  if( FD_UNLIKELY( ord->txn->flags & FD_TXN_P_FLAGS_DURABLE_NONCE ) ) noncemap_ele_remove_fast( pack->noncemap, ord, pack->pool );
  sig2txn_ele_remove_fast( pack->signature_map, ord, pack->pool );
  ord->root = FD_ORD_TXN_ROOT_FREE;
  round_list_remove( pack, ord ); /* PEBBLE one round */
  trp_pool_ele_release( pack->pool, ord );
  pack->pending_txn_cnt--;
}

int
fd_pebble_preexec_complete( fd_pebble_t * pack,
                            ulong       bank_tile,
                            int         reverted ) {
  ulong idx = pack->preexec_inflight[ bank_tile ];
  if( FD_LIKELY( idx==ULONG_MAX ) ) return 0;
  pack->preexec_inflight[ bank_tile ] = ULONG_MAX;
  pack->preexec_inflight_cnt--;

  fd_pack_ord_txn_t * ord = pack->pool + idx;
  if( FD_LIKELY( !reverted ) ) {
    /* It landed or was dropped, like any scheduled transaction */
    preexec_free( pack, ord );
    return 1;
  }
  pack->preexec_reverted_cnt++;

  if( FD_UNLIKELY( ord->expires_at<pack->expire_before ) ) {
    preexec_free( pack, ord );
    return 1;
  }

  /* PEBBLE one round: its round went by while it was in flight, which
     only fd_pebble_round_begin_block does (a round does not start with a
     pre-executed transaction in flight).  This is a safeguard, normally
     dead code: the pack tile resets when it becomes leader on a block
     that is not its previous one, long after the pre-executions of that
     one completed. */
  if( FD_UNLIKELY( ord->pebble_round && pebble_round_over( pack, ord->pebble_round ) ) ) {
    preexec_free( pack, ord );
    FD_MCNT_INC( PACK, TXN_DROPPED_ONE_ROUND_OVER, 1UL );
    return 1;
  }

  /* Pending again (no round is ongoing, see fd_pebble_auction_begin),
     but not pre-executed again in this slot until an account it
     references changes: no data changes before the next round, and
     in each later gap meanwhile it counts as reverted again.  The
     stamp of this gap (see pebble_lock_id) tells the scans of this one
     that it already did.  If the block ended while it was in flight,
     it ran on the state of that block: forgotten. */
  if( FD_LIKELY( ord->pebble_revert_slot==pack->compressed_slot_number ) ) {
    ord->pebble_revert_seq = pack->pebble_change_seq;
    ord->pebble_lock_id    = preexec_gap_id( pack );
    ord->pebble_lock_slot  = pack->compressed_slot_number;
  } else {
    ord->pebble_revert_slot = 0;
  }
  fd_pack_expq_t temp[ 1 ] = {{ .expires_at = ord->expires_at, .txn = ord }};
  expq_insert( pack->expiration_q, temp );
  insert_txn( pack, ord );
  return 1;
}

int
fd_pebble_preexec_inflight( fd_pebble_t const * pack,
                            ulong             bank_tile ) {
  return pack->preexec_inflight[ bank_tile ]!=ULONG_MAX;
}

/* fd_pebble_auction_begin doesn't actually move any transactions
   between treaps.  It just sets the auction_running flag.  PEBBLE:
   pack no longer holds the transactions inserted during an auction
   (next_auction), the pack tile does not insert any during a round. */
void
fd_pebble_auction_begin( fd_pebble_t * pack ) {
  FD_TEST( !pack->preexec_inflight_cnt ); /* PEBBLE preexec: see fd_pebble_preexec_complete */
  pack->round_id = pebble_round_id_next( pack->round_id ); /* PEBBLE */
  pack->auction_running = 1;
  pack->change_cnt++; /* PEBBLE */
}

/* fd_pebble_auction_end ends an auction, if there was one running. */
/* PEBBLE one round: pebble_round_sweep deletes the listed
   transactions whose round is over (see round_list).  A round only
   ends here, and no pre-executed transaction is in flight during a
   round (see fd_pebble_auction_begin), so it deletes them all: the
   tag check is defensive.  It walks the list from its end: deleting a
   transaction moves the last entry, already walked, to its place. */
static void
pebble_round_sweep( fd_pebble_t * pack ) {
  fd_pack_ord_txn_t * pool    = pack->pool;
  ulong               deleted = 0UL;
  for( ulong i=pack->round_list_cnt; i; i-- ) {
    fd_pack_ord_txn_t * ord = pool + pack->round_list[ i-1UL ];
    int tag = ord->root & FD_ORD_TXN_ROOT_TAG_MASK;
    int deletable = (tag==FD_ORD_TXN_ROOT_PENDING) | (tag==FD_ORD_TXN_ROOT_PARKED) | (tag==FD_ORD_TXN_ROOT_DEAD);
    if( deletable && pebble_round_over( pack, ord->pebble_round ) ) deleted += delete_transaction( pack, ord, 0, 1 );
  }
  FD_MCNT_INC( PACK, TXN_DROPPED_ONE_ROUND_OVER, deleted );
}

void
fd_pebble_auction_end( fd_pebble_t * pack ) {
  int ran = pack->round_ran;   /* PEBBLE one round */
  pack->auction_running   = 0;
  pack->round_ran         = 0; /* PEBBLE one round: see round_seq */
  pack->change_cnt++; /* PEBBLE */
  /* PEBBLE one round: if it did not run, no round is over */
  if( FD_UNLIKELY( ran && pack->round_list_cnt ) ) pebble_round_sweep( pack );
}


void
fd_pebble_set_block_limits( fd_pebble_t * pack, fd_pack_limits_t const * limits ) {
  FD_TEST( limits->max_cost_per_block      >= FD_PACK_MAX_COST_PER_BLOCK_LOWER_BOUND      );
  FD_TEST( limits->max_write_cost_per_acct >= FD_PACK_MAX_WRITE_COST_PER_ACCT_LOWER_BOUND );
  FD_TEST( limits->max_v1_account_locks    >= MAX_TX_ACCOUNT_LOCKS_V0                     );
  FD_TEST( limits->max_v1_account_locks    <= MAX_TX_ACCOUNT_LOCKS                         );

  pack->change_cnt++; /* PEBBLE */
  pack->lim->max_microblocks_per_block    = limits->max_microblocks_per_block;
  pack->lim->max_data_bytes_per_block     = limits->max_data_bytes_per_block;
  pack->lim->max_cost_per_block           = limits->max_cost_per_block;
  pack->lim->max_write_cost_per_acct      = limits->max_write_cost_per_acct;
  pack->lim->max_allocated_data_per_block = limits->max_allocated_data_per_block;
  pack->lim->max_v1_account_locks         = limits->max_v1_account_locks;
}

void
fd_pebble_get_block_limits( fd_pebble_t * pack, fd_pack_limits_usage_t * opt_limits_usage, fd_pack_limits_t * opt_limits ) {
  if( FD_LIKELY( opt_limits_usage ) ) {
    opt_limits_usage->block_cost          = pack->cumulative_block_cost;
    opt_limits_usage->block_data_bytes    = pack->data_bytes_consumed;
    opt_limits_usage->microblocks         = pack->microblock_cnt;
    opt_limits_usage->alloc               = pack->alloc_consumed;
  }
  if( FD_LIKELY( opt_limits ) ) fd_memcpy( opt_limits, pack->lim, sizeof(fd_pack_limits_t) );
}

void
fd_pebble_get_top_writers( fd_pebble_t const * pack, fd_pack_addr_use_t top_writers[static FD_PACK_TOP_WRITERS_CNT] ) {
  fd_memcpy( top_writers, pack->top_writers, sizeof(pack->top_writers) );
}

void
fd_pebble_get_pending_smallest( fd_pebble_t * pack, fd_pack_smallest_t * opt_pending_smallest ) {
  if( FD_LIKELY( opt_pending_smallest ) ) fd_memcpy( opt_pending_smallest, pack->pending_smallest, sizeof(fd_pack_smallest_t) );
}

void
fd_pebble_rebate_cus( fd_pebble_t              * pack,
                      fd_pack_rebate_t const * rebate ) {
  pack->change_cnt++; /* PEBBLE */
  if( FD_UNLIKELY( (rebate->ib_result!=0) & (pack->initializer_bundle_state==FD_PACK_IB_STATE_PENDING ) ) ) {
    pack->initializer_bundle_state = fd_int_if( rebate->ib_result==1, FD_PACK_IB_STATE_READY, FD_PACK_IB_STATE_FAILED );
  }

  pack->cumulative_block_cost  -= rebate->total_cost_rebate;
  pack->data_bytes_consumed    -= rebate->data_bytes_rebate;
  pack->alloc_consumed         -= rebate->alloc_rebate;
  pack->cumulative_rebated_cus += rebate->total_cost_rebate;
  pack->cumulative_consumed    += rebate->total_consumed; /* PEBBLE */
  /* For now, we want to ignore the microblock count rebate.  There are
     3 places the microblock count is kept (here, in the pack tile, and
     in the PoH tile), and they all need to count microblocks that end
     up being empty in the same way.  It would be better from a
     DoS-resistance perspective for them all not to count empty
     microblocks towards the total, but there's a race condition:
     suppose pack schedules a microblock containing one transaction that
     doesn't land on chain, the slot ends, and then pack informs PoH of
     the number of microblocks before the final rebate comes through.
     This isn't unsolvable, but it's pretty gross, so it's probably
     better to just not apply the rebate for now. */
  (void)rebate->microblock_cnt_rebate;

  wcost_map_t * writer_costs = pack->writer_costs;
  uint change_seq = pack->pebble_change_seq+1U; /* PEBBLE preexec */
  int  any_change = 0; /* PEBBLE */
  for( ulong i=0UL; i<rebate->writer_cnt; i++ ) {
    fd_pack_wcost_ele_t * in_wcost_table = wcost_map_ele_query( writer_costs, &rebate->writer_rebates[i].key, NULL, pack->writers );
    if( FD_UNLIKELY( !in_wcost_table ) ) FD_LOG_ERR(( "Rebate to unknown written account" ));
    in_wcost_table->total_cost -= rebate->writer_rebates[i].rebate_cus;
    /* PEBBLE: a transaction changed this account, so no other
       transaction writing it can be scheduled until the end of this
       round.  changed is only set for committed transactions.  The
       rebate is applied right before the account is released
       (fd_pebble_microblock_complete), so there is no window where
       another transaction could be scheduled in between.
       PEBBLE preexec: changed is also set for a pre-executed
       transaction that execle reverted because it would have changed
       the account (a pre-executed transaction that commits changed no
       data).  Pre-execution locks nothing, so that is ignored: the
       rebate of a pre-execution has no round id. */
    int changed = rebate->writer_rebates[i].changed;
    /* PEBBLE preexec: only a transaction of a round commits a data
       change, see preexec_unchanged.  A round ending on its target
       or its duration can leave a microblock in flight, whose rebate
       comes in the gap after it: the lock of the round would serve
       no purpose then (only the scans of the round look for its id). */
    if( FD_UNLIKELY( rebate->round_id && changed ) ) {
      if( FD_LIKELY( pack->auction_running & (rebate->round_id==pack->round_id) ) ) {
        in_wcost_table->pebble_lock = rebate->round_id;
      }
      in_wcost_table->pebble_change_seq   = change_seq;
      any_change = 1;
    }
    /* If the rebate drops it to zero, return it to the pool */
    if( FD_UNLIKELY( !in_wcost_table->total_cost && !in_wcost_table->pebble_change_seq ) ) {
      wcost_map_ele_remove_fast( writer_costs,       in_wcost_table, pack->writers );
      wcost_dlist_ele_remove   ( pack->written_list, in_wcost_table, pack->writers );
      wcost_pool_ele_release   ( pack->writers,      in_wcost_table );
    }
  }
  pack->pebble_change_seq += (uint)any_change;
}


ulong
fd_pebble_expire_before( fd_pebble_t * pack,
                         ulong       expire_before ) {
  expire_before = fd_ulong_max( expire_before, pack->expire_before );
  ulong deleted_cnt = 0UL;
  fd_pack_expq_t * prq = pack->expiration_q;
  while( (expq_cnt( prq )>0UL) & (prq->expires_at<expire_before) ) {
    fd_pack_ord_txn_t * expired = prq->txn;

    /* fd_pebble_delete_transaction also removes it from the heap */
    /* All the transactions in the same bundle have the same expiration
       time, so this loop will end up deleting them all, even with
       delete_full_bundle set to 0. */
    ulong _delete_cnt = delete_transaction( pack, expired, 0, 1 );
    deleted_cnt += _delete_cnt;
    FD_TEST( _delete_cnt );
  }

  pack->expire_before = expire_before;
  return deleted_cnt;
}

void
fd_pebble_end_block( fd_pebble_t * pack ) {
  /* rounded division */
  ulong pct_cus_per_block = (pack->cumulative_block_cost*100UL + (pack->lim->max_cost_per_block>>1))/pack->lim->max_cost_per_block;
  fd_histf_sample( pack->pct_cus_per_block,       pct_cus_per_block                                          );
  fd_histf_sample( pack->net_cus_per_block,       pack->cumulative_block_cost                                );
  fd_histf_sample( pack->rebated_cus_per_block,   pack->cumulative_rebated_cus                               );
  fd_histf_sample( pack->scheduled_cus_per_block, pack->cumulative_rebated_cus + pack->cumulative_block_cost );

  pack->change_cnt++; /* PEBBLE */
  pack->microblock_cnt              = 0UL;
  pack->data_bytes_consumed         = 0UL;
  pack->cumulative_block_cost       = 0UL;
  pack->cumulative_rebated_cus      = 0UL;
  pack->bitset_avail_min            = pack->bitset_avail_cnt; /* PEBBLE */
  pack->cumulative_consumed         = 0UL; /* PEBBLE */
  pack->outstanding_microblock_mask = 0UL;
  pack->alloc_consumed              = 0UL;
  memset( pack->alloc_inflight, 0, sizeof(pack->alloc_inflight) ); /* PEBBLE */
  pack->alloc_inflight_sum          = 0UL; /* PEBBLE */

  pack->initializer_bundle_state = FD_PACK_IB_STATE_NOT_INITIALIZED;

  acct_uses_clear( pack->acct_in_use  );
  memset( pack->top_writers, 0, sizeof(pack->top_writers) );

  fd_pack_addr_use_t * last_top_writer = pack->top_writers + FD_PACK_TOP_WRITERS_CNT-1UL;

  while( !wcost_dlist_is_empty( pack->written_list, pack->writers ) ) {
    fd_pack_wcost_ele_t * writer = wcost_dlist_ele_pop_head( pack->written_list, pack->writers );
    if( FD_UNLIKELY( writer->total_cost>last_top_writer->total_cost ) ) {
      last_top_writer->key        = writer->key;
      last_top_writer->total_cost = writer->total_cost;
      fd_pack_writer_cost_sort_insert( pack->top_writers, FD_PACK_TOP_WRITERS_CNT );
    }
    /* Clearing the cost field here is unnecessary (since it gets
       cleared on insert), but makes debugging a bit easier. */
    writer->total_cost = 0UL;
    wcost_map_ele_remove_fast( pack->writer_costs, writer, pack->writers );
    wcost_pool_ele_release( pack->writers, writer );
  }

  /* compressed_slot_number is > FD_PACK_SKIP_CNT, which means +1 is the
     max unless it overflows. */
  pack->compressed_slot_number = fd_ushort_max( (ushort)(pack->compressed_slot_number+1), (ushort)(FD_PACK_SKIP_CNT+1) );
  pack->pebble_change_seq      = 0U; /* PEBBLE preexec: writer_costs is empty */

  /* PEBBLE: the transactions that exceeded a write cost are back in
     pending, and in the orderings, best first: the other writers of an
     account then go to parked directly. */
  while( FD_UNLIKELY( treap_ele_cnt( pack->dead ) ) ) {
    treap_rev_iter_t it = treap_rev_iter_init( pack->dead, pack->pool );
    fd_pack_ord_txn_t * ord = treap_rev_iter_ele( it, pack->pool );
    treap_idx_remove( pack->dead, it, pack->pool );
    dead_revive( pack, ord );
  }

  FD_PACK_BITSET_CLEAR( pack->bitset_rw_in_use );
  FD_PACK_BITSET_CLEAR( pack->bitset_w_in_use  );

  for( ulong i=0UL; i<pack->bank_tile_cnt; i++ ) pack->use_by_bank_cnt[i] = 0UL;

  /* If our stake is low and we don't become leader often, end_block
     might get called on the order of O(1/hr), which feels too
     infrequent to do anything related to metrics.  However, we only
     update the histograms when we are leader, so this is actually a
     good place to copy them. */
  FD_MHIST_COPY( PACK, TXN_PER_MICROBLOCK, pack->txn_per_microblock );

  FD_MGAUGE_SET( PACK, BLOCK_COST,               0UL                           );
  FD_MHIST_COPY( PACK, COST_SCHEDULED_PER_BLOCK, pack->scheduled_cus_per_block );
  FD_MHIST_COPY( PACK, CU_REBATED_PER_BLOCK,     pack->rebated_cus_per_block   );
  FD_MHIST_COPY( PACK, COST_NET_PER_BLOCK,       pack->net_cus_per_block       );
  FD_MHIST_COPY( PACK, COST_PER_BLOCK_PCT,       pack->pct_cus_per_block       );

  /* PEBBLE: end the round.  The auction strategy ends its auctions
     itself.  PEBBLE preexec: the pre-executed transactions in flight
     are handled by fd_pebble_preexec_complete when their microblock
     completes. */
  if( FD_LIKELY( pack->pebble ) ) fd_pebble_auction_end( pack );

  /* PEBBLE first round: until the next block starts, the transactions
     that want the first round of a window wait for the next window */
  pack->round_first = pebble_next_window_round( pack );
}

static void
release_tree( treap_t           * treap,
              sig2txn_t         * signature_map,
              noncemap_t        * noncemap,
              fd_pack_ord_txn_t * pool ) {
  treap_fwd_iter_t next;
  for( treap_fwd_iter_t it=treap_fwd_iter_init( treap, pool ); !treap_fwd_iter_done( it ); it=next ) {
    next = treap_fwd_iter_next( it, pool );
    ulong idx = treap_fwd_iter_idx( it );
    pool[ idx ].root = FD_ORD_TXN_ROOT_FREE;
    treap_idx_remove       ( treap,         idx, pool );
    sig2txn_idx_remove_fast( signature_map, idx, pool );
    trp_pool_idx_release   ( pool,          idx       );
    if( pool[ idx ].txn->flags & FD_TXN_P_FLAGS_DURABLE_NONCE ) {
      noncemap_idx_remove_fast( noncemap, idx, pool );
    }
  }
}

void
fd_pebble_clear_all( fd_pebble_t * pack ) {
  pack->change_cnt++; /* PEBBLE */
  pack->pending_txn_cnt        = 0UL;
  pack->microblock_cnt         = 0UL;
  pack->cumulative_block_cost  = 0UL;
  pack->cumulative_rebated_cus = 0UL;
  pack->cumulative_consumed    = 0UL; /* PEBBLE */
  pack->data_bytes_consumed    = 0UL;
  pack->alloc_consumed         = 0UL;
  memset( pack->alloc_inflight, 0, sizeof(pack->alloc_inflight) ); /* PEBBLE */
  pack->alloc_inflight_sum     = 0UL; /* PEBBLE */

  pack->pending_smallest->cus         = ULONG_MAX;
  pack->pending_smallest->bytes       = ULONG_MAX;

  release_tree( pack->pending,         pack->signature_map, pack->noncemap, pack->pool );
  release_tree( pack->pending_bundles, pack->signature_map, pack->noncemap, pack->pool );
  release_tree( pack->parked,          pack->signature_map, pack->noncemap, pack->pool ); /* PEBBLE park */
  release_tree( pack->dead,            pack->signature_map, pack->noncemap, pack->pool ); /* PEBBLE */
  pack->park_stats->parked = 0UL;
  pack->park_cand_cnt      = 0UL;
  pack->dead_found_cnt     = 0UL;
  pack->park_lazy_cnt      = 0UL;
  pack->park_lazy_dropped  = 0;
  FD_PACK_BITSET_CLEAR( pack->park_wbits );
  for( ulong i=0UL; i<FD_PACK_PRE_ROTATION_BUNDLE_CAPACITY; i++ ) {
    release_tree( pack->pre_rotation_bundles[ i ].treap, pack->signature_map, pack->noncemap, pack->pool );
  }
  pack->pre_rotation_bundle_cnt = 0UL;

  /* PEBBLE
     preexec: a microblock in flight then completes as if it were not
     pre-executed. */
  for( ulong i=0UL; i<FD_PACK_MAX_EXECLE_TILES; i++ ) {
    if( pack->preexec_inflight[ i ]==ULONG_MAX ) continue;
    preexec_free( pack, pack->pool + pack->preexec_inflight[ i ] );
    pack->preexec_inflight[ i ] = ULONG_MAX;
  }
  pack->preexec_inflight_cnt = 0UL;
  pack->pending_txn_cnt      = 0UL; /* preexec_free decremented it */
  pack->round_list_cnt       = 0UL; /* one round: preexec_free removes from it */

  ulong const pool_max = trp_pool_max( pack->pool );
  for( ulong i=0UL; i<pool_max; i++ ) {
    if( FD_UNLIKELY( pack->pool[ i ].root!=FD_ORD_TXN_ROOT_FREE ) ) {
      fd_pack_ord_txn_t * const del = pack->pool + i;
      fd_txn_t * txn = TXN( del->txn );
      fd_acct_addr_t const * accts   = fd_txn_get_acct_addrs( txn, del->txn->payload );
      fd_acct_addr_t const * alt     = del->txn_e->alt_accts;
      fd_acct_addr_t penalty_acct = *ACCT_IDX_TO_PTR( FD_ORD_TXN_ROOT_PENALTY_ACCT_IDX( del->root ) );
      fd_pack_penalty_treap_t * penalty_treap = penalty_map_query( pack->penalty_treaps, penalty_acct, NULL );
      FD_TEST( penalty_treap );
      release_tree( penalty_treap->penalty_treap, pack->signature_map, pack->noncemap, pack->pool );
    }
  }

  pack->compressed_slot_number = (ushort)(FD_PACK_SKIP_CNT+1);
  pack->pebble_change_seq      = 0U; /* PEBBLE preexec */

  expq_remove_all( pack->expiration_q );

  acct_uses_clear( pack->acct_in_use  );

  while( !wcost_dlist_is_empty( pack->written_list, pack->writers ) ) {
    fd_pack_wcost_ele_t * writer = wcost_dlist_ele_pop_head( pack->written_list, pack->writers );
    writer->total_cost = 0UL;
    wcost_map_ele_remove_fast( pack->writer_costs, writer, pack->writers );
    wcost_pool_ele_release( pack->writers, writer );
  }

  penalty_map_clear( pack->penalty_treaps );

  FD_PACK_BITSET_CLEAR( pack->bitset_rw_in_use );
  FD_PACK_BITSET_CLEAR( pack->bitset_w_in_use  );
  bitset_map_clear( pack->acct_to_bitset );
  pack->bitset_avail[ 0 ] = FD_PACK_BITSET_SLOWPATH;
  for( ulong i=0UL; i<FD_PACK_BITSET_MAX; i++ ) pack->bitset_avail[ i+1UL ] = (ushort)i;
  pack->bitset_avail_cnt = FD_PACK_BITSET_MAX;

  for( ulong i=0UL; i<pack->bank_tile_cnt; i++ ) pack->use_by_bank_cnt[i] = 0UL;
}


/* If delete_full_bundle is non-zero and the transaction to delete is
   part of a bundle, the rest of the bundle it is part of will be
   deleted as well.
   If move_from_penalty_treap is non-zero and the transaction to delete
   is in the pending treap, move the best transaction in any of the
   conflicting penalty treaps to the pending treap (if there is one). */
static ulong
delete_transaction( fd_pebble_t         * pack,
                    fd_pack_ord_txn_t * containing,
                    int                 delete_full_bundle,
                    int                 move_from_penalty_treap ) {
  /* PEBBLE park: deleting a parked transaction changes nothing for a
     scan of pending, unless it unparks some (counted then): the pending
     transactions it dominates are recorded below it, or the last scan
     did not count as scheduling nothing (see park_lazy_push).
     deleting a dead one changes nothing for any scan.  Neither does
     deleting one at or above noop_cus_hi: the calls
     fd_pebble_unchanged would skip it for its CUs, so it
     blocks nothing there (see insert_change).  Unparking the ones it
     dominated is a change, counted then. */
  int was_parked = (containing->root & FD_ORD_TXN_ROOT_TAG_MASK)==FD_ORD_TXN_ROOT_PARKED;
  int was_dead   = (containing->root & FD_ORD_TXN_ROOT_TAG_MASK)==FD_ORD_TXN_ROOT_DEAD;
  pack->change_cnt += (ulong)( !was_dead && ( !was_parked || park_full_regime( pack ) ) &&
                               containing->compute_est<pack->noop_cus_hi );

  fd_txn_t * txn = TXN( containing->txn );
  fd_acct_addr_t const * accts   = fd_txn_get_acct_addrs( txn, containing->txn->payload );
  fd_acct_addr_t const * alt     = containing->txn_e->alt_accts;

  for( ulong i=0UL; i<fd_txn_account_cnt( txn, FD_TXN_ACCT_CAT_IMM ); i+=2UL ) __builtin_prefetch( accts+i, 0, 3 );
  for( ulong i=0UL; i<fd_txn_account_cnt( txn, FD_TXN_ACCT_CAT_ALT ); i+=2UL ) __builtin_prefetch( alt  +i, 0, 3 );

  treap_t * root = NULL;
  int root_idx = containing->root;
  fd_pack_penalty_treap_t       * penalty_treap       = NULL;
  fd_pack_pre_rotation_bundle_t * pre_rotation_bundle = NULL;
  switch( root_idx & FD_ORD_TXN_ROOT_TAG_MASK ) {
    case FD_ORD_TXN_ROOT_FREE:                FD_LOG_CRIT(( "Double free detected" ));
    case FD_ORD_TXN_ROOT_PENDING:             root = pack->pending;              break;
    case FD_ORD_TXN_ROOT_PENDING_BUNDLE:      root = pack->pending_bundles;      break;
    case FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE( 0 ): {
      pre_rotation_bundle = pack->pre_rotation_bundles + FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE_IDX( root_idx );
      root                = pre_rotation_bundle->treap;
      break;
    }
    case FD_ORD_TXN_ROOT_PARKED:              root = pack->parked;               break; /* PEBBLE park */
    case FD_ORD_TXN_ROOT_DEAD:                root = pack->dead;                 break; /* PEBBLE */
    case FD_ORD_TXN_ROOT_PREEXEC_INFLIGHT:    FD_LOG_CRIT(( "deleting a transaction in flight" )); /* PEBBLE */
    case FD_ORD_TXN_ROOT_PENALTY( 0 ): {
      fd_acct_addr_t penalty_acct = *ACCT_IDX_TO_PTR( FD_ORD_TXN_ROOT_PENALTY_ACCT_IDX( root_idx ) );
      penalty_treap = penalty_map_query( pack->penalty_treaps, penalty_acct, NULL );
      FD_TEST( penalty_treap );
      root = penalty_treap->penalty_treap;
      break;
    }
  }

  ulong delete_cnt = 0UL;
  if( FD_UNLIKELY( delete_full_bundle & ((root==pack->pending_bundles) | (!!pre_rotation_bundle)) ) ) {
    /* When we delete, the structure of the treap may move around, but
       pointers to inside the pool will remain valid */
    fd_pack_ord_txn_t * bundle_ptrs[ FD_PACK_MAX_TXN_PER_BUNDLE-1UL ];
    fd_pack_ord_txn_t * pool       = pack->pool;
    ulong               cnt        = 0UL;
    ulong               bundle_idx = RC_TO_REL_BUNDLE_IDX( containing->rewards, containing->compute_est );

    /* Iterate in both directions from the current transaction */
    for( treap_fwd_iter_t _cur=treap_fwd_iter_next( (treap_fwd_iter_t)treap_idx_fast( containing, pool ), pool );
        !treap_fwd_iter_done( _cur ); _cur=treap_fwd_iter_next( _cur, pool ) ) {
      fd_pack_ord_txn_t * cur = treap_fwd_iter_ele( _cur, pool );
      if( FD_LIKELY( bundle_idx==RC_TO_REL_BUNDLE_IDX( cur->rewards, cur->compute_est ) ) ) {
        bundle_ptrs[ cnt++ ] = cur;
      } else {
        break;
      }
      FD_TEST( cnt<FD_PACK_MAX_TXN_PER_BUNDLE );
    }

    for( treap_rev_iter_t _cur=treap_rev_iter_next( (treap_rev_iter_t)treap_idx_fast( containing, pool ), pool );
        !treap_rev_iter_done( _cur ); _cur=treap_rev_iter_next( _cur, pool ) ) {
      fd_pack_ord_txn_t * cur = treap_rev_iter_ele( _cur, pool );
      if( FD_LIKELY( bundle_idx==RC_TO_REL_BUNDLE_IDX( cur->rewards, cur->compute_est ) ) ) {
        bundle_ptrs[ cnt++ ] = cur;
      } else {
        break;
      }
      FD_TEST( cnt<FD_PACK_MAX_TXN_PER_BUNDLE );
    }

    /* Delete them each, setting delete_full_bundle to 0 to avoid
       infinite recursion. */
    for( ulong k=0UL; k<cnt; k++ ) delete_cnt += delete_transaction( pack, bundle_ptrs[ k ], 0, 0 );
  }


  /* PEBBLE park: leave the orderings while the accounts are still in
     acct_to_bitset. */
  int park_untracked = park_tracked( pack, containing );
  if( park_untracked ) park_untrack( pack, containing );
  pack->park_stats->parked  -= (ulong)was_parked;

  /* PEBBLE: upstream skips this for the transactions held in the
     next_auction treap, which never acquired their bitset references.
     Pebble holds none (see FD_ORD_TXN_ROOT_PARKED). */
  {

    /* Prefetch all the bitset_map entries */
    ulong bm_seed = bitset_map_seed    ( pack->acct_to_bitset );
    ulong bm_mask = bitset_map_slot_cnt( pack->acct_to_bitset ) - 1UL;
    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_ALL );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
      ulong hash = bitset_map_key_hash( *ACCT_ITER_TO_PTR( iter ), bm_seed ) & bm_mask;
      __builtin_prefetch(                 pack->acct_to_bitset+hash,        0, 2 );
      __builtin_prefetch( (uchar const *)(pack->acct_to_bitset+hash)+64UL,  0, 2 );
      __builtin_prefetch( (uchar const *)(pack->acct_to_bitset+hash)+128UL, 0, 2 );
    }

    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
      if( FD_UNLIKELY( fd_pebble_unwritable_contains( ACCT_ITER_TO_PTR( iter ) ) ) ) continue;

      release_result_t ret = release_bit_reference( pack, ACCT_ITER_TO_PTR( iter ) );
      FD_PACK_BITSET_CLEARN( pack->bitset_rw_in_use, ret.clear_rw_bit );
      FD_PACK_BITSET_CLEARN( pack->bitset_w_in_use,  ret.clear_w_bit  );
    }

    fd_pack_ord_txn_t       * best         = NULL;
    fd_pack_penalty_treap_t * best_penalty = NULL;

    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {

      release_result_t ret = release_bit_reference( pack, ACCT_ITER_TO_PTR( iter ) );
      FD_PACK_BITSET_CLEARN( pack->bitset_rw_in_use, ret.clear_rw_bit );
      FD_PACK_BITSET_CLEARN( pack->bitset_w_in_use,  ret.clear_w_bit  );

      if( FD_UNLIKELY( ret.has_penalty & move_from_penalty_treap & (root==pack->pending) ) ) {
        fd_pack_penalty_treap_t * p_trp = penalty_map_query( pack->penalty_treaps, *ACCT_ITER_TO_PTR( iter ), NULL );
        FD_TEST( p_trp );
        fd_pack_ord_txn_t * best_in_trp = treap_rev_iter_ele( treap_rev_iter_init( p_trp->penalty_treap, pack->pool ), pack->pool );
        if( FD_UNLIKELY( !best || COMPARE_WORSE( best, best_in_trp ) ) ) {
          best         = best_in_trp;
          best_penalty = p_trp;
        }
      }
    }

    if( FD_LIKELY( best ) ) { /* implies move_from_penalty_treap and root==pack->pending */
      /* move best to the main treap */
      treap_ele_remove( best_penalty->penalty_treap, best, pack->pool );
      best->root = FD_ORD_TXN_ROOT_PENDING;
      treap_ele_insert( pack->pending,               best, pack->pool );

      pack->pending_smallest->cus   = fd_ulong_min( pack->pending_smallest->cus,   best->compute_est             );
      pack->pending_smallest->bytes = fd_ulong_min( pack->pending_smallest->bytes, best->txn_e->txnp->payload_sz );

      if( FD_UNLIKELY( !treap_ele_cnt( best_penalty->penalty_treap ) ) ) {
        bitset_map_query( pack->acct_to_bitset, best_penalty->key, NULL )->penalty = 0;
        treap_delete( treap_leave( best_penalty->penalty_treap ) );
        penalty_map_remove( pack->penalty_treaps, best_penalty );
      }
    }
  }

  if( FD_UNLIKELY( containing->txn->flags & FD_TXN_P_FLAGS_DURABLE_NONCE ) ) {
    noncemap_ele_remove_fast( pack->noncemap, containing, pack->pool );
  }
  expq_remove( pack->expiration_q, containing->expq_idx );
  if( FD_UNLIKELY( pre_rotation_bundle ) ) pre_rotation_bundle_remove( pack, pre_rotation_bundle, (ulong)(containing-pack->pool) );
  else                                     treap_ele_remove( root, containing, pack->pool );
  containing->root = FD_ORD_TXN_ROOT_FREE;
  sig2txn_ele_remove_fast( pack->signature_map, containing, pack->pool );
  round_list_remove( pack, containing ); /* PEBBLE one round */
  trp_pool_ele_release( pack->pool, containing );

  delete_cnt += 1UL;
  pack->pending_txn_cnt--;

  if( FD_UNLIKELY( penalty_treap && treap_ele_cnt( root )==0UL ) ) {
    fd_pack_bitset_acct_mapping_t dummy[1];
    bitset_map_query( pack->acct_to_bitset, penalty_treap->key, dummy )->penalty = 0;
    treap_delete( treap_leave( root ) );
    penalty_map_remove( pack->penalty_treaps, penalty_treap );
  }

  if( park_untracked ) park_process_cands( pack ); /* PEBBLE park */

  return delete_cnt;
}

ulong
fd_pebble_delete_transaction( fd_pebble_t              * pack,
                              fd_ed25519_sig_t const * sig0 ) {
  ulong cnt = 0;
  ulong next = ULONG_MAX;

  /* sig2txn reads only the signature offset and signature bytes. */
  fd_txn_e_t query_e;
  TXN(query_e.txnp)->signature_off = 0U;
  fd_memcpy( query_e.txnp[0].payload, sig0, FD_TXN_SIGNATURE_SZ );
  for( ulong idx = sig2txn_idx_query_const( pack->signature_map, &query_e, ULONG_MAX, pack->pool );
      idx!=ULONG_MAX; idx=next ) {
    /* Iterating while deleting, not just this element, but perhaps the
       whole bundle, feels a bit dangerous, but is actually fine because
       a bundle can't contain two transactions with the same signature.
       That means we know next is not part of the same bundle as idx,
       which means that deleting idx will not delete next. */
    next = sig2txn_idx_next_const( idx, ULONG_MAX, pack->pool );
    /* PEBBLE preexec: a transaction in flight is left to
       fd_pebble_preexec_complete, which deletes it unless execle reverted
       it, and then it is pending again.  Execle only reverts one that
       succeeded: one that already executed on the fork of the block
       fails and is deleted, and one pending again only executed on
       other forks, so the block may include it. */
    if( FD_UNLIKELY( pack->pool[ idx ].root==FD_ORD_TXN_ROOT_PREEXEC_INFLIGHT ) ) continue;
    cnt += delete_transaction( pack, pack->pool+idx, 1, 1 );
  }

  return cnt;
}


int
fd_pebble_verify( fd_pebble_t * pack,
                  void      * scratch ) {
  /* Invariants:
     sig2txn_query has exact same contents as all treaps combined
     root matches treap
     Keys of acct_to_bitset is exactly union of all accounts in all
            transactions in treaps, with ref counted appropriately
     bits in bitset_avail is complement of bits allocated in
            acct_to_bitset
     expires_at consistent between treap, prq
     use_by_bank does not contain duplicates
     use_by_bank consistent with acct_in_use
     elements in pool but not in a treap have root set to free
     all penalty treaps have at least one transaction
     all elements in penalty treaps are in the one that the root indicates
     */

  /* TODO:
     bitset_{r}w_in_use = bitset_map_query( everything in acct_in_use that doesn't have FD_PACK_IN_USE_BIT_CLEARED )
     bitset_w_in_use & bitset_rw_in_use == bitset_w_in_use
     */
#define VERIFY_TEST( cond, ... ) do {   \
    if( FD_UNLIKELY( !(cond) ) ) {      \
      FD_LOG_WARNING(( __VA_ARGS__ ));  \
      return -(__LINE__);               \
    }                                   \
  } while( 0 )

  /* PEBBLE: alloc_inflight */
  ulong alloc_inflight_sum = 0UL;
  for( ulong i=0UL; i<FD_PACK_MAX_EXECLE_TILES; i++ ) {
    VERIFY_TEST( !pack->alloc_inflight[ i ] || (pack->outstanding_microblock_mask & (1UL<<i)), "allocation in flight on idle execle %lu", i );
    alloc_inflight_sum += pack->alloc_inflight[ i ];
  }
  VERIFY_TEST( alloc_inflight_sum==pack->alloc_inflight_sum && alloc_inflight_sum<=pack->alloc_consumed, "alloc_inflight inconsistent" );

  ulong max_acct_in_treap  = pack->pack_depth * FD_TXN_ACCT_ADDR_MAX;
  int lg_acct_in_trp = fd_ulong_find_msb( fd_ulong_pow2_up( 2UL*max_acct_in_treap  ) );
  void * _bitset_map_copy = scratch;
  void * _bitset_map_orig = bitset_map_leave( pack->acct_to_bitset );
  fd_memcpy( _bitset_map_copy, _bitset_map_orig, bitset_map_footprint( lg_acct_in_trp ) );

  fd_pack_bitset_acct_mapping_t * bitset_copy = bitset_map_join( _bitset_map_copy );

  /* Check that each bit is in exactly one place */
  FD_PACK_BITSET_DECLARE( processed ); FD_PACK_BITSET_CLEAR( processed );
  FD_PACK_BITSET_DECLARE( bit       ); FD_PACK_BITSET_CLEAR( bit       );
  FD_PACK_BITSET_DECLARE( full      ); FD_PACK_BITSET_CLEAR( full      );
  FD_PACK_BITSET_DECLARE( wbits     ); FD_PACK_BITSET_CLEAR( wbits     ); /* PEBBLE park */

  if( FD_UNLIKELY( pack->bitset_avail[0]!=FD_PACK_BITSET_SLOWPATH ) ) return -1;
  for( ulong i=1UL; i<=pack->bitset_avail_cnt; i++ ) {
    FD_PACK_BITSET_CLEAR( bit );
    FD_PACK_BITSET_SETN( bit, pack->bitset_avail[ i ] );
    VERIFY_TEST( FD_PACK_BITSET_INTERSECT4_EMPTY( bit, bit, processed, processed ),
        "bit %hu in avail set twice", pack->bitset_avail[ i ] );
    FD_PACK_BITSET_OR( processed, bit );
  }

  ulong total_references = 0UL;
  for( ulong i=0UL; i<bitset_map_slot_cnt( bitset_copy ); i++ ) {
    fd_pack_bitset_acct_mapping_t * mt = bitset_copy+i;
    if( !bitset_map_key_inval( mt->key ) ) {
      VERIFY_TEST( mt->is_first || mt->ref_cnt>0UL, "account address in table with 0 ref count" );
      VERIFY_TEST( (mt->blocked_scan>>1)<=pack->scan_id, "blocked_scan from the future" ); /* PEBBLE */

      total_references += mt->is_first ? 1UL : mt->ref_cnt;

      FD_PACK_BITSET_CLEAR( bit );
      FD_PACK_BITSET_SETN( bit, mt->bit );
      VERIFY_TEST( FD_PACK_BITSET_INTERSECT4_EMPTY( bit, bit, processed, processed ), "bit %hu used twice", mt->bit );
      FD_PACK_BITSET_OR( processed, bit );

      VERIFY_TEST( mt->penalty==!!penalty_map_query( pack->penalty_treaps, mt->key, NULL ), "penalty cache incorrect" );
      if( parkt_ele_cnt( mt->park_w ) ) FD_PACK_BITSET_OR( wbits, bit ); /* PEBBLE park: has a writer */
    }
  }
  for( ulong i=0UL; i<FD_PACK_BITSET_MAX; i++ ) {
    FD_PACK_BITSET_CLEAR( bit );
    FD_PACK_BITSET_SETN( bit, i );
    VERIFY_TEST( !FD_PACK_BITSET_INTERSECT4_EMPTY( bit, bit, processed, processed ), "bit %lu missing", i );
    FD_PACK_BITSET_SETN( full, i );
  }
  VERIFY_TEST( FD_PACK_BITSET_INTERSECT_EXCEPT_EMPTY( wbits, full, pack->park_wbits ) &&
               FD_PACK_BITSET_INTERSECT_EXCEPT_EMPTY( pack->park_wbits, full, wbits ), "park_wbits inconsistent" ); /* PEBBLE park */


  fd_pack_ord_txn_t  * pool = pack->pool;
  /* PEBBLE park: + parked.  PEBBLE: + dead, - next_auction */
  treap_t * treaps   [ 4 ] = { pack->pending, pack->pending_bundles, pack->parked, pack->dead };
  int       root_tags[ 4 ] = { FD_ORD_TXN_ROOT_PENDING, FD_ORD_TXN_ROOT_PENDING_BUNDLE, FD_ORD_TXN_ROOT_PARKED, FD_ORD_TXN_ROOT_DEAD };
  ulong const tcnt = 4UL;
  ulong txn_cnt = 0UL;

  ulong const pre_rotation_bundle_max = FD_PACK_PRE_ROTATION_BUNDLE_CAPACITY;
  ulong pre_rotation_bundle_cnt = 0UL;
  for( ulong i=0UL; i<pre_rotation_bundle_max; i++ ) {
    ulong cnt = treap_ele_cnt( pack->pre_rotation_bundles[ i ].treap );
    pre_rotation_bundle_cnt += (ulong)(cnt>0UL);
    VERIFY_TEST( cnt<=FD_PACK_MAX_TXN_PER_BUNDLE, "pre-rotation bundle %lu holds %lu transactions", i, cnt );
  }
  VERIFY_TEST( pre_rotation_bundle_cnt==pack->pre_rotation_bundle_cnt, "pre_rotation_bundle_cnt %lu, found %lu bundles", pack->pre_rotation_bundle_cnt, pre_rotation_bundle_cnt );

  for( ulong k=0UL; k<tcnt+pre_rotation_bundle_max+penalty_map_slot_cnt( pack->penalty_treaps ); k++ ) {
    treap_t * treap = NULL;

    if( k<tcnt ) treap = treaps[ k ];
    else if( k<tcnt+pre_rotation_bundle_max ) {
      treap = pack->pre_rotation_bundles[ k-tcnt ].treap;
      if( !treap_ele_cnt( treap ) ) continue;
    }
    else if( FD_LIKELY( penalty_map_key_inval( pack->penalty_treaps[ k-tcnt-pre_rotation_bundle_max ].key ) ) ) continue;
    else {
      treap = pack->penalty_treaps[ k-tcnt-pre_rotation_bundle_max ].penalty_treap;
      VERIFY_TEST( treap_ele_cnt( treap )>0UL, "empty penalty treap in map" );
    }

    for( treap_rev_iter_t _cur=treap_rev_iter_init( treap, pool ); !treap_rev_iter_done( _cur );
        _cur=treap_rev_iter_next( _cur, pool ) ) {
      txn_cnt++;
      fd_pack_ord_txn_t const * cur = treap_rev_iter_ele_const( _cur, pool );
      fd_txn_t const * txn = TXN(cur->txn);
      fd_acct_addr_t const * accts   = fd_txn_get_acct_addrs( txn, cur->txn->payload );
      fd_acct_addr_t const * alt     = cur->txn_e->alt_accts;

      fd_pack_ord_txn_t const * in_tbl = sig2txn_ele_query_const( pack->signature_map, &cur->_txn_e, NULL, pool );
      VERIFY_TEST( in_tbl, "signature missing from sig2txn" );

      ulong expected_root = (k<tcnt) ? (ulong)root_tags[ k ] : ((k<tcnt+pre_rotation_bundle_max) ? (ulong)FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE( 0 ) : (ulong)FD_ORD_TXN_ROOT_PENALTY( 0 ));
      VERIFY_TEST( (ulong)(cur->root & FD_ORD_TXN_ROOT_TAG_MASK)==expected_root, "treap element had bad root" );
      if( FD_UNLIKELY( (cur->root & FD_ORD_TXN_ROOT_TAG_MASK)==FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE( 0 ) ) ) {
        VERIFY_TEST( (ulong)FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE_IDX( cur->root )==k-tcnt, "transaction in wrong pre-rotation bundle" );
      }
      if( FD_LIKELY( (cur->root & FD_ORD_TXN_ROOT_TAG_MASK)==FD_ORD_TXN_ROOT_PENALTY(0) ) ) {
        fd_acct_addr_t const * penalty_acct = ACCT_IDX_TO_PTR( FD_ORD_TXN_ROOT_PENALTY_ACCT_IDX( cur->root ) );
        VERIFY_TEST( !memcmp( penalty_acct, pack->penalty_treaps[ k-tcnt-pre_rotation_bundle_max ].key.b, 32UL ), "transaction in wrong penalty treap" );
      }
      VERIFY_TEST( cur->expires_at>=pack->expire_before, "treap element expired" );

      fd_pack_expq_t const * eq = pack->expiration_q + cur->expq_idx;
      VERIFY_TEST( eq->txn==cur, "expq inconsistent" );
      VERIFY_TEST( eq->expires_at==cur->expires_at, "expq expires_at inconsistent" );

      /* PEBBLE park */
      VERIFY_TEST( !(cur->root & FD_ORD_TXN_ROOT_CAND), "candidate flag outside of a scan" );
      int tag = cur->root & FD_ORD_TXN_ROOT_TAG_MASK; /* PEBBLE */
      if( pack->pebble & ( (tag==FD_ORD_TXN_ROOT_PENDING) | (tag==FD_ORD_TXN_ROOT_PARKED) ) ) {
        VERIFY_TEST( cur->skip!=pack->compressed_slot_number, "skipped for the slot but not in dead" );
      }
      if( tag==FD_ORD_TXN_ROOT_DEAD ) {
        VERIFY_TEST( pack->pebble && cur->skip==pack->compressed_slot_number, "dead but not skipped" );
      } else if( park_tracked( pack, cur ) ) {
        int   err;
        uint128 mask = park_dmask_compute( pack, cur, &err );
        VERIFY_TEST( !err, "park orderings inconsistent (fd_pebble.c line %d)", err );
        uint128 have = pack->park_dmask[ cur - pack->pool ];
        VERIFY_TEST( mask==have, "park_dmask %016lx%016lx, expected %016lx%016lx", (ulong)(have>>64), (ulong)have, (ulong)(mask>>64), (ulong)mask );
        int dominated = !!mask;
        VERIFY_TEST( dominated==((cur->root & FD_ORD_TXN_ROOT_TAG_MASK)==FD_ORD_TXN_ROOT_PARKED), "parked iff dominated violated (dominated %d)", dominated );
      } else {
        VERIFY_TEST( (cur->root & FD_ORD_TXN_ROOT_TAG_MASK)!=FD_ORD_TXN_ROOT_PARKED && ( !pack->park || (cur->root & FD_ORD_TXN_ROOT_TAG_MASK)!=FD_ORD_TXN_ROOT_PENDING ), "untracked in pending or parked" );
      }
      int   park_cur  = park_tracked( pack, cur ); /* PEBBLE park: its nodes are in the orderings */
      ulong park_base = (ulong)(cur - pool)*FD_TXN_ACCT_ADDR_MAX;

      FD_PACK_BITSET_DECLARE( complement );
      FD_PACK_BITSET_COPY( complement, full );
      uint128 slowpath = 0; /* PEBBLE */
      for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE );
          iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
        fd_acct_addr_t acct = *ACCT_ITER_TO_PTR( iter );

        fd_pack_bitset_acct_mapping_t * q = bitset_map_query( bitset_copy, acct, NULL );
        VERIFY_TEST( q, "account in transaction missing from bitset mapping" );
        slowpath |= fd_uint128_if( q->bit==FD_PACK_BITSET_SLOWPATH, ((uint128)1)<<fd_txn_acct_iter_idx( iter ), (uint128)0 ); /* PEBBLE: before is_first is cleared, which would make bit read as SLOWPATH */
        if( FD_UNLIKELY( q->is_first ) ) {
          VERIFY_TEST( cur==pool+q->pool_idx, "acct with 1 ref points to wrong transaction" );
          VERIFY_TEST( q->is_write,           "acct with 1 ref not marked as write"         );
          q->is_first = 0;
          q->ref_cnt  = 0;
        } else {
          VERIFY_TEST( q->ref_cnt>0UL, "account in transaction ref_cnt already 0" );
          q->ref_cnt--;

          FD_PACK_BITSET_CLEAR( bit );
          FD_PACK_BITSET_SETN( bit, q->bit );
          if( q->bit<FD_PACK_BITSET_MAX ) {
            VERIFY_TEST( !FD_PACK_BITSET_INTERSECT4_EMPTY( bit, bit, cur->rw_bitset, cur->rw_bitset ), "missing from rw bitset" );
            VERIFY_TEST( !FD_PACK_BITSET_INTERSECT4_EMPTY( bit, bit, cur->w_bitset,  cur->w_bitset  ), "missing from w bitset" );
          }
          FD_PACK_BITSET_CLEARN( complement, q->bit );
        }
        total_references--;
        if( park_cur ) { /* PEBBLE park: counted out of the orderings, see below */
          VERIFY_TEST( q->park_r->ele_cnt && q->park_w->ele_cnt, "park orderings miss a node" );
          q->park_r->ele_cnt--;
          q->park_w->ele_cnt--;
        }
      }
      VERIFY_TEST( FD_PACK_BITSET_INTERSECT4_EMPTY( complement, complement, cur->w_bitset,  cur->w_bitset ), "extra in w bitset" );

      for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY );
          iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {

        fd_acct_addr_t acct = *ACCT_ITER_TO_PTR( iter );
        if( FD_UNLIKELY( fd_pebble_unwritable_contains( &acct ) ) ) continue;
        fd_pack_bitset_acct_mapping_t * q = bitset_map_query( bitset_copy, acct, NULL );
        VERIFY_TEST( q, "account in transaction missing from bitset mapping" );
        slowpath |= fd_uint128_if( q->bit==FD_PACK_BITSET_SLOWPATH, ((uint128)1)<<fd_txn_acct_iter_idx( iter ), (uint128)0 ); /* PEBBLE: before is_first is cleared, which would make bit read as SLOWPATH */
        if( FD_UNLIKELY( q->is_first ) ) {
          VERIFY_TEST( cur==pool+q->pool_idx, "acct with 1 ref points to wrong transaction" );
          VERIFY_TEST( !q->is_write,          "acct with 1 ref not marked as read"         );
          q->is_first = 0;
          q->ref_cnt  = 0;
        } else {
          VERIFY_TEST( q->ref_cnt>0UL, "account in transaction ref_cnt already 0" );
          q->ref_cnt--;

          FD_PACK_BITSET_CLEAR( bit );
          FD_PACK_BITSET_SETN( bit, q->bit );
          if( q->bit<FD_PACK_BITSET_MAX ) {
            VERIFY_TEST( !FD_PACK_BITSET_INTERSECT4_EMPTY( bit, bit, cur->rw_bitset, cur->rw_bitset ), "missing from rw bitset" );
          }
          FD_PACK_BITSET_CLEARN( complement, q->bit );
        }
        total_references--;
        if( park_cur ) { /* PEBBLE park: in park_w if recorded */
          int recorded = !!(pack->park_wnodes[ park_base+fd_txn_acct_iter_idx( iter ) ].prio & 2U);
          VERIFY_TEST( q->park_r->ele_cnt && ( !recorded || q->park_w->ele_cnt ), "park orderings miss a node" );
          q->park_r->ele_cnt--;
          q->park_w->ele_cnt -= (ulong)recorded;
        }
      }
      VERIFY_TEST( FD_PACK_BITSET_INTERSECT4_EMPTY( complement, complement, cur->rw_bitset,  cur->rw_bitset ), "extra in rw bitset" );
      VERIFY_TEST( cur->pebble_slowpath==slowpath, "slowpath mask inconsistent" ); /* PEBBLE */
    }
  }

  /* PEBBLE preexec */
  VERIFY_TEST( !pack->auction_running || !pack->preexec_inflight_cnt, "pre-executed transaction in flight during a round" );
  ulong inflight_cnt = 0UL;
  for( ulong i=0UL; i<FD_PACK_MAX_EXECLE_TILES; i++ ) {
    if( pack->preexec_inflight[ i ]==ULONG_MAX ) continue;
    fd_pack_ord_txn_t const * cur = pool + pack->preexec_inflight[ i ];
    VERIFY_TEST( cur->root==FD_ORD_TXN_ROOT_PREEXEC_INFLIGHT, "inflight element had bad root" );
    VERIFY_TEST( sig2txn_ele_query_const( pack->signature_map, &cur->_txn_e, NULL, pool ), "signature missing from sig2txn" );
    inflight_cnt++;
  }
  VERIFY_TEST( inflight_cnt==pack->preexec_inflight_cnt, "preexec_inflight_cnt %lu, found %lu", pack->preexec_inflight_cnt, inflight_cnt );
  txn_cnt += inflight_cnt;

  /* PEBBLE park: the nodes of the tracked transactions were counted out
     of the copies of the orderings, so none must be left */
  for( ulong i=0UL; i<bitset_map_slot_cnt( bitset_copy ); i++ ) {
    if( bitset_map_key_inval( bitset_copy[ i ].key ) ) continue;
    VERIFY_TEST( !bitset_copy[ i ].park_r->ele_cnt && !bitset_copy[ i ].park_w->ele_cnt,
                 "park orderings hold %lu+%lu nodes of no tracked transaction", bitset_copy[ i ].park_r->ele_cnt, bitset_copy[ i ].park_w->ele_cnt );
  }

  bitset_map_leave( bitset_copy );
  VERIFY_TEST( txn_cnt==pack->pending_txn_cnt, "txn_cnt" );
  VERIFY_TEST( treap_ele_cnt( pack->parked )==pack->park_stats->parked, "parked count %lu, treap %lu", pack->park_stats->parked, treap_ele_cnt( pack->parked ) );
  VERIFY_TEST( !pack->park_cand_cnt && !pack->dead_found_cnt && !pack->park_lazy_cnt, "park lists not empty" );
  VERIFY_TEST( pack->pebble || !treap_ele_cnt( pack->dead ), "dead not empty without Pebble" ); /* PEBBLE */

  VERIFY_TEST( total_references==0UL, "extra references in bitset mapping" );
  ulong sig2txn_key_cnt = 0UL;
  for( sig2txn_iter_t iter = sig2txn_iter_init( pack->signature_map, pool );
      !sig2txn_iter_done( iter, pack->signature_map, pool );
      iter = sig2txn_iter_next( iter, pack->signature_map, pool ) ) {
    sig2txn_key_cnt++;
  }
  VERIFY_TEST( txn_cnt==sig2txn_key_cnt, "extra signatures in sig2txn" );
  VERIFY_TEST( !sig2txn_verify( pack->signature_map, trp_pool_max( pool ), pool ), "sig2txn corrupt" );

  /* Count noncemap keys */
  ulong noncemap_key_cnt = 0UL;
  for( noncemap_iter_t iter = noncemap_iter_init( pack->noncemap, pool );
      !noncemap_iter_done( iter, pack->noncemap, pool );
      iter = noncemap_iter_next( iter, pack->noncemap, pool ) ) {
    noncemap_key_cnt++;
    /* Ensure element is in pool */
    fd_pack_ord_txn_t const * ord = noncemap_iter_ele_const( iter, pack->noncemap, pool );
    VERIFY_TEST( ord->txn->flags & FD_TXN_P_FLAGS_DURABLE_NONCE, "invalid entry in noncemap" );

    /* Although pack allows multiple transactions with the same
       signature in sig2txn (MAP_MULTI==1), the noncemap checks prevent
       multiple nonce transactions with the same signature. */
    VERIFY_TEST( ord==sig2txn_ele_query_const( pack->signature_map, &ord->_txn_e, NULL, pool ), "noncemap and sig2txn desynced" );
  }
  VERIFY_TEST( txn_cnt>=noncemap_key_cnt, "phantom txns in noncemap" );
  VERIFY_TEST( !noncemap_verify( pack->noncemap, trp_pool_max( pool ), pool ), "noncemap corrupt" );

  ulong slots_found = 0UL;
  ulong round_listed = 0UL; /* PEBBLE one round */
  ulong const pool_max = trp_pool_max( pool );
  for( ulong i=0UL; i<pool_max; i++ ) {
    fd_pack_ord_txn_t * ord = pack->pool + i;
    if( ord->root!=FD_ORD_TXN_ROOT_FREE ) slots_found++;

    /* PEBBLE one round: listed at its position iff it has a
       pebble_round, which a bundle can't have, see round_list */
    if( ord->root==FD_ORD_TXN_ROOT_FREE ) continue;
    int tag    = ord->root & FD_ORD_TXN_ROOT_TAG_MASK;
    int bundle = (tag==FD_ORD_TXN_ROOT_PENDING_BUNDLE) | (tag==FD_ORD_TXN_ROOT_PRE_ROTATION_BUNDLE( 0 ));
    int listed = ord->pebble_round_idx!=USHORT_MAX;
    int round_bound = !!ord->pebble_round;
    VERIFY_TEST( !bundle || !round_bound, "bundle transaction %lu with round %u", i, ord->pebble_round );
    VERIFY_TEST( listed==round_bound, "transaction %lu listed %d with round %u", i, listed, ord->pebble_round );
    VERIFY_TEST( !listed || ( (ord->pebble_round_idx<pack->round_list_cnt) && (pack->round_list[ ord->pebble_round_idx ]==i) ), "transaction %lu listed at a wrong position", i );
    round_listed += (ulong)listed;
  }
  VERIFY_TEST( slots_found==txn_cnt, "phantom slots in pool" );
  VERIFY_TEST( round_listed==pack->round_list_cnt, "round_list_cnt %lu, listed %lu", pack->round_list_cnt, round_listed ); /* PEBBLE one round */

  bitset_map_join( _bitset_map_orig );

  int lg_uses_tbl_sz = acct_uses_lg_slot_cnt( pack->acct_in_use );

  void * _acct_in_use_copy = scratch;
  void * _acct_in_use_orig = acct_uses_leave( pack->acct_in_use );
  fd_memcpy( _acct_in_use_copy, _acct_in_use_orig, acct_uses_footprint( lg_uses_tbl_sz ) );

  fd_pack_addr_use_t * acct_in_use_copy = acct_uses_join( _acct_in_use_copy );

  FD_PACK_BITSET_DECLARE(  w_complement );
  FD_PACK_BITSET_DECLARE( rw_complement );
  FD_PACK_BITSET_COPY(  w_complement, full );
  FD_PACK_BITSET_COPY( rw_complement, full );

  FD_PACK_BITSET_DECLARE( rw_bitset );  FD_PACK_BITSET_COPY( rw_bitset, pack->bitset_rw_in_use );
  FD_PACK_BITSET_DECLARE(  w_bitset );  FD_PACK_BITSET_COPY(  w_bitset, pack->bitset_w_in_use  );


  ulong const EMPTY_MASK = ~(FD_PACK_IN_USE_WRITABLE | FD_PACK_IN_USE_BIT_CLEARED);

  for( ulong bank=0UL; bank<pack->bank_tile_cnt; bank++ ) {

    fd_pack_addr_use_t const * base = pack->use_by_bank[ bank ];
    ulong bank_mask = 1UL << bank;

    for( ulong i=0UL; i<pack->use_by_bank_cnt[ bank ]; i++ ) {
      fd_pack_addr_use_t * use = acct_uses_query( acct_in_use_copy, base[i].key, NULL );
      VERIFY_TEST( use, "acct in use by bank not in acct_in_use, or in uses_by_bank twice" );

      VERIFY_TEST( use->in_use_by & bank_mask, "acct in uses_by_bank doesn't have corresponding bit set in acct_in_use, or it was in the list twice" );

      fd_pack_bitset_acct_mapping_t * q = bitset_map_query( pack->acct_to_bitset, base[i].key, NULL );
      /* The normal case is that the acct->bit mapping is preserved
         while in use by other transactions in the pending list.  This
         might not always happen though.  It's okay for the mapping to
         get deleted while the acct is in use, which is noted with
         BIT_CLEARED.  If that is set, the mapping may not exist, or it
         may have been re-created, perhaps with a different bit. */
      if( q==NULL ) VERIFY_TEST( use->in_use_by & FD_PACK_IN_USE_BIT_CLEARED, "acct in use not in acct_to_bitset, but not marked as cleared" );
      else if( !(use->in_use_by & FD_PACK_IN_USE_BIT_CLEARED) ) {
        FD_PACK_BITSET_CLEAR( bit );
        FD_PACK_BITSET_SETN( bit, q->bit );
        if( q->bit<FD_PACK_BITSET_MAX ) {
          VERIFY_TEST( !FD_PACK_BITSET_INTERSECT4_EMPTY( bit, bit, rw_bitset, rw_bitset ), "missing from rw bitset" );
          if( use->in_use_by & FD_PACK_IN_USE_WRITABLE ) {
            VERIFY_TEST( !FD_PACK_BITSET_INTERSECT4_EMPTY( bit, bit, w_bitset, w_bitset ), "missing from w bitset" );
            FD_PACK_BITSET_CLEARN( w_complement, q->bit );
          }
        }
        FD_PACK_BITSET_CLEARN( rw_complement, q->bit );
      }
      if( use->in_use_by & FD_PACK_IN_USE_WRITABLE ) VERIFY_TEST( (use->in_use_by & EMPTY_MASK)==bank_mask, "writable, but in use by multiple" );

      use->in_use_by &= ~bank_mask;
      if( !(use->in_use_by & EMPTY_MASK) ) acct_uses_remove( acct_in_use_copy, use );
    }
  }
  VERIFY_TEST( acct_uses_key_cnt( acct_in_use_copy )==0UL, "stray uses in acct_in_use" );
  VERIFY_TEST( FD_PACK_BITSET_INTERSECT4_EMPTY( rw_complement, rw_complement, rw_bitset,  rw_bitset ), "extra in rw bitset" );
  VERIFY_TEST( FD_PACK_BITSET_INTERSECT4_EMPTY(  w_complement,  w_complement,  w_bitset,   w_bitset ), "extra in w bitset" );

  acct_uses_leave( acct_in_use_copy );

  acct_uses_join( _acct_in_use_orig );

  return 0;
}

void * fd_pebble_leave ( fd_pebble_t * pack ) { FD_COMPILER_MFENCE(); return (void *)pack; }
void * fd_pebble_delete( void      * mem  ) { FD_COMPILER_MFENCE(); return mem;          }


/* PEBBLE */

void
fd_pebble_set_enabled( fd_pebble_t * pack,
                    int         enabled ) {
  /* Penalty treaps are only used without Pebble, so switching with
     transactions pending could leave some stranded. */
  FD_TEST( !pack->pending_txn_cnt );
  pack->pebble = !!enabled;
  pack->park   = !!enabled; /* PEBBLE park */
}

void
fd_pebble_consume_data_bytes( fd_pebble_t * pack,
                              ulong       sz ) {
  pack->data_bytes_consumed += sz;
}

void
fd_pebble_set_data_bytes_limit( fd_pebble_t * pack,
                                ulong       max_data_bytes_per_block ) {
  /* A scan skips a transaction for the bytes left in the block only if
     its payload exceeds them, FD_TXN_MTU at most, and the scans look at
     the parked transactions depending on the same bound (see
     park_full_regime).  With room for a payload of FD_TXN_MTU under
     both the old limit and the new one, the scans find the same
     transactions: no change.  Otherwise more room can make a
     transaction schedulable, and less room can keep one from blocking
     the lower priority transactions it conflicts with. */
  ulong old   = pack->lim->max_data_bytes_per_block;
  int   roomy = pack->data_bytes_consumed+FD_TXN_MTU+MICROBLOCK_DATA_OVERHEAD<=fd_ulong_min( old, max_data_bytes_per_block );
  pack->change_cnt += (ulong)( (max_data_bytes_per_block!=old) & !roomy );
  pack->lim->max_data_bytes_per_block = max_data_bytes_per_block;
}

void
fd_pebble_round_begin_block( fd_pebble_t * pack,
                             int         follows ) {
  if( FD_UNLIKELY( !follows ) ) {
    /* A window starts.  As if a round with no transaction had run: the
       transactions waiting for the next round to run are over, and the
       ones inserted from now on wait for the one after it, which is
       what the ones waiting for the first round of a window were given
       (see round_first).  Should one of the former be in flight,
       pre-executed, fd_pebble_preexec_complete drops it. */
    pack->round_seq         = pebble_round_seq_next( pack->round_seq );
    pack->round_token_valid = 0;
    pack->window_ran        = 0;
  }
  pack->round_first = fd_uint_if( pack->window_ran, 0U, pebble_round_seq_next( pack->round_seq ) );
  pack->change_cnt++; /* see fd_pebble_unchanged */
  if( FD_UNLIKELY( pack->round_list_cnt ) ) pebble_round_sweep( pack );
}

void
fd_pebble_marker_reserve( fd_pebble_t            * pack,
                          fd_acct_addr_t const * payer,
                          ulong                  cost ) {
  fd_pack_wcost_ele_t * in_wcost_table = wcost_map_ele_query( pack->writer_costs, payer, NULL, pack->writers );
  if( !in_wcost_table ) {
    in_wcost_table = wcost_pool_ele_acquire( pack->writers );
    in_wcost_table->key               = *payer;
    in_wcost_table->total_cost        = 0UL;
    in_wcost_table->pebble_lock       = 0U;
    in_wcost_table->pebble_change_seq = 0U;
    wcost_map_ele_insert     ( pack->writer_costs, in_wcost_table, pack->writers );
    wcost_dlist_ele_push_tail( pack->written_list, in_wcost_table, pack->writers );
  }
  in_wcost_table->total_cost += cost;
  pack->change_cnt++; /* the write cost left for payer changed, see fd_pebble_unchanged */
}

int
fd_pebble_marker_schedule( fd_pebble_t            * pack,
                           ulong                  bank_tile,
                           fd_acct_addr_t const * payer,
                           ulong                  cost,
                           ulong                  payload_sz,
                           ulong                  token ) {
  ulong bank_tile_mask = 1UL<<bank_tile;
  FD_TEST( pack->pebble & pack->auction_running );
  FD_TEST( !(pack->outstanding_microblock_mask & bank_tile_mask) );
  FD_TEST( !pack->use_by_bank_cnt[ bank_tile ] );

  /* Nothing a scan could schedule after it */
  if( FD_UNLIKELY( !( treap_ele_cnt( pack->pending ) | treap_ele_cnt( pack->parked ) | treap_ele_cnt( pack->pending_bundles ) ) ) ) return 0;

  /* The checks the scans make before looking at any transaction (see
     fd_pebble_schedule_next_microblock and fd_pebble_schedule_impl), as
     they will be once the marker is charged.  pending_smallest is a
     lower bound, ULONG_MAX if unknown. */
  fd_pack_limits_t const * lim = pack->lim;
  ulong smallest_cus   = fd_ulong_if( pack->pending_smallest->cus  ==ULONG_MAX, FD_PACK_MIN_TXN_COST,     pack->pending_smallest->cus   );
  ulong smallest_bytes = fd_ulong_if( pack->pending_smallest->bytes==ULONG_MAX, FD_TXN_MIN_SERIALIZED_SZ, pack->pending_smallest->bytes );
  smallest_bytes = fd_ulong_max( smallest_bytes, FD_TXN_MIN_SERIALIZED_SZ );
  if( FD_UNLIKELY( pack->microblock_cnt+2UL>lim->max_microblocks_per_block                                                        ) ) return 0;
  if( FD_UNLIKELY( pack->cumulative_block_cost+cost+smallest_cus>lim->max_cost_per_block                                          ) ) return 0;
  if( FD_UNLIKELY( pack->data_bytes_consumed+payload_sz+2UL*MICROBLOCK_DATA_OVERHEAD+smallest_bytes>lim->max_data_bytes_per_block ) ) return 0;

  /* Every bank tile is idle when a round starts, so nothing is in use
     then. */
  if( FD_UNLIKELY( acct_uses_query( pack->acct_in_use, *payer, NULL ) ) ) return 0;

  /* Write-lock payer for bank_tile, as fd_pebble_schedule_impl does for
     the writable accounts of a transaction it schedules.  The marker
     never held a reference on a bit, so the bit of payer, if it has a
     regular one, is referenced by pending transactions: it is marked in
     use, and BIT_CLEARED is set if the last of them goes
     (release_bit_reference).  Otherwise the account is in use with no
     bit marked, which is what BIT_CLEARED says: the scans then find the
     conflict in acct_in_use. */
  fd_pack_addr_use_t * use = acct_uses_insert( pack->acct_in_use, *payer );
  use->in_use_by = bank_tile_mask | FD_PACK_IN_USE_WRITABLE;
  fd_pack_bitset_acct_mapping_t * q = bitset_map_query( pack->acct_to_bitset, *payer, NULL );
  if( q && q->bit<FD_PACK_BITSET_MAX ) {
    FD_PACK_BITSET_SETN( pack->bitset_rw_in_use, q->bit );
    FD_PACK_BITSET_SETN( pack->bitset_w_in_use,  q->bit );
  } else {
    use->in_use_by |= FD_PACK_IN_USE_BIT_CLEARED;
  }
  pack->use_by_bank    [ bank_tile ][ 0 ] = *use;
  pack->use_by_bank_cnt[ bank_tile ]      = 1UL;
  pack->use_by_bank_txn[ bank_tile ][ 0 ] = 1UL;

  /* The write cost of payer already counts the marker, see
     fd_pebble_marker_reserve. */

  /* The round runs, and the transactions inserted from now on can name
     it, to take part in the next one. */
  if( FD_LIKELY( !pack->round_ran ) ) pebble_round_run( pack );
  pack->round_token                  = token;
  pack->round_token_valid            = 1;

  pack->cumulative_block_cost       += cost;
  pack->data_bytes_consumed         += payload_sz + MICROBLOCK_DATA_OVERHEAD;
  pack->microblock_cnt              += 1UL;
  pack->outstanding_microblock_mask |= bank_tile_mask;
  pack->change_cnt++; /* the room left in the block changed, see fd_pebble_unchanged */
  return 1;
}

uint fd_pebble_round_id    ( fd_pebble_t const * pack ) { return pack->round_id; }
int  fd_pebble_sched_status( fd_pebble_t const * pack ) { return pack->sched_status;      }

void
fd_pebble_preexec_set_deadline( fd_pebble_t * pack,
                                long        deadline_tick,
                                double      cus_per_tick ) {
  pack->preexec_deadline_tick = deadline_tick;
  pack->preexec_cus_per_tick  = cus_per_tick;
}

ulong
fd_pebble_skipped_cus_min( fd_pebble_t const * pack ) {
  return pack->sched_skipped_cus_min;
}

int
fd_pebble_unchanged( fd_pebble_t const * pack,
                          ulong             total_cus,
                          int               schedule_flags ) {
  /* Capped as by fd_pebble_schedule_next_microblock: the CUs left in the
     block only change when change_cnt does */
  ulong cus = fd_ulong_min( total_cus, pack->lim->max_cost_per_block - pack->cumulative_block_cost );
  return pack->pebble && pack->change_cnt==pack->noop_change_cnt && schedule_flags==pack->noop_flags &&
         cus>=pack->noop_cus_lo && cus<pack->noop_cus_hi;
}

void
fd_pebble_set_park_for_tests( fd_pebble_t * pack,
                              int         enabled ) { /* PEBBLE park */
  FD_TEST( !pack->pending_txn_cnt );
  FD_TEST( pack->pebble );
  pack->park = !!enabled;
}

fd_pebble_park_stats_t const * fd_pebble_park_stats( fd_pebble_t const * pack ) { return pack->park_stats; }
