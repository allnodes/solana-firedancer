#ifndef HEADER_fd_src_disco_tiles_h
#define HEADER_fd_src_disco_tiles_h

#include "stem/fd_stem.h"
#include "shred/fd_shredder.h"
#include "../ballet/shred/fd_shred.h"
#include "../flamenco/leaders/fd_leaders_base.h"
#include "pack/fd_pack.h"
#include "topo/fd_topo.h"
#include "bundle/fd_bundle_crank.h"
#include "../disco/metrics/generated/fd_metrics_pack.h"

#include <linux/filter.h>

struct fd_became_leader {
   ulong slot;

  /* The parent block the leader slot builds on. parent_cmr is the
     merkle root of the parent's last FEC set, which chains our first
     FEC set.  parent_dmr is the parent's double merkle root (block id),
     which goes in the block header.  parent_blockhash is the parent's
     last blockhash (its alpentick). */

  ulong     parent_slot;
  fd_hash_t parent_cmr;
  fd_hash_t parent_dmr;
  fd_hash_t parent_blockhash;

  /* Start and end time of the slot in nanoseconds (from
     fd_log_wallclock()). */
  long   slot_start_ns;
  long   slot_end_ns;

  /* The bank_idx of the leader bank, which has already been
     refcounted by the replay tile. */
  ulong bank_idx;

  /* The app-wide bank sequence number of the leader bank (the durable
     fork discriminator; bank_idx is reused, bank_seq is not).  Used by
     monitoring (the GUI) to key per-fork transaction history. */
  ulong bank_seq;

  /* The maximum number of microblocks that pack is allowed to put
     into the block. This allows PoH to accurately track and make sure
     microblocks do not need to be dropped. */
  ulong max_microblocks_in_slot;

  /* The number of ticks (effectively empty microblocks) that the PoH
     tile will put in the block.  This is used to adjust some pack
     limits. */
  ulong ticks_per_slot;

  ulong tick_duration_ns;

  /* The epoch of the slot for which we are becoming leader. */
  ulong epoch;

  /* The block height of the slot for which we are becoming leader. */
  ulong block_height;

  /* Consensus-critical cost limits for the slot we are becoming leader.
     These are typically unchanging, but may change after a feature
     activation. */
  struct {
    ulong slot_max_cost;
    ulong slot_max_write_cost_per_acct;
    ulong slot_max_allocated_data_per_block;
    ulong slot_max_data_shreds;
    ulong slot_max_v1_account_locks;
  } limits;

  /* Information from the accounts database as of the start of the slot
     determined by the bank above that is necessary to crank the bundle
     tip programs properly.  If bundles are not enabled (determined
     externally, but the relevant tiles should know), these fields are
     set to 0. */
  struct {
    fd_bundle_crank_tip_payment_config_t config[1];
    uchar                                tip_receiver_owner[32];
    uchar                                last_blockhash[32];
  } bundle[1];

  /* Fast leader handover: the slot is built on an optimistic parent
     that ParentReady has not confirmed yet.  Pack holds done_packing
     until replay sends REPLAY_SIG_CONFIRM_PARENT,
     REPLAY_SIG_UPDATE_PARENT or REPLAY_SIG_ABANDON_LEADER. */
  int parent_unconfirmed;

  /* PEBBLE round marker: the features of the leader bank that decide
     the round markers pack makes (see fd_pack_round_marker.h).  tx_v1
     is 1 if transactions v1 are enabled (SIMD-0385, enable_tx_v1):
     without them, no marker.  relax_fee_payer_constraint is 1 if that
     feature (SIMD-0290) is active: the markers are then the no-op
     variant. */
  int tx_v1;
  int relax_fee_payer_constraint;
};
typedef struct fd_became_leader fd_became_leader_t;

/* fd_txn_ns_dt contains nanosecond offsets for an executed solana
   transaction relative to the publish event by pack for its
   corresponding microblock.  These states align with the struct
   declaration order. */
struct __attribute__((packed)) fd_txn_ns_dt {
  float load_start;
  float check_start;
  float exec_start;
  float commit_start;
  float commit_end;
};

typedef struct fd_txn_ns_dt fd_txn_ns_dt_t;

/* fd_pack_vclock_t is a vector clock counting frags on each link pack
   sends towards PoH through (execle_poh for microblocks, pack_poh for
   done_packing, update_parent and resume, see fd_pack_update_parent and
   fd_pack_resume).  It is used to order those frags.  PoH must not mix
   in a microblock before any microblock it conflicts with that executed
   earlier, or the accounts database changes would be misordered with
   respect to PoH and replay could fail.

   Pack only releases the account locks of a microblock once it has
   observed its execle tile go idle, so every microblock a new one
   conflicts with is among those pack has seen complete when it
   schedules the new one.  Pack records, for each source link, how many
   frags it had seen complete (execle_poh links, counted in pack_idx
   units, i.e. one per bundle transaction) or published (pack_poh) at
   that point.  Motor counts the frags it has processed from each link,
   and holds a frag until it has processed at least that many from every
   link.  Each link is in order, so this is enough, and a microblock is
   never held behind one that was still executing when it was scheduled.

   A pack_poh frag waits for every frag pack sent before it, which is a
   prefix of pack_idx, so it needs no vector clock: motor holds it until
   the total count of frags processed reaches its pack_idx.
   Pack only schedules for the next slot after publishing done_packing,
   and on the new bank of a slot after publishing update_parent and
   resume.  Microblocks depend on the pack_poh count, so slots, and the
   banks of a slot, stay in order and no later frag can be counted
   early.  Counters are not reset between slots and wrap, so they are
   compared through their signed difference.

   pack_poh counts pack_poh, execle[ i ] counts execle i's execle_poh
   link.  Only pack_poh and the first execle_cnt entries of execle are
   live: they are the only ones copied (fd_pack_vclock_copy) or read,
   the others hold stale bytes from earlier frags. */

struct fd_pack_vclock {
  uint pack_poh;
  uint execle[ FD_PACK_MAX_EXECLE_TILES ];
};
typedef struct fd_pack_vclock fd_pack_vclock_t;

/* fd_pack_vclock_copy copies the live entries of src to dst. */

static inline void
fd_pack_vclock_copy( fd_pack_vclock_t *       dst,
                     fd_pack_vclock_t const * src,
                     ulong                    execle_cnt ) {
  fd_memcpy( dst, src, offsetof( fd_pack_vclock_t, execle ) + execle_cnt*sizeof(uint) );
}

/* fd_pack_vclock_covers returns 1 if seen, the frags processed so far
   from each link, covers the live entries of deps, and 0 otherwise. */

static inline int
fd_pack_vclock_covers( fd_pack_vclock_t const * seen,
                       fd_pack_vclock_t const * deps,
                       ulong                    execle_cnt ) {
  if( (int)(seen->pack_poh-deps->pack_poh)<0 ) return 0;
  for( ulong i=0UL; i<execle_cnt; i++ ) {
    if( (int)(seen->execle[ i ]-deps->execle[ i ])<0 ) return 0;
  }
  return 1;
}

/* fd_pack_vclock_total returns the number of frags counted by the live
   entries of v, modulo 2^32. */

static inline uint
fd_pack_vclock_total( fd_pack_vclock_t const * v,
                      ulong                    execle_cnt ) {
  uint total = v->pack_poh;
  for( ulong i=0UL; i<execle_cnt; i++ ) total += v->execle[ i ];
  return total;
}

/* fd_pack_vclock_admit decides whether motor/poh can process now a
   microblock from execle execle_idx, carrying deps.  If so, it counts
   the frag in seen and returns 1.  Otherwise it returns 0 and the frag
   must be retried later.  Pack counted every earlier frag of the same
   execle in deps, so if seen is behind there, a frag was lost and the
   frag could never be processed. */

static inline int
fd_pack_vclock_admit( fd_pack_vclock_t *       seen,
                      fd_pack_vclock_t const * deps,
                      ulong                    execle_idx,
                      ulong                    execle_cnt ) {
  if( FD_UNLIKELY( (int)(seen->execle[ execle_idx ]-deps->execle[ execle_idx ])<0 ) ) {
    FD_LOG_ERR(( "microblock from execle %lu depends on %u earlier frags of that execle but only %u were received", execle_idx, deps->execle[ execle_idx ], seen->execle[ execle_idx ] ));
  }
  if( FD_UNLIKELY( !fd_pack_vclock_covers( seen, deps, execle_cnt ) ) ) return 0;
  seen->execle[ execle_idx ]++;
  return 1;
}

/* fd_pack_vclock_admit_pack_poh is fd_pack_vclock_admit for a pack_poh
   frag, which waits for the pack_idx frags pack sent before it.  The
   microblocks pack schedules after it wait for it, so processing more
   than pack_idx frags first means one was lost. */

static inline int
fd_pack_vclock_admit_pack_poh( fd_pack_vclock_t * seen,
                               uint               pack_idx,
                               ulong              execle_cnt ) {
  uint total = fd_pack_vclock_total( seen, execle_cnt );
  if( FD_UNLIKELY( (int)(total-pack_idx)>0 ) ) {
    FD_LOG_ERR(( "pack_poh frag with pack_idx %u received after %u frags were processed", pack_idx, total ));
  }
  if( FD_UNLIKELY( total!=pack_idx ) ) return 0;
  seen->pack_poh++;
  return 1;
}

struct fd_microblock_trailer {
  /* The hash of the transactions in the microblock, ready to be
     mixed into PoH. */
  uchar hash[ 32UL ];

   /* A sequentially increasing index of the first transaction in the
     microblock, across all slots ever processed by pack.  This is used
     by monitoring tools that maintain an ordered history of
     transactions. */
  ulong pack_txn_idx;

  /* The tips included in the transaction, in lamports. 0 for non-bundle
     transactions */
  ulong tips;

  /* The app-wide bank sequence number of the bank this microblock was
     executed against (the durable fork discriminator).  Used by
     monitoring (the GUI) to key per-fork transaction history. */
  ulong bank_seq;

  fd_txn_ns_dt_t txn_ns_dt;

  /* When the exec tile began executing this microblock (for a bundle,
     the bundle start) and when its transaction finished committing
     (LONG_MAX if nothing committed). */
  long exec_start_ticks;
  long exec_end_ticks;

  /* PEBBLE: the round the microblock was scheduled in, or 0 if it was
     scheduled between rounds.  Motor counts the microblocks of a round
     to flush the shreds after its last one (see FD_PACK_MSG_FLUSH). */
  uint round_id;

  /* Frags PoH must process before this one, copied from the execle
     trailer.  See fd_pack_vclock_t. */
  fd_pack_vclock_t deps;

  /* PEBBLE: bitmask of the accounts whose data the transaction
     effectively changed, bit j%64 of word j/64 for the account at index
     j of the txn's account list (static keys, then ALT loaded ones; up
     to FD_TXN_ACCT_ADDR_MAX, 96, with V1 transactions). */
  ulong changed_acct_mask[ 2 ];
};
typedef struct fd_microblock_trailer fd_microblock_trailer_t;

/* Sentinel sig values for messages on the pack_poh.  Normal
   done_packing messages use fd_disco_execle_sig( slot, pack_idx ). */
#define FD_PACK_MSG_DONE_DRAINING   (ULONG_MAX)

/* fd_pack_update_parent is sent once every execle is idle after an
   UPDATE_PARENT, so no microblock on the slot's old bank follows
   it.  Its signal is fd_disco_execle_sig( slot, pack_idx ). On this
   signal, Motor sends the UpdateParent marker naming the new parent,
   and passes the old bank on to replay, which releases it. */

struct fd_pack_update_parent {
  ulong slot;
  ulong parent_slot;      /* the new parent */
  uchar parent_dmr[ 32 ]; /* its block id */
  ulong bank_idx;         /* the old bank */
  ulong bank_seq;
};
typedef struct fd_pack_update_parent fd_pack_update_parent_t;

/* fd_pack_resume is sent after update_parent, when our slot
   resumes on its new bank, before any of the new bank's microblocks.
   Motor continues the hash chain from the new parent's last blockhash
   (its alpentick). */
struct fd_pack_resume {
  ulong slot;
  uchar parent_blockhash[ 32 ];
};
typedef struct fd_pack_resume fd_pack_resume_t;

/* PEBBLE: at the end of a round, pack asks motor to flush the shreds
   once it has received the cnt microblocks the round scheduled.  The
   FLUSH frag has sig FD_PACK_MSG_FLUSH and a fd_pack_flush_t payload.

   Once the flushed batch has been sent, shred writes round_id and the
   time it was sent to the shred_flush fseq (see fd_pack_flush_ack).
   Round ids increase over time (see fd_pack_round_before), so pack
   knows the flush is out when the fseq reaches the round it expects,
   and the next round starts round_delay_us after that time. */
#define FD_PACK_MSG_FLUSH           (0xFFFF000000000000UL)

struct fd_pack_flush {
  uint round_id; /* never 0 */
  uint cnt;      /* at least 1 */
};
typedef struct fd_pack_flush fd_pack_flush_t;

FD_FN_CONST static inline int fd_pack_msg_is_flush( ulong sig ) { return sig==FD_PACK_MSG_FLUSH; }

/* fd_pack_round_before returns 1 if round a started before round b.
   Round ids are in [1,2^31) and wrap from 2^31-1 to 1, so a and b must
   be less than 2^30 rounds apart. */
FD_FN_CONST static inline int fd_pack_round_before( uint a, uint b ) { return (int)((a-b)<<1)<0; }

/* PEBBLE: fd_pack_flush_ack returns the shred_flush fseq value for
   the flush of round round_id sent at ts_ns (fd_log_wallclock_host,
   the clock fd_clock_tile follows): round_id in the low 31 bits, the
   low 33 bits of ts_ns above.  The fseq starts at ULONG_MAX, no flush
   yet: an ack of round 2^31-1 whose time has its 33 low bits set reads
   as none too, pack then waits for FLUSH_ACK_TIMEOUT_NS once.
   fd_pack_flush_ack_round_id returns its round id.
   fd_pack_flush_ack_ns returns its time, given now_ns read less than
   2^32 ns (4.3 s) later: one slightly after now_ns, the clocks of the
   tiles being slightly apart, reads as now_ns. */
FD_FN_CONST static inline ulong fd_pack_flush_ack         ( uint  round_id, long ts_ns ) { return ((ulong)ts_ns<<31) | (ulong)round_id; }
FD_FN_CONST static inline uint  fd_pack_flush_ack_round_id( ulong ack                  ) { return (uint)(ack & 0x7FFFFFFFUL); }
FD_FN_CONST static inline long
fd_pack_flush_ack_ns( ulong ack,
                      long  now_ns ) {
  ulong age = ((ulong)now_ns - (ack>>31)) & ((1UL<<33)-1UL);
  return fd_long_if( age<(1UL<<32), now_ns-(long)age, now_ns );
}

/* PEBBLE: before it acknowledges a flush, shred reports how much of
   the slot the entries shredded so far took, in the application
   region of the shred_flush fseq.  Pack counts every entry at the
   worst case of fd_pebble_shred_batch_pack_data_max when it schedules
   it.  The report lets it count the entries already shredded for what
   they took instead (see pebble_data_limit_update in
   fd_pebble_tile.c).

     slot            the slot the counts are for
     round_id        the round whose flush is acknowledged next
     data_shred_cnt  the data shreds of the slot produced so far: 32
                     per FEC set, those of the flushed batch included.
                     No entry is waiting in a batch at that point.
     entry_sz        the bytes of the entries in these shreds that pack
                     accounts in its data budget (see
                     fd_shred_batch_usage_t)

   seq is odd while shred writes the report.
   fd_pack_flush_report_publish writes it (shred only).
   fd_pack_flush_report_query copies it to report, and returns 1 if the
   copy is consistent, 0 if shred was writing meanwhile. */
struct fd_pack_flush_report {
  ulong seq;
  ulong slot;
  ulong round_id;
  ulong data_shred_cnt;
  ulong entry_sz;
};
typedef struct fd_pack_flush_report fd_pack_flush_report_t;

FD_STATIC_ASSERT( sizeof(fd_pack_flush_report_t)<=FD_FSEQ_APP_FOOTPRINT,  fd_pack_flush_report );
FD_STATIC_ASSERT( alignof(fd_pack_flush_report_t)<=FD_FSEQ_APP_ALIGN,     fd_pack_flush_report );

static inline void
fd_pack_flush_report_publish( ulong * flush_fseq,
                              ulong   slot,
                              ulong   round_id,
                              ulong   data_shred_cnt,
                              ulong   entry_sz ) {
  fd_pack_flush_report_t * shared = (fd_pack_flush_report_t *)fd_fseq_app_laddr( flush_fseq );
  ulong seq = shared->seq;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( shared->seq ) = seq+1UL;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( shared->slot           ) = slot;
  FD_VOLATILE( shared->round_id       ) = round_id;
  FD_VOLATILE( shared->data_shred_cnt ) = data_shred_cnt;
  FD_VOLATILE( shared->entry_sz       ) = entry_sz;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( shared->seq ) = seq+2UL;
  FD_COMPILER_MFENCE();
}

static inline int
fd_pack_flush_report_query( ulong const *            flush_fseq,
                            fd_pack_flush_report_t * report ) {
  fd_pack_flush_report_t const * shared = (fd_pack_flush_report_t const *)fd_fseq_app_laddr_const( flush_fseq );
  FD_COMPILER_MFENCE();
  ulong seq0 = FD_VOLATILE_CONST( shared->seq );
  FD_COMPILER_MFENCE();
  report->slot           = FD_VOLATILE_CONST( shared->slot           );
  report->round_id       = FD_VOLATILE_CONST( shared->round_id       );
  report->data_shred_cnt = FD_VOLATILE_CONST( shared->data_shred_cnt );
  report->entry_sz       = FD_VOLATILE_CONST( shared->entry_sz       );
  FD_COMPILER_MFENCE();
  ulong seq1 = FD_VOLATILE_CONST( shared->seq );
  FD_COMPILER_MFENCE();
  report->seq = seq0;
  return (seq0==seq1) & !(seq0 & 1UL);
}

#define FD_PACK_END_SLOT_REASON_TIME       (1)
#define FD_PACK_END_SLOT_REASON_MICROBLOCK (2)
#define FD_PACK_END_SLOT_REASON_ABANDONED  (3)
#define FD_PACK_END_SLOT_REASON_REPARENTED (4)
#define FD_PACK_END_SLOT_REASON_LAST_ROUND (5) /* PEBBLE: the last round of the slot ended it early */

struct fd_done_packing {
  ulong microblocks_in_slot;

  fd_pack_limits_usage_t limits_usage[ 1 ];
  fd_pack_limits_t limits[ 1 ];

  ulong block_results    [ FD_METRICS_COUNTER_PACK_TXN_SCHEDULE_ATTEMPTED_CNT ];
  ulong end_block_results[ FD_METRICS_COUNTER_PACK_TXN_SCHEDULE_ATTEMPTED_CNT ];

  fd_pack_smallest_t pending_smallest[ 1 ];

  int end_slot_reason;

  long  pack_start_ns;
  long  pack_end_ns;
  ulong bundle_txn_count;

  ulong bank_seq; /* The bank seq the slot ended on */
};
typedef struct fd_done_packing fd_done_packing_t;

struct fd_microblock_execle_trailer {
  /* The index of the bank in a pool of banks.  The lifetime is fully
     managed by the replay tile, which has given us a refcount while we
     are leader for this bank. */
  ulong bank_idx;

  /* The app-wide bank sequence number of the leader bank (the durable
     fork discriminator; bank_idx is reused, bank_seq is not).  Used by
     monitoring (the GUI) to key per-fork transaction history. */
  ulong bank_seq;

  /* The sequentially increasing index of the microblock in the slot,
     across all execles. */
  ulong microblock_idx;
  uint  pack_idx;

  /* Frags PoH must process before this microblock.  See
     fd_pack_vclock_t. */
  fd_pack_vclock_t deps;

  /* A sequentially increasing index of the first transaction in the
     microblock, across all slots ever processed by pack.  This is used
     by monitoring tools that maintain an ordered history of
     transactions. */
  ulong pack_txn_idx;

  /* If the microblock is a bundle, with a set of potentially
     conflicting transactions that should be executed in order, and
     all either commit or fail atomically. */
  int is_bundle;

  /* PEBBLE: the round the microblock was scheduled in, or 0 if it was
     scheduled between rounds.  execle copies it to the rebate and to
     the trailer it sends to motor. */
  uint round_id;

  /* PEBBLE preexec: 1 if the microblock holds a pre-executed
     transaction (see fd_pebble_preexec_complete), which execle reverts
     if it succeeds and changes the data of an account. */
  int preexec;

  /* PEBBLE round marker: 1 if the microblock holds the marker of a
     round (see fd_pack_round_marker.h), which execle keeps in the block
     even when it is a no-op transaction. */
  int round_marker;
};
typedef struct fd_microblock_execle_trailer fd_microblock_execle_trailer_t;

/* Exact worst-case frag sizes for the pack_execle and execle_poh
   links.  execle strips the ALT accounts from each fd_txn_e_t before
   forwarding to poh, so the poh side is smaller. */
#define FD_PACK_EXECLE_MTU (MAX_TXN_PER_MICROBLOCK*sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t))
#define FD_EXECLE_POH_MTU  (MAX_TXN_PER_MICROBLOCK*sizeof(fd_txn_p_t)+sizeof(fd_microblock_trailer_t))

#endif /* HEADER_fd_src_disco_tiles_h */
