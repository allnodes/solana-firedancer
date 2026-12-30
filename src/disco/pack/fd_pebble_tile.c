#include "../tiles.h"

#include <linux/futex.h>
#include "generated/fd_pack_tile_seccomp.h"

#include "../../util/pod/fd_pod_format.h"
#include "../../discof/replay/fd_replay_tile.h" // layering violation
#include "../../flamenco/leaders/fd_leaders.h"
#include "../fd_txn_m.h"
#include "../keyguard/fd_keyload.h"
#include "../keyguard/fd_keyswitch.h"
#include "../keyguard/fd_keyguard.h"
#include "../keyguard/fd_keyguard_client.h"
#include "../metrics/fd_metrics.h"
#include "../pack/fd_pebble.h"
#include "../pack/fd_pack_cost.h"
#include "../pack/fd_pack_pacing.h"
#include "../pack/fd_pack_round_marker.h"
#include "../shred/fd_pebble_shred_batch.h"
#include "../../ballet/chacha/fd_chacha_rng.h" /* PEBBLE round marker */
#include "../fd_clock_tile.h"
#include "../bundle/fd_bundle_tile.h" /* PEBBLE: fd_bundle_builder_info_t */

#include <string.h>

/* The pack tile of schedule_strategy "pebble".  The other strategies
   run fd_pack_tile.c, and fd_pack_select_tile.c chooses between the
   two. */

/* PEBBLE V3 (schedule_strategy "pebble").

   Transactions are scheduled during rounds.  A round starts once
   every execle is idle after its scheduled start, so that no
   microblock sent before it delays its own.  Only the transactions that
   arrived before it started enter the round: pack leaves the ones
   arriving later on resolv_pack until it ends (see before_frag).
   Between rounds, pack reads its inputs after each scan for no longer
   than the scan took, nor past the start of the next round (see
   pebble_read_more).  A round lasts until no more transactions can
   be scheduled, until the block has consumed (as reported by the rebates)
   its target (a share of the block CUs proportional to the time
   elapsed in the slot, plus round_delay_us, reaching the full block at
   the earliest time the slot can end, see pebble_target), or until
   round_max_duration_us elapsed since its start.  The last one bounds
   the time a chain of transactions writing the same account, which fail
   and so change nothing, can hold a round open, as the number of
   rounds in a slot bounds the number of transactions changing a given
   account.  The microblocks that are still executing when a
   round ends belong to it.

   After all transactions of a round have executed, the ones to be
   inserted in the block are immediately sent in shreds, padding the
   last FEC set if necessary (shred flush, see below).

   A round is the last of its slot if the next one could not start
   before the end of the slot, or, except in the last slot of the leader
   window, would last less than 1 ms, even if shred acknowledged its
   flush at once (see pebble_is_last_round).  The last round does
   not flush, its target becomes the full block, and:
   - on its target, so when the block is full: it ends the slot (an
     round that becomes the last on reaching its previous target
     continues),
   - on its max duration: it ends the slot, except in the last slot of
     the leader window, where it continues without time limit,
   - when no more transactions can be scheduled: it ends the slot,
     except in the last slot of the leader window, where only the
     round ends, and the pending transactions are pre-executed until
     the slot ends, within the rest of the block,
   - canceled: it starts, unless the block is full, which ends the
     slot.
   Ending a slot before its time gives the time left to the next slot
   of the window, which starts when our block is done and ends at a
   fixed time.  While pack waits for shred to acknowledge a flush, the
   ack is assumed to come now: except in the last slot of the leader
   window, once the next round could not last 1 ms even so, the
   round that flushed was the last, and the slot ends (see
   pebble_auction_poll).

   Between rounds, until the start of the next one, the pending
   transactions are pre-executed, one per microblock, without locks
   nor the blocking behind skipped transactions, as long
   as the CUs consumed, counting the CU estimates of the microblocks in
   flight, stay within the target the next round would have at its
   start without its round_delay_us lookahead, and only the ones
   expected to be done by that start, from what the previous
   pre-executions took (see pebble_preexec_budget): the next round
   waits for them.  Execle commits a pre-executed transaction
   as usual, unless it succeeded and changed the data of an account: it
   then reverts it, and pack does not pre-execute it again in the slot
   until an account it references changes its data (see
   fd_pebble_preexec_complete); meanwhile, in each later gap, it counts as
   reverted again.  So the transactions that fail or don't land are out
   of the way of the rounds, which only run the ones that change
   something.

   Execle writes the rebate of each microblock, with the CUs consumed
   and the accounts the transaction changed, in a shared area before
   updating its busy fseq.  Pack applies it (execle_done) right before
   releasing the accounts of the microblock.  Once a transaction
   scheduled during a round changed an account, the account is
   round-locked: no other transaction writing it is scheduled until the
   round ends.

   At the end of a round, pack sends motor a FLUSH request with the
   round id and the count of its microblocks, and motor marks the last
   of them so shred sends its batch right away.  Shred then writes the
   round id and the time it sent the batch to the shred_flush fseq.
   The next round starts round_delay_us after that time, giving
   searchers time to react to the new state, or as soon as pack sees
   the ack if that is later.  A round that scheduled nothing does not
   flush, the next one starts round_delay_us later.  With the ack,
   shred reports how many shreds the block took so far, and the data
   limit of the block follows (see pebble_data_limit_update).

   So a round gets the transactions that arrived between the start
   of the previous round and its own start: the duration of the
   previous round, plus the time shred took to send it, plus
   round_delay_us. */

#define IN_KIND_RESOLV       (0UL)
#define IN_KIND_SIGN         (3UL)
#define IN_KIND_REPLAY       (4UL)
#define IN_KIND_BUILDER      (5UL) /* PEBBLE: bundle_pack */

/* Minimum time between microblocks per execle.  Zero disables pacing. */
#define MICROBLOCK_DURATION_NS  (0L)

/* There are 151 accepted blockhashes.  The execle tile does the final
   check, but making this as precise as possible limits spam.  When we
   aren't leader, we don't have much information about what replay is
   doing, but we still want to be able to expire transactions before we
   become leader, so we snoop on the block heights of the recent
   blockhashes of transactions coming from resolv.  There's a small
   possibility that these are on a different fork than the one we become
   leader for, so we might not want to be fully strict until becoming
   leader, but having to delete a bunch of expired transactions lead to
   a 100us delay in sending out the first shred. */
#define TRANSACTION_LIFETIME_SLOTS 151UL

/* Time is normally a long, but pack expects a ulong.  Add -LONG_MIN to
   the time values so that LONG_MIN maps to 0, LONG_MAX maps to
   ULONG_MAX, and everything in between maps linearly with a slope of 1.
   Just subtracting LONG_MIN results in signed integer overflow, which
   is U.B. */
#define TIME_OFFSET 0x8000000000000000UL
FD_STATIC_ASSERT( (ulong)LONG_MIN+TIME_OFFSET==0UL,       time_offset );
FD_STATIC_ASSERT( (ulong)LONG_MAX+TIME_OFFSET==ULONG_MAX, time_offset );

/* 1.6 M cost units, enough for 1 max size transaction */
static const ulong CUS_PER_MICROBLOCK = 1600000UL;

#define EFFECTIVE_TXN_PER_MICROBLOCK 1UL

/* PEBBLE: MAX_ENTRY_SZ is the size of the largest entry a microblock
   adds to the block: its header and its transactions.  The data budget
   of a slot is computed for it. */
#define MAX_ENTRY_SZ (sizeof(fd_entry_batch_header_t) + EFFECTIVE_TXN_PER_MICROBLOCK*FD_TPU_MTU)



/* PEBBLE: a microblock holds one transaction, so it belongs to a round
   or not: the end of round logic relies on it. */
FD_STATIC_ASSERT( EFFECTIVE_TXN_PER_MICROBLOCK==1UL, pebble_one_txn_per_microblock );

/* PEBBLE: if shred did not acknowledge a flush after this long,
   something is wrong, but don't stop the rounds for the rest of the
   slot. */
#define FLUSH_ACK_TIMEOUT_NS (100L*1000L*1000L)

/* PEBBLE: except in the last slot of the leader window, a round
   that could last less than this before the end of the slot is not
   worth its flush and delay, see pebble_is_last_round. */
#define LAST_AUCTION_MARGIN_NS (1000L*1000L)

/* PEBBLE: the end conditions of a round, see
   pebble_auction_end_condition */
#define PEBBLE_END_COND_TARGET_CU    (0)
#define PEBBLE_END_COND_MAX_DURATION (1)
#define PEBBLE_END_COND_EXHAUSTED    (2)


/* fast leader handover state machine */
#define FD_PACK_PARENT_SWITCH_NONE     (0) /* not switching parent */
#define FD_PACK_PARENT_SWITCH_DRAINING (1) /* microblocks of the old bank may still run */
#define FD_PACK_PARENT_SWITCH_DRAINED  (2) /* prefix is fully drained, PACK_UPDATE_PARENT sent, waiting for the new bank */
typedef struct {
  fd_acct_addr_t commission_pubkey[1];
  ulong          commission;
} block_builder_info_t;

FD_STATIC_ASSERT( sizeof(block_builder_info_t)==sizeof(fd_bundle_builder_info_t), builder_info ); /* PEBBLE */

typedef struct {
  long time;
  ulong sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_CNT ];
} fd_pack_sched_results_snap_t;

typedef struct {
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
} fd_pack_in_ctx_t;

typedef struct {
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
  ulong       chunk;
  ulong       out_idx;
} fd_pack_out_ctx_t;

typedef struct {
  fd_pebble_t *  pack;
  fd_txn_e_t * cur_spot;
  int          is_bundle; /* is the current transaction a bundle */

  uchar executed_txn_sig[ 64UL ];
  uchar txn_committed;

  /* The value passed to fd_pebble_new, etc. */
  ulong    max_pending_transactions;

  /* The leader slot we are currently packing for, or ULONG_MAX if we
     are not the leader. */
  ulong  leader_slot;
  ulong        leader_bank_idx;
  ulong        leader_bank_seq;

  /* The block height of the last slot for which we became leader */
  ulong        block_height;

  fd_became_leader_t _became_leader[1];

  /* Fast leader handover: replay switched our slot to a new parent (on
     REPLAY_UPDATE_PARENT).  From then until the slot resumes on its new
     bank, nothing is scheduled and the slot does not end. parent_switch
     is FD_PACK_PARENT_SWITCH_DRAINING while microblocks of the old bank
     may still run, and FD_PACK_PARENT_SWITCH_DRAINED once every execle
     is idle and PACK_UPDATE_PARENT went out naming the new parent.
     switch_abandoned:
     replay gave the slot up (REPLAY_SIG_ABANDON_LEADER) while it was
     mid-switch.  It ends as abandoned once prefix is done draining. */
  int                      parent_switch;
  int                      switch_abandoned;
  fd_pack_update_parent_t  update_parent_pending[1];
  fd_replay_update_parent_t _replay_update_parent[1];

  /* The new bank (REPLAY_SIG_UPDATE_PARENT_BANK), held until the old one
     is drained, so none of its microblocks precede the UpdateParent.
     Its slot is ULONG_MAX until it arrives. */
  fd_replay_update_parent_bank_t update_parent_bank[1];

  /* Fast leader handover: the slot is built on an optimistic parent
     replay has not confirmed (fd_became_leader_t parent_unconfirmed).
     Such a slot does not end on time: at its end, pack stops scheduling
     and holds done packing (slot_end_held, its FD_PACK_END_SLOT_REASON_*
     in slot_end_held_reason) until replay resolves the parent. */
  int                      slot_parent_unconfirmed;
  int                      slot_end_held;
  int                      slot_end_held_reason;
  fd_replay_confirm_parent_t  _parent_confirmation[1];
  fd_replay_abandon_leader_t  _abandon_leader[1];

  /* The number of microblocks we have packed for the current leader
     slot.  Will always be <= slot_max_microblocks.  We must track
     this so that when we are done we can tell the PoH tile how many
     microblocks to expect in the slot. */
  ulong slot_microblock_cnt;

  /* Counter which increments when we've finished packing for a slot */
  uint pack_idx;

  ulong pack_txn_cnt; /* total num transactions packed since startup */

  long  slot_pack_start_ns;  /* wallclock ns production began for leader_slot */
  ulong slot_bundle_txn_cnt; /* bundled txns scheduled into leader_slot */

  /* The maximum number of microblocks that can be packed in this slot.
     Provided by the PoH tile when we become leader.*/
  ulong slot_max_microblocks;

  /* Cap (in bytes) of the amount of transaction data we produce in each
     block to avoid hitting the shred limits.  See where this is set for
     more explanation. */
  ulong slot_max_data;

  /* Consensus critical slot cost limits. */
  struct {
    ulong slot_max_cost;
    ulong slot_max_write_cost_per_acct;
    ulong slot_max_allocated_data_per_block;
    ulong slot_max_data_shreds;
    ulong slot_max_v1_account_locks;
  } limits;
  ulong max_cost_per_block;         /* config->limits.max_cost_per_block, caps leader's slot_max_cost */
  ulong max_shreds_per_block;       /* caps leader's slot_max_data_shreds, including the local block size limit */
  ulong bench_max_shreds_per_block; /* [development.bench], floors the leader's slot_max_data_shreds */

  /* If drain_execle is non-zero, then the pack tile must wait until all
     execle are idle before scheduling any more microblocks.  This is
     primarily helpful in irregular leader transitions, e.g. while being
     leader for slot N, we switch forks to a slot M (!=N+1) in which we
     are also leader.  We don't want to execute microblocks for
     different slots concurrently. */
  int drain_execle;

  fd_rng_t * rng;

  uint  rng_seed;
  ulong rng_idx;

  /* PEBBLE: the start wallclock time of the leader slot we are
     currently packing for. */
  long slot_start_ns;

  /* The end wallclock time of the leader slot we are currently packing
     for, if we are currently packing for a slot.*/
  long slot_end_ns;

  /* The batch auction bookkeeping state.
     auction_start_tick:        the tick when the current auction started */
  long  auction_start_tick;

  /* PEBBLE: round state, see the comment at the top.
     auction_delay_ns: from the config.
     auction_max_duration_ns: from the config, LONG_MAX if 0.
     auction_deadline_ns: when the ongoing round must end.
     auction_last: the ongoing round is the last of the slot, its
       target is the full block.
     end_slot: end the slot at the next after_credit, before its time.
     next_auction_ns: wallclock time at which the next round can
       start, LONG_MAX while waiting for a flush.
     auction_end_cu: the consumed CUs target of the ongoing round.
     round_cnt: microblocks the ongoing round scheduled.
     flush_fseq: written by shred, see FD_PACK_MSG_FLUSH.
     flush_round_id: the round whose flush we are waiting for, 0 if
       none.
     flush_wait_start_ns: when we requested that flush.
     slot_flush_cnt: the flushes requested in leader_slot, each
       charged to its data budget.
     data_limit_warned: the DATA_LIMIT_WARNED_* already logged in
       leader_slot, see pebble_data_limit_update.
     slot_prefix_data: the data budget the old bank of leader_slot
       consumed, if the slot switched parent (see begin_slot), else 0.
       slot_flush_cnt only counts the flushes on the current bank, the
       charge of the older ones is in it. */
  long    auction_delay_ns;
  long    auction_max_duration_ns;
  long    auction_deadline_ns;
  int     auction_last;
  int     end_slot;
  long    next_auction_ns;
  ulong   auction_end_cu;
  uint    round_cnt;
  ulong * flush_fseq;
  uint    flush_round_id;
  long    flush_wait_start_ns;
  ulong   slot_flush_cnt;
  int     data_limit_warned;
  ulong   slot_prefix_data;

  /* PEBBLE preexec: how long a pre-execution takes, see
     pebble_preexec_learn.  preexec_ema_ns and preexec_ema_cus are the
     moving averages of the times and of the CUs executed of the
     pre-executed microblocks that executed something, preexec_floor_ns
     the moving average of the times of the others. */
  double  preexec_ema_ns;
  double  preexec_ema_cus;
  double  preexec_floor_ns;

  /* pacer is used for pacing CUs through the slot, i.e. deciding when
     to schedule a microblock given the number of CUs that have been
     consumed so far.  It is an opaque pacing object, initialized when
     the pack tile is packing a slot. */
  fd_pack_pacing_t pacer[1];

  fd_clock_tile_t  clock[1];

  /* last_successful_insert stores the tickcount of the last
     successful transaction insert. */
  long last_successful_insert;

  /* highest_observed_block_height stores the highest block height we've
     seen from any transaction coming from the resolv tile.  When this
     increases, we expire old transactions. */
  ulong highest_observed_block_height;

  /* microblock_duration_ns scaled to be in ticks instead of nanoseconds */
  ulong microblock_duration_ticks;

  fd_pack_in_ctx_t in[ FD_TOPO_MAX_TILE_IN_LINKS ];
  int              in_kind[ FD_TOPO_MAX_TILE_IN_LINKS ];

  ulong    execle_cnt;
  ulong    execle_idle_bitset; /* bit i is 1 if we've observed *execle_current[i]==execle_expect[i] */
  int      poll_cursor; /* in [0, execle_cnt), the next execle to poll */
  int      use_consumed_cus;
  long     skip_cnt;
  /* PEBBLE: number of polled input links, i.e. the number of
     after_credit calls for stem to poll each of them about once, see
     skip_cnt. */
  long     polled_in_cnt;
  /* PEBBLE: while leader, pack reads its inputs between two scans for
     no longer than the last scan took (last_scan_ticks), at least one
     frag: read_start is the tickcount of the first frag read since the
     last pass of after_credit past skip_cnt, LONG_MAX if none.  See
     before_frag and pebble_read_more. */
  long     last_scan_ticks;
  long     read_start;
  ulong *  execle_current[ FD_PACK_MAX_EXECLE_TILES ];
  ulong    execle_expect[ FD_PACK_MAX_EXECLE_TILES  ];
  /* execle_ready_at[x] means don't check execle x until tickcount is at
     least execle_ready_at[x]. */
  long     execle_ready_at[ FD_PACK_MAX_EXECLE_TILES  ];
  /* execle_sent[x] counts the microblocks we sent to execle x */
  uint     execle_sent    [ FD_PACK_MAX_EXECLE_TILES ];
  /* execle_complete[x] counts the microblocks that finished executing */
  uint     execle_complete[ FD_PACK_MAX_EXECLE_TILES ];
  /* The number of frags with a pack_idx we published on pack_poh (see
     fd_pack_vclock_t) */
  uint     pack_poh_cnt;
  /* PEBBLE: execle_rebate[x] is where execle x writes the rebate of its
     microblock before updating execle_current[x]. */
  fd_pack_execle_rebate_t const * execle_rebate[ FD_PACK_MAX_EXECLE_TILES ];

  fd_pack_out_ctx_t execle_out[ FD_PACK_MAX_EXECLE_TILES ];
  fd_pack_out_ctx_t poh_out;

  ulong      insert_result[ FD_PACK_INSERT_RETVAL_CNT ];
  fd_histf_t schedule_duration[ 1 ];
  fd_histf_t no_sched_duration[ 1 ];
  fd_histf_t insert_duration  [ 1 ];
  fd_histf_t complete_duration[ 1 ];

  ulong      auction_started;
  ulong      auction_cancelled;
  ulong      schedule_skipped; /* PEBBLE: see fd_pebble_unchanged */
  ulong      preexec_time_limited; /* PEBBLE preexec: see after_credit */
  ulong      auction_ended    [ FD_METRICS_ENUM_PACK_AUCTION_END_REASON_CNT   ];
  fd_histf_t auction_duration [ 1 ];

  struct {
    uint metric_state;
    long metric_state_begin;
    long metric_timing[ 16 ];
  };

  /* last_sched_metrics is a snapshot of the schedule outcome counters
     during the last schedule which included at least one successful
     outcome. */
  fd_pack_sched_results_snap_t last_sched_metrics[ 1 ];

    /* last_sched_metrics is a snapshot of the schedule outcome counters
       at the last start-of-leader-block event. */
  fd_pack_sched_results_snap_t start_block_sched_metrics[ 1 ];

  struct {
    ulong id;
    ulong txn_cnt;
    ulong txn_received;
    ulong min_blockhash_height;
    fd_txn_e_t * _txn[ FD_PACK_MAX_TXN_PER_BUNDLE ];
    fd_txn_e_t * const * bundle; /* points to _txn when non-NULL */
  } current_bundle[1];

  block_builder_info_t blk_engine_cfg[1];

  struct {
    int                   enabled;
    int                   ib_inserted; /* in this slot */

    /* PEBBLE: the bundle tile discards bundles, but forwards the block
       builder info that comes with them (builder_avail, builder, from
       bundle_pack), so pack cranks with it once per slot (cranked)
       when no bundle is pending, as if it had one. */
    int                   builder_avail;
    int                   cranked; /* in this slot */
    block_builder_info_t  builder[1];
    block_builder_info_t  builder_staged[1];
    fd_acct_addr_t        vote_pubkey[1];
    fd_acct_addr_t        identity_pubkey[1];
    fd_bundle_crank_gen_t gen[1];
    fd_acct_addr_t        tip_receiver_owner[1];
    ulong                 epoch;
    fd_bundle_crank_tip_payment_config_t prev_config[1]; /* as of start of slot, then updated */
    uchar                 recent_blockhash[32];
    fd_ed25519_sig_t      last_sig[1];

    fd_keyswitch_t *      keyswitch;
    fd_keyguard_client_t  keyguard_client[1];

    ulong                 metrics[4];
  } crank[1];

  /* PEBBLE round marker: the leader puts a marker transaction in the
     block before the transactions of each round, see
     fd_pack_round_marker.h.  The sign tile signs it for the identity,
     through the keyguard client of the tip crank (crank->keyguard_client,
     set up with or without bundles), which blocks, so the marker of a
     round is signed before the round starts.  When the round starts,
     pack accounts for the marker (fd_pebble_marker_schedule) and sends it
     to an idle execle, alone in a microblock, before scheduling
     anything.  If there is nothing the round could schedule after the
     marker, the marker is not sent and the round ends at once: a round
     schedules transactions only once its marker is out.  The microblock
     has no round id: it is not counted in the flush of the round, and
     a round that schedules nothing after its marker flushes nothing.
     The microblocks of the round are ordered after the marker in the
     block through their vector clock (see fd_pack_vclock_t).
     enabled: the tile has the links to the sign tile and the identity.
     tx_v1: transactions v1 are enabled in the leader bank.  Without
       them a marker could not land, so the rounds of the slot get none.
     noop: relax_fee_payer_constraint is active in the leader bank, so
       the markers of this slot are the no-op variant.
     due: a round just started and its marker was not handled yet.
     inflight, execle: 1 while the marker of the ongoing round
       executes, on that execle.
     idx: 1 + the markers sent in this slot: the number in the slot of
       the next marker, which the slot gets only if it is at most
       FD_PACK_ROUND_MARKER_PER_SLOT_MAX.
     signed_idx: the number in the slot of the signed marker in payload,
       0 if none.
     payload, payload_sz: that marker.
     token: its token, drawn when it was built: the token of the next
       round.  The token of the last round that ran is in pack (see
       fd_pebble_marker_schedule), which checks the transactions that
       name a round against it.
     rng: the generator of the tokens, ChaCha20 keyed from the kernel
       when the tile starts.
     blockhash: the blockhash of the parent of the leader slot.
     identity: the fee payer of the markers.
     sent: markers sent.
     sign_duration: how long pack waited for the signature of a marker.
     unmarked: rounds that ran without a marker (past
       FD_PACK_ROUND_MARKER_PER_SLOT_MAX markers in the slot, no
       transactions v1, or no signed marker).
     prev_slot: the last slot this tile became leader of, ULONG_MAX if
       none.  PEBBLE one round: with or without markers, see
       fd_pebble_round_begin_block. */
  struct {
    int            enabled;
    int            tx_v1;
    int            noop;
    int            due;
    int            inflight;
    ulong          execle;
    ulong          idx;
    ulong          signed_idx;
    ulong          payload_sz;
    uchar          payload[ FD_PACK_ROUND_MARKER_SZ_MAX ];
    ulong          token;
    uchar          blockhash[ 32 ];
    fd_acct_addr_t identity[1];
    ulong          sent;
    ulong          unmarked;
    ulong          prev_slot;
    fd_histf_t     sign_duration[1];
    fd_chacha_rng_t rng[1];
  } marker[1];

} fd_pack_ctx_t;

#define BUNDLE_META_SZ 40UL
FD_STATIC_ASSERT( sizeof(block_builder_info_t)==BUNDLE_META_SZ, blk_engine_cfg );

FD_FN_PURE static inline ulong
bundle_meta_sz( fd_topo_tile_t const * tile ) {
  return tile->pack.bundle.enabled ? BUNDLE_META_SZ : 0UL;
}

#define FD_PACK_METRIC_STATE_TRANSACTIONS 0
#define FD_PACK_METRIC_STATE_EXECLES      1
#define FD_PACK_METRIC_STATE_LEADER       2
#define FD_PACK_METRIC_STATE_MICROBLOCKS  3


/* Updates one component of the metric state.  If the state has changed,
   records the change.  effective_as_of may be earlier than the last
   update in the same callback, which credits nothing. */
static inline void
update_metric_state( fd_pack_ctx_t * ctx,
                     long            effective_as_of,
                     int             type,
                     int             status ) {
  uint current_state = fd_uint_insert_bit( ctx->metric_state, type, status );
  if( FD_UNLIKELY( current_state!=ctx->metric_state ) ) {
    ctx->metric_timing[ ctx->metric_state ] += fd_long_max( effective_as_of-ctx->metric_state_begin, 0L );
    ctx->metric_state_begin = fd_long_max( effective_as_of, ctx->metric_state_begin );
    ctx->metric_state = current_state;
  }
}

static inline void
remove_ib( fd_pack_ctx_t * ctx ) {
  /* It's likely the initializer bundle is long scheduled, but we want to
     try deleting it just in case. */
  if( FD_UNLIKELY( ctx->crank->enabled & ctx->crank->ib_inserted ) ) {
    ulong deleted = fd_pebble_delete_transaction( ctx->pack, (fd_ed25519_sig_t const *)ctx->crank->last_sig );
    FD_MCNT_INC( PACK, TXN_EVICTED, deleted );
  }
  ctx->crank->ib_inserted = 0;
  ctx->crank->cranked     = 0; /* PEBBLE */
}


FD_FN_CONST static inline ulong
scratch_align( void ) {
  return 4096UL;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  fd_pack_limits_t limits[1] = {{
    .max_cost_per_block           = tile->pack.max_cost_per_block,
    .max_write_cost_per_acct      = FD_PACK_MAX_WRITE_COST_PER_ACCT_UPPER_BOUND,
    .max_data_bytes_per_block     = FD_PACK_MAX_DATA_PER_BLOCK*(tile->pack.max_shreds_per_block/FD_SHRED_BLK_MAX),
    .max_txn_per_microblock       = EFFECTIVE_TXN_PER_MICROBLOCK,
    .max_microblocks_per_block    = (ulong)UINT_MAX, /* Limit not known yet */
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS,
  }};

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof( fd_pack_ctx_t ), sizeof( fd_pack_ctx_t )                                   );
  l = FD_LAYOUT_APPEND( l, fd_rng_align(),           fd_rng_footprint()                                        );
  l = FD_LAYOUT_APPEND( l, fd_pebble_align(),          fd_pebble_footprint( tile->pack.max_pending_transactions,
                                                                            bundle_meta_sz( tile ),
                                                                            tile->pack.execle_tile_count,
                                                                            limits                               ) );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline void
log_end_block_metrics( fd_pack_ctx_t * ctx,
                       long            now,
                       char const    * reason,
                       ulong           cus_consumed_in_block ) {
#define DELTA( m ) (fd_metrics_tl[ MIDX(COUNTER, PACK, TXN_SCHEDULE_ATTEMPTED_##m) ] - ctx->last_sched_metrics->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_##m##_IDX ])
#define AVAIL( m ) (fd_metrics_tl[ MIDX(GAUGE, PACK, TXN_PENDING_USED_##m) ])
    FD_LOG_INFO(( "pack_end_block(slot=%lu,%s,%lx,ticks_since_last_schedule=%ld,reasons=%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu;remaining=%lu+%lu+%lu+%lu;smallest=%lu;cus=%lu->%lu)",
          ctx->leader_slot, reason, ctx->execle_idle_bitset, now-ctx->last_sched_metrics->time,
          DELTA( TAKEN ), DELTA( CU_LIMIT ), DELTA( CONFLICT_FAST ), DELTA( BYTE_LIMIT ), DELTA( ALLOC_LIMIT ), DELTA( WRITE_COST ), DELTA( CONFLICT_SLOW ), DELTA( WRITE_COST_DEFERRED ),
          AVAIL(REGULAR), AVAIL(VOTE), AVAIL(BUNDLE), AVAIL(CONFLICTING),
          (fd_metrics_tl[ MIDX(GAUGE, PACK, TXN_PENDING_SMALLEST_COST) ]),
          (cus_consumed_in_block),
          (fd_metrics_tl[ MIDX(GAUGE, PACK, BLOCK_COST) ])
    ));
#undef AVAIL
#undef DELTA
}

static inline void
get_done_packing( fd_pack_ctx_t * ctx, fd_done_packing_t * done_packing, int reason ) {
  fd_pebble_metrics_write( ctx->pack );

  done_packing->microblocks_in_slot = ctx->slot_microblock_cnt;
  done_packing->end_slot_reason = reason;
  done_packing->bank_seq        = ctx->leader_bank_seq;
  fd_pebble_get_block_limits( ctx->pack, done_packing->limits_usage, done_packing->limits );

  /* PEBBLE: pack counts the charge of each flush with the entry bytes
     of the block, and its data limit follows what shred reports (see
     pebble_flush_charge and pebble_data_limit_update).  Neither is
     what the readers of this message expect.  Report the entry bytes
     alone, the transaction payloads and the microblock headers, and
     as their limit what the FEC sets of the slot hold.  The entries
     stay below it: the padding of the batches takes its part. */
  done_packing->limits_usage->block_data_bytes   = fd_ulong_sat_sub( done_packing->limits_usage->block_data_bytes,
                                                                     ctx->slot_flush_cnt*FD_SHREDDER_CHAINED_FEC_SET_PAYLOAD_SZ );
  done_packing->limits->max_data_bytes_per_block = ( ctx->limits.slot_max_data_shreds/32UL )*FD_SHREDDER_CHAINED_FEC_SET_PAYLOAD_SZ;

#define DELTA( mem, m ) (fd_metrics_tl[ MIDX(COUNTER, PACK, TXN_SCHEDULE_ATTEMPTED_##m) ] - ctx->mem->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_##m##_IDX ])
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_TAKEN_IDX               ] = DELTA( start_block_sched_metrics, TAKEN               );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CU_LIMIT_IDX            ] = DELTA( start_block_sched_metrics, CU_LIMIT            );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_FAST_IDX       ] = DELTA( start_block_sched_metrics, CONFLICT_FAST       );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_BYTE_LIMIT_IDX          ] = DELTA( start_block_sched_metrics, BYTE_LIMIT          );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_ALLOC_LIMIT_IDX         ] = DELTA( start_block_sched_metrics, ALLOC_LIMIT         );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_IDX          ] = DELTA( start_block_sched_metrics, WRITE_COST          );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_SLOW_IDX       ] = DELTA( start_block_sched_metrics, CONFLICT_SLOW       );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_DEFERRED_IDX ] = DELTA( start_block_sched_metrics, WRITE_COST_DEFERRED );

    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_TAKEN_IDX               ] = DELTA( last_sched_metrics, TAKEN               );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CU_LIMIT_IDX            ] = DELTA( last_sched_metrics, CU_LIMIT            );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_FAST_IDX       ] = DELTA( last_sched_metrics, CONFLICT_FAST       );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_BYTE_LIMIT_IDX          ] = DELTA( last_sched_metrics, BYTE_LIMIT          );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_ALLOC_LIMIT_IDX         ] = DELTA( last_sched_metrics, ALLOC_LIMIT         );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_IDX          ] = DELTA( last_sched_metrics, WRITE_COST          );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_SLOW_IDX       ] = DELTA( last_sched_metrics, CONFLICT_SLOW       );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_DEFERRED_IDX ] = DELTA( last_sched_metrics, WRITE_COST_DEFERRED );
#undef DELTA

  fd_pebble_get_pending_smallest( ctx->pack, done_packing->pending_smallest );

  done_packing->bundle_txn_count = ctx->slot_bundle_txn_cnt;
  done_packing->pack_start_ns    = ctx->slot_pack_start_ns;
  done_packing->pack_end_ns      = fd_clock_tile_now( ctx->clock );
}

/* PEBBLE preexec: a pre-execution is expected to take preexec_floor_ns
   plus pebble_preexec_ns_per_cu times the CU estimate of the
   transaction, from the publication of its microblock to the end of its
   execution.  Both are learned from the pre-executed microblocks, see
   pebble_preexec_learn: the time per CU is the ratio of the
   exponential moving averages of the times and of the CUs executed,
   over the microblocks that executed something, and the floor is the
   moving average of the times of the ones that executed nothing (their
   transaction failed its checks).  A transaction executes at most the
   CUs it requests, which make most of its CU estimate, and requests are
   generous: the expectation is mostly an upper bound, several times the
   actual time.  Each sample weighs PEBBLE_PREEXEC_LEARN_RATE, and its
   time counts for PEBBLE_PREEXEC_SAMPLE_MAX_NS at most, so that a
   descheduled execle does not hold pre-execution back for long.  The
   model starts at 5 ns per CU and 50 us. */

#define PEBBLE_PREEXEC_LEARN_RATE     (1./64.)
#define PEBBLE_PREEXEC_SAMPLE_MAX_NS  (10UL*1000UL*1000UL)
#define PEBBLE_PREEXEC_INIT_NS_PER_CU (5.)
#define PEBBLE_PREEXEC_INIT_FLOOR_NS  (50000.)
#define PEBBLE_PREEXEC_INIT_CUS       (100000.) /* the initial average CUs, any positive value */

static inline void
pebble_preexec_model_init( fd_pack_ctx_t * ctx ) {
  ctx->preexec_ema_cus  = PEBBLE_PREEXEC_INIT_CUS;
  ctx->preexec_ema_ns   = PEBBLE_PREEXEC_INIT_NS_PER_CU*PEBBLE_PREEXEC_INIT_CUS;
  ctx->preexec_floor_ns = PEBBLE_PREEXEC_INIT_FLOOR_NS;
}

/* The averaged CUs stay positive: they start positive and only average
   positive samples. */

static inline double
pebble_preexec_ns_per_cu( fd_pack_ctx_t const * ctx ) {
  return ctx->preexec_ema_ns/ctx->preexec_ema_cus;
}

/* pebble_preexec_learn updates the model with a pre-executed
   microblock that took exec_ns and executed exec_cus (see
   fd_pack_execle_rebate_t). */

static inline void
pebble_preexec_learn( fd_pack_ctx_t * ctx,
                      ulong           exec_ns,
                      ulong           exec_cus ) {
  double ns = (double)fd_ulong_min( exec_ns, PEBBLE_PREEXEC_SAMPLE_MAX_NS );
  if( FD_UNLIKELY( !exec_cus ) ) {
    ctx->preexec_floor_ns += PEBBLE_PREEXEC_LEARN_RATE*( ns-ctx->preexec_floor_ns );
    return;
  }
  ctx->preexec_ema_ns  += PEBBLE_PREEXEC_LEARN_RATE*( ns-ctx->preexec_ema_ns );
  ctx->preexec_ema_cus += PEBBLE_PREEXEC_LEARN_RATE*( (double)exec_cus-ctx->preexec_ema_cus );
}

static inline void
metrics_write( fd_pack_ctx_t * ctx ) {
  long now = fd_tickcount();
  ctx->metric_timing[ ctx->metric_state ] += fd_long_max( now-ctx->metric_state_begin, 0L );
  ctx->metric_state_begin = fd_long_max( now, ctx->metric_state_begin );

  FD_MCNT_ENUM_COPY( PACK, TXN_INSERT_ATTEMPTED,          ctx->insert_result  );
  FD_MCNT_ENUM_COPY( PACK, SCHEDULE_REGIME_DURATION_NANOS,        ((ulong*)ctx->metric_timing) );
  FD_MCNT_ENUM_COPY( PACK, BUNDLE_CRANK_ATTEMPTED,           ctx->crank->metrics );
  FD_MHIST_COPY( PACK, MICROBLOCK_SCHEDULE_DURATION_NANOS, ctx->schedule_duration );
  FD_MHIST_COPY( PACK, MICROBLOCK_SCHEDULE_EMPTY_DURATION_NANOS, ctx->no_sched_duration );
  FD_MHIST_COPY( PACK, TXN_INSERT_DURATION_NANOS,            ctx->insert_duration   );
  FD_MHIST_COPY( PACK, MICROBLOCK_COMPLETE_DURATION_NANOS,   ctx->complete_duration );
  FD_MCNT_SET      ( PACK, AUCTION_STARTED,        ctx->auction_started   );
  FD_MCNT_SET      ( PACK, AUCTION_CANCELLED,      ctx->auction_cancelled );
  FD_MCNT_SET      ( PACK, SCHEDULE_SKIPPED_UNCHANGED, ctx->schedule_skipped ); /* PEBBLE */
  FD_MCNT_SET      ( PACK, ROUND_MARKER_SENT,      ctx->marker->sent      ); /* PEBBLE round marker */
  FD_MCNT_SET      ( PACK, ROUND_UNMARKED,         ctx->marker->unmarked  );
  FD_MHIST_COPY    ( PACK, ROUND_MARKER_SIGN_DURATION_NANOS, ctx->marker->sign_duration );
  FD_MCNT_SET      ( PACK, PREEXEC_SCHEDULE_TIME_LIMITED, ctx->preexec_time_limited ); /* PEBBLE preexec */
  FD_MGAUGE_SET    ( PACK, PREEXEC_MILLION_CU_DURATION_NANOS, (ulong)( 1e6*pebble_preexec_ns_per_cu( ctx ) ) ); /* PEBBLE preexec */
  FD_MGAUGE_SET    ( PACK, PREEXEC_FLOOR_DURATION_NANOS,      (ulong)ctx->preexec_floor_ns );
  FD_MCNT_ENUM_COPY( PACK, AUCTION_ENDED,          ctx->auction_ended     );
  FD_MHIST_COPY    ( PACK, AUCTION_DURATION_NANOS, ctx->auction_duration  );

  fd_pebble_metrics_write( ctx->pack );
}

static inline void
during_housekeeping( fd_pack_ctx_t * ctx ) {
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) {
    fd_clock_tile_recal( ctx->clock );
  }

  /* PEBBLE round marker: the keyswitch is there with or without
     bundles.  A marker signed for the previous identity is void. */
  if( FD_UNLIKELY( ctx->crank->keyswitch && fd_keyswitch_state_query( ctx->crank->keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    if( FD_UNLIKELY( ctx->crank->enabled ) ) fd_memcpy( ctx->crank->identity_pubkey, ctx->crank->keyswitch->bytes, 32UL );
    fd_memcpy( ctx->marker->identity, ctx->crank->keyswitch->bytes, 32UL );
    ctx->marker->signed_idx = 0UL;
    fd_keyswitch_state( ctx->crank->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }
}

static inline void
before_credit( fd_pack_ctx_t *     ctx,
               fd_stem_context_t * stem,
               int *               charge_busy ) {
  (void)stem;

  if( FD_UNLIKELY( (ctx->cur_spot!=NULL) & !ctx->is_bundle ) ) {
    *charge_busy = 1;

    /* If we were overrun while processing a frag from an in, then
       cur_spot is left dangling and not cleaned up, so clean it up here
       (by returning the slot to the pool of free slots).  If the last
       transaction was a bundle, then we don't want to return it.  When
       we try to process the first transaction in the next bundle, we'll
       see we never got the full bundle and cancel the whole last
       bundle, returning all the storage to the pool. */
    fd_pebble_insert_txn_cancel( ctx->pack, ctx->cur_spot );
    ctx->cur_spot = NULL;
  }
}

static inline int
prevent_park( fd_pack_ctx_t const * ctx ) {
  /* PEBBLE: never park while leader.  skip_cnt counts loop iterations,
     not time, and reaches 0 when stem may park: pack would park right
     before the scan for the frags it just read, until the next round.
     Nor does the flush ack of shred, an fseq, wake a parked pack.
     After the slot, execle signals it is done through an fseq too:
     stay awake until every execle is drained. */
  return ctx->leader_slot!=ULONG_MAX || ctx->execle_idle_bitset!=fd_ulong_mask_lsb( (int)ctx->execle_cnt );
}

/* PEBBLE: auction_end ends the running round, if any, and counts it
   for reason. */

static inline void
auction_end( fd_pack_ctx_t * ctx,
             long            now_tick,
             ulong           reason ) {
  if( !fd_pebble_auction_running( ctx->pack ) ) return;
  ctx->auction_ended[ reason ]++;
  fd_histf_sample( ctx->auction_duration, (ulong)fd_long_max( now_tick-ctx->auction_start_tick, 0L ) );
  fd_pebble_auction_end( ctx->pack );
}

/* PEBBLE: pebble_slot_reset resets the round state of the tile, when
   we start or stop packing for a slot.  The round state of pack is
   reset by fd_pebble_end_block. */

static inline void
pebble_slot_reset( fd_pack_ctx_t * ctx ) {
  ctx->round_cnt             = 0U;
  ctx->flush_round_id        = 0U;
  ctx->slot_flush_cnt        = 0UL;
  ctx->data_limit_warned     = 0;
  ctx->next_auction_ns       = LONG_MAX;
  ctx->auction_last          = 0;
  ctx->end_slot              = 0;
  ctx->read_start            = LONG_MAX;
  ctx->marker->due           = 0; /* PEBBLE round marker */
}

/* PEBBLE: pebble_end_auction_at_slot_end ends the ongoing round, if
   any, counting it as ended by the slot end.  Called when we stop
   packing for a slot, before fd_pebble_end_block, which would end it
   without counting it. */

static inline void
pebble_end_auction_at_slot_end( fd_pack_ctx_t * ctx ) {
  auction_end( ctx, fd_tickcount(), FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX );
}

/* end_slot ends our leader slot: it publishes done packing to motor,
   with reason (FD_PACK_END_SLOT_REASON_*), and drains the execles. */

static void
end_slot( fd_pack_ctx_t *     ctx,
          fd_stem_context_t * stem,
          long                now,
          int                 reason,
          char const *        reason_str ) {
  fd_done_packing_t * done_packing = fd_chunk_to_laddr( ctx->poh_out.mem, ctx->poh_out.chunk );
  get_done_packing( ctx, done_packing, reason ); /* needs to be called before fd_pebble_end_block */
  log_end_block_metrics( ctx, now, reason_str, done_packing->limits_usage->block_cost ); /* reads gauges fd_pebble_end_block resets */
  pebble_end_auction_at_slot_end( ctx ); /* PEBBLE */
  fd_pebble_end_block( ctx->pack );
  fd_pebble_get_top_writers( ctx->pack, done_packing->limits_usage->top_writers ); /* needs to be called after fd_pebble_end_block */

  metrics_write( ctx ); /* final for the slot before poh ends it */
  fd_stem_publish( stem, ctx->poh_out.out_idx, fd_disco_execle_sig( ctx->leader_slot, ctx->pack_idx ), ctx->poh_out.chunk, sizeof(fd_done_packing_t), 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
  ctx->poh_out.chunk = fd_dcache_compact_next( ctx->poh_out.chunk, sizeof(fd_done_packing_t), ctx->poh_out.chunk0, ctx->poh_out.wmark );
  ctx->pack_idx++;
  ctx->pack_poh_cnt++;

  auction_end( ctx, now, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX );
  ctx->drain_execle        = 1;
  ctx->leader_slot         = ULONG_MAX;
  ctx->leader_bank_seq     = ULONG_MAX; /* late rebates for the bank are dropped */
  ctx->slot_microblock_cnt = 0UL;
  ctx->slot_end_held       = 0;
  pebble_slot_reset( ctx ); /* PEBBLE */
  remove_ib( ctx );

  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_LEADER,      0 );
  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_EXECLES,     0 );
  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_MICROBLOCKS, 0 );
}

static void
begin_slot( fd_pack_ctx_t * ctx,
            long            now_ticks,
            int             resume );

/* PEBBLE: pebble_last_slot returns 1 if we are packing the last slot of
   our leader window. */

static inline int
pebble_last_slot( fd_pack_ctx_t const * ctx ) {
  return ctx->leader_slot%FD_EPOCH_SLOTS_PER_ROTATION==FD_EPOCH_SLOTS_PER_ROTATION-1UL;
}

/* PEBBLE: pebble_is_last_round returns 1 if a round ending or
   canceled at now_ns is the last of the slot: the next one, which
   starts auction_delay_ns after shred acknowledges the flush, if any,
   could not start before the end of the slot, or, except in the last
   slot of the leader window, could not last LAST_AUCTION_MARGIN_NS,
   even if the ack came at now_ns.  While waiting for it,
   pebble_auction_poll checks again, the ack assumed to come then. */

static inline int
pebble_is_last_round( fd_pack_ctx_t const * ctx,
                      long                  now_ns ) {
  long margin_ns = fd_long_if( pebble_last_slot( ctx ), 0L, LAST_AUCTION_MARGIN_NS );
  return now_ns + ctx->auction_delay_ns + margin_ns > ctx->slot_end_ns;
}

/* PEBBLE: pebble_target returns the CUs the block should have consumed
   at at_ns: a share of the block proportional to the time elapsed in
   the slot, reaching the full block at the earliest time the slot can
   end.  Except in the last slot of the leader window, a round ending
   then is the last, and ends the slot (see pebble_is_last_round): that
   is auction_delay_ns plus LAST_AUCTION_MARGIN_NS before the end of the
   slot.  The last slot only ends early once the block is full. */

static inline ulong
pebble_target( fd_pack_ctx_t const * ctx,
               long                  at_ns ) {
  long margin_ns = fd_long_if( pebble_last_slot( ctx ), 0L, ctx->auction_delay_ns + LAST_AUCTION_MARGIN_NS );
  long dur_ns    = fd_long_max( ctx->slot_end_ns-margin_ns-ctx->slot_start_ns, 1L );
  long elapsed   = fd_long_max( at_ns-ctx->slot_start_ns, 0L );
  return (ulong)( (double)ctx->limits.slot_max_cost * (double)fd_long_min( elapsed, dur_ns ) / (double)dur_ns );
}

/* PEBBLE: pebble_schedule_round schedules the next round at
   start_ns.  Must be called while no round is ongoing. */

static inline void
pebble_schedule_round( fd_pack_ctx_t * ctx,
                       long            start_ns ) {
  ctx->next_auction_ns = start_ns;
}

/* PEBBLE: pebble_end_slot_early ends the ongoing round, if any,
   without flush, counting it for reason, and asks after_credit to end
   the slot now. */

static inline void
pebble_end_slot_early( fd_pack_ctx_t * ctx,
                       ulong           reason ) {
  auction_end( ctx, fd_tickcount(), reason );
  ctx->next_auction_ns = LONG_MAX;
  ctx->end_slot        = 1;
}

/* PEBBLE: pebble_flush_charge charges the data budget of the block
   for a flush just requested.  A flushed batch can waste up to about
   one FEC set of padding that the budget (see
   fd_pebble_shred_batch_pack_data_max) does not account for: with the
   watermark of 1 FEC set, it uses 1 FEC set for less than min_batch
   bytes, or 2 FEC sets for more than the watermark.  The charge may
   take the block past the limit of pack, by at most one FEC set, which
   became leader set aside for it.  Once shred sent the batch, it
   reports what the block took so far, and the limit follows (see
   pebble_data_limit_update). */

static inline void
pebble_flush_charge( fd_pack_ctx_t * ctx ) {
  fd_pebble_consume_data_bytes( ctx->pack, FD_SHREDDER_CHAINED_FEC_SET_PAYLOAD_SZ );
  ctx->slot_flush_cnt++;
}

/* PEBBLE: pebble_end_auction_and_flush ends a round that is not the
   last of its slot.  If it scheduled any transaction, it asks motor to
   flush the shreds after the last one, and the next round starts
   round_delay_us after shred sent it.  Otherwise there is nothing to
   flush, and the next round starts round_delay_us from now.  The
   flush request goes out before pack ends the round, which sweeps
   the one round transactions (see fd_pebble_auction_end): that work then
   overlaps with the flush. */

static void
pebble_end_auction_and_flush( fd_pack_ctx_t *     ctx,
                              fd_stem_context_t * stem,
                              long                now_ns,
                              ulong               reason ) {
  long now_tick = fd_tickcount();

  if( FD_UNLIKELY( !ctx->round_cnt ) ) {
    auction_end( ctx, now_tick, reason );
    pebble_schedule_round( ctx, now_ns + ctx->auction_delay_ns );
    return;
  }

  FD_STATIC_ASSERT( sizeof(fd_pack_flush_t)<=sizeof(fd_done_packing_t), pack_poh_mtu );
  uint              round_id = fd_pebble_round_id( ctx->pack );
  fd_pack_flush_t * flush    = fd_chunk_to_laddr( ctx->poh_out.mem, ctx->poh_out.chunk );
  flush->round_id = round_id;
  flush->cnt      = ctx->round_cnt;
  fd_stem_publish( stem, ctx->poh_out.out_idx, FD_PACK_MSG_FLUSH, ctx->poh_out.chunk, sizeof(fd_pack_flush_t), 0UL, 0UL, fd_frag_meta_ts_comp( now_tick ) );
  ctx->poh_out.chunk = fd_dcache_compact_next( ctx->poh_out.chunk, sizeof(fd_pack_flush_t), ctx->poh_out.chunk0, ctx->poh_out.wmark );
  auction_end( ctx, now_tick, reason );
  ctx->flush_round_id      = round_id;
  ctx->flush_wait_start_ns = now_ns;
  ctx->next_auction_ns     = LONG_MAX;

  pebble_flush_charge( ctx );
}

/* PEBBLE: pebble_auction_end_condition is called when the ongoing
   round reached its CU target, its deadline, or has no more
   transactions to schedule (cond is a PEBBLE_END_COND_*).  A regular
   round ends (pebble_end_auction_and_flush).  The last one of the
   slot continues or ends without flush, see the comment at the top. */

static void
pebble_auction_end_condition( fd_pack_ctx_t *     ctx,
                              fd_stem_context_t * stem,
                              long                now_ns,
                              int                 cond ) {
  if( FD_UNLIKELY( !ctx->auction_last && pebble_is_last_round( ctx, now_ns ) ) ) {
    ctx->auction_last   = 1;
    ctx->auction_end_cu = ctx->limits.slot_max_cost;
    FD_LOG_DEBUG(( "auction %u is the last of slot %lu", fd_pebble_round_id( ctx->pack ), ctx->leader_slot ));
  }

  if( FD_LIKELY( !ctx->auction_last ) ) {
    ulong reason;
    switch( cond ) {
      case PEBBLE_END_COND_TARGET_CU:
        FD_LOG_DEBUG(( "auction %u end: target %lu cu reached", fd_pebble_round_id( ctx->pack ), ctx->auction_end_cu ));
        reason = FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_TARGET_CU_IDX;
        break;
      case PEBBLE_END_COND_MAX_DURATION:
        FD_LOG_DEBUG(( "auction %u end: max duration reached, consumed %lu cu", fd_pebble_round_id( ctx->pack ), fd_pebble_current_consumed( ctx->pack ) ));
        reason = FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_MAX_DURATION_IDX;
        break;
      default:
        FD_LOG_DEBUG(( "auction %u end: no more transactions, consumed %lu cu", fd_pebble_round_id( ctx->pack ), fd_pebble_current_consumed( ctx->pack ) ));
        reason = FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_EXHAUSTED_IDX;
        break;
    }
    pebble_end_auction_and_flush( ctx, stem, now_ns, reason );
    return;
  }

  int   last_slot = pebble_last_slot( ctx );
  ulong reason;
  switch( cond ) {
    case PEBBLE_END_COND_TARGET_CU:
      if( FD_LIKELY( fd_pebble_current_consumed( ctx->pack )<ctx->auction_end_cu ) ) return;
      FD_LOG_DEBUG(( "auction %u end: block full, ending slot %lu", fd_pebble_round_id( ctx->pack ), ctx->leader_slot ));
      reason = FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_TARGET_CU_SLOT_END_IDX;
      break;
    case PEBBLE_END_COND_MAX_DURATION:
      if( FD_UNLIKELY( last_slot ) ) { ctx->auction_deadline_ns = LONG_MAX; return; }
      FD_LOG_DEBUG(( "auction %u end: max duration reached, ending slot %lu", fd_pebble_round_id( ctx->pack ), ctx->leader_slot ));
      reason = FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_MAX_DURATION_SLOT_END_IDX;
      break;
    default:
      if( FD_UNLIKELY( last_slot ) ) {
        /* With no microblock in flight, nothing can make one of its
           transactions schedulable anymore, and the ones arriving would
           wait for the end of the window: pre-execute the pending
           transactions instead until the slot ends.  No round starts
           before, so the budget is the rest of the block (see
           pebble_preexec_budget). */
        FD_LOG_DEBUG(( "auction %u end: no more transactions, pre-executing until the end of slot %lu", fd_pebble_round_id( ctx->pack ), ctx->leader_slot ));
        auction_end( ctx, fd_tickcount(), FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_EXHAUSTED_IDX );
        pebble_schedule_round( ctx, ctx->slot_end_ns );
        return;
      }
      FD_LOG_DEBUG(( "auction %u end: no more transactions, ending slot %lu", fd_pebble_round_id( ctx->pack ), ctx->leader_slot ));
      reason = FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_EXHAUSTED_SLOT_END_IDX;
      break;
  }
  pebble_end_slot_early( ctx, reason );
}

/* PEBBLE: pebble_auction_exhausted returns 1 if the ongoing round is
   over because no transaction can be scheduled anymore: the last scan
   found none, and no microblock is in flight.  The completion of one
   releases accounts a skipped transaction may need, and its CU rebate
   can make room for a transaction skipped on the block CU limit.  The
   microblocks in flight all belong to the round: it only starts
   once every execle is idle (see pebble_auction_poll).  There are no
   penalty treaps with Pebble. */

static inline int
pebble_auction_exhausted( fd_pack_ctx_t const * ctx ) {
  return fd_pebble_auction_running( ctx->pack ) &&
         fd_pebble_sched_status( ctx->pack )==FD_PACK_PEBBLE_SCHED_STATUS_EXHAUSTED &&
         ctx->execle_idle_bitset==fd_ulong_mask_lsb( (int)ctx->execle_cnt );
}

/* execle_done marks execle_idx idle and releases the account locks of
   its microblock.  PEBBLE: it first applies the rebate of the
   microblock, which updates the consumed CUs, and round-locks the
   accounts a transaction scheduled during the round changed.  Stops
   the ongoing round if it reached its target (see
   pebble_auction_end_condition).  Requires that execle_idx is busy and
   that its busy fseq says it is done. */

static inline void
execle_done( fd_pack_ctx_t *     ctx,
             fd_stem_context_t * stem,
             ulong               execle_idx ) {
  ctx->execle_idle_bitset    |=   1UL<<execle_idx;
  /* The next microblocks may use the accounts of this one, so they
     must be mixed in after it, see fd_pack_vclock_t. */
  ctx->execle_complete[ execle_idx ] = ctx->execle_sent[ execle_idx ];
  /* PEBBLE round marker: the marker is now among the complete ones */
  if( FD_UNLIKELY( ctx->marker->inflight & (ctx->marker->execle==execle_idx) ) ) ctx->marker->inflight = 0;

  /* The fseq acquire load that saw the execle done makes the rebate
     visible.  A rebate for another bank is useless, fd_pebble_end_block
     reset everything: the slot ended (leader_bank_seq is ULONG_MAX),
     or it goes on on a new bank after switching parent.  The old
     bank's rebates still count while it drains, before the resume
     reads the old bank's usage (see begin_slot). */
  fd_pack_execle_rebate_t const * rebate = ctx->execle_rebate[ execle_idx ];
  if( FD_LIKELY( rebate->sz && rebate->bank_seq==ctx->leader_bank_seq ) ) {
    if( FD_UNLIKELY( rebate->sz<FD_PACK_REBATE_MIN_SZ || rebate->sz>FD_PACK_REBATE_MAX_SZ ) )
      FD_LOG_ERR(( "execle %lu rebate sz %lu corrupt", execle_idx, rebate->sz ));
    fd_pebble_rebate_cus( ctx->pack, rebate->rebate );
    if( FD_UNLIKELY( rebate->rebate->ib_result<0 ) ) FD_LOG_WARNING(( "initializer bundle failed in leader slot %lu; no bundles until the slot ends", ctx->leader_slot ));

    /* PEBBLE: no CU pacing, rounds pace the block */
    if( FD_UNLIKELY( fd_pebble_auction_running( ctx->pack ) &&
                     fd_pebble_current_consumed( ctx->pack )>=ctx->auction_end_cu ) ) {
      pebble_auction_end_condition( ctx, stem, fd_clock_tile_now( ctx->clock ), PEBBLE_END_COND_TARGET_CU );
    }
  }

  long complete_duration = -fd_tickcount();
  int completed = fd_pebble_microblock_complete( ctx->pack, execle_idx );
  complete_duration      += fd_tickcount();
  if( FD_LIKELY( completed ) ) fd_histf_sample( ctx->complete_duration, (ulong)complete_duration );

  /* PEBBLE preexec: whatever the slot of the rebate.  A pre-executed
     microblock also tells how long a pre-execution takes. */
  if( fd_pebble_preexec_complete( ctx->pack, execle_idx, !!rebate->preexec_reverted ) ) {
    pebble_preexec_learn( ctx, rebate->exec_ns, rebate->exec_cus );
  }
}

/* PEBBLE preexec: pre-execution is allowed while no round is ongoing,
   until the start of the next round.  pebble_preexec_start returns that
   start, LONG_MAX if pre-execution is not allowed at now_ns (the start
   is past, or there is no next round in this slot).  While waiting for
   a flush, the ack is assumed to come now: the next round could start
   round_delay_us from now at the earliest. */

static inline long
pebble_preexec_start( fd_pack_ctx_t const * ctx,
                      long                  now_ns ) {
  if( FD_LIKELY( ctx->next_auction_ns!=LONG_MAX ) ) return fd_long_if( now_ns<ctx->next_auction_ns, ctx->next_auction_ns, LONG_MAX );
  if( FD_UNLIKELY( !ctx->flush_round_id ) ) return LONG_MAX; /* no next round in this slot */
  return now_ns + ctx->auction_delay_ns;
}

/* PEBBLE preexec: pebble_preexec_cus_left returns the largest CU
   estimate a pending transaction can have to be pre-executed before a
   next round starting at start_ns: the CUs consumed plus the CU
   estimates of the microblocks in flight and of the transaction must
   stay within the target that round would have at its start without
   its round_delay_us lookahead (the full block if it would start after
   the earliest end of the slot, see pebble_target).  However the
   microblocks in flight end (one consumes at most its estimate,
   nothing if execle reverts it), the next round still has at least
   that lookahead to fill.  The block cost of pack is that sum (see
   fd_pebble_rebate_cus); the CUs consumed could only be more if execle
   reported more than an estimate. */

static inline ulong
pebble_preexec_cus_left( fd_pack_ctx_t const * ctx,
                         long                  start_ns ) {
  ulong cap  = pebble_target( ctx, start_ns );
  ulong used = fd_ulong_max( fd_pebble_current_block_cost( ctx->pack ), fd_pebble_current_consumed( ctx->pack ) );
  return fd_ulong_if( used<cap, cap-used, 0UL );
}

/* PEBBLE preexec: pebble_preexec_time_cap returns the largest CU
   estimate of a transaction expected to be done pre-executing by
   start_ns if pre-executed at now_ns (see pebble_preexec_learn), 0 if
   none.  The next round only starts once every execle is idle (see
   pebble_auction_poll): a pre-execution that ends after its scheduled
   start delays it. */

static inline ulong
pebble_preexec_time_cap( fd_pack_ctx_t const * ctx,
                         long                  start_ns,
                         long                  now_ns ) {
  double left_ns = (double)( start_ns-now_ns ) - ctx->preexec_floor_ns;
  if( FD_UNLIKELY( left_ns<=0. ) ) return 0UL;
  double cap = left_ns/pebble_preexec_ns_per_cu( ctx );
  if( FD_UNLIKELY( cap>=1e18 ) ) return ULONG_MAX;
  return (ulong)cap;
}

/* PEBBLE preexec: pebble_preexec_budget returns the largest CU
   estimate a pending transaction can have to be pre-executed now, 0 if
   none can: within the CUs left, and done by the start of the next
   round. */

static inline ulong
pebble_preexec_budget( fd_pack_ctx_t const * ctx,
                       long                  now_ns ) {
  long start_ns = pebble_preexec_start( ctx, now_ns );
  if( FD_UNLIKELY( start_ns==LONG_MAX ) ) return 0UL;
  return fd_ulong_min( pebble_preexec_cus_left( ctx, start_ns ), pebble_preexec_time_cap( ctx, start_ns, now_ns ) );
}

/* PEBBLE preexec: pebble_preexec_set_deadline sets the deadline of the
   next pre-execution scan: a long one keeps applying the time cap as
   time goes (see fd_pebble_preexec_set_deadline), past which no
   transaction is expected to be done pre-executing by the start of the
   next round.  Only once that start is fixed: while waiting for a
   flush, it moves with time (see pebble_preexec_start), and the time
   left does not shrink. */

static inline void
pebble_preexec_set_deadline( fd_pack_ctx_t * ctx ) {
  if( FD_UNLIKELY( ctx->next_auction_ns==LONG_MAX ) ) {
    fd_pebble_preexec_set_deadline( ctx->pack, LONG_MAX, 0. );
    return;
  }
  long deadline_ns = ctx->next_auction_ns - (long)ctx->preexec_floor_ns;
  fd_pebble_preexec_set_deadline( ctx->pack, fd_clock_tile_wallclock_to_tickcount( ctx->clock, deadline_ns ),
                                  ctx->clock->epoch->m/pebble_preexec_ns_per_cu( ctx ) /* ns per tick / ns per CU */ );
}

/* PEBBLE: pebble_flush_acked returns 1 if acked, a value of the
   shred_flush fseq, acknowledges the flush pack waits for. */

static inline int
pebble_flush_acked( fd_pack_ctx_t const * ctx,
                    ulong                 acked ) {
  return (acked!=ULONG_MAX) & !fd_pack_round_before( fd_pack_flush_ack_round_id( acked ), ctx->flush_round_id );
}

/* PEBBLE: pebble_data_limit_update is called when shred acknowledged
   the flush pack waits for (ctx->flush_round_id).  Just before, shred
   reported how many data shreds the slot took so far, and how many of
   the entry bytes pack scheduled are in them (see
   fd_pack_flush_report_t).

   The data limit of the slot (ctx->slot_max_data) counts every entry
   byte at the worst case of fd_pebble_shred_batch_pack_data_max, and every
   flush for a whole FEC set of padding (see pebble_flush_charge).  For
   what the report covers, the worst case is replaced by what it took.
   The new limit is:
     - what pack consumed for the part reported: its entry bytes, and
       the charge of every flush requested so far,
     - plus what the shreds left can hold at the worst case
       (fd_pebble_shred_batch_pack_data_left),
     - minus the FEC set kept for the padding of flushes, as at became
       leader.
   Everything else stays at the worst case: the entries scheduled and
   not shredded yet are not in the first term, so they count against
   the shreds left as before, and so do the flushes to come, each
   charged as before.  The limit only moves here, and rebates keep
   giving back the bytes of the transactions that never reach shred.

   Pack requests the flush of a round after the previous one was
   acknowledged, or timed out, and motor and shred handle the requests
   in order.  So when shred closes the batch of the flush acknowledged
   here, the batch of every other flush charged is closed already, if
   it ever will be, and no entry is pending in shred: the report
   covers them all.

   A FEC set closed at the watermark holds at least the entry bytes
   the worst case assumes, and a flushed batch is counted for its
   entries plus the charge, which is more than its FEC sets at the
   worst case.  So the new limit is never below the current one,
   unless shred produced FEC sets the budget does not know of.  The
   lower limit is then applied all the same, as the block could
   otherwise exceed its shreds, and logged.

   After a parent switch (see begin_slot), the slot keeps the entries of
   the old bank, and shred counts them with the others: the report
   covers them, and the UpdateParent marker, both in the shreds
   produced.  What the old bank consumed, slot_prefix_data, its flushes
   included, came off the limit at the resume, with the worst case of
   the marker.  So the new limit comes off by slot_prefix_data, and its
   first term counts the entries of the old bank for what they took.
   That frees the worst case of the marker, which the shreds produced
   now count, but not the bytes of the old bank's entries that never
   reached shred, as their rebates were dropped.

   A report that is not for the flush acknowledged, or that contradicts
   what pack consumed, is ignored and logged: the limit stays as it is,
   which holds without any report.  Logged once per slot each (once per
   bank after a parent switch). */

#define DATA_LIMIT_WARNED_IGNORED 1
#define DATA_LIMIT_WARNED_LOWERED 2

static void
pebble_data_limit_update( fd_pack_ctx_t * ctx ) {
  ulong const C = FD_SHREDDER_CHAINED_FEC_SET_PAYLOAD_SZ;

  fd_pack_flush_report_t report[1];
  if( FD_UNLIKELY( !fd_pack_flush_report_query( ctx->flush_fseq, report ) ) ) return; /* shred is writing another one */

  fd_pack_limits_usage_t usage[1];
  fd_pebble_get_block_limits( ctx->pack, usage, NULL );

  /* The entries shredded fit in the FEC sets produced, and pack still
     counts them, with the charge of the flushes */
  ulong fec_set_cnt = report->data_shred_cnt/32UL + (ulong)!!(report->data_shred_cnt%32UL);
  ulong flush_sz    = ctx->slot_flush_cnt*C;
  if( FD_UNLIKELY( report->slot!=ctx->leader_slot || report->round_id!=(ulong)ctx->flush_round_id ||
                   report->entry_sz>fd_ulong_sat_mul( fec_set_cnt, C ) ||
                   fd_ulong_sat_add( report->entry_sz, flush_sz )>fd_ulong_sat_add( usage->block_data_bytes, ctx->slot_prefix_data ) ) ) {
    if( FD_UNLIKELY( !(ctx->data_limit_warned & DATA_LIMIT_WARNED_IGNORED) ) ) {
      FD_LOG_WARNING(( "ignoring the report of shred for the flush of round %u in slot %lu: it is for round %lu in slot %lu, "
                       "with %lu entry bytes in %lu data shreds, while pack consumed %lu bytes including %lu flushes (plus %lu before a parent switch)",
                       ctx->flush_round_id, ctx->leader_slot, report->round_id, report->slot,
                       report->entry_sz, report->data_shred_cnt, usage->block_data_bytes, ctx->slot_flush_cnt, ctx->slot_prefix_data ));
    }
    ctx->data_limit_warned |= DATA_LIMIT_WARNED_IGNORED;
    return;
  }

  ulong left  = fd_pebble_shred_batch_pack_data_left( ctx->limits.slot_max_data_shreds, MAX_ENTRY_SZ, report->data_shred_cnt );
  ulong limit = fd_ulong_sat_sub( left+report->entry_sz+flush_sz, C+ctx->slot_prefix_data );
  if( FD_UNLIKELY( limit<ctx->slot_max_data ) ) {
    if( FD_UNLIKELY( !(ctx->data_limit_warned & DATA_LIMIT_WARNED_LOWERED) ) ) {
      FD_LOG_WARNING(( "slot %lu took more shreds than its data budget counted: %lu data shreds of %lu after round %u, for %lu entry bytes "
                       "and %lu flushes.  Lowering the data limit from %lu to %lu bytes",
                       ctx->leader_slot, report->data_shred_cnt, ctx->limits.slot_max_data_shreds, ctx->flush_round_id,
                       report->entry_sz, ctx->slot_flush_cnt, ctx->slot_max_data, limit ));
    }
    ctx->data_limit_warned |= DATA_LIMIT_WARNED_LOWERED;
  }
  ctx->slot_max_data = limit;
  fd_pebble_set_data_bytes_limit( ctx->pack, limit );
}

/* PEBBLE: pebble_auction_poll checks if the flush of the last round
   is out, and starts the next round when it is time and every execle
   is idle.  The next round starts round_delay_us after shred sent the
   flush, now if that time is past.  Until the flush is out, it is
   assumed to be sent now: except in the last slot of the leader
   window, once the next round could not last LAST_AUCTION_MARGIN_NS
   even so, the round that flushed was the last of the slot, which
   ends.  Called while leader and not draining. */

static inline void
pebble_auction_poll( fd_pack_ctx_t * ctx,
                     long            now_ns ) {
  if( FD_UNLIKELY( ctx->flush_round_id ) ) {
    ulong acked = fd_fseq_query( ctx->flush_fseq );
    int   done  = pebble_flush_acked( ctx, acked );
    int   is_acked = done;
    /* the time from which round_delay_us runs */
    long  from_ns = done ? fd_long_max( fd_pack_flush_ack_ns( acked, now_ns ), now_ns-ctx->auction_delay_ns ) : now_ns;
    if( FD_UNLIKELY( !done && now_ns-ctx->flush_wait_start_ns>FLUSH_ACK_TIMEOUT_NS ) ) {
      FD_LOG_WARNING(( "shred did not acknowledge the flush of round %u after %ld ms (last %u)", ctx->flush_round_id, FLUSH_ACK_TIMEOUT_NS/1000000L, fd_pack_flush_ack_round_id( acked ) ));
      done = 1;
    }
    if( FD_UNLIKELY( !pebble_last_slot( ctx ) && pebble_is_last_round( ctx, from_ns ) ) ) {
      FD_LOG_DEBUG(( "no time for an auction after the flush of round %u, ending slot %lu", ctx->flush_round_id, ctx->leader_slot ));
      pebble_end_slot_early( ctx, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX ); /* no round ongoing, not counted as ended */
      return;
    }
    if( FD_LIKELY( !done ) ) return;
    if( FD_LIKELY( is_acked ) ) pebble_data_limit_update( ctx );
    ctx->flush_round_id = 0U;
    pebble_schedule_round( ctx, from_ns + ctx->auction_delay_ns );
  }

  if( FD_LIKELY( fd_pebble_auction_running( ctx->pack ) || now_ns<ctx->next_auction_ns ) ) return;

  /* Wait for the microblocks still in flight (pre-executed ones), so
     the round gets every execle from its start, and its target sees
     their CUs. */
  if( FD_UNLIKELY( ctx->execle_idle_bitset!=fd_ulong_mask_lsb( (int)ctx->execle_cnt ) ) ) return;

  /* The consumed CUs target grows linearly over the slot, with a
     lookahead of round_delay_us (see pebble_target). */
  ulong target = pebble_target( ctx, now_ns+ctx->auction_delay_ns );

  if( FD_UNLIKELY( fd_pebble_current_consumed( ctx->pack )>=target ) ) {
    /* Already there (pre-executed transactions that committed): try
       again later.  If there's no time for a later round, this one
       is the last, and starts with the full block as target, unless the
       block is already full. */
    if( FD_LIKELY( !pebble_is_last_round( ctx, now_ns ) ) ) {
      ctx->auction_cancelled++;
      pebble_schedule_round( ctx, now_ns + ctx->auction_delay_ns );
      return;
    }
    target = ctx->limits.slot_max_cost;
    if( FD_UNLIKELY( fd_pebble_current_consumed( ctx->pack )>=target ) ) {
      FD_LOG_DEBUG(( "auction canceled: block full, ending slot %lu", ctx->leader_slot ));
      ctx->auction_cancelled++;
      pebble_end_slot_early( ctx, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_TARGET_CU_SLOT_END_IDX ); /* no round ongoing, not counted as ended */
      return;
    }
    ctx->auction_last = 1;
  }

  ctx->auction_end_cu      = target;
  ctx->auction_deadline_ns = fd_long_if( ctx->auction_max_duration_ns==LONG_MAX, LONG_MAX, now_ns+ctx->auction_max_duration_ns );
  ctx->round_cnt           = 0U;
  ctx->auction_start_tick  = fd_tickcount(); /* for the metrics */
  ctx->auction_started++;
  fd_pebble_auction_begin( ctx->pack );
  ctx->marker->due = 1; /* PEBBLE round marker: see after_credit */
  FD_LOG_DEBUG(( "auction %u start%s: target %lu cu, consumed %lu cu", fd_pebble_round_id( ctx->pack ), ctx->auction_last ? " (last)" : "", target, fd_pebble_current_consumed( ctx->pack ) ));
}

static inline long
next_deadline( fd_pack_ctx_t * ctx ) {
  if( FD_LIKELY( ctx->leader_slot==ULONG_MAX ) ) return LONG_MAX;
  /* PEBBLE: wake up for the end of the ongoing round, or for the
     next one, or for the end of the slot.  A safeguard, normally dead
     code: pack does not park while leader, see prevent_park. */
  long next_ns = fd_long_if( fd_pebble_auction_running( ctx->pack ), ctx->auction_deadline_ns, ctx->next_auction_ns );
  return fd_clock_tile_wallclock_to_tickcount( ctx->clock, fd_long_min( next_ns, ctx->slot_end_ns ) );
}

/* PEBBLE: while leader, stem calls after_credit before each poll of an
   input link, and polls the links round robin.  pebble_skip_scan
   returns 1 if after_credit must not scan yet, to let stem poll the
   links first (skip_cnt counts the after_credit calls left to skip),
   and otherwise ends the read window: the next frag starts a new one.
   pebble_frag_read is called when pack read a frag: more may follow,
   so it keeps reading, polling each link once more, before scanning
   again.  This link is polled again after polled_in_cnt more
   after_credit calls, all to be skipped.  (After a scan, which then
   lets stem poll one link, polled_in_cnt-1 suffice.)  before_frag
   bounds the time spent reading. */

static inline int
pebble_skip_scan( fd_pack_ctx_t * ctx ) {
  if( FD_UNLIKELY( (ctx->skip_cnt--)>0L ) ) return 1; /* It would take ages for this to hit LONG_MIN */
  ctx->read_start = LONG_MAX;
  return 0;
}

static inline void
pebble_frag_read( fd_pack_ctx_t * ctx ) {
  ctx->skip_cnt = ctx->polled_in_cnt;
}

/* PEBBLE round marker: pebble_marker_sign builds the marker of the
   next round, with a new token, and has the sign tile sign it, which
   blocks until the signature is back. */

static void
pebble_marker_sign( fd_pack_ctx_t * ctx ) {
  uchar * payload = ctx->marker->payload;
  ctx->marker->token = fd_chacha_rng_ulong( ctx->marker->rng );
  ulong   msg_sz  = fd_pack_round_marker_msg( payload, ctx->marker->noop, ctx->marker->blockhash, ctx->marker->identity->b, ctx->marker->token );
  long    sign_duration = -fd_tickcount();
  fd_keyguard_client_sign( ctx->crank->keyguard_client, payload+msg_sz, payload, msg_sz, FD_KEYGUARD_SIGN_TYPE_ED25519 );
  sign_duration += fd_tickcount();
  fd_histf_sample( ctx->marker->sign_duration, (ulong)fd_long_max( sign_duration, 0L ) );
  ctx->marker->payload_sz = msg_sz+FD_TXN_SIGNATURE_SZ;
  ctx->marker->signed_idx = ctx->marker->idx;
}

/* PEBBLE round marker: pebble_marker_send sends the marker of the round
   that just started to the first idle execle (they all are, see
   pebble_auction_poll), alone in a microblock.  now is a recent
   fd_tickcount.  Returns 1 if the marker is out, 0 if pack has nothing
   to schedule after it, in which case nothing is sent and the round
   must schedule nothing, and -1 if there is no marker for this round
   (counted in marker->unmarked), which then runs without one. */

static int
pebble_marker_send( fd_pack_ctx_t *     ctx,
                    fd_stem_context_t * stem,
                    long                now ) {
  if( FD_UNLIKELY( (ctx->marker->signed_idx!=ctx->marker->idx) | !ctx->execle_idle_bitset ) ) {
    ctx->marker->unmarked++;
    return -1;
  }

  int   i  = fd_ulong_find_lsb( ctx->execle_idle_bitset );
  ulong sz = ctx->marker->payload_sz;
  ulong cost = fd_pack_round_marker_cost( ctx->marker->noop ); /* the variant of the slot, see pebble_marker_sign */
  if( FD_UNLIKELY( !fd_pebble_marker_schedule( ctx->pack, (ulong)i, ctx->marker->identity, cost, sz, ctx->marker->token ) ) ) return 0;

  fd_pack_out_ctx_t * execle_out = &ctx->execle_out[ i ];
  fd_txn_e_t *        txne       = fd_chunk_to_laddr( execle_out->mem, execle_out->chunk );
  fd_txn_p_t *        txnp       = txne->txnp;
  long                now_ns     = fd_clock_tile_tickcount_to_wallclock( ctx->clock, now );
  fd_memcpy( txnp->payload, ctx->marker->payload, sz );
  txnp->payload_sz                                = (ushort)sz;
  txnp->source_tpu                                = FD_TXN_M_TPU_SOURCE_BUNDLE; /* made here, like the tip crank */
  txnp->source_ipv4                               = 0U;
  txnp->pack_cu.non_execution_cus                 = (uint)FD_PACK_ROUND_MARKER_FIXED_COST;
  txnp->pack_cu.requested_exec_plus_acct_data_cus = (uint)( cost-FD_PACK_ROUND_MARKER_FIXED_COST );
  txnp->scheduler_arrival_time_nanos              = now_ns;
  txnp->first_seen_nanos                          = now_ns;
  txnp->pack_alloc                                = 0U;
  txnp->flags                                     = 0U;
  FD_TEST( fd_txn_parse( txnp->payload, sz, TXN( txnp ), NULL ) );

  fd_microblock_execle_trailer_t * trailer = (fd_microblock_execle_trailer_t *)(txne+1UL);
  trailer->bank_idx          = ctx->leader_bank_idx;
  trailer->bank_seq          = ctx->leader_bank_seq;
  trailer->microblock_idx    = ctx->slot_microblock_cnt;
  trailer->pack_idx          = ctx->pack_idx;
  trailer->pack_txn_idx      = ctx->pack_txn_cnt;
  trailer->is_bundle         = 0;
  trailer->deps.pack_poh     = ctx->pack_poh_cnt;
  for( ulong j=0UL; j<ctx->execle_cnt; j++ ) trailer->deps.execle[ j ] = ctx->execle_complete[ j ];
  trailer->round_id          = 0U; /* not counted in the flush of the round */
  trailer->preexec           = 0;
  trailer->round_marker      = 1;

  long  now2   = fd_tickcount();
  ulong msg_sz = sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t);
  ulong sig    = fd_disco_poh_sig( ctx->leader_slot, POH_PKT_TYPE_MICROBLOCK, (ulong)i );
  ctx->execle_expect  [ i ] = fd_stem_publish( stem, execle_out->out_idx, sig, execle_out->chunk, msg_sz, 0UL,
                                               (ulong)fd_frag_meta_ts_comp( now ), (ulong)fd_frag_meta_ts_comp( now2 ) );
  ctx->execle_ready_at[ i ] = now2 + (long)ctx->microblock_duration_ticks;
  execle_out->chunk = fd_dcache_compact_next( execle_out->chunk, msg_sz, execle_out->chunk0, execle_out->wmark );
  ctx->slot_microblock_cnt++;
  ctx->pack_idx++;
  ctx->pack_txn_cnt++;
  ctx->execle_sent[ i ]++;
  ctx->execle_idle_bitset &= ~(1UL<<i);

  ctx->marker->inflight = 1;
  ctx->marker->execle   = (ulong)i;
  ctx->marker->idx++;
  ctx->marker->sent++;
  return 1;
}

static inline void
after_credit( fd_pack_ctx_t *     ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in FD_PARAM_UNUSED,
              int *               charge_busy ) {
  /* PEBBLE: skip_cnt is checked later, so that execle completions are
     still polled while skipping. */

  long now = fd_tickcount();

  ulong execle_cnt = ctx->execle_cnt;

  /* If any execle are busy, check one of the busy ones see if it is
     still busy. */
  if( FD_LIKELY( ctx->execle_idle_bitset!=fd_ulong_mask_lsb( (int)execle_cnt ) ) ) {
    int   poll_cursor = ctx->poll_cursor;
    ulong busy_bitset = (~ctx->execle_idle_bitset) & fd_ulong_mask_lsb( (int)execle_cnt );

    /* Suppose execle_cnt is 4 and idle_bitset looks something like this
       (pretending it's a uchar):
                0000 1001
                       ^ busy cursor is 1
       Then busy_bitset is
                0000 0110
       Rotate it right by 2 bits
                1000 0001
       Find lsb returns 0, so busy cursor remains 2, and we poll
       execle 2.

       If instead idle_bitset were
                0000 1110
                       ^
       The rotated version would be
                0100 0000
       Find lsb will return 6, so busy cursor would be set to 0, and
       we'd poll execle 0, which is the right one. */
    poll_cursor++;
    poll_cursor = (poll_cursor + fd_ulong_find_lsb( fd_ulong_rotate_right( busy_bitset, (poll_cursor&63) ) )) & 63;

    if( FD_UNLIKELY(
        /* if microblock duration is 0, bypass the execle_ready_at check
           to avoid a potential cache miss.  Can't use an ifdef here
           because FD_UNLIKELY is a macro, but the compiler should
           eliminate the check easily. */
        ( (MICROBLOCK_DURATION_NS==0L) || (ctx->execle_ready_at[poll_cursor]<now) ) &&
        (fd_fseq_query( ctx->execle_current[poll_cursor] )==ctx->execle_expect[poll_cursor]) ) ) {
      *charge_busy = 1;
      execle_done( ctx, stem, (ulong)poll_cursor );
    }

    ctx->poll_cursor = poll_cursor;
  }


  /* Our slot is switching to a new parent.  Once every execle is idle,
     no microblock of the old bank is left, so tell motor, in pack_idx
     order.  Then, once the new bank is built, resume the slot on it:
     motor continues the hash chain from the new parent before taking
     any of its microblocks.  In between nothing is scheduled, and the
     slot doesn't end. */
  if( FD_UNLIKELY( ctx->parent_switch==FD_PACK_PARENT_SWITCH_DRAINING ) ) {
    if( FD_LIKELY( ctx->execle_idle_bitset==fd_ulong_mask_lsb( (int)execle_cnt ) ) ) {
      fd_pack_update_parent_t * msg = fd_chunk_to_laddr( ctx->poh_out.mem, ctx->poh_out.chunk );
      *msg = *ctx->update_parent_pending;
      fd_stem_publish( stem, ctx->poh_out.out_idx, fd_disco_execle_sig( msg->slot, ctx->pack_idx ), ctx->poh_out.chunk, sizeof(fd_pack_update_parent_t), 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
      ctx->poh_out.chunk = fd_dcache_compact_next( ctx->poh_out.chunk, sizeof(fd_pack_update_parent_t), ctx->poh_out.chunk0, ctx->poh_out.wmark );
      ctx->pack_idx++;
      ctx->pack_poh_cnt++;
      ctx->parent_switch = FD_PACK_PARENT_SWITCH_DRAINED;
      *charge_busy = 1;
    }
    return;
  }

  if( FD_UNLIKELY( ctx->parent_switch==FD_PACK_PARENT_SWITCH_DRAINED && ctx->switch_abandoned ) ) {
    ctx->update_parent_bank->slot = ULONG_MAX; /* replay builds none once it gave the slot up */
    ctx->parent_switch            = FD_PACK_PARENT_SWITCH_NONE;
    ctx->switch_abandoned         = 0;
    end_slot( ctx, stem, now, FD_PACK_END_SLOT_REASON_ABANDONED, "abandoned" );
    *charge_busy = 1;
    return;
  }

  if( FD_UNLIKELY( ctx->parent_switch==FD_PACK_PARENT_SWITCH_DRAINED ) ) {
    if( FD_LIKELY( ctx->update_parent_bank->slot==ULONG_MAX ) ) return;

    *ctx->_became_leader = *ctx->update_parent_bank;
    ctx->update_parent_bank->slot = ULONG_MAX;
    ctx->parent_switch            = FD_PACK_PARENT_SWITCH_NONE;
    begin_slot( ctx, now, 1 );

    fd_pack_resume_t * msg = fd_chunk_to_laddr( ctx->poh_out.mem, ctx->poh_out.chunk );
    msg->slot = ctx->leader_slot;
    memcpy( msg->parent_blockhash, ctx->_became_leader->parent_blockhash.uc, sizeof(fd_hash_t) );
    fd_stem_publish( stem, ctx->poh_out.out_idx, fd_disco_execle_sig( ctx->leader_slot, ctx->pack_idx ), ctx->poh_out.chunk, sizeof(fd_pack_resume_t), 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
    ctx->poh_out.chunk = fd_dcache_compact_next( ctx->poh_out.chunk, sizeof(fd_pack_resume_t), ctx->poh_out.chunk0, ctx->poh_out.wmark );
    ctx->pack_idx++;
    ctx->pack_poh_cnt++;
    *charge_busy = 1;
    return;
  }

  /* A slot on an optimistic parent ended, and waits for replay to
     confirm the parent (fast leader handover): nothing is scheduled.
     The slot ends on REPLAY_SIG_CONFIRM_PARENT, goes on on a new bank
     after REPLAY_SIG_UPDATE_PARENT, or is given up on
     REPLAY_SIG_ABANDON_LEADER. */
  if( FD_UNLIKELY( ctx->slot_end_held ) ) return;

  /* If we time out on our slot, then stop being leader.
     PEBBLE: or if the last round of the slot ended it (see
     pebble_auction_end_condition). */
  if( FD_UNLIKELY( ctx->leader_slot!=ULONG_MAX &&
                   ( ctx->end_slot ||
                     fd_clock_tile_tickcount_to_wallclock( ctx->clock, now )>=ctx->slot_end_ns ) ) ) {
    *charge_busy = 1;

    /* PEBBLE: the last round ends the slot early (LAST_ROUND) */
    int          reason     = fd_int_if( ctx->end_slot, FD_PACK_END_SLOT_REASON_LAST_ROUND, FD_PACK_END_SLOT_REASON_TIME );
    char const * reason_str = ctx->end_slot ? "auction" : "time";

    /* On an unconfirmed parent, stop the slot without ending it: done
       packing waits for replay (see slot_end_held).  PEBBLE: no round
       until then, and none waits for a flush. */
    if( FD_UNLIKELY( ctx->slot_parent_unconfirmed ) ) {
      auction_end( ctx, now, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX );
      remove_ib( ctx );
      ctx->slot_end_held        = 1;
      ctx->slot_end_held_reason = reason;
      pebble_slot_reset( ctx ); /* PEBBLE */
      return;
    }
    end_slot( ctx, stem, now, reason, reason_str );
    return;
  }

  /* Am I in drain mode?  If so, check if I can exit it */
  if( FD_UNLIKELY( ctx->drain_execle ) ) {
    if( FD_LIKELY( ctx->execle_idle_bitset==fd_ulong_mask_lsb( (int)execle_cnt ) ) ) {
      ctx->drain_execle = 0;

      /* Notify consumers of pack_poh (e.g. the GUI) that execle are
         drained by sending a FD_PACK_MSG_DONE_DRAINING sig. */
      fd_stem_publish( stem, ctx->poh_out.out_idx, FD_PACK_MSG_DONE_DRAINING, 0UL, 0UL, 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
      *charge_busy = 1;
      return;
    } else {
      return;
    }
  }

  /* Am I leader? */
  if( FD_UNLIKELY( ctx->leader_slot==ULONG_MAX ) ) {
    return;
  }

  /* PEBBLE: don't schedule until the inputs were read, see after_frag */
  if( FD_UNLIKELY( pebble_skip_scan( ctx ) ) ) return;

  /* Have I sent the max allowed microblocks? Nothing to do. */
  if( FD_UNLIKELY( ctx->slot_microblock_cnt>=ctx->slot_max_microblocks ) ) return;

  /* PEBBLE: end the ongoing round if it lasted too long, start the
     next one when it's time */
  long now_ns = fd_clock_tile_tickcount_to_wallclock( ctx->clock, now );
  if( FD_UNLIKELY( fd_pebble_auction_running( ctx->pack ) && now_ns>=ctx->auction_deadline_ns ) ) {
    pebble_auction_end_condition( ctx, stem, now_ns, PEBBLE_END_COND_MAX_DURATION );
  }
  /* PEBBLE round marker: between rounds, sign the marker of the next
     one, if one is expected (scheduled, or waiting for a flush). */
  if( FD_UNLIKELY( ctx->marker->enabled && ctx->marker->tx_v1 && !fd_pebble_auction_running( ctx->pack ) &&
                   ctx->marker->signed_idx!=ctx->marker->idx && ctx->marker->idx<=FD_PACK_ROUND_MARKER_PER_SLOT_MAX &&
                   ( ctx->next_auction_ns!=LONG_MAX || ctx->flush_round_id ) ) ) {
    *charge_busy = 1;
    pebble_marker_sign( ctx );
  }
  pebble_auction_poll( ctx, now_ns );
  if( FD_UNLIKELY( ctx->end_slot ) ) { *charge_busy = 1; return; } /* ends the slot at the next call */

  /* PEBBLE round marker: a round just started.  Its marker goes out
     before any of its transactions is scheduled.  With nothing to
     schedule after the marker, the round is over. */
  if( FD_UNLIKELY( ctx->marker->due ) ) {
    ctx->marker->due = 0;
    if( FD_LIKELY( ctx->marker->enabled ) ) {
      *charge_busy = 1;
      if( FD_UNLIKELY( !pebble_marker_send( ctx, stem, now ) ) ) {
        pebble_auction_end_condition( ctx, stem, now_ns, PEBBLE_END_COND_EXHAUSTED );
        if( FD_UNLIKELY( ctx->end_slot ) ) return; /* ends the slot at the next call */
      }
    }
  }

  int any_ready     = 0;
  int any_scheduled = 0;

  *charge_busy = 1;

  if( FD_LIKELY( ctx->crank->enabled ) ) {
    block_builder_info_t const * top_meta = fd_pebble_peek_bundle_meta( ctx->pack );
    /* PEBBLE: no bundle (none reach pack), use the forwarded block
       builder info, once per slot. */
    if( FD_LIKELY( !top_meta && ctx->crank->builder_avail && !ctx->crank->cranked ) ) {
      top_meta = ctx->crank->builder;
      ctx->crank->cranked = 1;
    }
    if( FD_UNLIKELY( top_meta ) ) {
      /* Have bundles, in a reasonable state to crank. */

      fd_txn_e_t * _bundle[ 1UL ];
      fd_txn_e_t * const * bundle = fd_pebble_insert_bundle_init( ctx->pack, _bundle, 1UL );

      ulong txn_sz = fd_bundle_crank_generate( ctx->crank->gen, ctx->crank->prev_config, top_meta->commission_pubkey,
          ctx->crank->identity_pubkey, ctx->crank->tip_receiver_owner, ctx->crank->epoch, top_meta->commission,
          bundle[0]->txnp->payload, TXN( bundle[0]->txnp ) );

      if( FD_LIKELY( txn_sz==0UL ) ) { /* Everything in good shape! */
        fd_pebble_insert_bundle_cancel( ctx->pack, bundle, 1UL );
        fd_pebble_set_initializer_bundles_ready( ctx->pack );
        ctx->crank->metrics[ 0 ]++; /* BUNDLE_CRANK_ATTEMPTED_UP_TO_DATE */
      }
      else if( FD_LIKELY( txn_sz<ULONG_MAX ) ) {
        bundle[0]->txnp->payload_sz  = (ushort)txn_sz;
        bundle[0]->txnp->source_tpu  = FD_TXN_M_TPU_SOURCE_BUNDLE;
        bundle[0]->txnp->source_ipv4 = 0; /* not applicable */
        bundle[0]->txnp->scheduler_arrival_time_nanos = fd_clock_tile_now( ctx->clock );
        bundle[0]->txnp->first_seen_nanos = bundle[0]->txnp->scheduler_arrival_time_nanos;
        memcpy( bundle[0]->txnp->payload+TXN(bundle[0]->txnp)->recent_blockhash_off, ctx->crank->recent_blockhash, 32UL );

        fd_keyguard_client_sign( ctx->crank->keyguard_client, bundle[0]->txnp->payload+1UL,
            bundle[0]->txnp->payload+65UL, txn_sz-65UL, FD_KEYGUARD_SIGN_TYPE_ED25519 );

        memcpy( ctx->crank->last_sig, bundle[0]->txnp->payload+1UL, 64UL );

        ctx->crank->ib_inserted = 1;
        ulong deleted;
        int retval = fd_pebble_insert_bundle_fini( ctx->pack, bundle, 1UL, ctx->block_height-1UL, 1, NULL, &deleted );
        FD_MCNT_INC( PACK, TXN_EVICTED, deleted );
        ctx->insert_result[ retval + FD_PACK_INSERT_RETVAL_OFF ]++;
        if( FD_UNLIKELY( retval<0 ) ) {
          ctx->crank->metrics[ 3 ]++; /* BUNDLE_CRANK_ATTEMPTED_INSERTION_FAILED */
          FD_LOG_WARNING(( "inserting initializer bundle returned %i", retval ));
        } else {
          /* Update the cached copy of the on-chain state.  This seems a
             little dangerous, since we're updating it as if the bundle
             succeeded without knowing if that's true, but here's why
             it's safe:

             Until the initializer bundle is scheduled, peek_bundle_meta
             returns NULL because the top bundle is an initializer.  Once
             scheduled, [Pending] state keeps it NULL until the rebate.

             Then, if the initializer bundle failed, we'll go into
             [Failed] IB state until the end of the block, which will
             cause top_meta to remain NULL so we don't read these values
             again.

             Otherwise, the initializer bundle succeeded, which means
             that these are the right values to use. */
          fd_bundle_crank_apply( ctx->crank->gen, ctx->crank->prev_config, top_meta->commission_pubkey,
                                 ctx->crank->tip_receiver_owner, ctx->crank->epoch, top_meta->commission );
          ctx->crank->metrics[ 1 ]++; /* BUNDLE_CRANK_ATTEMPTED_INSERTED */
        }
      } else {
        /* Already logged a warning in this case */
        fd_pebble_insert_bundle_cancel( ctx->pack, bundle, 1UL );
        ctx->crank->metrics[ 2 ]++; /* BUNDLE_CRANK_ATTEMPTED_CREATION_FAILED */
      }
    }
  }

  /* Try to schedule the next microblock. */
  if( FD_LIKELY( ctx->execle_idle_bitset ) ) { /* Optimize for schedule */
    any_ready = 1;

    int i = fd_ulong_find_lsb( ctx->execle_idle_bitset );

    /* PEBBLE: transactions during a round, pre-executed ones between
       rounds until the scheduled start of the next one (nothing while
       it waits for the execles to be idle), within the pre-execution
       budget (pack skips the transactions that exceed it), on any
       execle.  Bundles, i.e. the initializer bundle of the tip crank,
       only during a round once inserted.  No CU pacing. */
    int   flags     = 0;
    ulong total_cus = CUS_PER_MICROBLOCK;
    if( FD_LIKELY( fd_pebble_auction_running( ctx->pack ) ) ) {
      flags = FD_PACK_SCHEDULE_TXN | fd_int_if( ctx->crank->ib_inserted, FD_PACK_SCHEDULE_BUNDLE, 0 );
    } else {
      ulong budget = pebble_preexec_budget( ctx, now_ns );
      if( FD_LIKELY( budget ) ) {
        flags     = FD_PACK_SCHEDULE_PREEXEC;
        total_cus = fd_ulong_min( total_cus, budget );
      }
    }

    fd_pack_out_ctx_t * execle_out = &ctx->execle_out[ i ];
    fd_txn_e_t * microblock_dst = fd_chunk_to_laddr( execle_out->mem, execle_out->chunk );
    ulong schedule_cnt = 0UL;
    /* PEBBLE: rescanning with the same flags when nothing changed
       since the last scan, which scheduled nothing, would schedule
       nothing again, unless total_cus now fits a transaction that scan
       skipped for its CUs (the pre-execution budget grows while waiting
       for a flush), see fd_pebble_unchanged.  With no flags, pack
       would schedule nothing either: no call. */
    if( FD_UNLIKELY( !flags ) ) {
      /* waiting for the next round */
    } else if( FD_UNLIKELY( fd_pebble_unchanged( ctx->pack, total_cus, flags ) ) ) {
      ctx->schedule_skipped++;
    } else {
      if( FD_UNLIKELY( flags==FD_PACK_SCHEDULE_PREEXEC ) ) pebble_preexec_set_deadline( ctx );
      long schedule_duration = -fd_tickcount();
      schedule_cnt = fd_pebble_schedule_next_microblock( ctx->pack, total_cus, (ulong)i, flags, microblock_dst );
      schedule_duration      += fd_tickcount();
      ctx->last_scan_ticks    = schedule_duration; /* PEBBLE: see before_frag */
      fd_histf_sample( (schedule_cnt>0UL) ? ctx->schedule_duration : ctx->no_sched_duration, (ulong)schedule_duration );

      /* PEBBLE preexec: a transaction it skipped for its CUs would have
         fit in the CUs left: only the time left kept it out */
      if( FD_UNLIKELY( flags==FD_PACK_SCHEDULE_PREEXEC && !schedule_cnt ) ) {
        ulong cus_left = fd_ulong_min( CUS_PER_MICROBLOCK, pebble_preexec_cus_left( ctx, pebble_preexec_start( ctx, now_ns ) ) );
        ctx->preexec_time_limited += (ulong)( fd_pebble_skipped_cus_min( ctx->pack )<=cus_left );
      }
    }

    if( FD_LIKELY( schedule_cnt ) ) {
      any_scheduled = 1;
      long  now2   = fd_tickcount();
      ulong tsorig = (ulong)fd_frag_meta_ts_comp( now  ); /* A bound on when we observed execle was idle */
      ulong tspub  = (ulong)fd_frag_meta_ts_comp( now2 );
      ulong chunk  = execle_out->chunk;
      ulong msg_sz = schedule_cnt*sizeof(fd_txn_e_t);
      fd_microblock_execle_trailer_t * trailer = (fd_microblock_execle_trailer_t*)(microblock_dst+schedule_cnt);
      trailer->bank_idx = ctx->leader_bank_idx;
      trailer->bank_seq = ctx->leader_bank_seq;
      trailer->microblock_idx = ctx->slot_microblock_cnt;
      trailer->pack_idx = ctx->pack_idx;
      trailer->pack_txn_idx = ctx->pack_txn_cnt;
      trailer->is_bundle = !!(microblock_dst->txnp->flags & FD_TXN_P_FLAGS_BUNDLE);
      trailer->deps.pack_poh = ctx->pack_poh_cnt;
      for( ulong j=0UL; j<ctx->execle_cnt; j++ ) trailer->deps.execle[ j ] = ctx->execle_complete[ j ];
      /* PEBBLE round marker: while the marker of the round executes,
         its microblock is not complete, but the microblocks of the
         round go after it in the block all the same. */
      if( FD_UNLIKELY( ctx->marker->inflight ) ) trailer->deps.execle[ ctx->marker->execle ] = ctx->execle_sent[ ctx->marker->execle ];
      trailer->round_marker = 0;

      /* PEBBLE */
      int auctioned = fd_pebble_sched_status( ctx->pack )==FD_PACK_PEBBLE_SCHED_STATUS_SCHEDULED;
      trailer->round_id           = fd_uint_if( auctioned, fd_pebble_round_id( ctx->pack ), 0U );
      trailer->preexec            = fd_pebble_preexec_inflight( ctx->pack, (ulong)i ); /* PEBBLE preexec */
      ctx->round_cnt             += (uint)auctioned;

      /* When sending MAX_TXN_PER_MICROBLOCK transactions as fd_txn_e_t
         to execle, there must be room for the trailer at the end. */
      FD_STATIC_ASSERT( MAX_TXN_PER_MICROBLOCK*sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t)<=MAX_MICROBLOCK_SZ, pack_execle_mtu );

      ulong sig = fd_disco_poh_sig( ctx->leader_slot, POH_PKT_TYPE_MICROBLOCK, (ulong)i );
      ctx->execle_expect[ i ] = fd_stem_publish( stem, execle_out->out_idx, sig, chunk, msg_sz+sizeof(fd_microblock_execle_trailer_t), 0UL, tsorig, tspub );
      ctx->execle_ready_at[i] = now2 + (long)ctx->microblock_duration_ticks;
      execle_out->chunk = fd_dcache_compact_next( execle_out->chunk, msg_sz+sizeof(fd_microblock_execle_trailer_t), execle_out->chunk0, execle_out->wmark );
      ctx->slot_microblock_cnt += fd_ulong_if( trailer->is_bundle, schedule_cnt, 1UL );
      ctx->pack_idx += fd_uint_if( trailer->is_bundle, (uint)schedule_cnt, 1U );
      ctx->pack_txn_cnt += schedule_cnt;
      ctx->slot_bundle_txn_cnt += fd_ulong_if( trailer->is_bundle, schedule_cnt, 0UL );
      ctx->execle_sent[ i ] += fd_uint_if( trailer->is_bundle, (uint)schedule_cnt, 1U );

      ctx->execle_idle_bitset = fd_ulong_pop_lsb( ctx->execle_idle_bitset );
      ctx->skip_cnt           = (long)schedule_cnt;

      ctx->last_sched_metrics->time = now2;
      fd_pebble_get_sched_metrics( ctx->pack, ctx->last_sched_metrics->sched_results );

      /* If we're using CU rebates, we skip schedule attempts until
         stem polled each input link once after a successful schedule
         attempt: this iteration polls one, and each skipped iteration
         polls the next.  PEBBLE: this used to be (execle_cnt + 1), to
         also read the rebate link of each execle.  Execle now writes
         its rebate in a shared area that execle_done reads, there is no
         such link anymore. */
      fd_long_store_if( ctx->use_consumed_cus, &(ctx->skip_cnt), ctx->polled_in_cnt-1L );
    }

    /* PEBBLE */
    if( FD_UNLIKELY( pebble_auction_exhausted( ctx ) ) ) {
      pebble_auction_end_condition( ctx, stem, now_ns, PEBBLE_END_COND_EXHAUSTED );
    }

    /* Let stem poll each input link about once before the next scan,
       so that transactions that arrived meanwhile are inserted first. */
    ctx->skip_cnt = fd_long_max( ctx->skip_cnt, ctx->polled_in_cnt-1L );
  }

  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_EXECLES,     any_ready     );
  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_MICROBLOCKS, any_scheduled );
  now = fd_tickcount();
  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_TRANSACTIONS, fd_pebble_avail_txn_cnt( ctx->pack )>0 );

  /* Did we send the maximum allowed microblocks? Then end the slot. */
  if( FD_UNLIKELY( ctx->slot_microblock_cnt==ctx->slot_max_microblocks )) {
    *charge_busy = 1;

    /* The pack object also does this accounting and increases this
       metric, but we end the slot early so won't see it unless we also
       increment it here. */
    FD_MCNT_INC( PACK, BLOCK_MICROBLOCK_LIMIT_REACHED, 1UL );

    if( FD_UNLIKELY( ctx->slot_parent_unconfirmed ) ) {
      auction_end( ctx, now, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX );
      remove_ib( ctx );
      ctx->slot_end_held        = 1;
      ctx->slot_end_held_reason = FD_PACK_END_SLOT_REASON_MICROBLOCK;
      pebble_slot_reset( ctx ); /* PEBBLE */
      return;
    }
    end_slot( ctx, stem, now, FD_PACK_END_SLOT_REASON_MICROBLOCK, "microblock" );
    return;
  }
}

/* PEBBLE: pebble_read_more returns 1 if pack, reading its inputs since
   tickcount read_start, may read one more frag at tickcount now
   (wallclock now_ns): if it has read for less than the last scan took,
   and nothing after_credit does is due: the start of the next round,
   the deadline of the ongoing one, or the flush ack it waits for. */

static inline int
pebble_read_more( fd_pack_ctx_t * ctx,
                  long            now,
                  long            now_ns ) {
  if( now-ctx->read_start>=ctx->last_scan_ticks ) return 0;
  long due_ns = fd_long_if( fd_pebble_auction_running( ctx->pack ), ctx->auction_deadline_ns, ctx->next_auction_ns );
  if( now_ns>=due_ns ) return 0;
  if( FD_UNLIKELY( ctx->flush_round_id ) && pebble_flush_acked( ctx, fd_fseq_query( ctx->flush_fseq ) ) ) return 0;
  return 1;
}

/* PEBBLE: before_frag lets the frags that arrived during a scan be read
   before the next one (see after_frag), within a time budget so that a
   steady inflow cannot hold scheduling back: while leader, pack reads
   at least one frag, and then as long as pebble_read_more allows.
   Past that, it leaves the frag on its link (-1) and after_credit runs
   next.

   While a round is ongoing, pack leaves the transactions on resolv_pack:
   only those that arrived before it started enter a round, the others
   are read once it ends.

   While the end of the slot is held, or the slot switches parent,
   after_credit returns before it scans (and resets read_start), and
   the message of replay that ends the wait must be read: no budget
   then, and no round runs. */

static inline int
before_frag( fd_pack_ctx_t * ctx,
             ulong           in_idx,
             ulong           seq FD_PARAM_UNUSED,
             ulong           sig ) {
  if( FD_UNLIKELY( ctx->in_kind[ in_idx ]==IN_KIND_REPLAY ) ) {
    if( sig!=REPLAY_SIG_TXN_EXECUTED   && sig!=REPLAY_SIG_BECAME_LEADER      &&
        sig!=REPLAY_SIG_UPDATE_PARENT  && sig!=REPLAY_SIG_UPDATE_PARENT_BANK &&
        sig!=REPLAY_SIG_CONFIRM_PARENT && sig!=REPLAY_SIG_ABANDON_LEADER ) return 1;
  }
  if( FD_LIKELY( ctx->leader_slot==ULONG_MAX ) ) return 0;
  if( FD_UNLIKELY( ctx->slot_end_held || ctx->parent_switch!=FD_PACK_PARENT_SWITCH_NONE ) ) return 0;
  if( FD_UNLIKELY( ctx->in_kind[ in_idx ]==IN_KIND_RESOLV && fd_pebble_auction_running( ctx->pack ) ) ) return -1;
  long now = fd_tickcount();
  if( FD_UNLIKELY( ctx->read_start==LONG_MAX ) ) {
    ctx->read_start = now;
    return 0;
  }
  if( FD_LIKELY( pebble_read_more( ctx, now, fd_clock_tile_tickcount_to_wallclock( ctx->clock, now ) ) ) ) return 0;
  ctx->skip_cnt = 0L;
  return -1;
}

static inline void
during_frag( fd_pack_ctx_t * ctx,
             ulong           in_idx,
             ulong           seq FD_PARAM_UNUSED,
             ulong           sig,
             ulong           chunk,
             ulong           sz,
             ulong           ctl FD_PARAM_UNUSED ) {

  uchar const * dcache_entry = fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk );

  switch( ctx->in_kind[ in_idx ] ) {
  case IN_KIND_REPLAY: {
    if( FD_LIKELY( sig==REPLAY_SIG_TXN_EXECUTED ) ) {
      fd_replay_txn_executed_t const * txn_executed = fd_type_pun_const( dcache_entry );
      ctx->txn_committed = !!txn_executed->is_committable;
      if( FD_UNLIKELY( !txn_executed->is_committable ) ) return;
      memcpy( ctx->executed_txn_sig, fd_txn_get_signatures( TXN(txn_executed->txn), txn_executed->txn->payload ), FD_TXN_SIGNATURE_SZ );
      return;
    }
    if( FD_UNLIKELY( sig==REPLAY_SIG_UPDATE_PARENT ) ) {
      if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz!=sizeof(fd_replay_update_parent_t) ) )
        FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
      fd_memcpy( ctx->_replay_update_parent, dcache_entry, sizeof(fd_replay_update_parent_t) );
      return;
    }
    if( FD_UNLIKELY( sig==REPLAY_SIG_UPDATE_PARENT_BANK ) ) {
      if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz!=sizeof(fd_replay_update_parent_bank_t) ) )
        FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
      fd_memcpy( ctx->update_parent_bank, dcache_entry, sizeof(fd_replay_update_parent_bank_t) );
      return;
    }
    if( FD_UNLIKELY( sig==REPLAY_SIG_CONFIRM_PARENT ) ) {
      if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz!=sizeof(fd_replay_confirm_parent_t) ) )
        FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
      fd_memcpy( ctx->_parent_confirmation, dcache_entry, sizeof(fd_replay_confirm_parent_t) );
      return;
    }
    if( FD_UNLIKELY( sig==REPLAY_SIG_ABANDON_LEADER ) ) {
      if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz!=sizeof(fd_replay_abandon_leader_t) ) )
        FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
      fd_memcpy( ctx->_abandon_leader, dcache_entry, sizeof(fd_replay_abandon_leader_t) );
      return;
    }

    if( FD_LIKELY( sig!=REPLAY_SIG_BECAME_LEADER ) ) return;

    /* There was a leader transition.  Handle it. */
    if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz!=sizeof(fd_became_leader_t) ) )
      FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));

    fd_memcpy( ctx->_became_leader, dcache_entry, sizeof(fd_became_leader_t) );
    return;
  }
  case IN_KIND_BUILDER: { /* PEBBLE */
    if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz!=sizeof(fd_bundle_builder_info_t) ) )
      FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
    fd_memcpy( ctx->crank->builder_staged, dcache_entry, sizeof(block_builder_info_t) );
    return;
  }
  case IN_KIND_RESOLV: {
    if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>FD_TPU_RESOLVED_MTU ) )
      FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));

    fd_txn_m_t * txnm = (fd_txn_m_t *)dcache_entry;
    ulong payload_sz  = txnm->payload_sz;
    ulong txn_t_sz    = txnm->txn_t_sz;
    uint  source_ipv4 = txnm->source_ipv4;
    uchar source_tpu  = txnm->source_tpu;
    FD_TEST( payload_sz<=FD_TPU_MTU    );
    FD_TEST( txn_t_sz  <=FD_TXN_MAX_SZ );
    fd_txn_t * txn  = fd_txn_m_txn_t( txnm );

    ulong addr_table_sz = 32UL*txn->addr_table_adtl_cnt;
    FD_TEST( addr_table_sz<=32UL*FD_TXN_ALT_ADDR_MAX );

    if( FD_UNLIKELY( (ctx->leader_slot==ULONG_MAX) & (sig>ctx->highest_observed_block_height) ) ) {
      /* Using the resolv tile's knowledge of the current block height
         is a bit of a hack, since we don't get any info if there are no
         transactions and we're not leader.  We're actually in exactly
         the case where that's okay though.  The point of calling
         expire_before long before we become leader is so that we don't
         drop new but low-fee-paying transactions when pack is clogged
         with expired but high-fee-paying transactions.  That can only
         happen if we are getting transactions.

         FIXME: this should use rooted slots instead. */
      ctx->highest_observed_block_height = sig;
      ulong exp_cnt = fd_pebble_expire_before( ctx->pack, fd_ulong_max( ctx->highest_observed_block_height, TRANSACTION_LIFETIME_SLOTS )-TRANSACTION_LIFETIME_SLOTS );
      FD_MCNT_INC( PACK, TXN_DROPPED_EXPIRED, exp_cnt );
    }


    ulong bundle_id = txnm->block_engine.bundle_id;
    if( FD_UNLIKELY( bundle_id ) ) {
      ctx->is_bundle = 1;
      if( FD_LIKELY( bundle_id!=ctx->current_bundle->id ) ) {
        if( FD_UNLIKELY( ctx->current_bundle->bundle ) ) {
          FD_MCNT_INC( PACK, TXN_DROPPED_PARTIAL_BUNDLE, ctx->current_bundle->txn_received );
          fd_pebble_insert_bundle_cancel( ctx->pack, ctx->current_bundle->bundle, ctx->current_bundle->txn_cnt );
        }
        ctx->current_bundle->id                   = bundle_id;
        ctx->current_bundle->txn_cnt              = txnm->block_engine.bundle_txn_cnt;
        ctx->current_bundle->min_blockhash_height = ULONG_MAX;
        ctx->current_bundle->txn_received         = 0UL;

        if( FD_UNLIKELY( ctx->current_bundle->txn_cnt==0UL ) ) {
          FD_MCNT_INC( PACK, TXN_DROPPED_PARTIAL_BUNDLE, 1UL );
          ctx->current_bundle->id = 0UL;
          return;
        }
        ctx->blk_engine_cfg->commission = txnm->block_engine.commission;
        memcpy( ctx->blk_engine_cfg->commission_pubkey->b, txnm->block_engine.commission_pubkey, 32UL );

        ctx->current_bundle->bundle = fd_pebble_insert_bundle_init( ctx->pack, ctx->current_bundle->_txn, ctx->current_bundle->txn_cnt );
      }
      ctx->cur_spot                             = ctx->current_bundle->bundle[ ctx->current_bundle->txn_received ];
      int is_nonce = fd_disco_tpu_is_durable_nonce( txn, fd_txn_m_payload( txnm ) );
      /* If it's a nonce transaction, we don't want to include the slot
         of the nonce in the min calculation, so we use the highest
         block height we know about, which might be block_height if
         we've been leader for a while in a row. */
      ulong block_height_to_use = fd_ulong_if( is_nonce, fd_ulong_max( ctx->block_height, ctx->highest_observed_block_height ), sig );
      ctx->current_bundle->min_blockhash_height = fd_ulong_min( ctx->current_bundle->min_blockhash_height, block_height_to_use );
    } else {
      ctx->is_bundle = 0;
      ctx->cur_spot = fd_pebble_insert_txn_init( ctx->pack );
    }

    /* We get transactions from the resolv tile.
       The transactions should have been parsed and verified. */
    FD_MCNT_INC( PACK, TXN_RX, 1UL );

    fd_memcpy( ctx->cur_spot->txnp->payload, fd_txn_m_payload( txnm ), payload_sz    );
    fd_memcpy( TXN(ctx->cur_spot->txnp),     txn,                      txn_t_sz      );
    fd_memcpy( ctx->cur_spot->alt_accts,     fd_txn_m_alut( txnm ),    addr_table_sz );
    ctx->cur_spot->txnp->scheduler_arrival_time_nanos = fd_clock_tile_now( ctx->clock );
    ctx->cur_spot->txnp->first_seen_nanos = txnm->first_seen_nanos;
    ctx->cur_spot->txnp->payload_sz  = (ushort)payload_sz;
    ctx->cur_spot->txnp->source_ipv4 = source_ipv4;
    ctx->cur_spot->txnp->source_tpu  = source_tpu;

    break;
  }
  }
}



/* update_parent_replay stops our slot on its old bank, which replay
   killed to switch the slot to a new parent.  The slot does not end:
   no done packing goes out, it goes on on the new bank, so a held slot
   end is dropped.  Nothing is scheduled until every execle is idle,
   then after_credit sends PACK_UPDATE_PARENT.  A slot on an unconfirmed
   parent never ends, so we are still leader for it. */

static void
update_parent_replay( fd_pack_ctx_t * ctx,
                      long            now ) {
  fd_replay_update_parent_t const * kill = ctx->_replay_update_parent;
  FD_LOG_INFO(( "pack_update_parent(slot=%lu,parent=%lu)", kill->slot, kill->parent_slot ));
  FD_TEST( ctx->leader_slot==kill->slot && ctx->slot_parent_unconfirmed );

  fd_pack_update_parent_t * prefix = ctx->update_parent_pending;
  prefix->slot        = kill->slot;
  prefix->parent_slot = kill->parent_slot;
  prefix->bank_idx    = ctx->leader_bank_idx;
  prefix->bank_seq    = ctx->leader_bank_seq;
  memcpy( prefix->parent_dmr, kill->parent_dmr, sizeof(fd_hash_t) );
  FD_TEST( ctx->parent_switch==FD_PACK_PARENT_SWITCH_NONE );
  ctx->parent_switch           = FD_PACK_PARENT_SWITCH_DRAINING;
  ctx->slot_parent_unconfirmed = 0;
  ctx->slot_end_held           = 0;

  auction_end( ctx, now, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX );
  pebble_slot_reset( ctx ); /* PEBBLE: no round until the resume, see begin_slot */
  remove_ib( ctx );
}

/* begin_slot starts packing for our leader slot as _became_leader
   describes it: its bank, limits, timing and bundle crank state.  With
   resume, the slot already started on another bank and switched parent
   (REPLAY_SIG_UPDATE_PARENT_BANK): it goes on on this one, keeping its
   start, with the old bank's block accounting cleared.  PEBBLE: with
   the round state reset. */

static void
begin_slot( fd_pack_ctx_t * ctx,
            long            now_ticks,
            int             resume ) {
  long now_ns = fd_log_wallclock();

  ulong leader_slot = ctx->_became_leader->slot;
  ctx->leader_slot = leader_slot;
  ulong slots_left = 3UL - (leader_slot%4UL);
  long  slot_ns    = (long)( ctx->_became_leader->ticks_per_slot*ctx->_became_leader->tick_duration_ns );
  fd_pebble_set_rotation_end_ns( ctx->pack, ctx->_became_leader->slot_end_ns + (long)slots_left*slot_ns );
  ctx->block_height = ctx->_became_leader->block_height;

  ulong prefix_data = 0UL;
  if( FD_LIKELY( !resume ) ) {
    ctx->slot_pack_start_ns  = now_ns;
    ctx->slot_bundle_txn_cnt = 0UL;
  } else {
    /* The old bank's block accounting is not the new bank's.  A slot
       start does not need this, the last slot's end cleared it.  The
       old bank's entry bytes stay in the slot though, they come off
       the byte budget below. */
    fd_pack_limits_usage_t usage[1];
    fd_pebble_get_block_limits( ctx->pack, usage, NULL );
    prefix_data = usage->block_data_bytes;
    fd_pebble_end_block( ctx->pack );
    ctx->slot_microblock_cnt = 0UL;
  }

  ulong exp_cnt = fd_pebble_expire_before( ctx->pack, fd_ulong_max( ctx->block_height, TRANSACTION_LIFETIME_SLOTS )-TRANSACTION_LIFETIME_SLOTS );
  FD_MCNT_INC( PACK, TXN_DROPPED_EXPIRED, exp_cnt );

  ctx->leader_bank_idx         = ctx->_became_leader->bank_idx;
  ctx->leader_bank_seq         = ctx->_became_leader->bank_seq;
  ctx->slot_parent_unconfirmed = ctx->_became_leader->parent_unconfirmed;
  ctx->slot_end_held           = 0;
  ctx->slot_max_microblocks = ctx->_became_leader->max_microblocks_in_slot;

  /* Cap pack's entry bytes at the worst case: how many entry bytes
     fit in max_shred_idx given our shredding.  We fill a batch until
     the next microblock would not fit in one FEC set (see
     FD_PEBBLE_SHRED_BATCH_FEC_SETS_WMARK), then pad out that batch.
     An Alpenglow block has no tick entries besides the closing
     alpentick, which the end of block reserve covers. */
  ulong shreds            = fd_ulong_min( fd_ulong_max( ctx->_became_leader->limits.slot_max_data_shreds, ctx->bench_max_shreds_per_block ),
                                          ctx->max_shreds_per_block );
  ulong base_max_data     = fd_pebble_shred_batch_pack_data_max( shreds, MAX_ENTRY_SZ ); /* PEBBLE */
  FD_TEST( base_max_data );
  ctx->slot_max_data        = base_max_data;
  /* PEBBLE: keep one FEC set for the padding charged at each flush
     (see pebble_flush_charge).  A round flushes only if
     it scheduled something, under this lowered limit, so the charge
     of a flush never takes the block past the real budget. */
  ctx->slot_max_data = fd_ulong_sat_sub( ctx->slot_max_data, FD_SHREDDER_CHAINED_FEC_SET_PAYLOAD_SZ );

  /* A slot that switched parent keeps the old bank's entries, the
     prefix, in front of the UpdateParent marker.  Those bytes are
     prefix_data, an upper bound: old bank rebates still in flight are
     dropped.  The marker costs FEC sets the worst case above does not
     count: shred closes the pending batch early, padded to its W FEC
     sets however few bytes it holds (PEBBLE: W is 1, the pending batch
     holds less than the watermark), and the marker takes 1 of its
     own.  Upstream rounds those 3 up to 2 worst-case batches of 2 FEC
     sets.  PEBBLE: 2 FEC sets, exactly 2 worst-case batches of 1. */
  if( FD_UNLIKELY( resume ) ) {
    ulong marker_data  = 2UL*( FD_PEBBLE_SHRED_BATCH_WMARK_CHAINED-MAX_ENTRY_SZ );
    ctx->slot_max_data = fd_ulong_sat_sub( ctx->slot_max_data, prefix_data+marker_data );
  }
  ctx->slot_prefix_data = prefix_data; /* PEBBLE: see pebble_data_limit_update */

  ctx->limits.slot_max_cost                     = fd_ulong_min( ctx->_became_leader->limits.slot_max_cost, ctx->max_cost_per_block );
  ctx->limits.slot_max_write_cost_per_acct      = ctx->_became_leader->limits.slot_max_write_cost_per_acct;
  ctx->limits.slot_max_allocated_data_per_block = ctx->_became_leader->limits.slot_max_allocated_data_per_block;
  ctx->limits.slot_max_data_shreds              = shreds;
  ctx->limits.slot_max_v1_account_locks         = ctx->_became_leader->limits.slot_max_v1_account_locks;

  /* PEBBLE: no CU pacing (pacer unused) */

  if( FD_UNLIKELY( ctx->crank->enabled ) ) {
    /* If we get overrun, we'll just never use these values, but the
       old values aren't really useful either. */
    ctx->crank->epoch = ctx->_became_leader->epoch;
    *(ctx->crank->prev_config) = *(ctx->_became_leader->bundle->config);
    memcpy( ctx->crank->recent_blockhash,   ctx->_became_leader->bundle->last_blockhash,     32UL );
    memcpy( ctx->crank->tip_receiver_owner, ctx->_became_leader->bundle->tip_receiver_owner, 32UL );
  }

  FD_LOG_INFO(( "pack_became_leader(slot=%lu,ends_at=%ld,resume=%d)", ctx->leader_slot, ctx->_became_leader->slot_end_ns, resume ));

  update_metric_state( ctx, fd_tickcount(), FD_PACK_METRIC_STATE_LEADER, 1 );

  /* If there is currently an auction running from a previous slot, end it. */
  auction_end( ctx, now_ticks, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX );

  if( FD_LIKELY( !resume ) ) ctx->slot_start_ns = ctx->_became_leader->slot_start_ns; /* PEBBLE */
  ctx->slot_end_ns                   = ctx->_became_leader->slot_end_ns;
  fd_pack_limits_t limits[ 1 ];
  limits->max_cost_per_block = ctx->limits.slot_max_cost;
  limits->max_data_bytes_per_block = ctx->slot_max_data;
  limits->max_microblocks_per_block = ctx->slot_max_microblocks;
  limits->max_write_cost_per_acct = ctx->limits.slot_max_write_cost_per_acct;
  limits->max_txn_per_microblock = ULONG_MAX; /* unused */
  limits->max_allocated_data_per_block = ctx->limits.slot_max_allocated_data_per_block;
  limits->max_v1_account_locks = ctx->limits.slot_max_v1_account_locks;
  fd_pebble_set_block_limits( ctx->pack, limits );

  /* PEBBLE: the first round starts round_delay_us after the start
     of the slot, giving searchers time to react to the last
     transactions of the previous block.  On resume, that is past: a
     round starts at once, and its CU target catches up with the time
     elapsed in the slot (see pebble_target). */
  pebble_slot_reset( ctx );
  pebble_schedule_round( ctx, ctx->slot_start_ns + ctx->auction_delay_ns );

  /* PEBBLE one round: the transactions waiting for the next round to
     run want the one that follows the last round of the previous
     block of this tile, as do the ones naming its last marker.  That
     holds if this block is built on it, across the slots of a leader
     rotation.  Otherwise other transactions ran since: they are
     dropped, and the ones waiting for the first round of a window
     take part in the next round to run.  On resume, the parent is the
     new one, never this slot: the rounds of the old bank are not in
     the block anymore (receivers skip them), so the next round is the
     first of a window. */
  fd_pebble_round_begin_block( ctx->pack, ctx->_became_leader->parent_slot==ctx->marker->prev_slot );
  ctx->marker->prev_slot = leader_slot;

  /* PEBBLE round marker: a slot gets at most
     FD_PACK_ROUND_MARKER_PER_SLOT_MAX markers, which carry the
     blockhash of its parent.  The marker signed for the previous
     slot, if any, is void, and its token with it.  On resume, the
     marker signed for the old bank is void too. */
  ctx->marker->tx_v1      = ctx->_became_leader->tx_v1;
  ctx->marker->noop       = ctx->_became_leader->relax_fee_payer_constraint;
  ctx->marker->idx        = 1UL;
  ctx->marker->signed_idx = 0UL;
  memcpy( ctx->marker->blockhash, ctx->_became_leader->parent_blockhash.uc, 32UL );
  /* Any transaction can write-lock the identity.  The write cost of
     all the markers the slot can carry is charged to it now, so that
     these transactions cannot take the share of the markers in its
     write cost limit (see fd_pebble_marker_reserve). */
  FD_STATIC_ASSERT( FD_PACK_ROUND_MARKER_COST*FD_PACK_ROUND_MARKER_PER_SLOT_MAX<FD_PACK_MAX_WRITE_COST_PER_ACCT_LOWER_BOUND, marker_reserve );
  if( FD_LIKELY( ctx->marker->enabled & ctx->marker->tx_v1 ) ) {
    fd_pebble_marker_reserve( ctx->pack, ctx->marker->identity, fd_pack_round_marker_cost( ctx->marker->noop )*FD_PACK_ROUND_MARKER_PER_SLOT_MAX );
  }
}

/* After the transaction has been fully received, and we know we were
   not overrun while reading it, insert it into pack. */

static inline void
after_frag( fd_pack_ctx_t *     ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  (void)seq;
  (void)sz;
  (void)tsorig;
  (void)tspub;

  if( FD_UNLIKELY( ctx->leader_slot!=ULONG_MAX ) ) pebble_frag_read( ctx );

  long now = fd_tickcount();

  ulong leader_slot = ULONG_MAX;
  switch( ctx->in_kind[ in_idx ] ) {
    case IN_KIND_REPLAY:
      if( FD_LIKELY( sig==REPLAY_SIG_TXN_EXECUTED && ctx->txn_committed ) ) {
        ulong deleted = fd_pebble_delete_transaction( ctx->pack, fd_type_pun( ctx->executed_txn_sig ) );
        FD_MCNT_INC( PACK, TXN_DROPPED_ALREADY_EXECUTED, deleted );
        update_metric_state( ctx, now, FD_PACK_METRIC_STATE_TRANSACTIONS, fd_pebble_avail_txn_cnt( ctx->pack )>0 );
      }
      if( FD_UNLIKELY( sig==REPLAY_SIG_UPDATE_PARENT ) ) {
        update_parent_replay( ctx, now );
        return;
      }
      if( FD_UNLIKELY( sig==REPLAY_SIG_UPDATE_PARENT_BANK ) ) {
        /* after_credit resumes on it once the old bank drained */
        FD_TEST( ctx->parent_switch!=FD_PACK_PARENT_SWITCH_NONE && ctx->update_parent_bank->slot==ctx->leader_slot );
        return;
      }
      if( FD_UNLIKELY( sig==REPLAY_SIG_CONFIRM_PARENT ) ) {
        if( FD_UNLIKELY( ctx->_parent_confirmation->slot!=ctx->leader_slot ) ) return;
        ctx->slot_parent_unconfirmed = 0;
        if( FD_UNLIKELY( ctx->slot_end_held ) ) end_slot( ctx, stem, now, ctx->slot_end_held_reason, "confirmed" );
        return;
      }
      if( FD_UNLIKELY( sig==REPLAY_SIG_ABANDON_LEADER ) ) {
        if( FD_UNLIKELY( ctx->_abandon_leader->slot!=ctx->leader_slot ) ) return;
        ctx->slot_parent_unconfirmed = 0;
        /* We are mid-switch, so end the slot only after PACK_UPDATE_PARENT (prefix has been fully drained). */
        if( FD_UNLIKELY( ctx->parent_switch!=FD_PACK_PARENT_SWITCH_NONE ) ) { ctx->switch_abandoned = 1; return; }
        end_slot( ctx, stem, now, FD_PACK_END_SLOT_REASON_ABANDONED, "abandoned" );
        return;
      }
      if( FD_UNLIKELY( sig!=REPLAY_SIG_BECAME_LEADER ) ) return;
      leader_slot = ctx->_became_leader->slot;

      ctx->start_block_sched_metrics->time = now;
      fd_pebble_get_sched_metrics( ctx->pack, ctx->start_block_sched_metrics->sched_results );
      break;
    default:
      break;
  }

  switch( ctx->in_kind[ in_idx ] ) {
  case IN_KIND_REPLAY: {
    /* Replay sends the next became leader only once the previous leader
       slot ended, which pack's done packing starts. */
    if( FD_UNLIKELY( ctx->leader_slot!=ULONG_MAX ) ) FD_LOG_CRIT(( "invariant violation: became leader for slot %lu while packing for slot %lu", leader_slot, ctx->leader_slot ));
    begin_slot( ctx, now, 0 );

    break;
  }
  case IN_KIND_BUILDER: { /* PEBBLE */
    *ctx->crank->builder      = *ctx->crank->builder_staged;
    ctx->crank->builder_avail = 1;
    break;
  }
  case IN_KIND_RESOLV: {
    /* Normal transaction case */
    if( FD_UNLIKELY( ctx->is_bundle ) ) {
      if( FD_UNLIKELY( ctx->current_bundle->txn_cnt==0UL ) ) return;
      if( FD_UNLIKELY( ++(ctx->current_bundle->txn_received)==ctx->current_bundle->txn_cnt ) ) {
        ulong deleted;
        long insert_duration = -fd_tickcount();
        int result = fd_pebble_insert_bundle_fini( ctx->pack, ctx->current_bundle->bundle, ctx->current_bundle->txn_cnt, ctx->current_bundle->min_blockhash_height, 0, ctx->blk_engine_cfg, &deleted );
        insert_duration       += fd_tickcount();
        FD_MCNT_INC( PACK, TXN_EVICTED, deleted );
        ctx->insert_result[ result + FD_PACK_INSERT_RETVAL_OFF ] += ctx->current_bundle->txn_received;
        fd_histf_sample( ctx->insert_duration, (ulong)insert_duration );
        ctx->current_bundle->bundle = NULL;
      }
    } else {
      ulong blockhash_height = sig;
      ulong deleted;
      long insert_duration = -fd_tickcount();
      int result = fd_pebble_insert_txn_fini( ctx->pack, ctx->cur_spot, blockhash_height, &deleted );
      insert_duration      += fd_tickcount();
      FD_MCNT_INC( PACK, TXN_EVICTED, deleted );
      ctx->insert_result[ result + FD_PACK_INSERT_RETVAL_OFF ]++;
      fd_histf_sample( ctx->insert_duration, (ulong)insert_duration );
      if( FD_LIKELY( result>=0 ) ) ctx->last_successful_insert = now;
    }

    ctx->cur_spot = NULL;
    break;
  }
  }

  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_TRANSACTIONS, fd_pebble_avail_txn_cnt( ctx->pack )>0 );
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_pack_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_pack_ctx_t ), sizeof( fd_pack_ctx_t ) );

  if( FD_UNLIKELY( !fd_rng_secure( &ctx->rng_seed, sizeof(uint) ) ) ) {
    FD_LOG_CRIT(( "fd_rng_secure failed" ));
  }
  if( FD_UNLIKELY( !fd_rng_secure( &ctx->rng_idx, sizeof(ulong) ) ) ) {
    FD_LOG_CRIT(( "fd_rng_secure failed" ));
  }

  /* PEBBLE round marker: the tokens of the rounds must not be guessed
     before their marker is out (see fd_pack_round_marker.h): ChaCha20,
     with a key from the kernel, which the sandbox does not let the tile
     ask for later. */
  uchar token_key[ FD_CHACHA_KEY_SZ ];
  if( FD_UNLIKELY( !fd_rng_secure( token_key, sizeof(token_key) ) ) ) FD_LOG_CRIT(( "fd_rng_secure failed" ));
  fd_chacha_rng_t * token_rng = fd_chacha_rng_join( fd_chacha_rng_new( ctx->marker->rng, FD_CHACHA_RNG_MODE_SHIFT ) );
  if( FD_UNLIKELY( !token_rng ) ) FD_LOG_CRIT(( "fd_chacha_rng_new failed" ));
  fd_chacha_rng_init( token_rng, token_key, FD_CHACHA_RNG_ALGO_CHACHA20 );
  fd_memzero_explicit( token_key, sizeof(token_key) );

  /* PEBBLE round marker: the identity pays for the round markers, with
     or without bundles.  The topology always sets its path; without it
     there are no markers (see unprivileged_init). */
  ctx->marker->enabled = !!tile->pack.bundle.identity_key_path[0];
  if( FD_LIKELY( ctx->marker->enabled ) ) {
    const uchar * identity_key = fd_keyload_load( tile->pack.bundle.identity_key_path, /* pubkey only: */ 1 );
    fd_memcpy( ctx->marker->identity->b, identity_key, 32UL );
  }

  if( FD_LIKELY( !tile->pack.bundle.enabled ) ) return;
  if( FD_UNLIKELY( !tile->pack.bundle.vote_account_path[0] ) ) {
    FD_LOG_WARNING(( "Disabling bundle crank because no vote account was specified" ));
    return;
  }

  if( FD_UNLIKELY( !strcmp( tile->pack.bundle.identity_key_path, "" ) ) )
    FD_LOG_ERR(( "identity_key_path not set" ));

  fd_memcpy( ctx->crank->identity_pubkey->b, ctx->marker->identity->b, 32UL );

  if( FD_UNLIKELY( !fd_base58_decode_32( tile->pack.bundle.vote_account_path, ctx->crank->vote_pubkey->b ) ) ) {
    const uchar * vote_key = fd_keyload_load( tile->pack.bundle.vote_account_path, /* pubkey only: */ 1 );
    fd_memcpy( ctx->crank->vote_pubkey->b, vote_key, 32UL );
  }
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  if( FD_UNLIKELY( tile->pack.max_pending_transactions >= USHORT_MAX-10UL ) ) FD_LOG_ERR(( "pack tile supports up to %lu pending transactions", USHORT_MAX-11UL ));

  fd_pack_limits_t limits_upper[1] = {{
    .max_cost_per_block           = tile->pack.max_cost_per_block,
    .max_write_cost_per_acct      = FD_PACK_MAX_WRITE_COST_PER_ACCT_UPPER_BOUND,
    .max_data_bytes_per_block     = FD_PACK_MAX_DATA_PER_BLOCK*(tile->pack.max_shreds_per_block/FD_SHRED_BLK_MAX),
    .max_txn_per_microblock       = EFFECTIVE_TXN_PER_MICROBLOCK,
    .max_microblocks_per_block    = (ulong)UINT_MAX, /* Limit not known yet */
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS,
  }};

  ulong pack_footprint = fd_pebble_footprint( tile->pack.max_pending_transactions, bundle_meta_sz( tile ), tile->pack.execle_tile_count, limits_upper );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_pack_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_pack_ctx_t ), sizeof( fd_pack_ctx_t ) );
  fd_rng_t *      rng = fd_rng_join( fd_rng_new( FD_SCRATCH_ALLOC_APPEND( l, fd_rng_align(), fd_rng_footprint() ), ctx->rng_seed, ctx->rng_idx ) );
  if( FD_UNLIKELY( !rng ) ) FD_LOG_ERR(( "fd_rng_new failed" ));

  fd_pack_limits_t limits_lower[1] = {{
    .max_cost_per_block           = FD_PACK_MAX_COST_PER_BLOCK_LOWER_BOUND, /* replaced by the chain's at become-leader */
    .max_write_cost_per_acct      = FD_PACK_MAX_WRITE_COST_PER_ACCT_LOWER_BOUND,
    .max_data_bytes_per_block     = FD_PACK_MAX_DATA_PER_BLOCK*(tile->pack.max_shreds_per_block/FD_SHRED_BLK_MAX),
    .max_txn_per_microblock       = EFFECTIVE_TXN_PER_MICROBLOCK,
    .max_microblocks_per_block    = (ulong)UINT_MAX, /* Limit not known yet */
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  }};

  ctx->pack = fd_pebble_join( fd_pebble_new( FD_SCRATCH_ALLOC_APPEND( l, fd_pebble_align(), pack_footprint ),
                                             tile->pack.max_pending_transactions, bundle_meta_sz( tile ), tile->pack.execle_tile_count,
                                             limits_upper,
                                             fd_type_pun_const( tile->pack.acct_blocklist ), tile->pack.acct_blocklist_cnt,
                                             rng ) );
  if( FD_UNLIKELY( !ctx->pack ) ) FD_LOG_ERR(( "fd_pebble_new failed" ));

  fd_pebble_set_block_limits( ctx->pack, limits_lower );

  ulong in_max = sizeof(ctx->in)/sizeof(ctx->in[0]);
  if( FD_UNLIKELY( tile->in_cnt>in_max ) )
    FD_LOG_ERR(( "Too many input links (%lu>%lu) to pack tile", tile->in_cnt, in_max ));
  FD_TEST( in_max==sizeof(ctx->in_kind)/sizeof(ctx->in_kind[0]) );
  /* PEBBLE: stem numbers the polled in links only (in_idx), skipping
     the unpolled ones (sign_pack, read by the keyguard client), so
     in_kind and in are indexed the same way. */
  ulong polled_idx = 0UL;
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];

    int kind;
    if( FD_LIKELY(      !strcmp( link->name, "resolv_pack"  ) ) ) kind = IN_KIND_RESOLV;
    else if( FD_LIKELY( !strcmp( link->name, "sign_pack"    ) ) ) kind = IN_KIND_SIGN;
    else if( FD_LIKELY( !strcmp( link->name, "replay_out"   ) ) ) kind = IN_KIND_REPLAY;
    else if( FD_LIKELY( !strcmp( link->name, "bundle_pack"  ) ) ) kind = IN_KIND_BUILDER; /* PEBBLE */
    else FD_LOG_ERR(( "pack tile has unexpected input link %lu %s", i, link->name ));
    if( FD_UNLIKELY( !tile->in_link_poll[ i ] ) ) continue;
    ctx->in_kind[ polled_idx++ ] = kind;
  }

  if( FD_UNLIKELY( tile->pack.execle_tile_count>FD_PACK_MAX_EXECLE_TILES ) ) FD_LOG_ERR(( "pack tile connects to too many execle tiles" ));

  FD_TEST( tile->pack.schedule_strategy==FD_PACK_STRATEGY_PEBBLE );

  ctx->crank->enabled = tile->pack.bundle.enabled;
  if( FD_UNLIKELY( tile->pack.bundle.enabled ) ) {
    if( FD_UNLIKELY( !fd_bundle_crank_gen_init( ctx->crank->gen, (fd_acct_addr_t const *)tile->pack.bundle.tip_distribution_program_addr,
            (fd_acct_addr_t const *)tile->pack.bundle.tip_payment_program_addr,
            (fd_acct_addr_t const *)ctx->crank->vote_pubkey->b,
            (fd_acct_addr_t const *)tile->pack.bundle.tip_distribution_authority,
            "PBL",
            tile->pack.bundle.commission_bps ) ) ) {
      FD_LOG_ERR(( "constructing bundle generator failed" ));
    }

    /* Initialize enough of the prev config that it produces a
       transaction */
    ctx->crank->prev_config->discriminator       = 0x82ccfa1ee0aa0c9bUL;
    ctx->crank->prev_config->tip_receiver->b[1]  = 1;
    ctx->crank->prev_config->block_builder->b[2] = 1;

    memset( ctx->crank->tip_receiver_owner, '\0', 32UL );
    memset( ctx->crank->recent_blockhash,   '\0', 32UL );
    memset( ctx->crank->last_sig,           '\0', 64UL );
    ctx->crank->ib_inserted    = 0;
    ctx->crank->epoch          = 0UL;
    ctx->crank->builder_avail  = 0; /* PEBBLE */
    ctx->crank->cranked        = 0;
    memset( ctx->crank->builder,        '\0', sizeof(ctx->crank->builder)        );
    memset( ctx->crank->builder_staged, '\0', sizeof(ctx->crank->builder_staged) );
  } else {
    memset( ctx->crank, '\0', sizeof(ctx->crank) );
  }

  /* PEBBLE round marker: the sign tile signs the round markers as it
     does the tip crank, so the keyguard client and the keyswitch are
     set up with or without bundles.  A topology without the links to
     the sign tile gets no markers. */
  ulong sign_in_idx  = fd_topo_find_tile_in_link ( topo, tile, "sign_pack", tile->kind_id );
  ulong sign_out_idx = fd_topo_find_tile_out_link( topo, tile, "pack_sign", tile->kind_id );
  if( FD_UNLIKELY( tile->pack.bundle.enabled ) ) FD_TEST( (sign_in_idx!=ULONG_MAX) & (sign_out_idx!=ULONG_MAX) );
  if( FD_LIKELY( (sign_in_idx!=ULONG_MAX) & (sign_out_idx!=ULONG_MAX) ) ) {
    fd_topo_link_t const * sign_in = &topo->links[ tile->in_link_id[ sign_in_idx ] ];
    fd_topo_link_t const * sign_out = &topo->links[ tile->out_link_id[ sign_out_idx ] ];

    fd_sleep_t * sleep = NULL;
    if( FD_UNLIKELY( topo->sleep_obj_id!=ULONG_MAX ) ) {
      sleep = fd_sleep_join( fd_topo_obj_laddr( topo, topo->sleep_obj_id ) );
      FD_TEST( sleep );
    }

    if( FD_UNLIKELY( !fd_keyguard_client_join( fd_keyguard_client_new( ctx->crank->keyguard_client,
            sign_out->mcache,
            sign_out->dcache,
            sign_in->mcache,
            sign_in->dcache,
            sign_out->mtu,
            sign_in->mtu,
            sleep,
            sign_out->id,
            fd_topo_find_link_consumer( topo, sign_out ) ) ) ) ) {
      FD_LOG_ERR(( "failed to construct keyguard" ));
    }
  } else {
    if( FD_UNLIKELY( ctx->marker->enabled ) ) FD_LOG_WARNING(( "pack has no link to the sign tile: no round markers" ));
    ctx->marker->enabled = 0;
  }
  if( FD_LIKELY( tile->id_keyswitch_obj_id!=ULONG_MAX ) ) {
    ctx->crank->keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
    FD_TEST( ctx->crank->keyswitch );
  } else {
    FD_TEST( !tile->pack.bundle.enabled );
    ctx->crank->keyswitch = NULL;
  }

  ctx->marker->tx_v1      = 0;
  ctx->marker->noop       = 0;
  ctx->marker->due        = 0;
  ctx->marker->inflight   = 0;
  ctx->marker->execle     = 0UL;
  ctx->marker->idx        = 1UL;
  ctx->marker->signed_idx = 0UL;
  ctx->marker->payload_sz = 0UL;
  ctx->marker->token      = 0UL;
  ctx->marker->sent       = 0UL;
  ctx->marker->unmarked   = 0UL;
  ctx->marker->prev_slot  = ULONG_MAX;
  memset( ctx->marker->blockhash, '\0', 32UL );

  /* Pack charges the block fd_pack_round_marker_cost for a marker, and
     tells execle it requests no execution CUs, and loaded data CUs for
     what exceeds FD_PACK_ROUND_MARKER_FIXED_COST: check the cost model
     agrees, for both variants. */
  for( int noop=0; noop<2; noop++ ) {
    uchar marker[ FD_PACK_ROUND_MARKER_SZ_MAX ];
    uchar parsed[ FD_TXN_MAX_SZ ] __attribute__((aligned(alignof(fd_txn_t))));
    ulong marker_sz = fd_pack_round_marker_msg( marker, noop, ctx->marker->blockhash, ctx->marker->identity->b, 0UL /* any token */ );
    memset( marker+marker_sz, '\0', FD_TXN_SIGNATURE_SZ );
    marker_sz += FD_TXN_SIGNATURE_SZ;
    FD_TEST( fd_txn_parse( marker, marker_sz, parsed, NULL ) );
    ulong exec_cus, fee, precompile_sigs, loaded_data_cus, alloc;
    ulong cost = fd_pack_compute_cost( (fd_txn_t const *)parsed, marker, &exec_cus, &fee, &precompile_sigs, &loaded_data_cus, &alloc );
    FD_TEST( cost==fd_pack_round_marker_cost( noop ) );
    FD_TEST( cost-loaded_data_cus==FD_PACK_ROUND_MARKER_FIXED_COST );
    FD_TEST( !(exec_cus | precompile_sigs | alloc) );
  }


  ctx->cur_spot                      = NULL;
  ctx->is_bundle                     = 0;
  ctx->max_pending_transactions      = tile->pack.max_pending_transactions;
  ctx->leader_slot                   = ULONG_MAX;
  ctx->block_height                  = 0UL;
  ctx->leader_bank_idx               = ULONG_MAX;
  ctx->leader_bank_seq               = ULONG_MAX;
  ctx->parent_switch                 = FD_PACK_PARENT_SWITCH_NONE;
  ctx->switch_abandoned              = 0;
  ctx->update_parent_bank->slot      = ULONG_MAX;
  ctx->slot_parent_unconfirmed       = 0;
  ctx->slot_end_held                 = 0;
  ctx->pack_idx                      = 0UL;
  ctx->slot_microblock_cnt           = 0UL;
  ctx->pack_txn_cnt                  = 0UL;
  ctx->slot_max_microblocks          = 0UL;
  ctx->slot_max_data                 = 0UL;
  ctx->drain_execle                  = 0;
  ctx->rng                           = rng;
  fd_clock_tile_init( ctx->clock );
  double tick_per_ns                 = ctx->clock->epoch->w;
  ctx->last_successful_insert        = 0L;
  ctx->highest_observed_block_height = 0UL;
  ctx->microblock_duration_ticks     = (ulong)(tick_per_ns*(double)MICROBLOCK_DURATION_NS  + 0.5);
  ctx->use_consumed_cus              = tile->pack.use_consumed_cus;
  ctx->max_cost_per_block            = tile->pack.max_cost_per_block;
  ctx->max_shreds_per_block          = tile->pack.max_shreds_per_block;
  ctx->bench_max_shreds_per_block    = tile->pack.bench_max_shreds_per_block;
  ctx->crank->enabled                = tile->pack.bundle.enabled;

  if( tile->pack.max_block_size_bytes ) {
    ctx->max_shreds_per_block = fd_ulong_min( ctx->max_shreds_per_block, tile->pack.max_block_size_bytes / FD_SHRED_MIN_SZ );
  }

  ctx->limits.slot_max_cost                = limits_lower->max_cost_per_block;
  ctx->limits.slot_max_write_cost_per_acct = limits_lower->max_write_cost_per_acct;
  ctx->limits.slot_max_v1_account_locks    = limits_lower->max_v1_account_locks;

  ctx->execle_cnt       = tile->pack.execle_tile_count;
  ctx->pack_poh_cnt     = 0U;
  ctx->poll_cursor      = 0;
  ctx->skip_cnt         = 0L;
  ctx->polled_in_cnt    = 0L; /* PEBBLE */
  for( ulong i=0UL; i<tile->in_cnt; i++ ) ctx->polled_in_cnt += !!tile->in_link_poll[ i ];
  ctx->last_scan_ticks  = 0L;       /* PEBBLE */
  ctx->read_start       = LONG_MAX; /* PEBBLE */
  ctx->execle_idle_bitset = fd_ulong_mask_lsb( (int)tile->pack.execle_tile_count );
  for( ulong i=0UL; i<tile->pack.execle_tile_count; i++ ) {
    ulong busy_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "execle_busy.%lu", i );
    FD_TEST( busy_obj_id!=ULONG_MAX );
    ctx->execle_current[ i ] = fd_fseq_join( fd_topo_obj_laddr( topo, busy_obj_id ) );
    ctx->execle_expect[ i ] = ULONG_MAX;
    if( FD_UNLIKELY( !ctx->execle_current[ i ] ) ) FD_LOG_ERR(( "execle tile %lu has no busy flag", i ));
    ctx->execle_ready_at[ i ] = 0L;
    FD_TEST( ULONG_MAX==fd_fseq_query( ctx->execle_current[ i ] ) );
    ctx->execle_sent    [ i ] = 0U;
    ctx->execle_complete[ i ] = 0U;

    /* PEBBLE: the rebate area */
    ulong rebate_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "execle_rebate.%lu", i );
    FD_TEST( rebate_obj_id!=ULONG_MAX );
    ctx->execle_rebate[ i ] = (fd_pack_execle_rebate_t const *)fd_dcache_join( fd_topo_obj_laddr( topo, rebate_obj_id ) );
    FD_TEST( ctx->execle_rebate[ i ] );
  }

  /* PEBBLE */
  ctx->auction_delay_ns        = (long)tile->pack.round_delay_us       * 1000L;
  ctx->auction_max_duration_ns = fd_long_if( !tile->pack.round_max_duration_us, LONG_MAX, (long)tile->pack.round_max_duration_us * 1000L );
  ctx->auction_deadline_ns     = LONG_MAX;
  ctx->slot_start_ns           = 0L;
  ctx->auction_end_cu          = 0UL;
  ctx->flush_wait_start_ns     = 0L;
  pebble_slot_reset( ctx );
  pebble_preexec_model_init( ctx );
  ulong flush_obj_id = fd_pod_query_ulong( topo->props, "shred_flush", ULONG_MAX );
  FD_TEST( flush_obj_id!=ULONG_MAX );
  ctx->flush_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, flush_obj_id ) );
  FD_TEST( ctx->flush_fseq );
  fd_pebble_set_enabled( ctx->pack, 1 );

  for( ulong i=0UL, j=0UL; i<tile->in_cnt; i++ ) { /* PEBBLE: j is the polled index, see in_kind */
    if( FD_UNLIKELY( !tile->in_link_poll[ i ] ) ) continue;
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    fd_topo_wksp_t const * link_wksp = &topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ];

    ctx->in[ j ].mem    = link_wksp->wksp;
    ctx->in[ j ].chunk0 = fd_dcache_compact_chunk0( ctx->in[ j ].mem, link->dcache );
    ctx->in[ j ].wmark  = fd_dcache_compact_wmark ( ctx->in[ j ].mem, link->dcache, link->mtu );
    j++;
  }

  char const * execle_out_name = fd_topo_find_tile_out_link( topo, tile, "pack_execle", 0UL )!=ULONG_MAX ? "pack_execle" : "pack_bank";
  for( ulong i=0UL; i<ctx->execle_cnt; i++ ) {
    fd_pack_out_ctx_t * out = &ctx->execle_out[ i ];
    out->out_idx = fd_topo_find_tile_out_link( topo, tile, execle_out_name, i );
    FD_TEST( out->out_idx!=ULONG_MAX );
    fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ out->out_idx ] ];
    out->mem    = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
    out->chunk0 = fd_dcache_compact_chunk0( out->mem, link->dcache );
    out->wmark  = fd_dcache_compact_wmark ( out->mem, link->dcache, link->mtu );
    out->chunk  = out->chunk0;
  }

  ctx->poh_out.out_idx = fd_topo_find_tile_out_link( topo, tile, "pack_poh", 0UL );
  FD_TEST( ctx->poh_out.out_idx!=ULONG_MAX );
  fd_topo_link_t const * poh_out_link = &topo->links[ tile->out_link_id[ ctx->poh_out.out_idx ] ];
  ctx->poh_out.mem    = topo->workspaces[ topo->objs[ poh_out_link->dcache_obj_id ].wksp_id ].wksp;
  ctx->poh_out.chunk0 = fd_dcache_compact_chunk0( ctx->poh_out.mem, poh_out_link->dcache );
  ctx->poh_out.wmark  = fd_dcache_compact_wmark ( ctx->poh_out.mem, poh_out_link->dcache, poh_out_link->mtu );
  ctx->poh_out.chunk  = ctx->poh_out.chunk0;

  /* Initialize metrics storage */
  memset( ctx->insert_result, '\0', FD_PACK_INSERT_RETVAL_CNT * sizeof(ulong) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->schedule_duration, FD_MHIST_EDGES_NS( PACK, MICROBLOCK_SCHEDULE_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->no_sched_duration, FD_MHIST_EDGES_NS( PACK, MICROBLOCK_SCHEDULE_EMPTY_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->insert_duration,   FD_MHIST_EDGES_NS( PACK, TXN_INSERT_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->complete_duration, FD_MHIST_EDGES_NS( PACK, MICROBLOCK_COMPLETE_DURATION_NANOS ) ) );
  ctx->auction_started   = 0UL;
  ctx->auction_cancelled = 0UL;
  ctx->schedule_skipped  = 0UL; /* PEBBLE */
  ctx->preexec_time_limited = 0UL; /* PEBBLE preexec */
  memset( ctx->auction_ended,   0, sizeof(ctx->auction_ended)   );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->auction_duration,  FD_MHIST_EDGES_NS( PACK, AUCTION_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->marker->sign_duration, FD_MHIST_EDGES_NS( PACK, ROUND_MARKER_SIGN_DURATION_NANOS ) ) ); /* PEBBLE round marker */
  ctx->metric_state = 0;
  ctx->metric_state_begin = fd_tickcount();
  memset( ctx->metric_timing,             '\0', 16*sizeof(long)                        );
  memset( ctx->current_bundle,            '\0', sizeof(ctx->current_bundle)            );
  memset( ctx->blk_engine_cfg,            '\0', sizeof(ctx->blk_engine_cfg)            );
  memset( ctx->last_sched_metrics,        '\0', sizeof(ctx->last_sched_metrics)        );
  memset( ctx->start_block_sched_metrics, '\0', sizeof(ctx->start_block_sched_metrics) );
  memset( ctx->crank->metrics,            '\0', sizeof(ctx->crank->metrics)            );

  FD_LOG_INFO(( "packing microblocks of at most %lu transactions to %lu execle tiles using the pebble strategy", EFFECTIVE_TXN_PER_MICROBLOCK, tile->pack.execle_tile_count ));

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  (void)topo;
  (void)tile;

  populate_sock_filter_policy_fd_pack_tile( out_cnt, out, (uint)fd_log_private_logfile_fd() );
  return sock_filter_policy_fd_pack_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  (void)topo;
  (void)tile;

  if( FD_UNLIKELY( out_fds_cnt<2UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  return out_cnt;
}

/* Pack can publish a frag on pack_poh (stem credits are per link, the
   microblocks go to execles) in the following scenarios:

   after_credit:
     A. DONE_PACKING, the slot ends. Sets ctx->leader_slot=ULONG_MAX. return.
     B. DONE_DRAINING. *after* DONE_PACKING. return.
     U. PACK_UPDATE_PARENT or resume, while switching parent. return.
   after_frag:
     E. DONE_PACKING, on REPLAY_SIG_CONFIRM_PARENT of a held slot end
        or REPLAY_SIG_ABANDON_LEADER.  Requires ctx->leader_slot!=ULONG_MAX

   PEBBLE: after_credit can also publish
     P. FLUSH, from execle_done when polling a busy execle (before any
        of A, U), or at the end of a round.
   P only happens while leader with a round running, at most once per
   after_credit, so we can get P -> A, P -> U or P -> E, a burst of 2.
   A, B and U end after_credit, and A ends the slot, so E can't follow
   them in the same iteration but after U (E then only marks the switch
   abandoned).  While switching (U) or after a held slot end, no round
   runs, so P can't come with U or a held slot's E.

   PEBBLE round marker: after_credit also publishes the marker of a
   round that starts, at most one per call, on the link of an idle
   execle, which gets nothing else in that call (it is busy from then
   on). */
#define STEM_BURST (2UL)

#define STEM_LAZY  (128L*3000L)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_pack_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_pack_ctx_t)

#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_PREVENT_PARK        prevent_park
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_BEFORE_CREDIT       before_credit
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag
#define STEM_CALLBACK_METRICS_WRITE       metrics_write

#include "../stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_pack_pebble = {
  .name                     = "pack",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
