#ifndef HEADER_fd_src_disco_pack_fd_pebble_h
#define HEADER_fd_src_disco_pack_fd_pebble_h

/* fd_pebble is the pack library of schedule_strategy "pebble" (Pebble
   V3): a fork of fd_pack that schedules transactions in rounds, orders
   them differently, parks the ones that can't be scheduled and
   pre-executes them between rounds.  The other strategies use fd_pack,
   which stays upstream's.

   A function that fd_pack.h declares too, under the same name with
   fd_pack instead of fd_pebble, does what fd_pack.h says, except for
   what is written here.  The limits, the insert results and the other
   types and constants the two libraries share are those of fd_pack.h.
   A fd_pebble_t is not a fd_pack_t: do not mix the two. */

#include "fd_pack.h"

/* The value of schedule_strategy for "pebble" in the config, the
   topology and the GUI, next to upstream's FD_PACK_STRATEGY_* (see
   fd_pack_tile.c). */
#define FD_PACK_STRATEGY_PEBBLE 3

/* PEBBLE: in priority, each writable account costs
   FD_PACK_PEBBLE_COST_PER_WRITABLE_ACCT instead of
   FD_PACK_COST_PER_WRITABLE_ACCT: they are sorted by rewards/cost,
   with cost computed that way.  The block and write costs are
   unchanged. */
#define FD_PACK_PEBBLE_COST_PER_WRITABLE_ACCT (5000UL)

/* PEBBLE: a transaction that reads FD_PACK_PEBBLE_ONE_ROUND_ACCT
   (PEBBLEoneRound11111111111111111111111111111) takes part in a single
   round: the next one to run when pack receives it.  A round that
   starts and ends without scheduling anything (nothing pending, or no
   room for its marker) did not run: the transaction waits for the one
   after it.  Pack drops it once that round is over (see
   fd_pack_ord_txn_t pebble_round), and when the leader builds on a
   block that is not its previous one (see fd_pebble_round_begin_block).
   It is rejected if it writes the account, so no transaction in pack
   writes it, and pack does not track it for conflicts (it is in
   fd_pebble_unwritable.h). */
#define FD_PACK_PEBBLE_ONE_ROUND_ACCT \
  "\x05\xb1\xac\xe4\xec\x3e\xad\x29\xa5\xcb\xac\x6c\x6e\x66\xfd\x1b" \
  "\xd7\x7a\x42\xd4\xe5\xbe\x63\xce\xcd\x06\xfb\xc7\xc0\x00\x00\x00"

/* PEBBLE: a transaction that reads FD_PACK_PEBBLE_FIRST_ROUND_ACCT
   (PEBBLEfirstRound111111111111111111111111111) takes part in a single
   round too: the first one to run after the block of another leader.
   That is the first round of a leader window, unless the window follows
   another one of the same leader.  Received while the leader builds no
   block, the transaction waits for the next window.  Received during a
   window, it is accepted until the first round runs, and rejected as
   expired after.  Pack drops it once that round is over.  It is dropped
   as well if it arrives between two blocks of the window, when the
   second one starts: it came too late.  If the transaction also reads
   the one round account or a round account (see
   fd_pack_round_marker.h), only this one counts.  Writing it, or
   reading it in a bundle, is rejected as for the one round account. */
#define FD_PACK_PEBBLE_FIRST_ROUND_ACCT \
  "\x05\xb1\xac\xe4\xec\x03\x00\x8b\x12\x98\x6c\xe4\x07\x9c\x71\xe7" \
  "\x0b\xad\x84\x50\xaa\x98\x98\xfb\x7e\xf4\xe2\x3e\x70\x00\x00\x00"

struct fd_pebble_private;
typedef struct fd_pebble_private fd_pebble_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST static inline ulong fd_pebble_align( void ) { return FD_PACK_ALIGN; }

FD_FN_PURE ulong
fd_pebble_footprint( ulong                    pack_depth,
                     ulong                    bundle_meta_sz,
                     ulong                    bank_tile_cnt,
                     fd_pack_limits_t const * limits );

void *
fd_pebble_new( void                   * mem,
               ulong                    pack_depth,
               ulong                    bundle_meta_sz,
               ulong                    bank_tile_cnt,
               fd_pack_limits_t const * limits,
               fd_acct_addr_t const *   acct_blocklist,
               ulong                    acct_blocklist_cnt,
               fd_rng_t               * rng );

fd_pebble_t * fd_pebble_join  ( void *        mem  );
void *        fd_pebble_leave ( fd_pebble_t * pack );
void *        fd_pebble_delete( void *        mem  );

/* The offset is STATIC_ASSERTed in fd_pebble.c. */
#define FD_PEBBLE_PENDING_TXN_CNT_OFF 80
FD_FN_PURE static inline ulong
fd_pebble_avail_txn_cnt( fd_pebble_t const * pack ) {
  return *((ulong const *)((uchar const *)pack + FD_PEBBLE_PENDING_TXN_CNT_OFF));
}

FD_FN_PURE ulong fd_pebble_current_block_cost( fd_pebble_t const * pack );
FD_FN_PURE ulong fd_pebble_bank_tile_cnt     ( fd_pebble_t const * pack );

/* Pebble rounds are started and ended with fd_pebble_auction_begin and
   fd_pebble_auction_end.  Pack does not hold the transactions inserted
   in between until the auction ends, they can be scheduled at once: the
   pack tile does not insert any during a round.  No pre-executed
   transaction may be in flight when a round begins (see
   fd_pebble_preexec_complete). */
void           fd_pebble_auction_begin  ( fd_pebble_t *       pack );
void           fd_pebble_auction_end    ( fd_pebble_t *       pack );
FD_FN_PURE int fd_pebble_auction_running( fd_pebble_t const * pack );

void fd_pebble_set_block_limits    ( fd_pebble_t * pack, fd_pack_limits_t const * limits );
void fd_pebble_get_block_limits    ( fd_pebble_t * pack, fd_pack_limits_usage_t * opt_limits_usage, fd_pack_limits_t * opt_limits );
void fd_pebble_get_top_writers     ( fd_pebble_t const * pack, fd_pack_addr_use_t top_writers[static FD_PACK_TOP_WRITERS_CNT] );
void fd_pebble_get_pending_smallest( fd_pebble_t * pack, fd_pack_smallest_t * opt_pending_smallest );

/* The insert functions return the FD_PACK_INSERT_{ACCEPT,REJECT}_*
   codes of fd_pack.h.  In addition to what is written there:
    * EXPIRED: or the transaction reads a round account that is not the
      one of the marker of the last round that ran (see
      fd_pack_round_marker.h).
    * BUNDLE_BLACKLIST: or a transaction of a bundle reads
      FD_PACK_PEBBLE_ONE_ROUND_ACCT, FD_PACK_PEBBLE_FIRST_ROUND_ACCT or
      a round account.
    * ONE_ROUND_WRITABLE: the transaction write-locks
      FD_PACK_PEBBLE_ONE_ROUND_ACCT or FD_PACK_PEBBLE_FIRST_ROUND_ACCT,
      which may only be read (see fd_pack_ord_txn_t pebble_round).
    * ROUND_WRITABLE: the transaction write-locks an address that starts
      like a round account, which may only be read (see
      fd_pack_round_marker.h). */
fd_txn_e_t * fd_pebble_insert_txn_init  ( fd_pebble_t * pack                                                         );
int          fd_pebble_insert_txn_fini  ( fd_pebble_t * pack, fd_txn_e_t * txn, ulong expires_at, ulong * delete_cnt );
void         fd_pebble_insert_txn_cancel( fd_pebble_t * pack, fd_txn_e_t * txn                                       );

fd_txn_e_t * const * fd_pebble_insert_bundle_init  ( fd_pebble_t * pack, fd_txn_e_t *       * bundle, ulong txn_cnt );
int                  fd_pebble_insert_bundle_fini  ( fd_pebble_t * pack, fd_txn_e_t * const * bundle, ulong txn_cnt,
                                                     ulong expires_at, int initializer_bundle, void const * bundle_meta, ulong * delete_cnt );
void                 fd_pebble_insert_bundle_cancel( fd_pebble_t * pack, fd_txn_e_t * const * bundle, ulong txn_cnt );

void const * fd_pebble_peek_bundle_meta             ( fd_pebble_t const * pack );
void         fd_pebble_set_initializer_bundles_ready( fd_pebble_t * pack );
void         fd_pebble_set_rotation_end_ns          ( fd_pebble_t * pack, long end_ns );

/* A schedule flag next to those of fd_pack.h: pre-executed
   transactions, see fd_pebble_preexec_complete. */
#define FD_PACK_SCHEDULE_PREEXEC 16

/* When Pebble is enabled, FD_PACK_SCHEDULE_TXN schedules transactions
   during a round (an auction), subject to its round-locks, and
   fd_pebble_sched_status tells the outcome.  FD_PACK_SCHEDULE_PREEXEC
   pre-executes one between rounds. */
ulong
fd_pebble_schedule_next_microblock( fd_pebble_t * pack,
                                    ulong         total_cus,
                                    ulong         bank_tile,
                                    int           schedule_flags,
                                    fd_txn_e_t *  out );

/* fd_pebble_current_consumed returns the final cost of the transactions
   of the current block that landed, as reported by the rebates: unlike
   the block cost, it does not count the estimates of the microblocks in
   flight. */
FD_FN_PURE ulong fd_pebble_current_consumed( fd_pebble_t const * pack );

/* fd_pebble_writer_cnt returns the number of accounts with a write cost
   entry (written in this block, or holding a lock), for tests. */
FD_FN_PURE ulong fd_pebble_writer_cnt( fd_pebble_t const * pack );

/* The rebate of a microblock must be passed before its
   fd_pebble_microblock_complete: round-locks and the transactions left
   out until the end of the block (see fd_pebble_set_enabled) rely on
   it. */
void fd_pebble_rebate_cus( fd_pebble_t * pack, fd_pack_rebate_t const * rebate );

int   fd_pebble_microblock_complete( fd_pebble_t * pack, ulong bank_tile );
ulong fd_pebble_expire_before      ( fd_pebble_t * pack, ulong expire_before );
ulong fd_pebble_delete_transaction ( fd_pebble_t * pack, fd_ed25519_sig_t const * sig0 );

/* fd_pebble_end_block also ends the auction, see
   fd_pebble_set_enabled. */
void fd_pebble_end_block( fd_pebble_t * pack );
void fd_pebble_clear_all( fd_pebble_t * pack );

void fd_pebble_metrics_write    ( fd_pebble_t const * pack );
void fd_pebble_get_sched_metrics( fd_pebble_t const * pack, ulong * metrics );

int fd_pebble_verify( fd_pebble_t * pack, void * scratch );

/* PEBBLE: Pebble V3 rounds.

   fd_pebble_set_enabled enables or disables Pebble, and parking with it
   (see below).  It must be called while pack holds no transaction.
   When enabled, there are no penalty treaps, and transactions are
   sorted by rewards/cost, with FD_PACK_PEBBLE_COST_PER_WRITABLE_ACCT
   per writable account in cost, and scheduled with
   FD_PACK_SCHEDULE_TXN during a round (an auction), or pre-executed
   between rounds (see below).
   Once a transaction scheduled during the ongoing round changed an
   account (as reported by its rebate), the account is round-locked: no
   other transaction writing it is scheduled until the round ends.  A
   rebate that arrives after its round ended locks nothing.
   Pre-execution between rounds (see below) locks nothing.  Also, a
   transaction is not scheduled if it
   conflicts with a higher priority transaction skipped during the same
   scan.
   A transaction that exceeds a write cost of the block, or the
   allocation left in the block even once the microblocks in flight
   give theirs back, can't be scheduled in this block anymore: it is
   left out until fd_pebble_end_block right away, without the repeated
   attempts of upstream (FD_PACK_SKIP_CNT in fd_pebble.c; bundles still
   make them).

   Pebble rounds are started and ended with fd_pebble_auction_begin and
   fd_pebble_auction_end: the pack tile does not insert the transactions
   arriving during a round until it ends, and the one-round transactions
   of a round that ran are dropped when it ends (see
   FD_PACK_PEBBLE_ONE_ROUND_ACCT).  fd_pebble_end_block ends the round
   when Pebble is enabled.  fd_pebble_round_id returns the id of the
   ongoing round, or of the last one, 0 before the first one (round ids
   are never 0).

   fd_pebble_sched_status returns the outcome of the scheduling
   of transactions with FD_PACK_SCHEDULE_TXN in the last
   fd_pebble_schedule_next_microblock call:
   - FD_PACK_PEBBLE_SCHED_STATUS_SCHEDULED if a transaction was
     scheduled,
   - FD_PACK_PEBBLE_SCHED_STATUS_EXHAUSTED if none could be,
     including when the block is full.  A skipped transaction may
     still become schedulable when a microblock in flight completes and
     releases its accounts, so the round is only over once no
     microblock is in flight,
   - 0 without FD_PACK_SCHEDULE_TXN. */

#define FD_PACK_PEBBLE_SCHED_STATUS_SCHEDULED 1
#define FD_PACK_PEBBLE_SCHED_STATUS_EXHAUSTED 2

void fd_pebble_set_enabled( fd_pebble_t * pack, int enabled );

FD_FN_PURE uint fd_pebble_round_id    ( fd_pebble_t const * pack );
FD_FN_PURE int  fd_pebble_sched_status( fd_pebble_t const * pack );

/* PEBBLE: fd_pebble_unchanged returns 1 if Pebble is enabled, the last
   call to fd_pebble_schedule_next_microblock scheduled nothing, its
   schedule_flags were schedule_flags, nothing that can make a pending
   transaction schedulable happened since, and total_cus would not
   change what that call found: capped by the CUs left in the block, as
   fd_pebble_schedule_next_microblock caps it, it is at least the capped
   total_cus of that call (any, if that call only pre-executed: a
   pre-execution blocks nothing it skips, so a smaller total_cus only
   skips more), and below the CU estimate of every transaction that call
   skipped for exceeding its own.  A call with total_cus and
   schedule_flags, on any bank tile, would then schedule nothing either,
   so the caller can skip it: fd_pebble_sched_status keeps returning
   what that call would return.  Inserting or deleting a transaction
   whose CU estimate exceeds every total_cus in that range is not a
   change: such a call skips it before looking at its accounts, so it
   blocks nothing there.  An insertion only narrows the range to below
   its CU estimate.

   fd_pebble_skipped_cus_min returns the smallest CU estimate of the
   transactions the last call to fd_pebble_schedule_next_microblock
   skipped for exceeding its capped total_cus, ULONG_MAX if none (it
   returned early, before looking at transactions, included).  If it
   skipped them all without looking at them, it is a lower bound of
   their CU estimates. */
FD_FN_PURE int
fd_pebble_unchanged( fd_pebble_t const * pack,
                          ulong             total_cus,
                          int               schedule_flags );

FD_FN_PURE ulong fd_pebble_skipped_cus_min( fd_pebble_t const * pack );

/* PEBBLE preexec: between rounds (in the gaps), the pending
   transactions are pre-executed.  With FD_PACK_SCHEDULE_PREEXEC, while
   no round is ongoing, fd_pebble_schedule_next_microblock schedules one
   alone in a microblock, not subject to round-locks, without the rule
   that a transaction conflicting with a higher priority one skipped in
   the same scan is not scheduled (it changes no account data), looking
   at the parked transactions too, if it scheduled nothing else.  Execle
   commits it as usual, unless it succeeded and changed the data of an
   account: it then reverts it.  It is not pre-executed again in the
   slot until an account it references changes its data: in each later
   gap meanwhile, it counts as reverted again.  The other transactions
   writing the accounts it would have changed can still be
   pre-executed.  The transaction stays in pack until its microblock
   completes: fd_pebble_preexec_complete must be called for every
   microblock completion of bank_tile (it is a no-op if bank_tile had no
   pre-executed transaction in flight), even after fd_pebble_end_block,
   with reverted 1 if execle reverted it, and before the next
   fd_pebble_auction_begin.  A transaction that was not reverted is
   deleted, a reverted one is pending again.  Returns 1 if bank_tile had
   a pre-executed transaction in flight.

   fd_pebble_preexec_inflight returns 1 if bank_tile has a pre-executed
   transaction in flight. */

int fd_pebble_preexec_complete( fd_pebble_t * pack, ulong bank_tile, int reverted );

FD_FN_PURE int fd_pebble_preexec_inflight( fd_pebble_t const * pack, ulong bank_tile );

/* PEBBLE preexec: fd_pebble_preexec_set_deadline sets the deadline of
   the next pre-execution scans: the total_cus passed is the largest CU
   estimate of a transaction expected to be done pre-executing in time,
   which shrinks while a long scan goes.  Every 16 transactions it looks
   at, a scan lowers its CU limit to (deadline_tick-fd_tickcount())
   times cus_per_tick if smaller (deadline_tick is the tick count past
   which nothing is expected to be done in time, cus_per_tick the CUs
   pre-executed per tick), and stops once the limit is below the CU
   estimate of every pending transaction, as nothing could be scheduled
   anymore: it then skipped them all for their CU estimate (see
   fd_pebble_skipped_cus_min).  A pre-execution blocks nothing it skips,
   so a scan with a smaller limit only skips more, as far as
   fd_pebble_unchanged is concerned.  deadline_tick LONG_MAX for no
   deadline, the default. */

void
fd_pebble_preexec_set_deadline( fd_pebble_t * pack,
                                long        deadline_tick,
                                double      cus_per_tick );

/* PEBBLE park: parking comes with Pebble (fd_pebble_set_enabled enables
   or disables both).

   During a scan, a transaction that conflicts with a pending
   transaction of higher priority (one writes an account the other
   references) is never scheduled: the higher
   priority one is either scheduled first by the same scan, so the
   accounts are in use, or skipped, and its accounts are then blocked
   for the rest of the scan.  With parking, such dominated transactions
   are kept out of the pending treap, in a parked treap, and a scan
   mostly looks at the others: a transaction writing an account is
   parked as soon as a pending one of higher priority references it, a
   transaction reading an account once it is known to be below a
   pending writer of higher priority, when it is inserted or when a
   scan skips it because of that writer.  A parked transaction returns
   to the pending treap when no transaction of higher priority it
   conflicts with is pending anymore.  The parking work is O(1)
   amortized per account of a transaction entering or leaving the
   pending transactions, however many transactions reference that
   account.  The transactions scheduled are the same as without
   parking, see fd_pebble_schedule_impl for the cases where a scan looks
   at the parked transactions too.  Inserting a transaction that is
   parked right away and parks no other one, or parking the
   transactions a scan skipped, doesn't count as a change for
   fd_pebble_unchanged.

   fd_pebble_park_stats returns counters of the parking work, valid for
   the lifetime of the pack object:
   - parked: transactions currently parked,
   - parks, unparks: moves from pending to parked and back (inserting
     a transaction in parked counts as a park),
   - restarts: scans done again, looking at the parked transactions
     too, because one exceeded a write cost or the allocation left
     (one per fd_pebble_schedule_next_microblock at most),
   - full_scans: scans that also looked at the parked transactions,
   - full_considered: parked transactions looked at by them,
   - candidates: parked transactions found not dominated anymore after
     a transaction left the orderings,
   - walk_nodes: account ordering nodes visited to find what a
     transaction parks or unparks,
   - lazy: transactions parked after a scan skipped them because of a
     pending writer of higher priority (also counted in parks).

   fd_pebble_set_park_for_tests disables (enabled 0) or enables parking
   again with Pebble enabled, while pack holds no transaction.  Only
   tests use it, to check that the same transactions are scheduled
   with and without parking. */

typedef struct {
  ulong parked;
  ulong parks;
  ulong unparks;
  ulong restarts;
  ulong full_scans;
  ulong full_considered;
  ulong candidates;
  ulong walk_nodes;
  ulong lazy;
} fd_pebble_park_stats_t;

void                                     fd_pebble_set_park_for_tests( fd_pebble_t * pack, int enabled );
FD_FN_CONST fd_pebble_park_stats_t const * fd_pebble_park_stats        ( fd_pebble_t const * pack );

/* PEBBLE one round: fd_pebble_round_begin_block tells pack that it is
   about to build a block.  Must be called for each block, not during a
   round.  follows is 1 if this block is built on the last one pack
   built, 0 if another leader's block came in between, or if the last
   block was abandoned.

   If follows is 0, the transactions waiting for the next round to run
   (the ones reading FD_PACK_PEBBLE_ONE_ROUND_ACCT or a round account)
   wanted the round that follows the last one of that block: they are
   dropped, and no transaction can name the last marker anymore.  The
   ones reading FD_PACK_PEBBLE_FIRST_ROUND_ACCT take part in the next
   round to run.  If follows is 1, it is the opposite: the former take
   part in the next round to run, and the latter are dropped. */
void
fd_pebble_round_begin_block( fd_pebble_t * pack,
                             int         follows );

/* PEBBLE round marker: fd_pebble_marker_reserve charges the write cost
   of payer, the fee payer of the markers, with cost CUs: the cost of
   all the markers the block can carry.  It must be called once for each
   block that carries markers, before any of its transactions is
   scheduled.  Any transaction can write-lock payer and take a part of
   its write cost limit.  With the share of the markers charged up
   front, these transactions are held to what is left of the limit, and
   no marker takes the account past it: fd_pebble_marker_schedule checks
   no write cost and charges none.  fd_pebble_end_block drops the
   reserve. */
void fd_pebble_marker_reserve( fd_pebble_t            * pack,
                               fd_acct_addr_t const * payer,
                               ulong                  cost );

/* PEBBLE round marker: fd_pebble_marker_schedule accounts for the
   marker of the ongoing round (see fd_pack_round_marker.h), which the
   caller is about to send to bank_tile, alone in a microblock.  It must
   be called at the start of the round, before any transaction of the
   round is scheduled, while bank_tile has no microblock outstanding.
   payer is the fee payer of the marker, its only writable account, cost
   its cost in CUs, payload_sz its size in bytes and token the token of
   its round account.

   On success, returns 1: the round runs, and until the next round runs
   a transaction reading the round account of this token is accepted, to
   take part in that next round only.  The block is charged the
   microblock, payer is write-locked by bank_tile, so that no
   transaction that references it is scheduled while the marker
   executes.  The write cost of payer is not changed: it counts the
   marker since fd_pebble_marker_reserve, which must have been called
   for this block.  The caller releases the lock with
   fd_pebble_microblock_complete once bank_tile is done, after applying
   its rebate, as for any microblock.  The round account of the marker
   is not tracked: pack rejects the transactions that write one, so
   reading one never conflicts (see fd_pebble_unwritable.h).

   Returns 0, and changes nothing, if the marker would be useless or
   cannot be scheduled: no transaction is pending, the block has no room
   left for the marker followed by the smallest pending transaction, or
   payer is in use.  The round should then schedule nothing: it did not
   run, and the transactions waiting for the next round to run still
   do. */
int fd_pebble_marker_schedule( fd_pebble_t            * pack,
                               ulong                  bank_tile,
                               fd_acct_addr_t const * payer,
                               ulong                  cost,
                               ulong                  payload_sz,
                               ulong                  token );

/* PEBBLE: fd_pebble_consume_data_bytes counts sz more bytes against the
   data limit of the block, even past the limit, which then stops
   scheduling until rebates bring the count back under it.  Used to
   account for the padding of the batches shred flushes at the end of
   rounds. */
void fd_pebble_consume_data_bytes( fd_pebble_t * pack, ulong sz );

/* PEBBLE: fd_pebble_set_data_bytes_limit sets the data limit of the
   block, max_data_bytes_per_block of fd_pebble_set_block_limits, and
   leaves the other limits as they are.  A limit below what the block
   already consumed stops scheduling until rebates bring the count
   back under it.  Used to follow what shred reports of the block (see
   fd_pack_flush_report_t).  Unlike fd_pebble_set_block_limits, it is a
   change for fd_pebble_unchanged only if the bytes left in the
   block could keep a transaction from being scheduled, before or
   after. */
void fd_pebble_set_data_bytes_limit( fd_pebble_t * pack, ulong max_data_bytes_per_block );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_pack_fd_pebble_h */
