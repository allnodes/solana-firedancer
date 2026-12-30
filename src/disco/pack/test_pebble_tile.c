#include "fd_pebble_tile.c"

/* Tests the decisions taken by the pack tile when a Pebble auction
   stops or is canceled near the end of a slot, see the comment at the
   top of fd_pebble_tile.c, and when the slot switches parent (fast
   leader handover).  Only the paths that don't publish (no flush
   request, no message to motor) are exercised, so no stem is needed.
   A local fseq stands for the one shred acknowledges flushes in.
   test_marker is the exception: it publishes round markers through a
   stem of its own. */

#define PACK_DEPTH (128UL)
#define EXECLE_CNT (4UL)

static uchar pack_scratch[ 1UL<<26 ] __attribute__((aligned(128)));

#define MS (1000L*1000L)

static uchar metrics_scratch[ FD_METRICS_FOOTPRINT( 0 ) ] __attribute__((aligned(FD_METRICS_ALIGN)));

static ulong flush_fseq_mem[ FD_FSEQ_FOOTPRINT/sizeof(ulong) ] __attribute__((aligned(FD_FSEQ_ALIGN)));

static fd_pack_ctx_t ctx[1];

/* The auction metrics count the rounds, see pebble_auction_end_condition */

static ulong
ended( ulong idx ) {
  return ctx->auction_ended[ idx ];
}

/* slot_data_limit sets the data limit of the slot as became leader
   does, for a slot of shreds data shreds. */

static void
slot_data_limit( ulong shreds ) {
  ctx->limits.slot_max_data_shreds = shreds;
  ctx->slot_max_data               = fd_ulong_sat_sub( fd_pebble_shred_batch_pack_data_max( shreds, MAX_ENTRY_SZ ), FD_SHREDDER_CHAINED_FEC_SET_PAYLOAD_SZ );
  fd_pebble_set_data_bytes_limit( ctx->pack, ctx->slot_max_data );
}

/* reset prepares ctx for an auction in slot, which starts at 0 and
   ends at 100 ms, and starts one. */

static void
reset( ulong slot,
       ulong max_cost ) {
  pebble_slot_reset( ctx );
  fd_pebble_end_block( ctx->pack );
  ctx->leader_slot             = slot;
  ctx->slot_prefix_data        = 0UL;
  ctx->slot_start_ns           = 0L;
  ctx->slot_end_ns             = 100L*MS;
  ctx->auction_delay_ns        = 5L*MS;
  ctx->auction_max_duration_ns = 4L*MS;
  ctx->limits.slot_max_cost    = max_cost;
  ctx->auction_end_cu          = 1UL;
  ctx->auction_deadline_ns     = 10L*MS;
  slot_data_limit( FD_SHRED_BLK_MAX );
  fd_pebble_auction_begin( ctx->pack );
}

/* flush_ack acknowledges the flush of round_id as shred does: after a
   report of what the slot took.  Here the header of the block only,
   which leaves the data limit as it is. */

static void
flush_ack( uint round_id,
           long ts_ns ) {
  fd_pack_flush_report_publish( ctx->flush_fseq, ctx->leader_slot, round_id, 32UL, 0UL );
  fd_fseq_update( ctx->flush_fseq, fd_pack_flush_ack( round_id, ts_ns ) );
}

/* The flush, if any, is assumed acknowledged at once */

static void
test_is_last( void ) {
  /* Not the last slot of the window: a 1 ms margin */
  reset( 0UL, 1000UL );
  FD_TEST( !pebble_last_slot( ctx ) );
  FD_TEST( !pebble_is_last_round( ctx, 94L*MS ) ); /* 94+5+1 = 100 */
  FD_TEST(  pebble_is_last_round( ctx, 94L*MS+1L ) );

  /* Last slot of the window: no margin */
  reset( FD_EPOCH_SLOTS_PER_ROTATION-1UL, 1000UL );
  FD_TEST( pebble_last_slot( ctx ) );
  FD_TEST( !pebble_is_last_round( ctx, 95L*MS ) );
  FD_TEST(  pebble_is_last_round( ctx, 95L*MS+1L ) );
}

static void
test_stop( void ) {
  /* Not the last auction: it ends, and the next one is scheduled */
  reset( 0UL, 1000UL );
  ulong c = ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_TARGET_CU_IDX );
  pebble_auction_end_condition( ctx, NULL, 50L*MS, PEBBLE_END_COND_TARGET_CU );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) && !ctx->auction_last && !ctx->end_slot );
  FD_TEST( ctx->next_auction_ns==55L*MS );
  FD_TEST( ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_TARGET_CU_IDX )==c+1UL );

  /* Last, on its target, block not full: continues with the full block
     as target.  Then its max duration ends the slot. */
  reset( 0UL, 1000UL );
  pebble_auction_end_condition( ctx, NULL, 95L*MS, PEBBLE_END_COND_TARGET_CU );
  FD_TEST( fd_pebble_auction_running( ctx->pack ) && ctx->auction_last && !ctx->end_slot );
  FD_TEST( ctx->auction_end_cu==1000UL );
  c = ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_MAX_DURATION_SLOT_END_IDX );
  pebble_auction_end_condition( ctx, NULL, 96L*MS, PEBBLE_END_COND_MAX_DURATION );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) && ctx->end_slot && ctx->next_auction_ns==LONG_MAX );
  FD_TEST( ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_MAX_DURATION_SLOT_END_IDX )==c+1UL );

  /* Last, on its target, block full: ends the slot */
  reset( 0UL, 0UL );
  c = ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_TARGET_CU_SLOT_END_IDX );
  pebble_auction_end_condition( ctx, NULL, 95L*MS, PEBBLE_END_COND_TARGET_CU );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) && ctx->end_slot );
  FD_TEST( ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_TARGET_CU_SLOT_END_IDX )==c+1UL );

  /* Last, no more transactions: ends the slot */
  reset( 0UL, 1000UL );
  c = ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_EXHAUSTED_SLOT_END_IDX );
  pebble_auction_end_condition( ctx, NULL, 95L*MS, PEBBLE_END_COND_EXHAUSTED );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) && ctx->end_slot );
  FD_TEST( ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_EXHAUSTED_SLOT_END_IDX )==c+1UL );

  /* Last slot of the window: the max duration doesn't end the auction
     nor the slot.  Running out of transactions ends the auction only:
     the rest of the block is pre-executed until the slot ends.  A full
     block ends both. */
  reset( FD_EPOCH_SLOTS_PER_ROTATION-1UL, 1000UL );
  pebble_auction_end_condition( ctx, NULL, 96L*MS, PEBBLE_END_COND_MAX_DURATION );
  FD_TEST( fd_pebble_auction_running( ctx->pack ) && ctx->auction_last && !ctx->end_slot );
  FD_TEST( ctx->auction_deadline_ns==LONG_MAX );
  pebble_auction_end_condition( ctx, NULL, 97L*MS, PEBBLE_END_COND_TARGET_CU );
  FD_TEST( fd_pebble_auction_running( ctx->pack ) && !ctx->end_slot ); /* block not full */
  c = ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_EXHAUSTED_IDX );
  pebble_auction_end_condition( ctx, NULL, 98L*MS, PEBBLE_END_COND_EXHAUSTED );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) && !ctx->end_slot && ctx->next_auction_ns==100L*MS );
  FD_TEST( ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_EXHAUSTED_IDX )==c+1UL );
  FD_TEST( pebble_preexec_budget( ctx, 98L*MS )==1000UL );
  pebble_auction_poll( ctx, 100L*MS-1L );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) && !ctx->end_slot );

  reset( FD_EPOCH_SLOTS_PER_ROTATION-1UL, 0UL );
  c = ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_TARGET_CU_SLOT_END_IDX );
  pebble_auction_end_condition( ctx, NULL, 98L*MS, PEBBLE_END_COND_TARGET_CU );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) && ctx->end_slot );
  FD_TEST( ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_TARGET_CU_SLOT_END_IDX )==c+1UL );

  /* An auction ongoing when the slot ends is counted as SlotEnd, the
     reason of the auction strategy */
  reset( 0UL, 1000UL );
  c = ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX );
  pebble_end_auction_at_slot_end( ctx );
  FD_TEST( ended( FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX )==c+1UL );
  fd_pebble_end_block( ctx->pack );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) );

  /* In the last slot of the window, a time that is the last auction
     with the margin is not without it */
  reset( FD_EPOCH_SLOTS_PER_ROTATION-1UL, 1000UL );
  pebble_auction_end_condition( ctx, NULL, 94L*MS+MS/2L, PEBBLE_END_COND_MAX_DURATION );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) && !ctx->auction_last && !ctx->end_slot );
}

static void
test_cancel( void ) {
  /* The block already consumed the target (0 here): canceled and
     rescheduled, unless it is the last auction, in which case a full
     block ends the slot */
  reset( 0UL, 0UL );
  fd_pebble_auction_end( ctx->pack );
  ctx->next_auction_ns = 50L*MS;
  ulong c = ctx->auction_cancelled;
  pebble_auction_poll( ctx, 50L*MS );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) && !ctx->end_slot && ctx->next_auction_ns==55L*MS );
  FD_TEST( ctx->auction_cancelled==c+1UL );

  ctx->next_auction_ns = 96L*MS;
  pebble_auction_poll( ctx, 96L*MS );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) && ctx->end_slot && ctx->next_auction_ns==LONG_MAX );
  FD_TEST( ctx->auction_cancelled==c+2UL );
  FD_TEST( prevent_park( ctx ) );

  /* Not canceled: starts with the linear target, 1000 CUs at 94 ms
     (see test_target) */
  reset( 0UL, 1000UL );
  fd_pebble_auction_end( ctx->pack );
  ctx->next_auction_ns = 45L*MS;
  pebble_auction_poll( ctx, 45L*MS );
  FD_TEST( fd_pebble_auction_running( ctx->pack ) && !ctx->auction_last );
  FD_TEST( ctx->auction_end_cu==531UL && ctx->auction_deadline_ns==49L*MS ); /* 1000*50/94 */
}

/* The CU target is proportional to the time elapsed in the slot, and
   reaches the full block at the earliest time the slot can end: except
   in the last slot of the window, auction_delay_ns plus
   LAST_AUCTION_MARGIN_NS (6 ms here) before its end, when a round
   ending is the last (see test_is_last). */

static void
test_target( void ) {
  reset( 0UL, 94000UL );
  FD_TEST( pebble_target( ctx, -1L*MS       )==0UL     );
  FD_TEST( pebble_target( ctx, 47L*MS       )==47000UL );
  FD_TEST( pebble_target( ctx, 94L*MS-1000L )==93999UL );
  FD_TEST( pebble_target( ctx, 94L*MS       )==94000UL );
  FD_TEST( pebble_target( ctx, 100L*MS      )==94000UL );
  FD_TEST( !pebble_is_last_round( ctx, 94L*MS ) && pebble_is_last_round( ctx, 94L*MS+1L ) );

  /* Last slot of the window: it only ends early once the block is
     full */
  reset( FD_EPOCH_SLOTS_PER_ROTATION-1UL, 100000UL );
  FD_TEST( pebble_target( ctx, 47L*MS       )==47000UL  );
  FD_TEST( pebble_target( ctx, 94L*MS       )==94000UL  );
  FD_TEST( pebble_target( ctx, 100L*MS      )==100000UL );

  /* A slot shorter than the margin: the full block at once */
  reset( 0UL, 1000UL );
  ctx->slot_end_ns = 5L*MS;
  FD_TEST( pebble_target( ctx, 0L )==0UL    );
  FD_TEST( pebble_target( ctx, 1L )==1000UL );
  fd_pebble_auction_end( ctx->pack );
}

/* An auction is exhausted once the last scan found nothing to
   schedule and no microblock is in flight, pre-executed ones included:
   their completion may make a skipped transaction schedulable. */

static void
test_exhausted( void ) {
  reset( 0UL, 1000UL );
  static fd_txn_e_t out[ MAX_TXN_PER_MICROBLOCK ];
  FD_TEST( !fd_pebble_schedule_next_microblock( ctx->pack, CUS_PER_MICROBLOCK, 0UL, FD_PACK_SCHEDULE_TXN, out ) );
  FD_TEST( fd_pebble_sched_status( ctx->pack )==FD_PACK_PEBBLE_SCHED_STATUS_EXHAUSTED );
  FD_TEST( pebble_auction_exhausted( ctx ) );

  /* A microblock in flight on execle 2, auctioned or not */
  ctx->execle_idle_bitset &= ~(1UL<<2);
  FD_TEST( !pebble_auction_exhausted( ctx ) );
  ctx->execle_idle_bitset |= 1UL<<2;

  /* No auctioned transaction was looked at */
  FD_TEST( !fd_pebble_schedule_next_microblock( ctx->pack, CUS_PER_MICROBLOCK, 0UL, 0, out ) );
  FD_TEST( !pebble_auction_exhausted( ctx ) );

  fd_pebble_auction_end( ctx->pack );
  FD_TEST( !pebble_auction_exhausted( ctx ) );
}

/* PEBBLE preexec: how long a pre-execution takes is learned from the
   pre-executed microblocks: the ones that executed something update
   the time per CU, the others the floor. */

static int
near( double x,
      double y ) {
  return x-y<1e-6 && y-x<1e-6;
}

static void
test_preexec_learn( void ) {
  pebble_preexec_model_init( ctx );
  FD_TEST( pebble_preexec_ns_per_cu( ctx )==5. && ctx->preexec_floor_ns==50000. );

  /* A sample moves an average by 1/64 of its difference */
  pebble_preexec_learn( ctx, 30000UL, 0UL );
  FD_TEST( ctx->preexec_floor_ns==50000.-20000./64. );
  FD_TEST( pebble_preexec_ns_per_cu( ctx )==5. );
  pebble_preexec_learn( ctx, 1500000UL, 200000UL );
  FD_TEST( ctx->preexec_ema_ns ==500000.+1000000./64. );
  FD_TEST( ctx->preexec_ema_cus==100000.+ 100000./64. );
  FD_TEST( ctx->preexec_floor_ns==50000.-20000./64. );

  /* Converges */
  for( ulong i=0UL; i<2000UL; i++ ) pebble_preexec_learn( ctx, 1000000UL, 100000UL );
  FD_TEST( near( pebble_preexec_ns_per_cu( ctx ), 10. ) );
  for( ulong i=0UL; i<2000UL; i++ ) pebble_preexec_learn( ctx, 40000UL, 0UL );
  FD_TEST( near( ctx->preexec_floor_ns, 40000. ) );

  /* A sample counts for 10 ms at most */
  double ema_ns = ctx->preexec_ema_ns;
  pebble_preexec_learn( ctx, ULONG_MAX, 100000UL );
  FD_TEST( ctx->preexec_ema_ns==ema_ns+(1e7-ema_ns)/64. );
  double floor_ns = ctx->preexec_floor_ns;
  pebble_preexec_learn( ctx, 1UL<<40, 0UL );
  FD_TEST( ctx->preexec_floor_ns==floor_ns+(1e7-floor_ns)/64. );

  pebble_preexec_model_init( ctx );
}

/* PEBBLE preexec: pending transactions are pre-executed between
   auctions, until the start of the next one, as long as the CUs
   consumed, counting the estimates of the microblocks in flight, stay
   within the target it would have at its start without its lookahead
   (1 CU/us here: 94000 CUs over the 94 ms from the start of the slot to
   its earliest end, see test_target), and only the transactions
   expected to be done by that start (50 us plus 5 ns per CU at first):
   the budget is the smaller of the CUs left and of that time cap. */

static void
consume( ulong cus ) {
  fd_pack_rebate_t rebate[1] = {0};
  rebate->total_consumed = (uint)cus;
  fd_pebble_rebate_cus( ctx->pack, rebate );
}

static void
test_preexec_budget( void ) {
  /* Next auction at 50 ms */
  reset( 0UL, 94000UL );
  fd_pebble_auction_end( ctx->pack );
  pebble_schedule_round( ctx, 50L*MS );
  FD_TEST( pebble_preexec_budget( ctx, 10L*MS    )==50000UL );
  FD_TEST( pebble_preexec_budget( ctx, 50L*MS-1L )==0UL     ); /* no time left */
  FD_TEST( pebble_preexec_budget( ctx, 50L*MS    )==0UL     );

  /* The time cap */
  FD_TEST( pebble_preexec_time_cap( ctx, 50L*MS, 50L*MS-50000L  )==0UL      );
  FD_TEST( pebble_preexec_time_cap( ctx, 50L*MS, 50L*MS-50005L  )==1UL      );
  FD_TEST( pebble_preexec_time_cap( ctx, 50L*MS, 50L*MS-100000L )==10000UL  );
  FD_TEST( pebble_preexec_time_cap( ctx, 50L*MS, 50L*MS+1L      )==0UL      );
  FD_TEST( pebble_preexec_time_cap( ctx, LONG_MAX, 0L           )==ULONG_MAX );
  FD_TEST( pebble_preexec_budget( ctx, 50L*MS-100000L )==10000UL  );
  FD_TEST( pebble_preexec_budget( ctx, 50L*MS-300000L )==50000UL  ); /* both */
  FD_TEST( pebble_preexec_budget( ctx, 50L*MS-300005L )==50000UL  ); /* the CUs left */
  FD_TEST( pebble_preexec_budget( ctx, 50L*MS-299995L )==49999UL  ); /* the time cap */
  /* Learned: 10 ns per CU after 40 us */
  ctx->preexec_ema_ns   = 1e6;
  ctx->preexec_ema_cus  = 1e5;
  ctx->preexec_floor_ns = 4e4;
  FD_TEST( pebble_preexec_budget( ctx, 50L*MS-140000L )==10000UL );
  FD_TEST( pebble_preexec_budget( ctx, 50L*MS-40000L  )==0UL     );
  pebble_preexec_model_init( ctx );

  consume( 49999UL );
  FD_TEST( pebble_preexec_budget( ctx, 10L*MS )==1UL );
  consume( 1UL );
  FD_TEST( pebble_preexec_budget( ctx, 10L*MS )==0UL );

  /* Waiting for a flush: the ack assumed to come now, the start 5 ms
     later */
  reset( 0UL, 94000UL );
  fd_pebble_auction_end( ctx->pack );
  ctx->next_auction_ns = LONG_MAX;
  ctx->flush_round_id  = 1U;
  consume( 24999UL );
  FD_TEST( pebble_preexec_budget( ctx, 20L*MS )==1UL );
  consume( 1UL );
  FD_TEST( pebble_preexec_budget( ctx, 20L*MS )==0UL );
  FD_TEST( pebble_preexec_budget( ctx, 20L*MS+MS/100L )==10UL ); /* 10 more CUs */
  /* Done within the 5 ms to the start: 4950 CUs at 1 us per CU */
  ctx->preexec_ema_ns   = 1e8;
  ctx->preexec_ema_cus  = 1e5;
  FD_TEST( pebble_preexec_budget( ctx, 20L*MS+MS )==1000UL );
  FD_TEST( pebble_preexec_budget( ctx, 30L*MS    )==4950UL );
  pebble_preexec_model_init( ctx );

  /* No next auction in this slot */
  ctx->flush_round_id = 0U;
  FD_TEST( pebble_preexec_budget( ctx, 20L*MS )==0UL );

  /* A next auction after the earliest end of the slot: the full
     block */
  reset( 0UL, 94000UL );
  fd_pebble_auction_end( ctx->pack );
  pebble_schedule_round( ctx, 96L*MS );
  consume( 93999UL );
  FD_TEST( pebble_preexec_budget( ctx, 90L*MS )==1UL );
  consume( 1UL );
  FD_TEST( pebble_preexec_budget( ctx, 90L*MS )==0UL );
  pebble_schedule_round( ctx, 120L*MS );
  FD_TEST( pebble_preexec_budget( ctx, 90L*MS )==0UL );

  /* Last slot of the window: until its end */
  reset( FD_EPOCH_SLOTS_PER_ROTATION-1UL, 100000UL );
  fd_pebble_auction_end( ctx->pack );
  pebble_schedule_round( ctx, 96L*MS );
  FD_TEST( pebble_preexec_budget( ctx, 90L*MS )==96000UL );
  pebble_schedule_round( ctx, 120L*MS );
  FD_TEST( pebble_preexec_budget( ctx, 90L*MS )==100000UL );
  fd_pebble_end_block( ctx->pack );
}

/* While waiting for shred to acknowledge a flush, the ack is assumed to
   come now: except in the last slot of the window, the slot ends once
   the next auction could not last 1 ms even so.  wait_flush ends the
   auction started by reset, which flushed its last microblock, and
   returns its round id. */

static uint
wait_flush( void ) {
  fd_pebble_auction_end( ctx->pack );
  ctx->round_cnt           = 1U;
  ctx->flush_round_id      = fd_pebble_round_id( ctx->pack );
  ctx->flush_wait_start_ns = 90L*MS;
  ctx->next_auction_ns     = LONG_MAX;
  return ctx->flush_round_id;
}

static void
test_flush_ack( void ) {
  long now = 1796166618826249499L; /* a recent wallclock */
  ulong ack = fd_pack_flush_ack( 0x7FFFFFFFU, now-3000000L );
  FD_TEST( fd_pack_flush_ack_round_id( ack )==0x7FFFFFFFU );
  FD_TEST( fd_pack_flush_ack_ns( ack, now )==now-3000000L );
  ack = fd_pack_flush_ack( 1U, now );
  FD_TEST( fd_pack_flush_ack_round_id( ack )==1U );
  FD_TEST( fd_pack_flush_ack_ns( ack, now          )==now          );
  FD_TEST( fd_pack_flush_ack_ns( ack, now+(1L<<32)-1L )==now );
  FD_TEST( fd_pack_flush_ack_ns( ack, now+(1L<<32) )==now+(1L<<32) ); /* too old: read as sent now */
  /* Sent slightly after now (the clocks of the tiles differ): now */
  FD_TEST( fd_pack_flush_ack_ns( fd_pack_flush_ack( 1U, now+1000L ), now )==now );
}

static void
test_flush_wait( void ) {
  /* Acknowledged in time for an auction of 1 ms: it starts 5 ms after
     shred sent the flush */
  reset( 0UL, 1000UL );
  uint round_id = wait_flush();
  flush_ack( round_id-1U, 93L*MS ); /* an earlier flush */
  pebble_auction_poll( ctx, 94L*MS );
  FD_TEST( ctx->flush_round_id==round_id && !ctx->end_slot && ctx->next_auction_ns==LONG_MAX );
  FD_TEST( pebble_preexec_budget( ctx, 94L*MS )==1000UL ); /* start assumed at 99 ms, after the earliest end */
  flush_ack( round_id, 94L*MS );
  pebble_auction_poll( ctx, 94L*MS );
  FD_TEST( !ctx->flush_round_id && !ctx->end_slot && ctx->next_auction_ns==99L*MS );

  /* Seen 2 ms after it was sent: the start is still 5 ms after it */
  reset( 0UL, 1000UL );
  round_id = wait_flush();
  flush_ack( round_id, 92L*MS );
  pebble_auction_poll( ctx, 94L*MS );
  FD_TEST( !ctx->flush_round_id && !ctx->end_slot && ctx->next_auction_ns==97L*MS );

  /* Seen more than 5 ms after it was sent: the round starts now */
  reset( 0UL, 1000UL );
  round_id = wait_flush();
  flush_ack( round_id, 85L*MS );
  pebble_auction_poll( ctx, 94L*MS );
  FD_TEST( !ctx->flush_round_id && !ctx->end_slot && ctx->next_auction_ns==94L*MS );
  FD_TEST( fd_pebble_auction_running( ctx->pack ) );
  fd_pebble_auction_end( ctx->pack );

  /* Sent slightly after now, as the clocks differ: sent now */
  reset( 0UL, 1000UL );
  round_id = wait_flush();
  flush_ack( round_id, 94L*MS+1000L );
  pebble_auction_poll( ctx, 94L*MS );
  FD_TEST( !ctx->flush_round_id && !ctx->end_slot && ctx->next_auction_ns==99L*MS );

  /* Not acknowledged in time, or too late: the slot ends */
  reset( 0UL, 1000UL );
  wait_flush();
  pebble_auction_poll( ctx, 94L*MS+1L );
  FD_TEST( ctx->end_slot && ctx->next_auction_ns==LONG_MAX );

  reset( 0UL, 1000UL );
  round_id = wait_flush();
  flush_ack( round_id, 94L*MS+1L );
  pebble_auction_poll( ctx, 94L*MS+1L );
  FD_TEST( ctx->end_slot && ctx->next_auction_ns==LONG_MAX );

  /* Seen too late for an auction of 1 ms, but sent in time: it starts
     5 ms after it was sent */
  reset( 0UL, 1000UL );
  round_id = wait_flush();
  flush_ack( round_id, 93L*MS );
  pebble_auction_poll( ctx, 94L*MS+1L );
  FD_TEST( !ctx->flush_round_id && !ctx->end_slot && ctx->next_auction_ns==98L*MS );

  /* Round ids wrap from 2^31-1 to 1: the ack of the round before the
     wrap is not the one of the round after it */
  FD_TEST(  fd_pack_round_before( 0x7FFFFFFEU, 0x7FFFFFFFU ) );
  FD_TEST(  fd_pack_round_before( 0x7FFFFFFFU, 1U          ) );
  FD_TEST( !fd_pack_round_before( 1U,          0x7FFFFFFFU ) );
  FD_TEST( !fd_pack_round_before( 1U,          1U          ) );
  reset( 0UL, 1000UL );
  wait_flush();
  ctx->flush_round_id = 1U;
  flush_ack( 0x7FFFFFFFU, 50L*MS );
  pebble_auction_poll( ctx, 50L*MS );
  FD_TEST( ctx->flush_round_id==1U && ctx->next_auction_ns==LONG_MAX );
  flush_ack( 1U, 50L*MS );
  pebble_auction_poll( ctx, 50L*MS );
  FD_TEST( !ctx->flush_round_id && ctx->next_auction_ns==55L*MS );

  /* Last slot of the window: the slot does not end, and once no
     auction can start before its end, the rest of the block is
     pre-executed */
  reset( FD_EPOCH_SLOTS_PER_ROTATION-1UL, 1000UL );
  round_id = wait_flush();
  pebble_auction_poll( ctx, 96L*MS );
  FD_TEST( ctx->flush_round_id==round_id && !ctx->end_slot );
  FD_TEST( pebble_preexec_budget( ctx, 96L*MS )==1000UL );
  flush_ack( round_id, 96L*MS );
  pebble_auction_poll( ctx, 96L*MS );
  FD_TEST( !ctx->flush_round_id && !ctx->end_slot && ctx->next_auction_ns==101L*MS );
  pebble_auction_poll( ctx, 99L*MS );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) );
  FD_TEST( pebble_preexec_budget( ctx, 99L*MS )==1000UL );
  fd_pebble_end_block( ctx->pack );
}

/* While leader, pack reads for no longer than the last scan took, at
   least one frag, and leaves the transactions on resolv_pack while a
   round is ongoing. */

static void
test_before_frag( void ) {
  ctx->in_kind[ 0 ] = (int)IN_KIND_RESOLV;
  ctx->in_kind[ 1 ] = (int)IN_KIND_REPLAY;
  ulong const RS = REPLAY_SIG_TXN_EXECUTED; /* one pack reads */

  /* Not leader: everything is read */
  reset( 0UL, 1000UL );
  ctx->leader_slot     = ULONG_MAX;
  ctx->last_scan_ticks = 0L;
  ctx->read_start      = 1L;
  FD_TEST( !before_frag( ctx, 0UL, 0UL, 0UL ) && !before_frag( ctx, 1UL, 0UL, RS ) );

  /* A round is ongoing: not resolv_pack */
  reset( 0UL, 1000UL );
  FD_TEST( fd_pebble_auction_running( ctx->pack ) );
  ctx->last_scan_ticks = LONG_MAX;
  FD_TEST( before_frag( ctx, 0UL, 0UL, 0UL )==-1 );
  FD_TEST( ctx->read_start==LONG_MAX ); /* opens no read window */
  FD_TEST( !before_frag( ctx, 1UL, 0UL, RS ) );

  /* Between rounds, the last scan took no time: one frag, then a scan */
  fd_pebble_auction_end( ctx->pack );
  ctx->last_scan_ticks = 0L;
  ctx->read_start      = LONG_MAX;
  ctx->skip_cnt        = 1L;
  FD_TEST( !before_frag( ctx, 0UL, 0UL, 0UL ) && ctx->read_start!=LONG_MAX );
  FD_TEST( before_frag( ctx, 0UL, 0UL, 0UL )==-1 && ctx->skip_cnt==0L );
  FD_TEST( before_frag( ctx, 1UL, 0UL, RS )==-1 );

  /* The messages of replay that pack does not use are skipped */
  FD_TEST( before_frag( ctx, 1UL, 0UL, REPLAY_SIG_SLOT_COMPLETED )==1 );
  FD_TEST( before_frag( ctx, 1UL, 0UL, REPLAY_SIG_ROOT_ADVANCED  )==1 );

  /* Fast leader handover: while the end of the slot is held, or the
     slot switches parent, after_credit does not scan, so the read
     window would never close again: everything is read, the message
     of replay that ends the wait included. */
  ctx->slot_end_held = 1;
  FD_TEST( !before_frag( ctx, 1UL, 0UL, REPLAY_SIG_CONFIRM_PARENT ) && !before_frag( ctx, 0UL, 0UL, 0UL ) );
  ctx->slot_end_held = 0;
  FD_TEST( before_frag( ctx, 1UL, 0UL, REPLAY_SIG_CONFIRM_PARENT )==-1 ); /* the window is closed */
  ctx->parent_switch = FD_PACK_PARENT_SWITCH_DRAINING;
  FD_TEST( !before_frag( ctx, 1UL, 0UL, REPLAY_SIG_ABANDON_LEADER ) );
  ctx->parent_switch = FD_PACK_PARENT_SWITCH_DRAINED;
  FD_TEST( !before_frag( ctx, 1UL, 0UL, REPLAY_SIG_UPDATE_PARENT_BANK ) && !before_frag( ctx, 0UL, 0UL, 0UL ) );
  ctx->parent_switch = FD_PACK_PARENT_SWITCH_NONE;

  /* Within the time the last scan took */
  ctx->last_scan_ticks = LONG_MAX;
  ctx->read_start      = LONG_MAX;
  for( ulong i=0UL; i<10UL; i++ ) FD_TEST( !before_frag( ctx, i&1UL, 0UL, fd_ulong_if( i&1UL, RS, 0UL ) ) );
  fd_pebble_end_block( ctx->pack );
}

/* stem_model runs iter_cnt iterations of the stem loop of pack over
   polled_in_cnt links polled round robin, link 0 being resolv_pack
   with *resolv_cnt frags waiting, the others empty: after_credit
   (pebble_skip_scan, then a scan that schedules something, after which
   after_credit lets stem poll each link once), then a poll (before_frag
   and pebble_frag_read).  Returns the scan count, and in reads[ s ] the
   frags read after scan s, for s<scan count. */

static ulong
stem_model( ulong   iter_cnt,
            ulong * resolv_cnt,
            ulong * reads ) {
  ulong scan_cnt = 0UL;
  ulong in_seq   = 0UL;
  for( ulong it=0UL; it<iter_cnt; it++ ) {
    if( !pebble_skip_scan( ctx ) ) {
      reads[ scan_cnt++ ] = 0UL;
      ctx->skip_cnt = fd_long_max( ctx->skip_cnt, ctx->polled_in_cnt-1L );
    }
    if( !in_seq && *resolv_cnt && !before_frag( ctx, 0UL, 0UL, 0UL ) ) {
      (*resolv_cnt)--;
      if( scan_cnt ) reads[ scan_cnt-1UL ]++;
      pebble_frag_read( ctx );
    }
    in_seq = (in_seq+1UL) % (ulong)ctx->polled_in_cnt;
  }
  return scan_cnt;
}

/* After a scan, pack reads every frag waiting on resolv_pack within the
   time the scan took, polling the other links in between, before it
   scans again.  With no time, it reads one frag per scan. */

static void
test_read_window( void ) {
  ctx->in_kind[ 0 ] = (int)IN_KIND_RESOLV;
  for( ulong n=2UL; n<=4UL; n++ ) {
    reset( 0UL, 1000UL );
    fd_pebble_auction_end( ctx->pack );
    ctx->polled_in_cnt   = (long)n;
    ctx->skip_cnt        = 0L;
    ctx->read_start      = LONG_MAX;
    ctx->last_scan_ticks = LONG_MAX;
    ulong resolv_cnt = 20UL;
    ulong reads[ 64 ];
    ulong scan_cnt = stem_model( 25UL*n, &resolv_cnt, reads );
    FD_TEST( !resolv_cnt && scan_cnt>=2UL && reads[ 0 ]==20UL );
    for( ulong s=1UL; s<scan_cnt; s++ ) FD_TEST( !reads[ s ] );

    ctx->skip_cnt        = 0L;
    ctx->read_start      = LONG_MAX;
    ctx->last_scan_ticks = 0L;
    resolv_cnt = 5UL;
    scan_cnt = stem_model( 12UL*n, &resolv_cnt, reads );
    FD_TEST( !resolv_cnt && scan_cnt>=5UL );
    for( ulong s=0UL; s<5UL; s++ ) FD_TEST( reads[ s ]==1UL );
    fd_pebble_end_block( ctx->pack );
  }
  ctx->polled_in_cnt = 0L;
}

/* scans_before_park runs the stem loop of pack over polled_in_cnt empty
   links, from its current state, until it scans (returns 1) or parks
   (returns 0): stem may park once it polled every link in a row
   without reading a frag. */

static int
scans_before_park( void ) {
  for( long idle=1L;; idle++ ) {
    if( !pebble_skip_scan( ctx ) ) return 1;
    if( idle>=ctx->polled_in_cnt && !prevent_park( ctx ) ) return 0;
  }
}

/* While leader, pack does not park: after it read a frag, whatever the
   frag, it scans.  When not leader, pack parks once every execle is
   idle, even with calls of after_credit left to skip. */

static void
test_prevent_park( void ) {
  ctx->in_kind[ 0 ] = (int)IN_KIND_RESOLV;
  for( long n=1L; n<=8L; n++ ) {
    ctx->polled_in_cnt = n;

    /* Between rounds, then during one, a frag was read */
    for( int running=0; running<2; running++ ) {
      reset( 0UL, 1000UL );
      if( !running ) fd_pebble_auction_end( ctx->pack );
      ctx->skip_cnt = 0L;
      pebble_frag_read( ctx );
      FD_TEST( scans_before_park() );
      FD_TEST( ctx->skip_cnt<=0L && prevent_park( ctx ) ); /* nor after the scan */
    }

    /* Became leader with calls left to skip from the previous slot */
    reset( 0UL, 1000UL );
    fd_pebble_auction_end( ctx->pack );
    ctx->skip_cnt = n;
    FD_TEST( scans_before_park() );
    fd_pebble_end_block( ctx->pack );

    /* The slot is over: awake until every execle is idle */
    pebble_slot_reset( ctx );
    ctx->leader_slot = ULONG_MAX;
    for( ulong i=0UL; i<EXECLE_CNT; i++ ) {
      ctx->execle_idle_bitset = fd_ulong_mask_lsb( (int)EXECLE_CNT ) & ~(1UL<<i);
      FD_TEST( prevent_park( ctx ) );
    }
    ctx->execle_idle_bitset = fd_ulong_mask_lsb( (int)EXECLE_CNT );
    for( long skip=0L; skip<=n; skip++ ) {
      ctx->skip_cnt = skip;
      FD_TEST( !prevent_park( ctx ) );
    }
    FD_TEST( next_deadline( ctx )==LONG_MAX );
  }
  ctx->skip_cnt      = 0L;
  ctx->polled_in_cnt = 0L;
}

/* pack reads for no longer than the last scan took, nor past what
   after_credit has to do: the start of the next round, the deadline of
   the ongoing one, or the flush ack it waits for. */

static void
test_read_more( void ) {
  reset( 0UL, 1000UL );
  fd_pebble_auction_end( ctx->pack );
  ctx->read_start      = 1000L;
  ctx->last_scan_ticks = 500L;
  FD_TEST(  pebble_read_more( ctx, 1499L, 10L*MS ) );
  FD_TEST( !pebble_read_more( ctx, 1500L, 10L*MS ) );

  /* The next round is due */
  pebble_schedule_round( ctx, 20L*MS );
  FD_TEST(  pebble_read_more( ctx, 1200L, 20L*MS-1L ) );
  FD_TEST( !pebble_read_more( ctx, 1200L, 20L*MS    ) );

  /* The deadline of the ongoing round is due */
  fd_pebble_auction_begin( ctx->pack );
  ctx->auction_deadline_ns = 22L*MS;
  FD_TEST(  pebble_read_more( ctx, 1200L, 22L*MS-1L ) );
  FD_TEST( !pebble_read_more( ctx, 1200L, 22L*MS    ) );

  /* The flush ack arrived */
  uint round_id = wait_flush();
  FD_TEST(  pebble_read_more( ctx, 1200L, 23L*MS ) );
  flush_ack( round_id-1U, 23L*MS ); /* an earlier flush */
  FD_TEST(  pebble_read_more( ctx, 1200L, 23L*MS ) );
  flush_ack( round_id, 23L*MS );
  FD_TEST( !pebble_read_more( ctx, 1200L, 23L*MS ) );
  fd_pebble_end_block( ctx->pack );
}

/* An auction starts once every execle is idle, after its scheduled
   start, with its target and deadline from then.  Nothing is
   pre-executed while it waits. */

static void
test_start_wait_idle( void ) {
  reset( 0UL, 1000UL );
  fd_pebble_auction_end( ctx->pack );
  pebble_schedule_round( ctx, 45L*MS );

  /* A microblock in flight on execle 1 */
  ctx->execle_idle_bitset &= ~(1UL<<1);
  pebble_auction_poll( ctx, 45L*MS );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) );
  FD_TEST( !pebble_preexec_budget( ctx, 45L*MS ) );

  /* It completed: the auction starts */
  ctx->execle_idle_bitset |= 1UL<<1;
  pebble_auction_poll( ctx, 46L*MS );
  FD_TEST( fd_pebble_auction_running( ctx->pack ) );
  FD_TEST( ctx->auction_end_cu==542UL && ctx->auction_deadline_ns==50L*MS ); /* 1000*51/94 */
  fd_pebble_auction_end( ctx->pack );
}

/* The data limit of the slot follows what shred reports with the ack
   of a flush, see pebble_data_limit_update. */

#define FEC_SZ    FD_SHREDDER_CHAINED_FEC_SET_PAYLOAD_SZ
#define MIN_BATCH (FD_PEBBLE_SHRED_BATCH_WMARK_CHAINED-MAX_ENTRY_SZ)

static ulong
data_limit( void ) {
  fd_pack_limits_t limits[1];
  fd_pebble_get_block_limits( ctx->pack, NULL, limits );
  FD_TEST( limits->max_data_bytes_per_block==ctx->slot_max_data );
  return limits->max_data_bytes_per_block;
}

static ulong
data_used( void ) {
  fd_pack_limits_usage_t usage[1];
  fd_pebble_get_block_limits( ctx->pack, usage, NULL );
  return usage->block_data_bytes;
}

/* done_packing_check checks what the end of slot message tells the
   GUI and the telemetry: the entry bytes of the block without the
   charge of the flushes, and as their limit what the FEC sets of the
   slot hold, whatever the limit of pack became.  Returns that
   limit. */

static ulong
done_packing_check( ulong entry_sz ) {
  static fd_done_packing_t msg[1];
  ulong used  = data_used();
  ulong limit = data_limit();
  get_done_packing( ctx, msg, FD_PACK_END_SLOT_REASON_TIME );
  FD_TEST( msg->limits_usage->block_data_bytes==entry_sz );
  FD_TEST( msg->limits_usage->block_data_bytes==used-ctx->slot_flush_cnt*FEC_SZ );
  FD_TEST( msg->limits->max_data_bytes_per_block==( ctx->limits.slot_max_data_shreds/32UL )*FEC_SZ );
  FD_TEST( msg->limits_usage->block_data_bytes<msg->limits->max_data_bytes_per_block );
  FD_TEST( data_used()==used && data_limit()==limit ); /* pack itself is left as it is */
  return msg->limits->max_data_bytes_per_block;
}

/* schedule_bytes counts sz entry bytes as scheduled, rebate_bytes gives
   them back, as for transactions that did not land. */

static void
schedule_bytes( ulong sz ) {
  fd_pebble_consume_data_bytes( ctx->pack, sz );
}

static void
rebate_bytes( ulong sz ) {
  fd_pack_rebate_t rebate[1] = {0};
  rebate->data_bytes_rebate = sz;
  fd_pebble_rebate_cus( ctx->pack, rebate );
}

/* request_flush ends the ongoing round as one that scheduled
   something: its flush is requested and charged.  Returns its id. */

static uint
request_flush( void ) {
  uint round_id = wait_flush();
  ctx->flush_wait_start_ns = 0L;
  pebble_flush_charge( ctx );
  return round_id;
}

/* report_ack acknowledges the flush of round_id at 50 ms, with the
   given report, and lets pack see it: the next round is then scheduled
   at 55 ms. */

static void
report_ack( ulong slot,
            uint  round_id,
            ulong data_shred_cnt,
            ulong entry_sz ) {
  fd_pack_flush_report_publish( ctx->flush_fseq, slot, round_id, data_shred_cnt, entry_sz );
  fd_fseq_update( ctx->flush_fseq, fd_pack_flush_ack( round_id, 50L*MS ) );
  pebble_auction_poll( ctx, 50L*MS );
  FD_TEST( !ctx->flush_round_id && ctx->next_auction_ns==55L*MS && !fd_pebble_auction_running( ctx->pack ) );
}

static void
test_data_limit( void ) {
  ulong const max = fd_pebble_shred_batch_pack_data_max( FD_SHRED_BLK_MAX, MAX_ENTRY_SZ );

  /* A round of 20000 entry bytes, flushed: the block header and the
     batch took 1 FEC set each.  Counted for 20000 bytes and a whole
     FEC set of padding before the report, for what a FEC set holds at
     the worst case after: MIN_BATCH. */
  reset( 0UL, 1000UL );
  ulong limit0 = data_limit();
  FD_TEST( limit0==max-FEC_SZ );
  done_packing_check( 0UL );
  schedule_bytes( 20000UL );
  done_packing_check( 20000UL );
  uint round_id = request_flush();
  FD_TEST( ctx->slot_flush_cnt==1UL && data_used()==20000UL+FEC_SZ && data_limit()==limit0 );
  done_packing_check( 20000UL );
  report_ack( 0UL, round_id, 64UL, 20000UL );
  FD_TEST( data_limit()==max-MIN_BATCH+20000UL );
  FD_TEST( data_limit()-data_used()==limit0-MIN_BATCH );
  FD_TEST( !ctx->data_limit_warned );
  done_packing_check( 20000UL );

  /* The bytes of a transaction that did not land come back as before */
  schedule_bytes( 5000UL );
  rebate_bytes( 5000UL );
  FD_TEST( data_limit()-data_used()==limit0-MIN_BATCH );

  /* A round of 30000 bytes, and 7000 bytes scheduled while waiting for
     the ack of its flush, which shred has not seen when it reports:
     they stay counted as scheduled, against the shreds left. */
  fd_pebble_auction_begin( ctx->pack );
  schedule_bytes( 30000UL );
  round_id = request_flush();
  schedule_bytes( 7000UL );
  FD_TEST( ctx->slot_flush_cnt==2UL && data_used()==57000UL+2UL*FEC_SZ );
  report_ack( 0UL, round_id, 96UL, 50000UL );
  FD_TEST( data_limit()==max-2UL*MIN_BATCH-FEC_SZ+50000UL+2UL*FEC_SZ );
  FD_TEST( data_limit()-data_used()==limit0-2UL*MIN_BATCH-7000UL );
  FD_TEST( !ctx->data_limit_warned );
  done_packing_check( 57000UL );

  /* A flush that found nothing to send (no transaction of the round
     landed): its charge comes back in full */
  rebate_bytes( 7000UL );
  fd_pebble_auction_begin( ctx->pack );
  schedule_bytes( 1000UL );
  round_id = request_flush();
  rebate_bytes( 1000UL );
  report_ack( 0UL, round_id, 96UL, 50000UL );
  FD_TEST( data_limit()-data_used()==limit0-2UL*MIN_BATCH );
  FD_TEST( !ctx->data_limit_warned );
  ulong limit = data_limit();

  /* Reports that cannot be right are ignored: for another slot, for
     another round (here the next one, as if shred had rewritten the
     report), with more entry bytes than pack still counts, or than the
     shreds hold */
  for( ulong i=0UL; i<4UL; i++ ) {
    fd_pebble_auction_begin( ctx->pack );
    schedule_bytes( 2000UL );
    round_id = request_flush();
    switch( i ) {
      case 0UL: report_ack( 1UL, round_id, 128UL, 52000UL ); break;
      case 1UL:
        fd_pack_flush_report_publish( ctx->flush_fseq, 0UL, round_id+1U, 128UL, 52000UL );
        fd_fseq_update( ctx->flush_fseq, fd_pack_flush_ack( round_id, 50L*MS ) );
        pebble_auction_poll( ctx, 50L*MS );
        FD_TEST( !ctx->flush_round_id );
        break;
      case 2UL: report_ack( 0UL, round_id, 128UL, 52001UL ); break;
      default:  report_ack( 0UL, round_id,  32UL, 52000UL ); break;
    }
    FD_TEST( data_limit()==limit );
    FD_TEST( ctx->data_limit_warned==DATA_LIMIT_WARNED_IGNORED );
    ctx->data_limit_warned = 0;
    rebate_bytes( 2000UL );
  }

  /* A report shred is rewriting is skipped, silently: only possible
     once pack stopped waiting for a flush */
  fd_pebble_auction_begin( ctx->pack );
  schedule_bytes( 2000UL );
  round_id = request_flush();
  fd_pack_flush_report_t * shared = fd_fseq_app_laddr( ctx->flush_fseq );
  shared->seq++;
  report_ack( 0UL, round_id, 128UL, 52000UL ); /* leaves seq odd */
  FD_TEST( shared->seq&1UL );
  FD_TEST( data_limit()==limit && !ctx->data_limit_warned );
  shared->seq++;

  /* The next valid report covers the flushes pack got nothing for */
  fd_pebble_auction_begin( ctx->pack );
  schedule_bytes( 3000UL );
  round_id = request_flush();
  ulong flush_cnt = ctx->slot_flush_cnt;
  FD_TEST( flush_cnt==9UL );
  report_ack( 0UL, round_id, 256UL, 55000UL );
  FD_TEST( data_limit()==max-7UL*MIN_BATCH-FEC_SZ+55000UL+flush_cnt*FEC_SZ );
  FD_TEST( data_limit()>limit && !ctx->data_limit_warned );
  FD_TEST( data_limit()-data_used()==limit0-7UL*MIN_BATCH );
  limit = data_limit();

  /* No ack: the limit stays, whatever the report says */
  fd_pebble_auction_begin( ctx->pack );
  schedule_bytes( 3000UL );
  round_id = request_flush();
  ctx->flush_wait_start_ns = 50L*MS-FLUSH_ACK_TIMEOUT_NS-1L;
  fd_pack_flush_report_publish( ctx->flush_fseq, 0UL, round_id, 288UL, 58000UL );
  pebble_auction_poll( ctx, 50L*MS );
  FD_TEST( !ctx->flush_round_id && data_limit()==limit && !ctx->data_limit_warned );

  /* More shreds than the budget counted for what pack scheduled: the
     limit is lowered to what the shreds left can hold */
  fd_pebble_auction_begin( ctx->pack );
  schedule_bytes( 3000UL );
  round_id = request_flush();
  flush_cnt = ctx->slot_flush_cnt;
  ulong used = data_used();
  report_ack( 0UL, round_id, 32UL*40UL, 61000UL );
  FD_TEST( data_limit()==max-39UL*MIN_BATCH-FEC_SZ+61000UL+flush_cnt*FEC_SZ );
  FD_TEST( data_limit()<limit && data_used()==used );
  FD_TEST( ctx->data_limit_warned==DATA_LIMIT_WARNED_LOWERED );

  /* All the shreds of the slot used, or a count that makes no sense:
     nothing more fits */
  for( ulong i=0UL; i<2UL; i++ ) {
    fd_pebble_auction_begin( ctx->pack );
    schedule_bytes( 3000UL );
    round_id = request_flush();
    flush_cnt = ctx->slot_flush_cnt;
    report_ack( 0UL, round_id, i ? ULONG_MAX : FD_SHRED_BLK_MAX, 64000UL+3000UL*i );
    FD_TEST( data_limit()==64000UL+3000UL*i+(flush_cnt-1UL)*FEC_SZ );
    FD_TEST( data_limit()<data_used() );
    done_packing_check( 64000UL+3000UL*i ); /* pack is past its limit, the entries are not past theirs */
  }

  /* The next slot starts from its own budget */
  reset( 1UL, 1000UL );
  FD_TEST( !ctx->slot_flush_cnt && !ctx->data_limit_warned && data_limit()==limit0 && !data_used() );
  FD_TEST( done_packing_check( 0UL )==( FD_SHRED_BLK_MAX/32UL )*FEC_SZ );

  /* The limit told counts whole FEC sets: 26 in 851 data shreds */
  slot_data_limit( 851UL );
  FD_TEST( done_packing_check( 0UL )==26UL*30816UL );
  slot_data_limit( FD_SHRED_BLK_MAX );
  fd_pebble_auction_end( ctx->pack );
  fd_pebble_end_block( ctx->pack );
}

/* Fast leader handover: replay switches our slot to a new parent
   during a round waiting for a flush.  The round stops, nothing waits
   for the flush anymore, and no round starts until the slot resumes on
   the new bank (see begin_slot).  The resume keeps the start of the
   slot, so the first round, due round_delay_us after it, starts at
   once, and the byte budget loses the old bank's entries, the marker,
   and one FEC set for the padding of flushes.  Then shred's reports
   cover the entries of both banks (see pebble_data_limit_update). */

static void
test_handover( void ) {
  long now_ns = fd_log_wallclock();
  reset( 4UL, 1000UL );
  FD_TEST( fd_pebble_auction_running( ctx->pack ) );
  ctx->slot_start_ns           = now_ns-50L*MS;
  ctx->round_cnt               = 3U;
  ctx->flush_round_id          = 7U;
  ctx->next_auction_ns         = now_ns+1L*MS;
  ctx->slot_parent_unconfirmed = 1;
  ctx->leader_bank_idx         = 2UL;
  ctx->leader_bank_seq         = 40UL;
  fd_replay_update_parent_t * kill = ctx->_replay_update_parent;
  fd_memset( kill, 0, sizeof(*kill) );
  kill->slot        = 4UL;
  kill->parent_slot = 2UL;
  update_parent_replay( ctx, fd_tickcount() );
  FD_TEST( !fd_pebble_auction_running( ctx->pack ) );
  FD_TEST( ctx->parent_switch==FD_PACK_PARENT_SWITCH_DRAINING && !ctx->slot_parent_unconfirmed );
  FD_TEST( !ctx->round_cnt && !ctx->flush_round_id && !ctx->end_slot && ctx->next_auction_ns==LONG_MAX );
  FD_TEST( ctx->update_parent_pending->bank_seq==40UL && ctx->update_parent_pending->parent_slot==2UL );
  FD_TEST( prevent_park( ctx ) ); /* still leader for the slot */

  /* The old bank's entries: 100,000 bytes */
  ulong const prefix_data = 100000UL;
  fd_pebble_consume_data_bytes( ctx->pack, prefix_data );

  /* after_credit resumes once the new bank is built */
  ctx->parent_switch = FD_PACK_PARENT_SWITCH_NONE;
  fd_became_leader_t * leader = ctx->_became_leader;
  fd_memset( leader, 0, sizeof(*leader) );
  leader->slot                                     = 4UL;
  leader->bank_idx                                 = 3UL;
  leader->bank_seq                                 = 41UL;
  leader->slot_start_ns                            = now_ns-10L*MS; /* ignored on resume */
  leader->slot_end_ns                              = now_ns+100L*MS;
  leader->ticks_per_slot                           = 64UL;
  leader->tick_duration_ns                         = 6250000UL;
  leader->max_microblocks_in_slot                  = 1024UL;
  leader->limits.slot_max_cost                     = FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND;
  leader->limits.slot_max_write_cost_per_acct      = FD_PACK_MAX_WRITE_COST_PER_ACCT_UPPER_BOUND;
  leader->limits.slot_max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK;
  leader->limits.slot_max_data_shreds              = 32UL*1024UL;
  leader->limits.slot_max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS;
  ctx->max_cost_per_block         = FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND;
  ctx->max_shreds_per_block       = 32UL*1024UL;
  ctx->bench_max_shreds_per_block = 0UL;
  begin_slot( ctx, fd_tickcount(), 1 );

  FD_TEST( ctx->leader_slot==4UL && ctx->leader_bank_seq==41UL && ctx->leader_bank_idx==3UL );
  FD_TEST( ctx->slot_start_ns==now_ns-50L*MS && ctx->slot_end_ns==now_ns+100L*MS );
  FD_TEST( ctx->next_auction_ns==now_ns-50L*MS+ctx->auction_delay_ns ); /* past: starts at once */
  FD_TEST( !ctx->round_cnt && !ctx->flush_round_id && !ctx->end_slot );

  ulong max_microblock_sz = sizeof(fd_entry_batch_header_t) + EFFECTIVE_TXN_PER_MICROBLOCK*FD_TPU_MTU;
  ulong base              = fd_pebble_shred_batch_pack_data_max( 32UL*1024UL, max_microblock_sz );
  ulong marker_data       = 2UL*( FD_PEBBLE_SHRED_BATCH_WMARK_CHAINED-max_microblock_sz );
  FD_TEST( ctx->slot_max_data==base-FD_SHREDDER_CHAINED_FEC_SET_PAYLOAD_SZ-prefix_data-marker_data );
  FD_TEST( data_limit()==ctx->slot_max_data && ctx->slot_prefix_data==prefix_data );
  FD_TEST( !data_used() ); /* the new bank's accounting starts empty */
  ulong limit = data_limit();

  /* The new bank schedules 20,000 bytes, and flushes.  Shred reports the
     entries of both banks, in 7 FEC sets: the block header, the old
     bank's entries in 4, the batch the UpdateParent marker closed, the
     marker, and the flushed batch.  The old bank's entries count for
     what they took, the marker for its FEC sets, the flush for its
     charge. */
  fd_pebble_auction_begin( ctx->pack );
  schedule_bytes( 20000UL );
  uint round_id = request_flush();
  report_ack( 4UL, round_id, 32UL*8UL, prefix_data+20000UL );
  ulong left = fd_pebble_shred_batch_pack_data_left( 32UL*1024UL, MAX_ENTRY_SZ, 32UL*8UL );
  FD_TEST( data_limit()==left+20000UL );
  FD_TEST( data_limit()-data_used()==left-FEC_SZ );
  FD_TEST( data_limit()>limit && !ctx->data_limit_warned );

  /* A report counting more than both banks consumed is ignored */
  fd_pebble_auction_begin( ctx->pack );
  schedule_bytes( 1000UL );
  round_id = request_flush();
  limit = data_limit();
  report_ack( 4UL, round_id, 32UL*9UL, prefix_data+21000UL+2UL*FEC_SZ+1UL );
  FD_TEST( data_limit()==limit && ctx->data_limit_warned==DATA_LIMIT_WARNED_IGNORED );

  ctx->leader_slot      = ULONG_MAX;
  ctx->leader_bank_seq  = ULONG_MAX;
  ctx->slot_prefix_data = 0UL;
  pebble_slot_reset( ctx );
  fd_pebble_end_block( ctx->pack );
}

/* PEBBLE round marker: when a round starts, its marker goes to the
   first idle execle, alone in a microblock that is not counted in the
   round, and pack charges the block and locks the identity for it.
   Nothing is sent if pack has nothing to schedule after the marker, or
   if there is no signed marker for the round. */

static fd_frag_meta_t marker_mcache[ 8 ];
static uchar          marker_dcache[ 1UL<<16 ] __attribute__((aligned(FD_CHUNK_ALIGN)));

static void
test_marker( void ) {
  fd_frag_meta_t * mcaches[ 1 ]      = { marker_mcache };
  ulong            seqs[ 1 ]         = { 0UL };
  ulong            depths[ 1 ]       = { 8UL };
  ulong            cr_avail[ 1 ]     = { ULONG_MAX };
  ulong            min_cr_avail      = ULONG_MAX;
  int              out_reliable[ 1 ] = { 0 };
  fd_stem_context_t stem[ 1 ] = {{
    .mcaches             = mcaches,
    .seqs                = seqs,
    .depths              = depths,
    .cr_avail            = cr_avail,
    .min_cr_avail        = &min_cr_avail,
    .cr_decrement_amount = 1UL,
    .out_reliable        = out_reliable,
  }};
  static fd_pack_execle_rebate_t no_rebate[ 1 ];
  for( ulong i=0UL; i<EXECLE_CNT; i++ ) {
    ctx->execle_out[ i ] = (fd_pack_out_ctx_t){ .mem = (fd_wksp_t *)marker_dcache, .chunk0 = 0UL, .wmark = 512UL, .chunk = 0UL, .out_idx = 0UL };
    ctx->execle_rebate[ i ] = no_rebate;
  }

  reset( 7UL, 1000000UL ); /* a round is ongoing */
  ctx->leader_bank_idx = 3UL;
  ctx->leader_bank_seq = 5UL;
  ctx->marker->enabled = 1;
  ctx->marker->tx_v1   = 1;
  ctx->marker->idx     = 1UL;
  memset( ctx->marker->identity->b, 'I', 32UL );
  memset( ctx->marker->blockhash,   'h', 32UL );
  long now = fd_tickcount();

  /* No signed marker: the round runs without one */
  ctx->marker->signed_idx = 0UL;
  ulong unmarked = ctx->marker->unmarked;
  ulong sent     = ctx->marker->sent;
  FD_TEST( pebble_marker_send( ctx, stem, now )==-1 );
  FD_TEST( ctx->marker->unmarked==unmarked+1UL && ctx->marker->sent==sent && !ctx->marker->inflight && ctx->marker->idx==1UL );
  FD_TEST( !seqs[ 0 ] );

  /* What pebble_marker_sign does, without the sign tile and with a
     fixed token */
  ctx->marker->token = 0x0123456789abcdefUL;
  ulong msg_sz = fd_pack_round_marker_msg( ctx->marker->payload, 0, ctx->marker->blockhash, ctx->marker->identity->b, ctx->marker->token );
  memset( ctx->marker->payload+msg_sz, 's', FD_TXN_SIGNATURE_SZ );
  ctx->marker->payload_sz = msg_sz+FD_TXN_SIGNATURE_SZ;
  ctx->marker->signed_idx = 1UL;

  /* Nothing to schedule after it: not sent, nothing changes */
  FD_TEST( pebble_marker_send( ctx, stem, now )==0 );
  FD_TEST( ctx->marker->sent==sent && !ctx->marker->inflight && ctx->marker->idx==1UL && ctx->marker->signed_idx==1UL );
  FD_TEST( !seqs[ 0 ] && !fd_pebble_current_block_cost( ctx->pack ) );
  FD_TEST( ctx->execle_idle_bitset==fd_ulong_mask_lsb( (int)EXECLE_CNT ) );

  /* A pending transaction: payer and compute budget program, one
     SetComputeUnitLimit instruction */
  fd_txn_e_t * slot = fd_pebble_insert_txn_init( ctx->pack );
  uchar * p = slot->txnp->payload;
  *p++ = (uchar)1;                                          /* signatures */
  memset( p, 'x', FD_TXN_SIGNATURE_SZ );                    p += FD_TXN_SIGNATURE_SZ;
  *p++ = (uchar)1; *p++ = (uchar)0; *p++ = (uchar)1;        /* signers, read-only signers, read-only non-signers */
  *p++ = (uchar)2;                                          /* accounts */
  memset( p, 'P', 32UL );                                   p += 32UL;
  memcpy( p, FD_COMPUTE_BUDGET_PROGRAM_ID, 32UL );          p += 32UL;
  memset( p, 'h', 32UL );                                   p += 32UL; /* blockhash */
  *p++ = (uchar)1;                                          /* instructions */
  *p++ = (uchar)1; *p++ = (uchar)0; *p++ = (uchar)5;        /* program, accounts, data size */
  *p++ = (uchar)2; FD_STORE( uint, p, 100000U );            p += 4UL; /* SetComputeUnitLimit */
  slot->txnp->payload_sz = (ushort)( p-slot->txnp->payload );
  FD_TEST( fd_txn_parse( slot->txnp->payload, slot->txnp->payload_sz, TXN( slot->txnp ), NULL ) );
  ulong deleted;
  FD_TEST( fd_pebble_insert_txn_fini( ctx->pack, slot, 1000UL, &deleted )>=0 );
  FD_TEST( fd_pebble_avail_txn_cnt( ctx->pack )==1UL );

  /* Sent to execle 0 */
  uint  pack_idx       = ctx->pack_idx;
  ulong pack_txn_cnt   = ctx->pack_txn_cnt;
  ulong microblock_cnt = ctx->slot_microblock_cnt;
  uint  execle_sent    = ctx->execle_sent[ 0 ];
  FD_TEST( pebble_marker_send( ctx, stem, now )==1 );
  FD_TEST( ctx->marker->sent==sent+1UL && ctx->marker->inflight && ctx->marker->execle==0UL && ctx->marker->idx==2UL );
  FD_TEST( ctx->execle_idle_bitset==( fd_ulong_mask_lsb( (int)EXECLE_CNT ) & ~1UL ) );
  FD_TEST( ctx->pack_idx==pack_idx+1U && ctx->pack_txn_cnt==pack_txn_cnt+1UL && ctx->slot_microblock_cnt==microblock_cnt+1UL );
  FD_TEST( ctx->execle_sent[ 0 ]==execle_sent+1U && ctx->execle_expect[ 0 ]==0UL );
  FD_TEST( fd_pebble_current_block_cost( ctx->pack )==FD_PACK_ROUND_MARKER_COST );
  FD_TEST( fd_pebble_avail_txn_cnt( ctx->pack )==1UL );

  FD_TEST( seqs[ 0 ]==1UL );
  fd_frag_meta_t const * meta = marker_mcache;
  FD_TEST( fd_frag_meta_seq_query( meta )==0UL );
  FD_TEST( meta->sig==fd_disco_poh_sig( 7UL, POH_PKT_TYPE_MICROBLOCK, 0UL ) );
  FD_TEST( meta->sz==sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t) );
  fd_txn_e_t const * txne = fd_chunk_to_laddr_const( marker_dcache, meta->chunk );
  FD_TEST( txne->txnp->payload_sz==ctx->marker->payload_sz );
  FD_TEST( !memcmp( txne->txnp->payload, ctx->marker->payload, ctx->marker->payload_sz ) );
  FD_TEST( fd_pack_round_marker_msg_is( txne->txnp->payload, msg_sz, ctx->marker->identity->b ) );
  FD_TEST( fd_pack_round_acct_token( txne->txnp->payload+FD_PACK_ROUND_MARKER_ROUND_OFF )==0x0123456789abcdefUL );
  FD_TEST( TXN( txne->txnp )->transaction_version==FD_TXN_V1 && TXN( txne->txnp )->acct_addr_cnt==2 );
  FD_TEST( txne->txnp->pack_cu.non_execution_cus==(uint)FD_PACK_ROUND_MARKER_FIXED_COST );
  FD_TEST( txne->txnp->pack_cu.requested_exec_plus_acct_data_cus==(uint)FD_PACK_ROUND_MARKER_DATA_COST && !txne->txnp->flags );
  fd_microblock_execle_trailer_t const * trailer = (fd_microblock_execle_trailer_t const *)( txne+1UL );
  FD_TEST( trailer->round_marker==1 && !trailer->round_id && !trailer->preexec && !trailer->is_bundle );
  FD_TEST( trailer->bank_idx==3UL && trailer->bank_seq==5UL );
  FD_TEST( trailer->pack_idx==pack_idx && trailer->pack_txn_idx==pack_txn_cnt && trailer->microblock_idx==microblock_cnt );
  for( ulong i=0UL; i<EXECLE_CNT; i++ ) FD_TEST( trailer->deps.execle[ i ]==ctx->execle_complete[ i ] );
  FD_TEST( ctx->execle_complete[ 0 ]==execle_sent ); /* what the microblocks of the round wait for is one more */

  /* Its execle is done: the lock of the identity is released, and the
     marker no longer needs to be waited for */
  execle_done( ctx, stem, 0UL );
  FD_TEST( !ctx->marker->inflight && ctx->execle_complete[ 0 ]==execle_sent+1U );
  FD_TEST( ctx->execle_idle_bitset==fd_ulong_mask_lsb( (int)EXECLE_CNT ) );
  FD_TEST( fd_pebble_current_block_cost( ctx->pack )==FD_PACK_ROUND_MARKER_COST );

  /* The marker of the next round is not signed yet */
  FD_TEST( pebble_marker_send( ctx, stem, now )==-1 );
  FD_TEST( seqs[ 0 ]==1UL );

  /* Past that many in a slot, no marker is signed, see after_credit */
  FD_TEST( FD_PACK_ROUND_MARKER_PER_SLOT_MAX==999UL );

  FD_TEST( fd_pebble_delete_transaction( ctx->pack, (fd_ed25519_sig_t const *)( slot->txnp->payload+1UL ) )==1 );
  FD_TEST( !fd_pebble_avail_txn_cnt( ctx->pack ) );
  ctx->marker->enabled = 0;
  ctx->marker->idx     = 1UL;
  ctx->pack_idx        = pack_idx;
  ctx->pack_txn_cnt    = pack_txn_cnt;
  fd_pebble_auction_end( ctx->pack );
  fd_pebble_end_block( ctx->pack );
}

/* Round-bound transactions across blocks: became leader tells pack if
   the block is built on the last one of this tile, see
   fd_pebble_round_begin_block. */

/* insert_reading inserts a transaction which reads acct, with payer and
   signature made of the byte id.  Returns what the insertion
   returns. */

static int
insert_reading( uchar         id,
                uchar const * acct ) {
  fd_txn_e_t * slot = fd_pebble_insert_txn_init( ctx->pack );
  uchar * p = slot->txnp->payload;
  *p++ = (uchar)1;                                          /* signatures */
  memset( p, id, FD_TXN_SIGNATURE_SZ );                     p += FD_TXN_SIGNATURE_SZ;
  *p++ = (uchar)1; *p++ = (uchar)0; *p++ = (uchar)2;        /* signers, read-only signers, read-only non-signers */
  *p++ = (uchar)3;                                          /* accounts */
  memset( p, id, 32UL );                                    p += 32UL;
  memcpy( p, FD_COMPUTE_BUDGET_PROGRAM_ID, 32UL );          p += 32UL;
  memcpy( p, acct, 32UL );                                  p += 32UL;
  memset( p, 'h', 32UL );                                   p += 32UL; /* blockhash */
  *p++ = (uchar)1;                                          /* instructions */
  *p++ = (uchar)1; *p++ = (uchar)0; *p++ = (uchar)5;        /* program, accounts, data size */
  *p++ = (uchar)2; FD_STORE( uint, p, 100000U );            p += 4UL; /* SetComputeUnitLimit */
  slot->txnp->payload_sz = (ushort)( p-slot->txnp->payload );
  FD_TEST( fd_txn_parse( slot->txnp->payload, slot->txnp->payload_sz, TXN( slot->txnp ), NULL ) );
  ulong deleted;
  return fd_pebble_insert_txn_fini( ctx->pack, slot, 1000UL, &deleted );
}

/* delete_pending deletes the pending transaction of byte id.  Returns
   the number of transactions deleted: 0 if it was not pending. */

static ulong
delete_pending( uchar id ) {
  uchar sig[ FD_TXN_SIGNATURE_SZ ];
  memset( sig, id, FD_TXN_SIGNATURE_SZ );
  return fd_pebble_delete_transaction( ctx->pack, (fd_ed25519_sig_t const *)sig );
}

/* became_leader_msg fills the message of replay for slot on
   parent_slot, become_leader has pack read it */

static void
became_leader_msg( ulong slot,
                   ulong parent_slot ) {
  memset( ctx->_became_leader, 0, sizeof(fd_became_leader_t) );
  ctx->_became_leader->slot                                     = slot;
  ctx->_became_leader->parent_slot                              = parent_slot;
  ctx->_became_leader->slot_end_ns                              = 100L*MS;
  ctx->_became_leader->max_microblocks_in_slot                  = 1024UL;
  ctx->_became_leader->limits.slot_max_cost                     = FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND;
  ctx->_became_leader->limits.slot_max_write_cost_per_acct      = FD_PACK_MAX_WRITE_COST_PER_ACCT_UPPER_BOUND;
  ctx->_became_leader->limits.slot_max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK;
  ctx->_became_leader->limits.slot_max_data_shreds              = FD_SHRED_BLK_MAX;
  ctx->_became_leader->limits.slot_max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS;
  ctx->max_cost_per_block                                       = FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND;
}

static void
become_leader( ulong slot,
               ulong parent_slot ) {
  became_leader_msg( slot, parent_slot );
  after_frag( ctx, 0UL, 0UL, REPLAY_SIG_BECAME_LEADER, sizeof(fd_became_leader_t), 0UL, 0UL, NULL );
  FD_TEST( ctx->leader_slot==slot && ctx->marker->prev_slot==slot );
}

static void
leave_leader( void ) {
  fd_pebble_end_block( ctx->pack );
  ctx->leader_slot = ULONG_MAX;
}

static void
test_round_begin_block( void ) {
  uchar const * one   = (uchar const *)FD_PACK_PEBBLE_ONE_ROUND_ACCT;
  uchar const * first = (uchar const *)FD_PACK_PEBBLE_FIRST_ROUND_ACCT;

  ctx->in_kind[ 0 ]         = IN_KIND_REPLAY;
  ctx->max_shreds_per_block = FD_SHRED_BLK_MAX;
  ctx->marker->prev_slot    = ULONG_MAX;
  leave_leader();
  FD_TEST( !fd_pebble_avail_txn_cnt( ctx->pack ) );

  /* Slot 8, the first of a window, on the block of another leader: the
     first round transaction waited for it, the one round one did not
     want it */
  FD_TEST( insert_reading( (uchar)'1', one   )>=0 );
  FD_TEST( insert_reading( (uchar)'2', first )>=0 );
  become_leader( 8UL, 7UL );
  FD_TEST( fd_pebble_avail_txn_cnt( ctx->pack )==1UL );
  fd_pebble_auction_begin( ctx->pack );
  static fd_txn_e_t out[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  FD_TEST( fd_pebble_schedule_next_microblock( ctx->pack, 1000000UL, 0UL, FD_PACK_SCHEDULE_TXN, out )==1UL );
  FD_TEST( out->txnp->payload[ 1 ]==(uchar)'2' );
  FD_TEST( fd_pebble_microblock_complete( ctx->pack, 0UL ) );
  fd_pebble_auction_end( ctx->pack );
  FD_TEST( insert_reading( (uchar)'3', first )==FD_PACK_INSERT_REJECT_EXPIRED );
  leave_leader();

  /* Slot 9 is built on it: the other way around */
  FD_TEST( insert_reading( (uchar)'4', one   )>=0 );
  FD_TEST( insert_reading( (uchar)'5', first )>=0 );
  become_leader( 9UL, 8UL );
  FD_TEST( fd_pebble_avail_txn_cnt( ctx->pack )==1UL );
  FD_TEST( delete_pending( (uchar)'4' )==1UL );
  FD_TEST( insert_reading( (uchar)'6', first )==FD_PACK_INSERT_REJECT_EXPIRED );
  leave_leader();

  /* Slot 11 is built on slot 8: the block of slot 9 was abandoned, the
     next round does not follow its last one */
  FD_TEST( insert_reading( (uchar)'7', one   )>=0 );
  FD_TEST( insert_reading( (uchar)'8', first )>=0 );
  become_leader( 11UL, 8UL );
  FD_TEST( fd_pebble_avail_txn_cnt( ctx->pack )==1UL );
  FD_TEST( delete_pending( (uchar)'8' )==1UL );
  leave_leader();
  FD_TEST( !fd_pebble_avail_txn_cnt( ctx->pack ) );

  /* Slot 12 starts a window on an optimistic parent, slot 11, and its
     first round runs.  Then it switches to a new parent, slot 10 (fast
     leader handover): what the old bank did is not in the block
     anymore, so the slot resumes on the new bank as a window that
     starts.  The one round transaction received during the switch
     wanted a round that follows the old bank's: it is dropped.  A first
     round transaction pending when the slot resumes takes part in the
     first round on the new bank. */
  become_leader( 12UL, 11UL );
  ctx->slot_parent_unconfirmed = 1;
  FD_TEST( insert_reading( (uchar)'9', one )>=0 );
  fd_pebble_auction_begin( ctx->pack );
  FD_TEST( fd_pebble_schedule_next_microblock( ctx->pack, 1000000UL, 0UL, FD_PACK_SCHEDULE_TXN, out )==1UL );
  FD_TEST( fd_pebble_microblock_complete( ctx->pack, 0UL ) );
  fd_pebble_auction_end( ctx->pack );
  fd_replay_update_parent_t * kill = ctx->_replay_update_parent;
  memset( kill, 0, sizeof(*kill) );
  kill->slot        = 12UL;
  kill->parent_slot = 10UL;
  update_parent_replay( ctx, fd_tickcount() );
  FD_TEST( insert_reading( (uchar)'a', one   )>=0 );
  FD_TEST( insert_reading( (uchar)'b', first )==FD_PACK_INSERT_REJECT_EXPIRED ); /* the window's first round ran */
  ctx->parent_switch = FD_PACK_PARENT_SWITCH_NONE;
  became_leader_msg( 12UL, 10UL );
  begin_slot( ctx, fd_tickcount(), 1 );
  FD_TEST( ctx->leader_slot==12UL && ctx->marker->prev_slot==12UL );
  FD_TEST( !fd_pebble_avail_txn_cnt( ctx->pack ) );
  FD_TEST( insert_reading( (uchar)'c', first )>=0 );
  fd_pebble_auction_begin( ctx->pack );
  FD_TEST( fd_pebble_schedule_next_microblock( ctx->pack, 1000000UL, 0UL, FD_PACK_SCHEDULE_TXN, out )==1UL );
  FD_TEST( out->txnp->payload[ 1 ]==(uchar)'c' );
  FD_TEST( fd_pebble_microblock_complete( ctx->pack, 0UL ) );
  fd_pebble_auction_end( ctx->pack );
  FD_TEST( insert_reading( (uchar)'d', first )==FD_PACK_INSERT_REJECT_EXPIRED );
  leave_leader();
  ctx->slot_prefix_data = 0UL;
  pebble_slot_reset( ctx );
  FD_TEST( !fd_pebble_avail_txn_cnt( ctx->pack ) );
}

/* shred_model_t models how the shred tile batches the entries of a
   leader slot (during_frag of fd_shred_tile.c, which has no test of its
   own), counts the FEC sets it produces, and reports and acknowledges
   the flushes as it does. */

typedef struct {
  ulong                  pos;     /* entry bytes in the pending batch */
  ulong                  fec_cnt; /* FEC sets produced in the slot */
  fd_shred_batch_usage_t usage[1];
} shred_model_t;

static uchar model_entry[ MAX_ENTRY_SZ ];

static void
shred_model_close( shred_model_t * shred ) {
  shred->fec_cnt += fd_shredder_count_fec_sets( sizeof(ulong)+shred->pos );
  shred->pos      = 0UL;
  fd_shred_batch_usage_close( shred->usage );
}

/* shred_model_entry receives an entry of sz bytes with txn_cnt
   transactions (0 for a tick), which requests a flush if round_id is
   not 0.  sz is 0 for a flush request without entry. */

static void
shred_model_entry( shred_model_t * shred,
                   ulong           sz,
                   ulong           txn_cnt,
                   uint            round_id,
                   int             block_complete ) {
  fd_entry_batch_header_t hdr[1] = {{ .hashcnt_delta = 1UL, .txn_cnt = txn_cnt }};
  memcpy( model_entry, hdr, sizeof(hdr) );
  if( sz || shred->pos ) {
    int forced  = block_complete | !!round_id;
    int exceeds = shred->pos+sz>FD_PEBBLE_SHRED_BATCH_WMARK_CHAINED;
    int include = ( forced | !exceeds ) && !!sz;
    int process = forced | exceeds;
    if( include ) {
      shred->pos += sz;
      fd_shred_batch_usage_add( shred->usage, model_entry, sz, 0 );
    }
    if( process ) shred_model_close( shred );
    if( !include && sz ) {
      shred->pos = sz;
      fd_shred_batch_usage_add( shred->usage, model_entry, sz, 0 );
    }
  }
  if( round_id ) {
    FD_TEST( !shred->pos && !shred->usage->pending_sz );
    fd_pack_flush_report_publish( ctx->flush_fseq, ctx->leader_slot, round_id, 32UL*shred->fec_cnt, shred->usage->closed_sz );
    fd_fseq_update( ctx->flush_fseq, fd_pack_flush_ack( round_id, 0L ) );
  }
}

/* A block marker closes the pending batch and is a batch of its own */

static void
shred_model_marker( shred_model_t * shred ) {
  if( shred->pos ) shred_model_close( shred );
  fd_shred_batch_usage_add( shred->usage, model_entry, 100UL, 1 );
  shred->fec_cnt += 1UL;
  fd_shred_batch_usage_close( shred->usage );
}

/* block_entry_sz returns the size of the next entry pack tries to
   schedule: profile 0 the largest, 1 ordinary transactions, 2 a mix,
   3 the worst for the padding (each batch closed at the watermark as
   empty as it can be, by an entry of the largest size that does not
   fit), 4 the smallest. */

#define MIN_ENTRY_SZ (sizeof(fd_entry_batch_header_t)+FD_TXN_MIN_SERIALIZED_SZ)

static ulong
block_entry_sz( fd_rng_t *            rng,
                int                   profile,
                shred_model_t const * shred ) {
  switch( profile ) {
    case 0: return MAX_ENTRY_SZ;
    case 1: return MIN_ENTRY_SZ + fd_rng_ulong_roll( rng, 1100UL );
    case 2: {
      ulong r = fd_rng_ulong_roll( rng, 10UL );
      if( r<5UL ) return MIN_ENTRY_SZ + fd_rng_ulong_roll( rng, 400UL );
      if( r<8UL ) return MIN_ENTRY_SZ + fd_rng_ulong_roll( rng, MAX_ENTRY_SZ-MIN_ENTRY_SZ+1UL );
      return MAX_ENTRY_SZ;
    }
    case 3: {
      ulong target = MIN_BATCH+1UL; /* the least a batch closed at the watermark holds */
      if( shred->pos>=target ) return MAX_ENTRY_SZ;
      ulong left = target-shred->pos;
      if( left<=MAX_ENTRY_SZ ) return fd_ulong_max( left, MIN_ENTRY_SZ );
      return fd_ulong_min( MAX_ENTRY_SZ, left-MIN_ENTRY_SZ );
    }
    default: return MIN_ENTRY_SZ;
  }
}

/* simulate_block builds a block in a slot of shreds data shreds, with
   rounds of random sizes, transactions that do not land and are
   rebated up to a few rounds later, transactions scheduled between
   rounds, flushes pack stops waiting for and flush requests that get
   lost.  until_full is 0 for a slot that ends after about 34 rounds, 1
   for one that goes on until nothing more fits.  update is 0 to leave
   the data limit as became leader set it.  Whatever happens, the block
   must fit in its shreds.  Returns the entry bytes of the block, and
   the FEC sets it took in *fec_cnt. */

#define REBATE_DELAY_MAX (4UL)

static ulong
simulate_block( fd_rng_t * rng,
                ulong      slot,
                ulong      shreds,
                int        profile,
                int        until_full,
                int        update,
                ulong *    fec_cnt ) {
  static ulong round_entry[ 256 ];

  reset( slot, 1000UL );
  fd_pebble_auction_end( ctx->pack );
  slot_data_limit( shreds );
  FD_TEST( data_limit() );

  shred_model_t shred[1] = {{0}};
  shred_model_marker( shred ); /* the block header */

  ulong rebate_due[ REBATE_DELAY_MAX ] = {0};
  ulong round_max = until_full ? ULONG_MAX : 30UL+fd_rng_ulong_roll( rng, 8UL );
  ulong idle      = 0UL;
  for( ulong round=0UL; round<round_max && idle<2UL*REBATE_DELAY_MAX; round++ ) {
    rebate_bytes( rebate_due[ round%REBATE_DELAY_MAX ] );
    rebate_due[ round%REBATE_DELAY_MAX ] = 0UL;

    /* pass 0: the round.  pass 1: the transactions scheduled after it,
       which shred receives after the flush. */
    uint round_id = 0U;
    int  acked    = 0;
    for( int pass=0; pass<2; pass++ ) {
      ulong try_cnt = pass ? fd_rng_ulong_roll( rng, 4UL ) :
                      profile==4 ? 1UL :
                      fd_rng_ulong_roll( rng, 4UL ) ? 1UL+fd_rng_ulong_roll( rng, 12UL ) : 1UL+fd_rng_ulong_roll( rng, 250UL );
      ulong cnt = 0UL;
      if( !pass ) fd_pebble_auction_begin( ctx->pack );
      for( ulong i=0UL; i<try_cnt; i++ ) {
        ulong sz = block_entry_sz( rng, profile, shred );
        if( data_used()+sz>data_limit() ) continue; /* as fd_pebble_schedule_next_microblock */
        schedule_bytes( sz );
        round_entry[ cnt++ ] = sz;
      }
      if( !pass ) {
        idle = cnt ? 0UL : idle+1UL;
        if( cnt ) round_id = request_flush();
        else      fd_pebble_auction_end( ctx->pack );
      }

      /* The entries reach shred, the flush request with the last of
         the round, even if it did not land.  1 in 50 gets lost. */
      int lost = !fd_rng_ulong_roll( rng, 50UL );
      for( ulong i=0UL; i<cnt; i++ ) {
        ulong sz     = round_entry[ i ];
        int   landed = !!fd_rng_ulong_roll( rng, 8UL );
        uint  flush  = fd_uint_if( !pass & (i==cnt-1UL) & !lost, round_id, 0U );
        if( !landed ) {
          ulong delay = fd_rng_ulong_roll( rng, REBATE_DELAY_MAX+1UL );
          if( !delay ) rebate_bytes( sz );
          else         rebate_due[ (round+delay)%REBATE_DELAY_MAX ] += sz;
        }
        if( landed | !!flush ) shred_model_entry( shred, fd_ulong_if( landed, sz, 0UL ), 1UL, flush, 0 );
        acked |= !!flush;
      }

      /* Pack sees the ack before it schedules the transactions of pass
         1, or once shred received them, unless it stopped waiting (1 in
         30) */
      if( round_id && ctx->flush_round_id && ( pass || fd_rng_ulong_roll( rng, 2UL ) ) ) {
        ulong before = data_limit();
        if( acked && update && fd_rng_ulong_roll( rng, 30UL ) ) {
          FD_TEST( pebble_flush_acked( ctx, fd_fseq_query( ctx->flush_fseq ) ) );
          pebble_data_limit_update( ctx );
          FD_TEST( data_limit()>=before+FEC_SZ-MIN_BATCH ); /* at least what the flush was charged in excess */
        }
        FD_TEST( data_limit()>=before && !ctx->data_limit_warned );
        ctx->flush_round_id = 0U;
      }
    }
  }
  for( ulong i=0UL; i<REBATE_DELAY_MAX; i++ ) rebate_bytes( rebate_due[ i ] );

  /* The end of the block: its footer and its closing tick */
  shred_model_marker( shred );
  shred_model_entry( shred, sizeof(fd_entry_batch_header_t), 0UL, 0U, 1 );
  FD_TEST( !shred->pos );

  /* What pack still counts is what shred got, and the flushes */
  FD_TEST( data_used()==shred->usage->closed_sz+ctx->slot_flush_cnt*FEC_SZ );

  /* The block fits in its shreds, with 3 FEC sets to spare at least.
     The budget reserves 5 FEC sets besides the ones it counts
     MIN_BATCH bytes for, and the header, the footer and the closing
     tick take 3.  Of the bytes pack scheduled last, either a flush was
     charged for them, FEC_SZ-MIN_BATCH more than their FEC sets at the
     worst case, or they are in the batch the footer closes, at the cost
     of one FEC set, and the FEC set kept for the padding of a flush,
     more than MIN_BATCH, is unused: one more FEC set to spare either
     way.  A limit one FEC set too high would show here. */
  FD_TEST( shred->fec_cnt+3UL<=shreds/32UL );

  *fec_cnt = shred->fec_cnt;
  fd_pebble_end_block( ctx->pack );
  return shred->usage->closed_sz;
}

static void
test_data_limit_block( fd_rng_t * rng ) {
  ulong const shred_cnts[] = { FD_SHRED_BATCH_PACK_MIN_SHREDS, 256UL, 512UL, 6809UL, FD_SHRED_BLK_MAX };
  for( ulong s=0UL; s<sizeof(shred_cnts)/sizeof(shred_cnts[0]); s++ ) {
    ulong shreds   = shred_cnts[ s ];
    ulong iter_cnt = shreds<=512UL ? 5000UL : shreds<FD_SHRED_BLK_MAX ? 300UL : 100UL;
    for( int profile=0; profile<5; profile++ ) {
      for( int until_full=0; until_full<2; until_full++ ) {
        ulong sz[2]  = {0};
        ulong fec[2] = {0};
        for( ulong iter=0UL; iter<iter_cnt; iter++ ) {
          for( int update=0; update<2; update++ ) {
            ulong fec_cnt;
            sz [ update ] += simulate_block( rng, iter, shreds, profile, until_full, update, &fec_cnt );
            fec[ update ]  = fd_ulong_max( fec[ update ], fec_cnt );
          }
        }
        FD_LOG_NOTICE(( "%5lu shreds, profile %d, %s: %8lu entry bytes per block in at most %3lu FEC sets, %8lu in %3lu with the reports",
                        shreds, profile, until_full ? "until full" : "~34 rounds", sz[0]/iter_cnt, fec[0], sz[1]/iter_cnt, fec[1] ));
      }
    }
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_metrics_register( (ulong *)fd_metrics_new( metrics_scratch, 0UL ) );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );
  fd_pack_limits_t limits[1] = {{
    .max_cost_per_block           = FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND,
    .max_write_cost_per_acct      = FD_PACK_MAX_WRITE_COST_PER_ACCT_UPPER_BOUND,
    .max_data_bytes_per_block     = 1024UL*1024UL,
    .max_txn_per_microblock       = 1UL,
    .max_microblocks_per_block    = 1024UL,
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS,
  }};
  FD_TEST( fd_pebble_footprint( PACK_DEPTH, 1UL, EXECLE_CNT, limits )<=sizeof(pack_scratch) );
  ctx->pack     = fd_pebble_join( fd_pebble_new( pack_scratch, PACK_DEPTH, 1UL, EXECLE_CNT, limits, NULL, 0UL, rng ) );
  fd_pebble_set_enabled( ctx->pack, 1 );
  ctx->execle_cnt         = EXECLE_CNT;
  ctx->execle_idle_bitset = fd_ulong_mask_lsb( (int)EXECLE_CNT );
  ctx->flush_fseq         = fd_fseq_join( fd_fseq_new( flush_fseq_mem, ULONG_MAX ) );
  FD_TEST( ctx->flush_fseq );
  fd_clock_tile_init( ctx->clock );
  FD_TEST( fd_histf_join( fd_metrics_histf_new_ns( ctx->auction_duration, FD_MHIST_EDGES_NS( PACK, AUCTION_DURATION_NANOS ) ) ) );
  pebble_preexec_model_init( ctx );

  test_is_last();
  test_stop();
  test_cancel();
  test_target();
  test_exhausted();
  test_preexec_learn();
  test_preexec_budget();
  test_flush_ack();
  test_flush_wait();
  test_before_frag();
  test_read_more();
  test_read_window();
  test_prevent_park();
  test_start_wait_idle();
  test_data_limit();
  test_handover();
  test_data_limit_block( rng );
  test_marker();
  test_round_begin_block();

  fd_fseq_delete( fd_fseq_leave( ctx->flush_fseq ) );
  fd_pebble_delete( fd_pebble_leave( ctx->pack ) );
  fd_rng_delete( fd_rng_leave( rng ) );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
