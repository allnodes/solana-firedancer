/* Checks that the stock pack tile (fd_pack_tile.c) keeps the block in
   the order it scheduled it, whatever the strategy: the vector clock of
   a microblock covers every microblock sent before it, the ones still
   executing included. */

#include "fd_pack_tile.c"

#define EXECLE_CNT (3UL)
#define PACK_DEPTH (64UL)

static uchar          metrics_scratch[ FD_METRICS_FOOTPRINT( 0 )      ] __attribute__((aligned(FD_METRICS_ALIGN)));
static uchar          pack_scratch   [ 1UL<<26                        ] __attribute__((aligned(FD_PACK_ALIGN)));
static uchar          dcache         [ EXECLE_CNT ][ 1UL<<16          ] __attribute__((aligned(FD_CHUNK_ALIGN)));
static uchar          fseq_mem       [ EXECLE_CNT ][ FD_FSEQ_FOOTPRINT ] __attribute__((aligned(FD_FSEQ_ALIGN)));
static fd_frag_meta_t mcache         [ EXECLE_CNT ][ 8UL ];
static fd_pack_ctx_t  ctx[1];

/* build_txn builds a transaction of the payer id: one
   SetComputeUnitLimit instruction. */

static void
build_txn( fd_txn_e_t * slot,
           uchar        id ) {
  uchar * p = slot->txnp->payload;
  *p++ = (uchar)1;                                   /* signatures */
  memset( p, id, FD_TXN_SIGNATURE_SZ );              p += FD_TXN_SIGNATURE_SZ;
  *p++ = (uchar)1; *p++ = (uchar)0; *p++ = (uchar)1; /* signers, read-only signers, read-only non-signers */
  *p++ = (uchar)2;                                   /* accounts */
  memset( p, id, 32UL );                             p += 32UL;
  memcpy( p, FD_COMPUTE_BUDGET_PROGRAM_ID, 32UL );   p += 32UL;
  memset( p, 'h', 32UL );                            p += 32UL; /* blockhash */
  *p++ = (uchar)1;                                   /* instructions */
  *p++ = (uchar)1; *p++ = (uchar)0; *p++ = (uchar)5; /* program, accounts, data size */
  *p++ = (uchar)2; FD_STORE( uint, p, 100000U );     p += 4UL; /* SetComputeUnitLimit */
  slot->txnp->payload_sz = (ushort)( p-slot->txnp->payload );
  FD_TEST( fd_txn_parse( slot->txnp->payload, slot->txnp->payload_sz, TXN( slot->txnp ), NULL ) );
}

static void
test_order( int        strategy,
            fd_rng_t * rng ) {
  fd_pack_limits_t limits[1] = {{
    .max_cost_per_block           = FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND,
    .max_write_cost_per_acct      = FD_PACK_MAX_WRITE_COST_PER_ACCT_UPPER_BOUND,
    .max_data_bytes_per_block     = 1024UL*1024UL,
    .max_txn_per_microblock       = EFFECTIVE_TXN_PER_MICROBLOCK,
    .max_microblocks_per_block    = 1024UL,
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS,
  }};
  FD_TEST( fd_pack_footprint( PACK_DEPTH, sizeof(block_builder_info_t), EXECLE_CNT, limits )<=sizeof(pack_scratch) );

  memset( ctx, 0, sizeof(ctx) );
  ctx->pack = fd_pack_join( fd_pack_new( pack_scratch, PACK_DEPTH, sizeof(block_builder_info_t), EXECLE_CNT, limits, NULL, 0UL, rng ) );
  FD_TEST( ctx->pack );
  fd_clock_tile_init( ctx->clock );
  FD_TEST( fd_histf_join( fd_metrics_histf_new_ns( ctx->schedule_duration, FD_MHIST_EDGES_NS( PACK, MICROBLOCK_SCHEDULE_DURATION_NANOS       ) ) ) );
  FD_TEST( fd_histf_join( fd_metrics_histf_new_ns( ctx->no_sched_duration, FD_MHIST_EDGES_NS( PACK, MICROBLOCK_SCHEDULE_EMPTY_DURATION_NANOS ) ) ) );

  ulong            cr_avail    [ EXECLE_CNT ];
  ulong            seqs        [ EXECLE_CNT ] = {0};
  ulong            depths      [ EXECLE_CNT ];
  int              out_reliable[ EXECLE_CNT ] = {0};
  fd_frag_meta_t * mcaches     [ EXECLE_CNT ];
  ulong            min_cr_avail = ULONG_MAX;
  for( ulong i=0UL; i<EXECLE_CNT; i++ ) {
    cr_avail[ i ] = ULONG_MAX;
    depths  [ i ] = 8UL;
    mcaches [ i ] = mcache[ i ];
    ctx->execle_out    [ i ] = (fd_pack_out_ctx_t){ .mem = (fd_wksp_t *)dcache[ i ], .chunk0 = 0UL, .wmark = 0UL, .chunk = 0UL, .out_idx = i };
    ctx->execle_current[ i ] = fd_fseq_join( fd_fseq_new( fseq_mem[ i ], ULONG_MAX ) );
    ctx->execle_expect [ i ] = ULONG_MAX;
    ctx->execle_sent   [ i ] = 100U*(uint)( i+1UL ); /* from earlier slots */
  }
  fd_stem_context_t stem[1] = {{
    .mcaches             = mcaches,
    .seqs                = seqs,
    .depths              = depths,
    .cr_avail            = cr_avail,
    .min_cr_avail        = &min_cr_avail,
    .cr_decrement_amount = 1UL,
    .out_reliable        = out_reliable,
  }};

  long now = fd_tickcount();
  ctx->strategy                 = strategy;
  ctx->execle_cnt               = EXECLE_CNT;
  ctx->execle_idle_bitset       = fd_ulong_mask_lsb( (int)EXECLE_CNT );
  ctx->leader_slot              = 7UL;
  ctx->slot_end_ns              = LONG_MAX;
  ctx->slot_max_microblocks     = 1024UL;
  ctx->pack_poh_cnt             = 5U;
  ctx->pack_idx                 = 50U;
  ctx->auction_final_start_tick = now; /* transactions are not held for an auction */
  fd_pack_pacing_init( ctx->pacer, now-2L, now-1L, 1.0f, FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND ); /* late, so every execle is enabled */

  /* A bundle of 2 transactions and 2 other transactions.  Nothing
     conflicts. */
  block_builder_info_t meta[1] = {0};
  ulong deleted;
  fd_txn_e_t * _bundle[ 2 ];
  fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( ctx->pack, _bundle, 2UL );
  for( ulong i=0UL; i<2UL; i++ ) build_txn( bundle[ i ], (uchar)( 'a'+i ) );
  FD_TEST( fd_pack_insert_bundle_fini( ctx->pack, bundle, 2UL, 1000UL, 0, meta, &deleted )>=0 );
  fd_pack_set_initializer_bundles_ready( ctx->pack );
  for( ulong i=0UL; i<2UL; i++ ) {
    fd_txn_e_t * slot = fd_pack_insert_txn_init( ctx->pack );
    build_txn( slot, (uchar)( 'x'+i ) );
    FD_TEST( fd_pack_insert_txn_fini( ctx->pack, slot, 1000UL, &deleted )>=0 );
  }

  /* The execles stay busy: none completes anything */
  for( ulong i=0UL; i<EXECLE_CNT; i++ ) {
    int poll_in = 1, busy = 0;
    ctx->skip_cnt = 0L;
    after_credit( ctx, stem, &poll_in, &busy );
    FD_TEST( seqs[ i ]==1UL && ctx->execle_idle_bitset==( fd_ulong_mask_lsb( (int)EXECLE_CNT ) & ~fd_ulong_mask_lsb( (int)i+1 ) ) );
  }

  uint const pack_idx[ EXECLE_CNT               ] = { 50U, 52U, 53U };
  uint const deps    [ EXECLE_CNT ][ EXECLE_CNT ] = { { 100U, 200U, 300U },
                                                      { 102U, 200U, 300U },
                                                      { 102U, 201U, 300U } };
  for( ulong i=0UL; i<EXECLE_CNT; i++ ) {
    ulong txn_cnt = fd_ulong_if( !i, 2UL, 1UL );
    FD_TEST( mcache[ i ]->sz==txn_cnt*sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t) );
    fd_microblock_execle_trailer_t const * trailer = (fd_microblock_execle_trailer_t const *)( (fd_txn_e_t const *)dcache[ i ]+txn_cnt );
    FD_TEST( trailer->is_bundle==!i && trailer->pack_idx==pack_idx[ i ] );
    FD_TEST( trailer->deps.pack_poh==5U );
    for( ulong j=0UL; j<EXECLE_CNT; j++ ) FD_TEST( trailer->deps.execle[ j ]==deps[ i ][ j ] );
    FD_TEST( !trailer->round_id && !trailer->preexec && !trailer->round_marker );
  }
  FD_TEST( ctx->execle_sent[ 2 ]==301U && ctx->pack_idx==54U );

  for( ulong i=0UL; i<EXECLE_CNT; i++ ) fd_fseq_delete( fd_fseq_leave( ctx->execle_current[ i ] ) );
  fd_pack_delete( fd_pack_leave( ctx->pack ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_metrics_register( (ulong *)fd_metrics_new( metrics_scratch, 0UL ) );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );
  test_order( FD_PACK_STRATEGY_PERF,     rng );
  test_order( FD_PACK_STRATEGY_BALANCED, rng );
  test_order( FD_PACK_STRATEGY_AUCTION,  rng );
  fd_rng_delete( fd_rng_leave( rng ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
