#include "fd_pebble_shred_batch.h"
#include "../../flamenco/runtime/fd_slot_params.h"
#include "../../util/fd_util.h"

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  /* The largest entry of a microblock of one transaction. */
  ulong const M = sizeof(fd_entry_batch_header_t) + FD_TPU_MTU;

  /* With a watermark of 1 FEC set, the first batch uses 1 FEC
     set, the last one 2, 2 more are reserved, and each middle FEC set
     holds at least FD_PEBBLE_SHRED_BATCH_WMARK_CHAINED-M entry bytes. */
  FD_TEST( FD_PEBBLE_SHRED_BATCH_FEC_SETS_WMARK==1UL );
  ulong const min_batch = FD_PEBBLE_SHRED_BATCH_WMARK_CHAINED-M;
  FD_TEST( !fd_pebble_shred_batch_pack_data_max( 128UL, M ) ); /* 4 FEC, less than 1+2+2 */
  FD_TEST( !fd_pebble_shred_batch_pack_data_max( 160UL, M ) ); /* 5 FEC, no middle FEC set left */
  FD_TEST( fd_pebble_shred_batch_pack_data_max( 192UL, M )==1UL*min_batch );
  FD_TEST( fd_pebble_shred_batch_pack_data_max( 224UL, M )==2UL*min_batch );

  /* fd_pebble_shred_batch_pack_data_left.  With no shred used, or the
     first FEC set only (the first batch), it is the budget of the whole
     slot.  Each FEC set used after that takes min_batch bytes off, down
     to 0 when the FEC sets left only cover the reserved ones.  A FEC
     set started counts as used. */
  ulong const shred_cnts[] = { FD_SHRED_BATCH_PACK_MIN_SHREDS, 256UL, 6809UL, FD_SLOT_PARAMS_200MS.max_shred_idx, FD_SLOT_PARAMS_400MS.max_shred_idx };
  for( ulong i=0UL; i<sizeof(shred_cnts)/sizeof(shred_cnts[0]); i++ ) {
    ulong shreds  = shred_cnts[i];
    ulong fec_cnt = shreds/32UL;
    ulong max     = fd_pebble_shred_batch_pack_data_max( shreds, M );
    FD_TEST( max && !(max%min_batch) );
    FD_TEST( fd_pebble_shred_batch_pack_data_left( shreds, M,  0UL )==max );
    FD_TEST( fd_pebble_shred_batch_pack_data_left( shreds, M,  1UL )==max );
    FD_TEST( fd_pebble_shred_batch_pack_data_left( shreds, M, 32UL )==max );
    FD_TEST( fd_pebble_shred_batch_pack_data_left( shreds, M, 33UL )==max-min_batch );
    for( ulong f=1UL; f<=fec_cnt+2UL; f++ ) {
      ulong expected = fd_ulong_sat_sub( max, (f-1UL)*min_batch );
      FD_TEST( fd_pebble_shred_batch_pack_data_left( shreds, M, 32UL*f )==expected );
      /* what is left always fits in the FEC sets left */
      FD_TEST( expected<=fd_ulong_sat_sub( fec_cnt, f )*FD_SHREDDER_CHAINED_FEC_SET_PAYLOAD_SZ );
    }
    FD_TEST(  fd_pebble_shred_batch_pack_data_left( shreds, M, 32UL*(1UL+max/min_batch-1UL) )==min_batch );
    FD_TEST( !fd_pebble_shred_batch_pack_data_left( shreds, M, 32UL*(1UL+max/min_batch)     ) );
    FD_TEST( !fd_pebble_shred_batch_pack_data_left( shreds, M, shreds    ) );
    FD_TEST( !fd_pebble_shred_batch_pack_data_left( shreds, M, ULONG_MAX ) );
  }
  FD_TEST( !fd_pebble_shred_batch_pack_data_left( 0UL,     M, 0UL ) );
  FD_TEST( !fd_pebble_shred_batch_pack_data_left( 160UL,   M, 0UL ) ); /* 5 FEC, no middle FEC set left */
  FD_TEST( !fd_pebble_shred_batch_pack_data_left( 24576UL, FD_PEBBLE_SHRED_BATCH_WMARK_CHAINED, 0UL ) );

  /* Large microblocks pad more, so the same shred count yields fewer
     entry bytes. */
  ulong const M_large    = 30000UL;
  ulong const shreds_300 = FD_SLOT_PARAMS_300MS.max_shred_idx;
  FD_TEST( !fd_pebble_shred_batch_pack_data_max( 128UL, M_large ) ); /* 4 FEC, less than 1+2+2 */
  FD_TEST(  fd_pebble_shred_batch_pack_data_max( shreds_300, M_large ) );
  FD_TEST(  fd_pebble_shred_batch_pack_data_max( shreds_300, M_large )<fd_pebble_shred_batch_pack_data_max( shreds_300, M ) );

  /* The smallest block size the config accepts leaves pack room for an
     entry, once it kept one FEC set of payload out of the budget for
     the padding of flushes. */
  FD_TEST( fd_pebble_shred_batch_pack_data_max( FD_SHRED_BATCH_PACK_MIN_SHREDS, M )>=FD_SHREDDER_CHAINED_FEC_SET_PAYLOAD_SZ+M );

  /* With the watermark of the other strategies, the budget of a whole
     slot is upstream's.  If this fails, upstream changed how it counts
     and fd_pebble_shred_batch_data_left must follow. */
  for( ulong shreds=0UL; shreds<=FD_SHRED_BLK_MAX; shreds+=16UL ) {
    FD_TEST( fd_pebble_shred_batch_data_left( FD_SHRED_BATCH_FEC_SETS_WMARK, shreds, M,       0UL )==fd_shred_batch_pack_data_max( shreds, M       ) );
    FD_TEST( fd_pebble_shred_batch_data_left( FD_SHRED_BATCH_FEC_SETS_WMARK, shreds, M_large, 0UL )==fd_shred_batch_pack_data_max( shreds, M_large ) );
  }

  /* fd_shred_batch_usage_t counts the entries that carry
     transactions for their whole size, and neither the ticks nor the
     block markers, whatever they hold. */
  uchar entry[ 4144 ];
  fd_entry_batch_header_t hdr[1] = {{ .hashcnt_delta = 1UL, .txn_cnt = 1UL }};
  memset( entry, 0xFF, sizeof(entry) );
  memcpy( entry, hdr, sizeof(hdr) );
  fd_shred_batch_usage_t usage[1];
  fd_shred_batch_usage_reset( usage );
  FD_TEST( !usage->closed_sz && !usage->pending_sz );
  fd_shred_batch_usage_add( usage, entry, 248UL, 0 );
  FD_TEST( !usage->closed_sz && usage->pending_sz==248UL );
  fd_shred_batch_usage_add( usage, entry, 248UL, 1 ); /* a block marker */
  fd_shred_batch_usage_add( usage, entry, 0UL,   0 ); /* no entry (bare flush request) */
  fd_shred_batch_usage_add( usage, entry, sizeof(fd_entry_batch_header_t)-1UL, 0 );
  hdr->txn_cnt = 0UL;
  memcpy( entry, hdr, sizeof(hdr) );
  fd_shred_batch_usage_add( usage, entry, sizeof(fd_entry_batch_header_t), 0 ); /* a tick */
  FD_TEST( !usage->closed_sz && usage->pending_sz==248UL );
  fd_shred_batch_usage_close( usage );
  FD_TEST( usage->closed_sz==248UL && !usage->pending_sz );
  fd_shred_batch_usage_close( usage ); /* an empty batch (a block marker alone) */
  FD_TEST( usage->closed_sz==248UL && !usage->pending_sz );
  hdr->txn_cnt = 1UL;
  memcpy( entry, hdr, sizeof(hdr) );
  fd_shred_batch_usage_add( usage, entry, M,     0 );
  fd_shred_batch_usage_add( usage, entry, 182UL, 0 );
  FD_TEST( usage->closed_sz==248UL && usage->pending_sz==M+182UL );
  fd_shred_batch_usage_close( usage );
  FD_TEST( usage->closed_sz==248UL+M+182UL && !usage->pending_sz );
  fd_shred_batch_usage_add( usage, entry, 182UL, 0 );
  fd_shred_batch_usage_reset( usage );
  FD_TEST( !usage->closed_sz && !usage->pending_sz );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
