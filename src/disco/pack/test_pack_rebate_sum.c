#include "fd_pack_rebate_sum.h"
#include "fd_pack.h"
#include "../../util/fd_hash32.h"
#include "../../flamenco/runtime/fd_runtime.h"

#define BUNDLE   FD_TXN_P_FLAGS_BUNDLE
#define IB       FD_TXN_P_FLAGS_INITIALIZER_BUNDLE
#define SANITIZE FD_TXN_P_FLAGS_SANITIZE_SUCCESS
#define EXECUTE  FD_TXN_P_FLAGS_EXECUTE_SUCCESS

#define TEST_SEED (0x0123456789abcdefUL)

/* Microblocks are limited to MAX_TXN_PER_MICROBLOCK transactions, but
   execle still passes whole bundles to add_txn, so size the test
   buffers for the largest bundle. */
#define TEST_TXN_MAX FD_PACK_MAX_TXN_PER_BUNDLE

static inline void
fake_transaction( fd_txn_p_t     * txnp,
                  fd_acct_addr_t * alt,
                  ulong            rebate_cus,
                  uint             flags,
                  char const *     writable,
                  char const *     alt_writable ) {
  fd_txn_t * txn = TXN(txnp);
  txn->acct_addr_cnt = (uchar)strlen( writable );
  txn->signature_cnt         = 0;
  txn->readonly_signed_cnt   = 0;
  txn->readonly_unsigned_cnt = 0;
  txn->acct_addr_off         = 0;
  txn->addr_table_adtl_cnt   = (uchar)strlen( alt_writable );
  txn->addr_table_adtl_writable_cnt = (uchar)strlen( alt_writable );
  txn->addr_table_lookup_cnt = (uchar)strlen( alt_writable )>0UL;

  uchar * payload = txnp->payload;
  while( *writable ) {
    memset( payload, *writable, 32UL );
    payload += 32;
    writable++;
  }
  while( *alt_writable ) {
    memset( alt, *alt_writable, 32UL );
    alt_writable++;
    alt++;
  }
  txnp->payload_sz = 111UL;
  txnp->flags = flags;
  txnp->execle_cu.rebated_cus = (uint)rebate_cus;
  txnp->pack_alloc = 1111UL;
}

static inline void
check_writer( fd_pack_rebate_t const * r,
              char const * accts,
              ulong cus ) {
  while( *accts ) {
    int found = 0;
    for( ulong i=0UL; i<(ulong)r->writer_cnt; i++ ) {
      if( FD_UNLIKELY( r->writer_rebates[i].key.b[0]==*accts ) ) {
        FD_TEST( !found );
        found = 1;
        FD_TEST( r->writer_rebates[i].rebate_cus==cus );
      }
    }
    FD_TEST( found );
    accts++;
  }
}

static void
test_fixed_seed_collisions_are_distributed( fd_pack_rebate_sum_t * sum ) {
# define COLLISION_CNT (64UL)
  fd_acct_addr_t accts[ COLLISION_CNT ];

  ulong acct_cnt = 0UL;
  for( ulong nonce=1UL; acct_cnt<COLLISION_CNT; nonce++ ) {
    fd_acct_addr_t candidate;
    for( ulong j=0UL; j<4UL; j++ ) {
      ulong word = fd_ulong_hash( nonce+128UL*j );
      fd_memcpy( candidate.b+8UL*j, &word, sizeof(word) );
    }
    if( FD_UNLIKELY( !(fd_hash32( candidate.b, 132132UL ) & 8191U) ) )
      accts[ acct_cnt++ ] = candidate;
  }

  fd_txn_p_t txnp[1] = {0};
  fd_txn_t * txn = TXN( txnp );
  txn->addr_table_adtl_cnt          = (uchar)COLLISION_CNT;
  txn->addr_table_adtl_writable_cnt = (uchar)COLLISION_CNT;
  txn->addr_table_lookup_cnt        = 1U;
  txnp->flags                       = EXECUTE;
  txnp->execle_cu.rebated_cus       = 1U;

  fd_acct_addr_t const * alt[1] = { accts };
  FD_TEST( 0UL==fd_pack_rebate_sum_add_txn( sum, txnp, alt, 1UL ) );
  FD_TEST( sum->writer_cnt==COLLISION_CNT );

  ulong adjacent_cnt = 0UL;
  for( ulong i=1UL; i<COLLISION_CNT; i++ )
    adjacent_cnt += sum->inserted[i]==sum->inserted[i-1UL]+1;
  FD_TEST( adjacent_cnt<COLLISION_CNT/2UL );

  fd_pack_rebate_sum_clear( sum );
# undef COLLISION_CNT
}

/* PEBBLE: fd_pack_rebate_sum_mark_changed gives the same
   rebate whether it is called before fd_pack_rebate_sum_add_txn (as
   execle does) or after.  A, C and D are writable in the transaction.
   A changed (length), B changed but is not writable in txn_out (a
   demoted account), C changed (data), D did not change.  Then C is the
   nonce account, which never counts as changed.  Then accounts left
   without lamports, which fd_runtime_commit_txn deletes: their data
   counts as empty.  Then an account at an index past 63. */

static fd_txn_out_t committable_txn_out[1];
static fd_acc_t     committable_acc[4];
static uchar        committable_data[4][2][4];

static void
committable_check( fd_pack_rebate_t const * r,
                   char const *             changed ) {
  for( ulong i=0UL; i<(ulong)r->writer_cnt; i++ ) {
    int expect = !!strchr( changed, (char)r->writer_rebates[i].key.b[0] );
    FD_TEST( r->writer_rebates[i].changed==expect );
  }
}

static void
test_mark_changed( fd_pack_rebate_sum_t * sum ) {
  union{ fd_pack_rebate_t rebate[1]; uchar footprint[USHORT_MAX]; } report;
  fd_txn_p_t     txnp[1];
  fd_acct_addr_t alt[1][MAX_TX_ACCOUNT_LOCKS];
  fd_acct_addr_t const * _alt[1] = { alt[0] };
  fake_transaction( txnp, alt[0], 100UL, SANITIZE | EXECUTE, "ABCD", "" );

  fd_txn_out_t * out = committable_txn_out;
  memset( out, 0, sizeof(fd_txn_out_t) );
  out->err.is_committable = 1;
  out->accounts.cnt       = 4UL;
  out->accounts.nonce_idx_in_txn = ULONG_MAX;
  char const * keys = "ABCD";
  for( ulong j=0UL; j<4UL; j++ ) {
    fd_acc_t * acc = committable_acc+j;
    memset( acc, 0, sizeof(fd_acc_t) );
    memset( acc->pubkey, keys[j], 32UL );
    memset( committable_data[j][0], 1, 4UL );
    memset( committable_data[j][1], 1, 4UL );
    acc->prior_data     = committable_data[j][0];
    acc->data           = committable_data[j][1];
    acc->prior_data_len = 4UL;
    acc->data_len       = 4UL;
    acc->prior_lamports = 1UL;
    acc->lamports       = 1UL;
    out->accounts.account    [ j ] = acc;
    out->accounts.is_writable[ j ] = (uchar)(j!=1UL);
  }
  committable_acc[0].data_len = 3UL;             /* A: length changed */
  committable_acc[1].data_len = 3UL;             /* B: not writable */
  committable_data[2][1][3]   = 2;               /* C: data changed */

  /* Before add_txn, as execle does */
  FD_TEST( fd_pack_rebate_sum_mark_changed( sum, out )==0x5UL );
  FD_TEST( sum->writer_cnt==2U );
  FD_TEST( 0UL==fd_pack_rebate_sum_add_txn( sum, txnp, _alt, 1UL ) );
  FD_TEST( sum->writer_cnt==4U );
  ulong sz0 = fd_pack_rebate_sum_report( sum, report.rebate );
  FD_TEST( report.rebate->writer_cnt==4U );
  check_writer( report.rebate, "ABCD", 100UL );
  committable_check( report.rebate, "AC" );
  FD_TEST( !sum->writer_cnt );

  /* After add_txn: the same rebate */
  FD_TEST( 0UL==fd_pack_rebate_sum_add_txn( sum, txnp, _alt, 1UL ) );
  fd_pack_rebate_sum_mark_changed( sum, out );
  FD_TEST( sum->writer_cnt==4U );
  FD_TEST( sz0==fd_pack_rebate_sum_report( sum, report.rebate ) );
  check_writer( report.rebate, "ABCD", 100UL );
  committable_check( report.rebate, "AC" );

  /* The nonce account (here C) never counts as changed */
  out->accounts.nonce_idx_in_txn = 2UL;
  FD_TEST( fd_pack_rebate_sum_mark_changed( sum, out )==0x1UL );
  FD_TEST( 0UL==fd_pack_rebate_sum_add_txn( sum, txnp, _alt, 1UL ) );
  fd_pack_rebate_sum_report( sum, report.rebate );
  check_writer( report.rebate, "ABCD", 100UL );
  committable_check( report.rebate, "A" );
  out->accounts.nonce_idx_in_txn = ULONG_MAX;

  /* A failed transaction changes nothing */
  out->err.txn_err = -1;
  fd_pack_rebate_sum_mark_changed( sum, out );
  FD_TEST( !sum->writer_cnt );
  out->err.txn_err = 0;

  /* Left without lamports: A, drained with its data, changed.  C,
     created with data and left without lamports, and D, drained
     without data, did not.  C created with lamports did. */
  committable_acc[0].data_len = 4UL;
  committable_acc[0].lamports = 0UL;
  committable_data[2][1][3]   = 1;
  committable_acc[2].prior_data     = NULL;
  committable_acc[2].prior_data_len = 0UL;
  committable_acc[2].prior_lamports = 0UL;
  committable_acc[2].lamports       = 0UL;
  committable_acc[3].prior_data_len = 0UL;
  committable_acc[3].data_len       = 0UL;
  committable_acc[3].lamports       = 0UL;
  FD_TEST( fd_pack_rebate_sum_mark_changed( sum, out )==0x1UL );
  committable_acc[2].lamports = 1UL;
  FD_TEST( fd_pack_rebate_sum_mark_changed( sum, out )==0x5UL );

  /* Past the 64 bits of a word: a V1 transaction references up to 96
     accounts.  C moves to index 70. */
  out->accounts.account    [ 70 ] = out->accounts.account[ 2 ];
  out->accounts.is_writable[ 70 ] = 1;
  for( ulong j=2UL; j<70UL; j++ ) out->accounts.account[ j ] = NULL;
  out->accounts.cnt = 71UL;
  FD_TEST( fd_pack_rebate_sum_mark_changed( sum, out )==( (((uint128)1)<<70) | (uint128)1 ) );
  out->accounts.cnt = 4UL;

  fd_pack_rebate_sum_clear( sum );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  /* Normal, votes, microblock cnt with/without bundle, IB result,
     limits */
  fd_pack_rebate_sum_t _sum[1];
  fd_pack_rebate_sum_t * sum = fd_pack_rebate_sum_join( fd_pack_rebate_sum_new( _sum, TEST_SEED ) );

  test_fixed_seed_collisions_are_distributed( sum );
  test_mark_changed( sum );

  union{ fd_pack_rebate_t rebate[1]; uchar footprint[USHORT_MAX]; } report;

  fd_txn_p_t microblock[TEST_TXN_MAX];
  fd_acct_addr_t alt[TEST_TXN_MAX][MAX_TX_ACCOUNT_LOCKS];
  fd_acct_addr_t const * _alt[ TEST_TXN_MAX ];
  for( ulong i=0UL; i<TEST_TXN_MAX; i++ ) _alt[i] = alt[i];

  fake_transaction( microblock+0, alt[0],   10000UL, SANITIZE | EXECUTE, "ABCD", "EF" );
  fake_transaction( microblock+1, alt[1], 1400000UL, SANITIZE,           "GH",   ""   );
  fake_transaction( microblock+2, alt[2], 1400000UL, 0,                  "JKL",  "MN" );

#define SZ(accts) (sizeof(fd_pack_rebate_t)-sizeof(fd_pack_rebate_entry_t) + (accts)*sizeof(fd_pack_rebate_entry_t))

  /* ALT accounts are now always rebated since they come pre-resolved
     from resolv_tile via fd_txn_e_t (13 accounts total). */
  FD_TEST(      0UL==fd_pack_rebate_sum_add_txn( sum, microblock, _alt, 3UL ) );
  FD_TEST( SZ(13UL)==fd_pack_rebate_sum_report ( sum, report.rebate ) );
  FD_TEST( report.rebate->total_cost_rebate    ==2810000UL );
  FD_TEST( report.rebate->data_bytes_rebate    ==222UL     );
  FD_TEST( report.rebate->microblock_cnt_rebate==0UL       );
  FD_TEST( report.rebate->ib_result            ==0         );
  FD_TEST( report.rebate->writer_cnt           ==13U       );
  FD_TEST( report.rebate->alloc_rebate         ==2222UL    );
  FD_TEST( report.rebate->round_id             ==0U        );
  check_writer( report.rebate, "ABCDEF",   10000UL );
  check_writer( report.rebate, "GH",     1400000UL );
  check_writer( report.rebate, "JKLMN",  1400000UL );

  FD_TEST( 0UL==fd_pack_rebate_sum_report ( sum, report.rebate ) );

  FD_TEST(      0UL==fd_pack_rebate_sum_add_txn( sum, microblock, _alt, 3UL ) );
  FD_TEST(      0UL==fd_pack_rebate_sum_add_txn( sum, microblock, _alt, 3UL ) );
  FD_TEST( SZ(13UL)==fd_pack_rebate_sum_report ( sum, report.rebate ) );
  FD_TEST( report.rebate->total_cost_rebate    ==5620000UL );
  FD_TEST( report.rebate->data_bytes_rebate    ==444UL     );
  FD_TEST( report.rebate->microblock_cnt_rebate==0UL       );
  FD_TEST( report.rebate->ib_result            ==0         );
  FD_TEST( report.rebate->writer_cnt           ==13U       );
  FD_TEST( report.rebate->alloc_rebate         ==4444UL    );
  check_writer( report.rebate, "ABCDEF",   20000UL );
  check_writer( report.rebate, "GH",     2800000UL );
  check_writer( report.rebate, "JKLMN",  2800000UL );



  fake_transaction( microblock+0, alt[0],  100UL, SANITIZE | EXECUTE, "", "" );
  fake_transaction( microblock+1, alt[1], 3000UL, SANITIZE,           "", "" );
  fake_transaction( microblock+2, alt[2], 4000UL, 0,                  "", "" );
  FD_TEST(  0UL==fd_pack_rebate_sum_add_txn( sum, microblock, _alt, 3UL ) );

  FD_TEST( SZ(0UL)==fd_pack_rebate_sum_report ( sum, report.rebate ) );
  FD_TEST( report.rebate->total_cost_rebate    ==7100UL );
  FD_TEST( report.rebate->data_bytes_rebate    ==222UL  );
  FD_TEST( report.rebate->microblock_cnt_rebate==0UL    );
  FD_TEST( report.rebate->ib_result            ==0      );
  FD_TEST( report.rebate->writer_cnt           ==0U     );
  FD_TEST( report.rebate->alloc_rebate         ==2222UL );




  fake_transaction( microblock+0, alt[0],   10000UL, SANITIZE, "", "" );
  fake_transaction( microblock+1, alt[1], 1400000UL, SANITIZE, "", "" );
  fake_transaction( microblock+2, alt[2], 1400000UL, 0,        "", "" );
  fake_transaction( microblock+3, alt[3], 1000000UL, 0,        "", "" );
  FD_TEST(     0UL==fd_pack_rebate_sum_add_txn( sum, microblock, _alt, 4UL ) );
  FD_TEST( SZ(0UL)==fd_pack_rebate_sum_report ( sum, report.rebate ) );
  FD_TEST( report.rebate->microblock_cnt_rebate==1UL    );
  FD_TEST( report.rebate->data_bytes_rebate    ==492UL  );
  FD_TEST( report.rebate->alloc_rebate         ==4444UL );
  FD_TEST(  0UL==fd_pack_rebate_sum_report ( sum, report.rebate ) );


  fake_transaction( microblock+0, alt[0],   10000UL, SANITIZE | BUNDLE, "", "" );
  fake_transaction( microblock+1, alt[1], 1400000UL, SANITIZE | BUNDLE, "", "" );
  fake_transaction( microblock+2, alt[2], 1400000UL, BUNDLE,            "", "" );
  fake_transaction( microblock+3, alt[3], 1000000UL, BUNDLE,            "", "" );
  FD_TEST(     0UL==fd_pack_rebate_sum_add_txn( sum, microblock, _alt, 4UL ) );
  FD_TEST( SZ(0UL)==fd_pack_rebate_sum_report ( sum, report.rebate ) );
  FD_TEST( report.rebate->microblock_cnt_rebate==4UL   );
  FD_TEST( report.rebate->data_bytes_rebate    ==636UL );


  fake_transaction( microblock+0, alt[0],   10000UL, SANITIZE | EXECUTE | BUNDLE | IB, "", "" );
  FD_TEST(     0UL==fd_pack_rebate_sum_add_txn( sum, microblock, _alt, 1UL ) );
  FD_TEST( SZ(0UL)==fd_pack_rebate_sum_report ( sum, report.rebate ) );
  FD_TEST( report.rebate->microblock_cnt_rebate==0UL );
  FD_TEST( report.rebate->ib_result            ==1   );
  FD_TEST(  0UL==fd_pack_rebate_sum_report ( sum, report.rebate ) );


  fake_transaction( microblock+1, alt[1],   10000UL, SANITIZE           | BUNDLE | IB, "", "" );
  fake_transaction( microblock+2, alt[2],   10000UL, SANITIZE | EXECUTE | BUNDLE | IB, "", "" );
  FD_TEST(     0UL==fd_pack_rebate_sum_add_txn( sum, microblock, _alt, 3UL ) );
  FD_TEST( SZ(0UL)==fd_pack_rebate_sum_report ( sum, report.rebate ) );
  FD_TEST( report.rebate->ib_result            ==-1  );

  /* Fill the map to report capacity: each add_txn call below inserts
     FD_PACK_REBATE_MAX_ENTRIES distinct writers. */
  for( ulong i=0UL; i<MAX_TXN_PER_MICROBLOCK; i++ ) {
    fd_txn_t * txn = TXN(microblock+i);
    txn->acct_addr_cnt                  = 0;
    txn->signature_cnt                  = 0;
    txn->readonly_signed_cnt            = 0;
    txn->readonly_unsigned_cnt          = 0;
    txn->acct_addr_off                  = 0;
    txn->addr_table_adtl_cnt            = (uchar)MAX_TX_ACCOUNT_LOCKS;
    txn->addr_table_adtl_writable_cnt   = (uchar)MAX_TX_ACCOUNT_LOCKS;
    txn->addr_table_lookup_cnt          = 1;
    microblock[i].payload_sz            = 111UL;
    microblock[i].flags                 = SANITIZE | EXECUTE;
    microblock[i].execle_cu.rebated_cus = 100U;
  }
  ulong const alt_byte_cnt = sizeof(alt);
  for( ulong batch=0UL; batch<2UL; batch++ ) {
    for( ulong i=0UL; i<alt_byte_cnt; i++ )
      ((uchar *)alt)[i] = (uchar)fd_ulong_hash( batch*alt_byte_cnt+i );
    FD_TEST( 0UL==fd_pack_rebate_sum_add_txn( sum, microblock, _alt, MAX_TXN_PER_MICROBLOCK ) );
  }
  FD_TEST( SZ(FD_PACK_REBATE_MAX_ENTRIES)==fd_pack_rebate_sum_report ( sum, report.rebate         ) );
  FD_TEST( SZ(FD_PACK_REBATE_MAX_ENTRIES)==fd_pack_rebate_sum_report ( sum, report.rebate         ) );
  FD_TEST(                            0UL==fd_pack_rebate_sum_report ( sum, report.rebate         ) );
  FD_TEST(                            0UL==fd_pack_rebate_sum_add_txn( sum, microblock, _alt, 0UL ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
