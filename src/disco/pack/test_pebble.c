#include "../../ballet/fd_ballet.h"
#include "fd_pebble.h"
#include "fd_pack_cost.h"
#include "fd_pack_bitset.h"
#include "fd_pebble_unwritable.h" /* PEBBLE: test_pebble_unwritable */
#include "fd_pack_round_marker.h" /* PEBBLE round marker */
#include "fd_pack_rebate_sum.h"
#include "fd_compute_budget_program.h"
#include "../../ballet/txn/fd_txn.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/base64/fd_base64.h"
#include "../../disco/metrics/fd_metrics.h"
#include <math.h>

#if FD_USING_GCC && __GNUC__ >= 15
#pragma GCC diagnostic ignored "-Wunterminated-string-initialization"
#endif

FD_IMPORT_BINARY( sample_vote, "src/disco/pack/sample_vote.bin" );

#define FD_PACK_TEST_MAX_COST_PER_BLOCK 48000000
#define FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT 12000000

#define MAX_TEST_TXNS (1024UL)
#define MAX_DATA_PER_BLOCK (5UL*1024UL*1024UL)
fd_txn_p_t txnp_scratch[ MAX_TEST_TXNS ];

/* Dense packing of txnp_scratch for performance */
#define DUMMY_PAYLOAD_MAX_SZ (FD_TXN_ACCT_ADDR_SZ * 256UL + 64UL)
uchar txn_scratch[ MAX_TEST_TXNS ][ FD_TXN_MAX_SZ ];
uchar payload_scratch[ MAX_TEST_TXNS ][ DUMMY_PAYLOAD_MAX_SZ ];
ulong payload_sz[ MAX_TEST_TXNS ];

#define PACK_SCRATCH_SZ (400UL*1024UL*1024UL)
uchar pack_scratch[ PACK_SCRATCH_SZ ] __attribute__((aligned(128)));
uchar pack_verify_scratch[ PACK_SCRATCH_SZ ] __attribute__((aligned(128)));

uchar metrics_scratch[ FD_METRICS_FOOTPRINT( 0 ) ] __attribute__((aligned(FD_METRICS_ALIGN)));

const char SIGNATURE_SUFFIX[ FD_TXN_SIGNATURE_SZ - sizeof(ulong) - sizeof(uint) ] = ": this is the fake signature of transaction number ";
const char WORK_PROGRAM_ID[ FD_TXN_ACCT_ADDR_SZ ] = "Work Program Id Consumes 1<<j CU";

fd_rng_t _rng[1];
fd_rng_t * rng;
int extra_verify;

#define SET_NAME aset
#include "../../util/tmpl/fd_smallset.c"

#define ALL (FD_PACK_SCHEDULE_BUNDLE | FD_PACK_SCHEDULE_TXN)

struct pack_outcome {
  ulong microblock_cnt;
  aset_t  r_accts_in_use[ FD_PACK_MAX_EXECLE_TILES ];
  aset_t  w_accts_in_use[ FD_PACK_MAX_EXECLE_TILES ];
  fd_txn_e_t results[1024];
};
typedef struct pack_outcome pack_outcome_t;

pack_outcome_t outcome;


static fd_pebble_t *
init_all( ulong pack_depth,
          ulong bank_tile_cnt,
          ulong max_txn_per_microblock,
          pack_outcome_t * outcome     ) {
  fd_pack_limits_t limits[1] = { {
    .max_cost_per_block           = FD_PACK_TEST_MAX_COST_PER_BLOCK,
    .max_write_cost_per_acct      = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT,
    .max_data_bytes_per_block     = MAX_DATA_PER_BLOCK,
    .max_txn_per_microblock       = max_txn_per_microblock,
    .max_microblocks_per_block    = MAX_TEST_TXNS,
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  } };
  ulong footprint = fd_pebble_footprint( pack_depth, 1UL, bank_tile_cnt, limits );

  if( footprint>PACK_SCRATCH_SZ ) FD_LOG_ERR(( "Test required %lu bytes, but scratch was only %lu", footprint, PACK_SCRATCH_SZ ));
#if DETAILED_STATUS_MESSAGES
  else                         FD_LOG_NOTICE(( "Test required %lu bytes of %lu available bytes",    footprint, PACK_SCRATCH_SZ ));
#endif

  fd_pebble_t * pack = fd_pebble_join( fd_pebble_new( pack_scratch, pack_depth, 1UL, bank_tile_cnt, limits, NULL, 0UL, rng ) );
  fd_pebble_set_rotation_end_ns( pack, LONG_MAX );

  outcome->microblock_cnt = 0UL;
  for( ulong i=0UL; i<FD_PACK_MAX_EXECLE_TILES; i++ ) {
    outcome->r_accts_in_use[ i ] = aset_null( );
    outcome->w_accts_in_use[ i ] = aset_null( );
  }

  return pack;
}


/* Makes enough of a transaction to schedule that reads one account for
   each character in reads and writes one account for each character in
   writes.  The characters before the nul-terminator in reads and writes
   should be in [0x30, 0x70), basically numbers and uppercase letters.
   Adds a unique signer.  A computeBudgetInstruction will be included
   with compute requested cus and another instruction will be added
   requesting loaded_data_sz bytes of accounts data.  Fee will be set to
   5^priority, so that even with a large stall, it should still schedule
   in decreasing priority order.  priority should be in (0, 13.5].
   Stores the created transaction in txn_scratch[ i ] and
   payload_scratch[ i ].  If priority_fees is non-null, it will contain
   the priority fee in lamports. If pack_cost_estimate is non-null, it
   will contain the cost estimate used by pack when packing blocks. */
static void
make_transaction1( fd_txn_p_t * txnp,
                   ulong        i,
                   uint         compute,
                   uint         loaded_data_sz,
                   double       priority,
                   char const * writes,
                   char const * reads,
                   ulong *      priority_fees,
                   ulong *      pack_cost_estimate ) {
  uchar * p = txnp->payload;
  uchar * p_base = p;
  fd_txn_t * t = TXN( txnp );

  *(p++) = (uchar)1;
  fd_memcpy( p,                                   &i,               sizeof(ulong)                                    );
  fd_memcpy( p+sizeof(ulong),                     SIGNATURE_SUFFIX, FD_TXN_SIGNATURE_SZ - sizeof(ulong)-sizeof(uint) );
  fd_memcpy( p+FD_TXN_SIGNATURE_SZ-sizeof(ulong), &compute,         sizeof(uint)                                     );
  p += FD_TXN_SIGNATURE_SZ;
  t->transaction_version = FD_TXN_VLEGACY;
  t->signature_cnt = 1;
  t->signature_off = 1;
  t->message_off = FD_TXN_SIGNATURE_SZ+1UL;
  t->readonly_signed_cnt = 0;
  ulong programs_to_include = 2UL; /* 1 for compute budget, 1 for "work" program */
  t->readonly_unsigned_cnt = (uchar)(strlen( reads ) + programs_to_include);
  t->acct_addr_cnt = (ushort)(1UL + strlen( reads ) + programs_to_include + strlen( writes ));

  t->acct_addr_off = FD_TXN_SIGNATURE_SZ+1UL;

  /* Add the signer */
  *p = 's' + 0x80; fd_memcpy( p+1, &i, sizeof(ulong) ); memset( p+9, 'S', FD_TXN_ACCT_ADDR_SZ-9 ); p += FD_TXN_ACCT_ADDR_SZ;
  /* Add the writable accounts */
  for( ulong i = 0UL; writes[i] != '\0'; i++ ) {
    memset( p, writes[i], FD_TXN_ACCT_ADDR_SZ );
    p += FD_TXN_ACCT_ADDR_SZ;
  }
  /* Add the compute budget */
  fd_memcpy( p, FD_COMPUTE_BUDGET_PROGRAM_ID, FD_TXN_ACCT_ADDR_SZ ); p += FD_TXN_ACCT_ADDR_SZ;
  /* Add the work program */
  fd_memcpy( p, WORK_PROGRAM_ID, FD_TXN_ACCT_ADDR_SZ ); p += FD_TXN_ACCT_ADDR_SZ;
  /* Add the readonly accounts */
  for( ulong i = 0UL; reads[i] != '\0'; i++ ) {
    memset( p, reads[i], FD_TXN_ACCT_ADDR_SZ );
    p += FD_TXN_ACCT_ADDR_SZ;
  }

  t->recent_blockhash_off = 0;
  t->addr_table_lookup_cnt = 0;
  t->addr_table_adtl_writable_cnt = 0;
  t->addr_table_adtl_cnt = 0;
  t->instr_cnt = (ushort)(3UL + (ulong)fd_uint_popcnt( compute ));

  uchar prog_start = (uchar)(1UL+strlen( writes ));

  t->instr[ 0 ].program_id = prog_start;
  t->instr[ 0 ].acct_cnt = 0;
  t->instr[ 0 ].data_sz = 5;
  t->instr[ 0 ].acct_off = (ushort)(p - p_base);
  t->instr[ 0 ].data_off = (ushort)(p - p_base);

  /* Write instruction data */
  *p = 2; fd_memcpy( p+1, &compute, sizeof(uint) );
  p += 5UL;

  t->instr[ 1 ].program_id = prog_start;
  t->instr[ 1 ].acct_cnt = 0;
  t->instr[ 1 ].data_sz = 9;
  t->instr[ 1 ].acct_off = (ushort)(p - p_base);
  t->instr[ 1 ].data_off = (ushort)(p - p_base);

  /* 3 corresponds to SetComputeUnitPrice */
  ulong rewards_per_cu = (ulong) (pow( 5.0, priority )*10000.0 / (double)compute);
  *p = 3; fd_memcpy( p+1, &rewards_per_cu, sizeof(ulong) );
  p += 9UL;

  t->instr[ 2 ].program_id = prog_start;
  t->instr[ 2 ].acct_cnt = 0;
  t->instr[ 2 ].data_sz = 5;
  t->instr[ 2 ].acct_off = (ushort)(p - p_base);
  t->instr[ 2 ].data_off = (ushort)(p - p_base);

  /* 4 corresponds to SetLoadedAccountsDataSizeLimit */
  *p = 4; fd_memcpy( p+1, &loaded_data_sz, sizeof(uint) );
  p += 5UL;

  ulong j = 3UL;
  for( uint i = 0U; i<32U; i++ ) {
    if( compute & (1U << i) ) {
      *p = (uchar)i;
      t->instr[ j ].program_id = (uchar)(prog_start + 1);
      t->instr[ j ].acct_cnt = 0;
      t->instr[ j ].data_sz = 1;
      t->instr[ j ].acct_off = (ushort)(p - p_base);
      t->instr[ j ].data_off = (ushort)(p - p_base);
      j++;
      p++;
    }
  }

  txnp->payload_sz = (ushort)(p-p_base);
  fd_ulong_store_if( !!priority_fees, priority_fees, (rewards_per_cu * compute + 999999UL)/1000000UL );
  fd_ulong_store_if( !!pack_cost_estimate, pack_cost_estimate, fd_pack_compute_cost( TXN( txnp ), txnp->payload, NULL, NULL, NULL, NULL, NULL ) );
}

static void
make_transaction( ulong        i,
                  uint         compute,
                  uint         loaded_data_sz,
                  double       priority,
                  char const * writes,
                  char const * reads,
                  ulong *      priority_fees,
                  ulong *      pack_cost_estimate ) {
  make_transaction1( &txnp_scratch[ i ], i, compute, loaded_data_sz, priority, writes, reads, priority_fees, pack_cost_estimate );
}

static void
make_vote_transaction1( fd_txn_p_t * txnp,
                        ulong        i ) {
  uchar * p = txnp->payload;
  fd_memcpy( p, sample_vote, sample_vote_sz );
  txnp->payload_sz = (ushort)sample_vote_sz;

  /* Make signature and the two writable accounts unique */
  p[ 0x01+(i%8) ] = (uchar)(p[ 0x01+(i%8) ] + 1UL + (i/8));
  p[ 0x45+(i%8) ] = (uchar)(p[ 0x45+(i%8) ] + 1UL + (i/8));
  p[ 0x65+(i%8) ] = (uchar)(p[ 0x65+(i%8) ] + 1UL + (i/8));
  FD_TEST( fd_txn_parse( p, sample_vote_sz, TXN( txnp ), NULL ) );
}

static void
make_vote_transaction( ulong i ) {
  make_vote_transaction1( &txnp_scratch[ i ], i );
}

/* Makes enough of a durable nonce transaction to be scheduleable.
   nonce_acct_idx and nonce_auth_idx are in [0, 8).  Account 0 is a
   writable signer, 1 is a readonly signer, 2 through 5 are writable
   non-signers, and 6 and 7 are readonly non-signers.  The
   recent blockhash is a 32-byte repetition of the specified character.
   i and priority are as in make_transaction. */
static void
make_nonce_transaction1( fd_txn_p_t * txnp,
                         ulong        i,
                         double       priority,
                         uchar        nonce_acct_idx,
                         uchar        nonce_auth_idx,
                         char         recent_blockhash ) {
  uchar * p = txnp->payload;
  uchar * p_base = p;
  fd_txn_t * t = TXN( txnp );

  uint loaded_data_sz = 10000U;
  uint compute        = 10001U;

  *(p++) = (uchar)2;
  fd_memcpy( p,                                   &i,               sizeof(ulong)                                    );
  fd_memcpy( p+sizeof(ulong),                     SIGNATURE_SUFFIX, FD_TXN_SIGNATURE_SZ - sizeof(ulong)-sizeof(uint) );
  fd_memcpy( p+FD_TXN_SIGNATURE_SZ-sizeof(ulong), &compute,         sizeof(uint)                                     );
  p += FD_TXN_SIGNATURE_SZ;

  fd_memset( p, 'b', 64UL );
  p += FD_TXN_SIGNATURE_SZ;

  t->transaction_version = FD_TXN_VLEGACY;
  t->signature_cnt = 2;
  t->signature_off = 1;
  t->message_off = 2*FD_TXN_SIGNATURE_SZ+1UL;
  t->readonly_signed_cnt = 1;
  t->readonly_unsigned_cnt = 5; /* 2 + compute budget, system program, recent blockhashes */
  t->acct_addr_cnt = 11;


  /* Add the recent blockhash */
  t->recent_blockhash_off = (ushort)(p - p_base);
  fd_memset( p, recent_blockhash, 32UL );         p += 32UL;

  t->acct_addr_off = (ushort)(p - p_base);
  for( ulong i=0UL; i<8UL; i++ ) { fd_memset( p, (char)('c' + i), FD_TXN_ACCT_ADDR_SZ ); p+=FD_TXN_ACCT_ADDR_SZ; }

  static uchar const recent_blockhashes_sysvar[FD_TXN_ACCT_ADDR_SZ] = { SYSVAR_RECENT_BLKHASH_ID };

  fd_memcpy( p, FD_COMPUTE_BUDGET_PROGRAM_ID, FD_TXN_ACCT_ADDR_SZ ); p += FD_TXN_ACCT_ADDR_SZ;
  fd_memset( p, '\0',                         FD_TXN_ACCT_ADDR_SZ ); p += FD_TXN_ACCT_ADDR_SZ; /* system program */
  fd_memcpy( p, recent_blockhashes_sysvar,    FD_TXN_ACCT_ADDR_SZ ); p += FD_TXN_ACCT_ADDR_SZ;

  t->addr_table_lookup_cnt = 0;
  t->addr_table_adtl_writable_cnt = 0;
  t->addr_table_adtl_cnt = 0;
  t->instr_cnt = 4;

  uchar budget_prog_idx = 8;
  uchar system_prog_idx = 9;

  t->instr[ 0 ].program_id = system_prog_idx;
  t->instr[ 0 ].acct_cnt = 3;
  t->instr[ 0 ].data_sz = 4;
  t->instr[ 0 ].acct_off = (ushort)(p - p_base);
  *(p++) = nonce_acct_idx;
  *(p++) = 10;
  *(p++) = nonce_auth_idx;
  t->instr[ 0 ].data_off = (ushort)(p - p_base);
  FD_STORE( uint, p, 0x4U );  p += sizeof(uint);

  uchar * ptrs[3];
  for( ulong i=0UL; i<3UL; i++ ) {
    ushort data_sz = fd_ushort_if( i==1UL, 9, 5 );
    t->instr[ 1UL+i ].program_id = budget_prog_idx;
    t->instr[ 1UL+i ].acct_cnt = 0;
    t->instr[ 1UL+i ].data_sz = data_sz;
    t->instr[ 1UL+i ].acct_off = (ushort)(p - p_base);
    t->instr[ 1UL+i ].data_off = (ushort)(p - p_base);
    ptrs[i] = p;
    p += data_sz;
  }

  ulong rewards_per_cu = (ulong) (pow( 5.0, priority )*10000.0 / (double)compute);

  *(ptrs[0]) = 2; fd_memcpy( ptrs[0]+1, &compute,        sizeof(uint)  );
  *(ptrs[1]) = 3; fd_memcpy( ptrs[1]+1, &rewards_per_cu, sizeof(ulong) );
  *(ptrs[2]) = 4; fd_memcpy( ptrs[2]+1, &loaded_data_sz, sizeof(uint)  );

  txnp->payload_sz = (ushort)(p-p_base);
}

static void
make_nonce_transaction( ulong        i,
                        double       priority,
                        uchar        nonce_acct_idx,
                        uchar        nonce_auth_idx,
                        char         recent_blockhash ) {
  make_nonce_transaction1( &txnp_scratch[ i ], i, priority, nonce_acct_idx, nonce_auth_idx, recent_blockhash );
}

static void
make_system_transaction( ulong        i,
                         double       priority,
                         char const * instr_data,
                         char const * writes,
                         char const * reads ) {
  make_transaction1( &txnp_scratch[ i ], i, 4096UL, 1000UL, priority, writes, reads, NULL, NULL );
  uchar * payload = txnp_scratch[ i ].payload;
  fd_txn_t * txn = TXN( txnp_scratch+i );
  memset( payload + txn->acct_addr_off + 32UL*(2UL+strlen(writes)), '\0', 32UL ); /* replace work program with system program */
  FD_TEST( txn->instr_cnt==4UL );
  long decode = fd_base64_decode( payload + txn->instr[3].data_off, instr_data, strlen(instr_data) );
  FD_TEST( decode>0L );
  txn->instr[3].data_sz = (ushort)decode;
}

static int
insert1( fd_txn_p_t * txnp,
         ulong        i,
         fd_pebble_t *  pack ) {
  fd_txn_e_t * slot = fd_pebble_insert_txn_init( pack );
  memcpy( slot->txnp, txnp, sizeof(fd_txn_p_t) );
  ulong _deleted;
  return fd_pebble_insert_txn_fini( pack, slot, i, &_deleted );
}

static int
insert( ulong       i,
        fd_pebble_t * pack ) {
  return insert1( &txnp_scratch[ i ], i, pack );
}

static void
schedule_validate_microblock( fd_pebble_t * pack,
                              ulong total_cus,
                              ulong min_txns,
                              ulong min_rewards,
                              ulong bank_tile,
                              pack_outcome_t * outcome ) {

  ulong pre_txn_cnt  = fd_pebble_avail_txn_cnt( pack );
  fd_pebble_microblock_complete( pack, bank_tile );
  ulong txn_cnt = fd_pebble_schedule_next_microblock( pack, total_cus, bank_tile, ALL, outcome->results );
  ulong post_txn_cnt = fd_pebble_avail_txn_cnt( pack );

#if DETAILED_STATUS_MESSAGES
  FD_LOG_NOTICE(( "Scheduling microblock. %lu avail -> %lu avail. %lu scheduled", pre_txn_cnt, post_txn_cnt, txn_cnt ));
#endif

  FD_TEST( txn_cnt >= min_txns );
  FD_TEST( pre_txn_cnt-post_txn_cnt == txn_cnt );

  ulong total_rewards = 0UL;

  aset_t  read_accts = aset_null( );
  aset_t write_accts = aset_null( );

  for( ulong i=0UL; i<txn_cnt; i++ ) {
    fd_txn_p_t * txnp = outcome->results[i].txnp;
    fd_txn_t   * txn  = TXN(txnp);

    fd_compute_budget_program_state_t cbp;
    fd_compute_budget_program_init( &cbp );

    ulong rewards = 0UL;
    uint compute = 0U;
    ulong requested_loaded_accounts_data_cost = 0UL;
    uchar const * addresses = txnp->payload + txn->acct_addr_off;
    ulong non_builtin_cnt = 0UL;
    for( ulong i=0UL; i<txn->instr_cnt; i++ ) {
      if( !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, FD_COMPUTE_BUDGET_PROGRAM_ID, FD_TXN_ACCT_ADDR_SZ ) ) {
        FD_TEST( fd_compute_budget_program_parse( txnp->payload + txn->instr[ i ].data_off, txn->instr[ i ].data_sz, &cbp ) );
      }

      int is_builtin =
            !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ VOTE_PROG_ID },            FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ SYS_PROG_ID },             FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ COMPUTE_BUDGET_PROG_ID },  FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ BPF_UPGRADEABLE_PROG_ID }, FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ BPF_LOADER_1_PROG_ID },    FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ BPF_LOADER_2_PROG_ID },    FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ LOADER_V4_PROG_ID },       FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ KECCAK_SECP_PROG_ID },     FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ ED25519_SV_PROG_ID },      FD_TXN_ACCT_ADDR_SZ );
      non_builtin_cnt += !is_builtin;
    }
    fd_compute_budget_program_finalize( &cbp, txn->instr_cnt, txn->instr_cnt-non_builtin_cnt, &rewards, &compute, &requested_loaded_accounts_data_cost );

    total_rewards += rewards;

    fd_acct_addr_t const * acct = fd_txn_get_acct_addrs( txn, txnp->payload );
    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE_NONSIGNER_IMM );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
      ulong j=fd_txn_acct_iter_idx( iter );
      uchar b0 = acct[j].b[0]; uchar b1 = acct[j].b[1];
      if( (0x30UL<=b0) & (b0<0x70UL) & (b0==b1) ) {
        FD_TEST( !aset_test( write_accts, (ulong)b0-0x30 ) );
        write_accts = aset_insert( write_accts, (ulong)b0-0x30UL );
      }
    }
    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY_NONSIGNER_IMM );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
      ulong j=fd_txn_acct_iter_idx( iter );
      uchar b0 = acct[j].b[0]; uchar b1 = acct[j].b[1];
      if( (0x30UL<=b0) & (b0<0x70UL) & (b0==b1) )
        read_accts = aset_insert( read_accts, (ulong)b0-0x30UL );
    }
  }

  FD_TEST( total_rewards >= min_rewards );

  FD_TEST( aset_is_null( aset_intersect( read_accts, write_accts ) ) );

  /* Check for conflict with microblocks on other bank tiles */
  for( ulong i=0UL; i<fd_pebble_bank_tile_cnt( pack ); i++ ) {
    if( i==bank_tile ) continue;

    FD_TEST( aset_is_null( aset_intersect( write_accts, outcome->r_accts_in_use[ i ] ) ) );
    FD_TEST( aset_is_null( aset_intersect( write_accts, outcome->w_accts_in_use[ i ] ) ) );
    FD_TEST( aset_is_null( aset_intersect( read_accts,  outcome->w_accts_in_use[ i ] ) ) );
  }
  outcome->r_accts_in_use[ bank_tile ] =  read_accts;
  outcome->w_accts_in_use[ bank_tile ] = write_accts;

  outcome->microblock_cnt++;
  if( extra_verify ) FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

void test0( void ) {
  FD_LOG_NOTICE(( "TEST 0" ));
  fd_pebble_t * pack = init_all( 128UL, 3UL, 128UL, &outcome );
  ulong i = 0UL;
  ulong reward;
  ulong cost_estimate;
  ulong total_rewards = 0UL;
  ulong total_cost_estimate = 0UL;
  make_transaction( i,  500U, 500U, 11.0, "A",    "B", &reward, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate; total_rewards += reward;
  make_transaction( i,  500U, 500U, 10.0, "C",    "D", &reward, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate; total_rewards += reward;
  make_transaction( i,  800U, 500U, 10.0, "EFGH", "D", &reward, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate; total_rewards += reward;
  schedule_validate_microblock( pack, total_cost_estimate, 3UL, total_rewards, 0UL, &outcome );

  make_transaction( i,  500U, 500U, 10.0, "D", "I", &reward, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate; total_rewards += reward;
  schedule_validate_microblock( pack, total_cost_estimate, 0UL, 0UL, 1UL, &outcome ); /* Can't schedule because conflict*/
  schedule_validate_microblock( pack, total_cost_estimate, 0UL, 0UL, 2UL, &outcome ); /* conflict continues ... */
  schedule_validate_microblock( pack, total_cost_estimate, 1UL, 0UL, 0UL, &outcome ); /* conflict gone.*/
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

/* The original two that broke my first algorithm */
void test1( void ) {
  FD_LOG_NOTICE(( "TEST 1" ));
  fd_pebble_t * pack = init_all( 128UL, 1UL, 128UL, &outcome );
  ulong i = 0;
  ulong cost_estimate;
  ulong total_cost_estimate = 0UL;
  ulong reward1, reward2;
  make_transaction( i,  500U, 500U, 11.0, "A", "B", &reward1, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i,  500U, 500U, 10.0, "B", "A", &reward2, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  schedule_validate_microblock( pack, total_cost_estimate, 1UL, reward1, 0UL, &outcome );
  schedule_validate_microblock( pack, total_cost_estimate, 1UL, reward2, 0UL, &outcome );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

void test2( void ) {
  FD_LOG_NOTICE(( "TEST 2" ));
  fd_pebble_t * pack = init_all( 128UL, 1UL, 128UL, &outcome );
  ulong i = 0;
  double j = 13.0;
  ulong cost_estimate;
  ulong total_cost_estimate = 0UL;
  ulong r0, r1, r2, r3;
  make_transaction( i,  500U, 500U, j--, "B", "A", &r0, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i,  500U, 500U, j--, "C", "B", &r1, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i,  500U, 500U, j--, "D", "C", &r2, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i,  500U, 500U, j--, "A", "D", &r3, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  schedule_validate_microblock( pack, total_cost_estimate, 2UL, r0+r2, 0UL, &outcome );
  schedule_validate_microblock( pack, total_cost_estimate, 2UL, r1+r3, 0UL, &outcome );

  /* A smart scheduler that allows read bypass could schedule the first 3 at
     the same time then #4 after they all finish. */
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

void test_vote( void ) {
  FD_LOG_NOTICE(( "TEST VOTE" ));
  fd_pebble_t * pack = init_all( 128UL, 1UL, 4UL, &outcome );
  ulong i = 0;
  make_vote_transaction( i );
  ulong pack_cost_estimate = 4UL * fd_pack_compute_cost( TXN( &txnp_scratch[ i ] ), txnp_scratch[ i ].payload, NULL, NULL, NULL, NULL, NULL );

  make_vote_transaction( i ); insert( i++, pack );
  make_vote_transaction( i ); insert( i++, pack );
  make_vote_transaction( i ); insert( i++, pack );
  make_vote_transaction( i ); insert( i++, pack );

  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 4UL );
  /* Votes are scheduled like any other transaction */
  schedule_validate_microblock( pack, pack_cost_estimate, 4UL, 0UL, 0UL, &outcome );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 0UL );

  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

static fd_ed25519_sig_t const *
txnp_get_signatures( fd_txn_p_t const * txnp ) {
  return fd_txn_get_signatures( TXN( txnp ), txnp->payload );
}

static void
test_delete( void ) {
  ulong i = 0UL;
  FD_LOG_NOTICE(( "TEST DELETE" ));
  fd_pebble_t * pack = init_all( 10240UL, 4UL, 128UL, &outcome );
  ulong cost_estimate;
  ulong total_cost_estimate = 0UL;

  make_transaction( i, 800U, 500U, 12.0, "A", "B", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 700U, 500U, 11.0, "C", "D", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 600U, 500U, 10.0, "E", "F", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 500U, 500U,  9.0, "G", "H", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 400U, 500U,  8.0, "I", "J", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 300U, 500U,  7.0, "K", "L", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;

  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 6UL );

  fd_ed25519_sig_t const * sig0 = txnp_get_signatures( &txnp_scratch[0] );
  fd_ed25519_sig_t const * sig2 = txnp_get_signatures( &txnp_scratch[2] );
  fd_ed25519_sig_t const * sig4 = txnp_get_signatures( &txnp_scratch[4] );

  FD_TEST( fd_pebble_delete_transaction( pack, sig0 ) );  FD_TEST( !fd_pebble_delete_transaction( pack, sig0 ) );
  FD_TEST( fd_pebble_delete_transaction( pack, sig2 ) );  FD_TEST( !fd_pebble_delete_transaction( pack, sig2 ) );
  FD_TEST( fd_pebble_delete_transaction( pack, sig4 ) );  FD_TEST( !fd_pebble_delete_transaction( pack, sig4 ) );

  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 3UL );

  schedule_validate_microblock( pack, total_cost_estimate, 3UL, 0UL, 0UL, &outcome );

  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 0UL );

  fd_ed25519_sig_t const * sig1 = txnp_get_signatures( &txnp_scratch[1] );
  fd_ed25519_sig_t const * sig3 = txnp_get_signatures( &txnp_scratch[3] );
  fd_ed25519_sig_t const * sig5 = txnp_get_signatures( &txnp_scratch[5] );

  /* transactions 1,3,5 were scheduled so now deleting them fails */
  FD_TEST( !fd_pebble_delete_transaction( pack, sig1 ) );
  FD_TEST( !fd_pebble_delete_transaction( pack, sig3 ) );
  FD_TEST( !fd_pebble_delete_transaction( pack, sig5 ) );

  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 0UL );

  i=0UL;
  ulong r0, r2;
  ulong cost0, cost1, cost5;
  make_transaction( i, 800U, 500U, 12.0, "A", "B", &r0,   &cost0 );  insert( i++, pack ); total_cost_estimate += cost0;
  make_transaction( i, 700U, 500U, 11.0, "A", "D", NULL, &cost1 );  insert( i++, pack ); total_cost_estimate += cost1;
  make_transaction( i, 600U, 500U, 10.0, "A", "F", &r2,   &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 500U, 500U,  9.0, "A", "H", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 400U, 500U,  8.0, "A", "J", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 300U, 500U,  7.0, "A", "L", NULL, &cost5 );  insert( i++, pack ); total_cost_estimate += cost5;

  /* They all conflict now */

  schedule_validate_microblock( pack, total_cost_estimate, 1UL, r0, 1UL, &outcome );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 5UL );

  total_cost_estimate -= cost0 + cost1 + cost5;
  FD_TEST( !fd_pebble_delete_transaction( pack, sig0 ) );
  FD_TEST(  fd_pebble_delete_transaction( pack, sig1 ) );
  FD_TEST(  fd_pebble_delete_transaction( pack, sig5 ) );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 3UL );

  /* wait the gap */
  schedule_validate_microblock( pack, total_cost_estimate, 0UL, 0, 2UL, &outcome );
  schedule_validate_microblock( pack, total_cost_estimate, 0UL, 0, 3UL, &outcome );
  schedule_validate_microblock( pack, total_cost_estimate, 0UL, 0, 0UL, &outcome );

  schedule_validate_microblock( pack, total_cost_estimate, 1UL, r2, 1UL, &outcome );
  FD_TEST(  fd_pebble_delete_transaction( pack, sig3 ) );
  FD_TEST(  fd_pebble_delete_transaction( pack, sig4 ) );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

static void
test_expiration( void ) {
  ulong i = 0UL;
  FD_LOG_NOTICE(( "TEST EXPIRATION" ));
  fd_pebble_t * pack = init_all( 10240UL, 4UL, 128UL, &outcome );

  make_transaction( i, 800U, 500U, 12.0, "A", "B", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 700U, 500U, 11.0, "C", "D", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 600U, 500U, 10.0, "E", "F", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 500U, 500U,  9.0, "G", "H", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 400U, 500U,  8.0, "I", "J", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 300U, 500U,  7.0, "K", "L", NULL, NULL ); insert( i++, pack );

  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 6UL );

  FD_TEST( fd_pebble_expire_before( pack, 2UL ) == 2UL ); /* expire 0, 1 */

  fd_ed25519_sig_t const * sig1 = txnp_get_signatures( &txnp_scratch[1] );
  /* transaction 1 was expired, so now deleting it fails */
  FD_TEST( !fd_pebble_delete_transaction( pack, sig1 ) );

  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 4UL );

  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 4UL, 0UL, 0UL, &outcome );

  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 0UL );

  FD_TEST( fd_pebble_expire_before( pack, 10UL ) == 0UL );

  /* These 4 get rejected because they are expired */
  make_transaction( i, 800U, 500U, 12.0, "A", "B", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 700U, 500U, 11.0, "C", "D", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 600U, 500U, 10.0, "E", "F", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 500U, 500U,  9.0, "G", "H", NULL, NULL ); insert( i++, pack );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 0UL );

  make_transaction( i, 500U, 500U,  9.0, "A", "H", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 400U, 500U,  8.0, "A", "J", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 300U, 500U,  7.0, "A", "L", NULL, NULL ); insert( i++, pack );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 3UL );

  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, 0UL, 1UL, &outcome );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 2UL );
  /* Even though txn 10 is expired, it was already scheduled, so account
     A is still in use. */
  FD_TEST( fd_pebble_expire_before( pack, 12UL ) == 1UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 1UL );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, 0UL, 1UL, &outcome );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );

  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 0UL );

  /* Insert enough to cause them to go in the penalty treap */
  for( ulong j=0UL; j<200UL; j++ ) {
    make_transaction( i, 800U, 500U, 12.0, "A", "B", NULL, NULL ); insert( i++, pack );
  }
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  FD_TEST( fd_pebble_expire_before( pack, i-100UL ) == 100UL );
  for( ulong i=100UL; i<200UL; i++ ) {
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
    if( i%16UL==0UL ) FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  }
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

static void
performance_test2( void ) {
  FD_LOG_NOTICE(( "TEST INDEPENDENT PERFORMANCE" ));

  fd_pack_limits_t limits[ 1 ] = { {
      .max_cost_per_block           = 1000000000,
      .max_write_cost_per_acct      = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT,
      .max_data_bytes_per_block     = ULONG_MAX/2UL,
      .max_txn_per_microblock       = MAX_TXN_PER_MICROBLOCK,
      .max_microblocks_per_block    = 10000000UL,
      .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
      .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  } };
  /* Make 1024 transaction with different fee payers, no instructions,
     no other accounts. */
  for( ulong i=0UL; i<MAX_TEST_TXNS; i++ ) {
    uchar    * p      = payload_scratch[ i ];
    uchar    * p_base = p;
    fd_txn_t * t      = (fd_txn_t*) txn_scratch[ i ];

    *(p++) = (uchar)1;
    fd_memcpy( p,               &i,               sizeof(ulong)                                    );
    fd_memcpy( p+sizeof(ulong), SIGNATURE_SUFFIX, FD_TXN_SIGNATURE_SZ - sizeof(ulong)-sizeof(uint) );

    /* Just enough of a transaction to satisfy pack */
    p += FD_TXN_SIGNATURE_SZ;
    t->transaction_version   = FD_TXN_VLEGACY;
    t->signature_cnt         = 1;
    t->signature_off         = 1;
    t->message_off           = FD_TXN_SIGNATURE_SZ+1UL;
    t->readonly_signed_cnt   = 0;
    t->readonly_unsigned_cnt = 0;
    t->acct_addr_cnt         = 1;
    t->acct_addr_off         = FD_TXN_SIGNATURE_SZ+1UL;

    t->recent_blockhash_off         = 0;
    t->addr_table_lookup_cnt        = 0;
    t->addr_table_adtl_writable_cnt = 0;
    t->addr_table_adtl_cnt          = 0;
    t->instr_cnt                    = 0;

    /* Add the signer */
    *p = 's' + 0x80; fd_memcpy( p+1, &i, sizeof(ulong) ); memset( p+9, 'S', 32-9 ); p += FD_TXN_ACCT_ADDR_SZ;

    payload_sz[ i ] = (ulong)(p-p_base);
  }
  FD_TEST( fd_pebble_footprint( 1024UL, 0UL, 4UL, limits )<PACK_SCRATCH_SZ );
#define INNER_ROUNDS (FD_PACK_TEST_MAX_COST_PER_BLOCK/(1020UL * 1024UL))
#define OUTER_ROUNDS 88
  long elapsed = 0L;

  fd_pebble_t * pack = fd_pebble_join( fd_pebble_new( pack_scratch, 1024UL, 0UL, 4UL, limits, NULL, 0UL, rng ) );

  for( ulong outer=0UL; outer<OUTER_ROUNDS; outer++ ) {
    elapsed -= fd_log_wallclock();
    for( ulong j=0UL; j<INNER_ROUNDS; j++ ) {
      for( ulong i=0UL; i<1024UL; i++ ) {
        fd_txn_e_t * slot      = fd_pebble_insert_txn_init( pack );
        fd_txn_t *   txn       = (fd_txn_t *)txn_scratch[ i ];
        slot->txnp->payload_sz = (ushort)payload_sz[ i ];
        fd_memcpy( slot->txnp->payload, payload_scratch[ i ], payload_sz[ i ]                                                );
        fd_memcpy( TXN(slot->txnp),     txn,                  fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );
        ulong _deleted;
        fd_pebble_insert_txn_fini( pack, slot, 0UL, &_deleted );
      }
      ulong scheduled = 0UL;
      for( ulong i=0UL; i<1024UL/MAX_TXN_PER_MICROBLOCK+1UL; i++ ) {
        scheduled += fd_pebble_schedule_next_microblock( pack, MAX_TXN_PER_MICROBLOCK*26000UL, i&3UL, ALL, outcome.results );
        fd_pebble_microblock_complete( pack, i&3UL );
      }
      FD_TEST( scheduled==1024UL );
    }
    elapsed += fd_log_wallclock();
    fd_pebble_end_block( pack );
  }

  ulong txns = OUTER_ROUNDS*INNER_ROUNDS*1024UL;
  FD_LOG_NOTICE(( "Inserted and scheduled %lu minimal transactions in %li ns. %f ns/txn", txns, elapsed,
                                                                                          (double)elapsed/(double)txns ));
#undef OUTER_ROUNDS
#undef INNER_ROUNDS
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

void performance_test( int extra_bench ) {
  FD_LOG_NOTICE(( "TEST PERFORMANCE" ));
  ulong tx1_cost, tx2_cost;
  make_transaction( 0, 700U, 500U, 12.0, "ABC", "DEF",    NULL, &tx1_cost ); /* Total cost 11634 */
  make_transaction( 1, 500U, 500U, 12.0, "GHJ", "KLMNOP", NULL, &tx2_cost ); /* Total cost 11434 */

  /* Move txnp to dense array */
  memcpy( txn_scratch[ 0 ], TXN( &txnp_scratch[ 0 ] ), FD_TXN_MAX_SZ );
  memcpy( txn_scratch[ 1 ], TXN( &txnp_scratch[ 1 ] ), FD_TXN_MAX_SZ );
  memcpy( payload_scratch[ 0 ], txnp_scratch[ 0 ].payload, txnp_scratch[ 0 ].payload_sz );
  memcpy( payload_scratch[ 1 ], txnp_scratch[ 1 ].payload, txnp_scratch[ 1 ].payload_sz );
  payload_sz[ 0 ] = txnp_scratch[ 0 ].payload_sz;
  payload_sz[ 1 ] = txnp_scratch[ 1 ].payload_sz;

  fd_wksp_t * wksp = fd_wksp_new_anonymous( FD_SHMEM_GIGANTIC_PAGE_SZ, 1UL, fd_log_cpu_id(), "test_pack", 0UL );

  /* Above 8192, we start running into MAX_WRITE_COST_PER_ACCT.
     Obviously, calling end_block fixes that, but it muddies the
     performance measurements. */
  ulong max_heap_sz = fd_ulong_if( (!!wksp) & extra_bench, 8192UL, 2048UL );
  ulong linear_inc  = fd_ulong_if( extra_bench, 256UL, 9999999UL );

  FD_LOG_NOTICE(( "All columns in units ns/txn except depth and End block (ns/call)" ));
  FD_LOG_NOTICE(( "Depth\tPreinsert\tInsert\tEnd block\tSchedule\tSkip fast\tSkip normal 1\tSkip normal 2" ));

#define ITER_CNT 10UL
#define WARMUP    2UL
  for( ulong heap_sz=16UL; heap_sz<=max_heap_sz; heap_sz = fd_ulong_min( heap_sz*2UL, heap_sz+linear_inc ) ) {
    fd_pack_limits_t limits[ 1 ] = { {
        .max_cost_per_block           = FD_PACK_TEST_MAX_COST_PER_BLOCK,
        .max_write_cost_per_acct      = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT,
        .max_data_bytes_per_block     = ULONG_MAX/2UL,
        .max_txn_per_microblock       = 3UL,
        .max_microblocks_per_block    = heap_sz,
        .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
        .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
    } };

    ulong footprint = fd_pebble_footprint( heap_sz, 0UL, 1UL, limits );
    void * _mem;
    if( FD_LIKELY( wksp ) ) _mem = fd_wksp_alloc_laddr( wksp, fd_pebble_align(), footprint, 4UL );
    else                    { FD_TEST( footprint<PACK_SCRATCH_SZ ); _mem = pack_scratch; }

    long preinsert = 0L;
    long insert    = 0L;
    long end_block = 0L;
    long skip0     = 0L;
    long skip1     = 0L;
    long skip2     = 0L;
    long schedule  = 0L;

    for( ulong iter=0UL; iter<ITER_CNT; iter++ ) {
      fd_pebble_t * pack = fd_pebble_join( fd_pebble_new( _mem, heap_sz, 0UL, 1UL, limits, NULL, 0UL, rng ) );

      FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );

      if( FD_LIKELY( iter>=WARMUP ) ) preinsert -= fd_log_wallclock( );
      for( ulong j=0UL; j<heap_sz; j++ ) {
        memcpy( payload_scratch[j&1]+1UL, &j, sizeof(ulong) );
        fd_txn_e_t * slot       = fd_pebble_insert_txn_init( pack );
        fd_txn_t *   txn        = (fd_txn_t*) txn_scratch[ j&1 ];
        slot->txnp->payload_sz  = (ushort)payload_sz[ j&1 ];
        fd_memcpy( slot->txnp->payload, payload_scratch[ j&1 ], payload_sz[ j&1 ]                                              );
        fd_memcpy( TXN(slot->txnp),     txn,                    fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );
        fd_pebble_insert_txn_cancel( pack, slot );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) preinsert += fd_log_wallclock( );

      if( FD_LIKELY( iter>=WARMUP ) ) insert    -= fd_log_wallclock( );
      for( ulong j=0UL; j<heap_sz; j++ ) {
        memcpy( payload_scratch[j&1]+1UL, &j, sizeof(ulong) );
        fd_txn_e_t * slot       = fd_pebble_insert_txn_init( pack );
        fd_txn_t *   txn        = (fd_txn_t*) txn_scratch[ j&1 ];
        slot->txnp->payload_sz  = (ushort)payload_sz[ j&1 ];
        fd_memcpy( slot->txnp->payload, payload_scratch[ j&1 ], payload_sz[ j&1 ]                                              );
        fd_memcpy( TXN(slot->txnp),     txn,                    fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );

        ulong _deleted;
        fd_pebble_insert_txn_fini( pack, slot, 0UL, &_deleted );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) insert   += fd_log_wallclock( );

      FD_TEST( fd_pebble_avail_txn_cnt( pack )==heap_sz );

      if( FD_LIKELY( iter>=WARMUP ) ) end_block -= fd_log_wallclock( );
      for( ulong j=0UL; j<5UL; j++ ) {
        fd_pebble_end_block( pack );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) end_block += fd_log_wallclock( );

      if( FD_LIKELY( iter>=WARMUP ) ) skip0     -= fd_log_wallclock( );
      for( ulong j=0UL; j<heap_sz/2UL; j++ ) {
        /* With a cap of tx2_cost-1 CUs, nothing fits, but we scan the whole heap
           each time to figure that out. */
        fd_pebble_schedule_next_microblock( pack, tx2_cost - 1UL, 0UL, ALL, outcome.results );
        fd_pebble_microblock_complete( pack, 0UL );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) skip0     += fd_log_wallclock( );
      FD_TEST( fd_pebble_avail_txn_cnt( pack )==heap_sz );

      fd_pebble_end_block( pack );

      if( FD_LIKELY( iter>=WARMUP ) ) schedule  -= fd_log_wallclock( );
      for( ulong j=0UL; j<heap_sz; j++ ) {
        /* With a cap of tx1_cost CUs, we schedule 1 transaction and then
           immediately break. */
        FD_TEST( 1UL==fd_pebble_schedule_next_microblock( pack, tx1_cost, 0UL, ALL, outcome.results ));
        fd_pebble_microblock_complete( pack, 0UL );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) schedule += fd_log_wallclock( );
      FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );

      fd_pebble_end_block( pack );

      /* Fill the heap back up */
      for( ulong j=0UL; j<heap_sz; j++ ) {
        memcpy( payload_scratch[j&1]+1UL, &j, sizeof(ulong) );
        fd_txn_e_t * slot       = fd_pebble_insert_txn_init( pack );
        fd_txn_t *   txn        = (fd_txn_t*) txn_scratch[ j&1 ];
        slot->txnp->payload_sz  = (ushort)payload_sz[ j&1 ];
        fd_memcpy( slot->txnp->payload, payload_scratch[ j&1 ], payload_sz[ j&1 ]                                              );
        fd_memcpy( TXN(slot->txnp),     txn,                    fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );

        ulong _deleted;
        fd_pebble_insert_txn_fini( pack, slot, 0UL, &_deleted );
      }

      FD_TEST( fd_pebble_avail_txn_cnt( pack )==heap_sz );
      if( FD_LIKELY( iter>=WARMUP ) ) skip1  -= fd_log_wallclock( );
      for( ulong j=0UL; j<heap_sz/2UL; j++ ) {
        /* With a cap of tx1_cost+tx2_cost+1 CUs, we schedule a copy of
           transaction 1, scan through all the duplicates of transaction
           1 (which conflict because of accounts), finally find an
           instance of transaction 2, schedule it, and then immediately
           break. */
        FD_TEST( 2UL==fd_pebble_schedule_next_microblock( pack, tx1_cost+tx2_cost+1, 0UL, ALL, outcome.results ) );
        fd_pebble_microblock_complete( pack, 0UL );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) skip1 += fd_log_wallclock( );
      FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );

      fd_pebble_end_block( pack );

      /* Fill the heap back up */
      for( ulong j=0UL; j<heap_sz; j++ ) {
        memcpy( payload_scratch[j&1]+1UL, &j, sizeof(ulong) );
        fd_txn_e_t * slot       = fd_pebble_insert_txn_init( pack );
        fd_txn_t *   txn        = (fd_txn_t*) txn_scratch[ j&1 ];
        slot->txnp->payload_sz  = (ushort)payload_sz[ j&1 ];
        fd_memcpy( slot->txnp->payload, payload_scratch[ j&1 ], payload_sz[ j&1 ]                                              );
        fd_memcpy( TXN(slot->txnp),     txn,                    fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );

        ulong _deleted;
        fd_pebble_insert_txn_fini( pack, slot, 0UL, &_deleted );
      }

      FD_TEST( fd_pebble_avail_txn_cnt( pack )==heap_sz );
      if( FD_LIKELY( iter>=WARMUP ) ) skip2  -= fd_log_wallclock( );
      for( ulong j=0UL; j<heap_sz/2UL; j++ ) {
        /* With a huge CU cap, we schedule a copy of transaction 1,
           scan through all the duplicates of transaction 1 (which
           conflict because of accounts), finally find an instance of
           transaction 2, schedule it, then continue skipping through
           all the copies of transaction 2. */
        FD_TEST( 2UL==fd_pebble_schedule_next_microblock( pack, 5000000UL, 0UL, ALL, outcome.results ) );
        fd_pebble_microblock_complete( pack, 0UL );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) skip2 += fd_log_wallclock( );
      FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
    }
    double denominator = (double)(heap_sz*(ITER_CNT-WARMUP));
    FD_LOG_NOTICE(( "%5lu\t%9.3f\t%6.3f\t%9.0f\t%8.3f\t%9.3f\t%13.3f\t%13.3f", heap_sz,
          (double)(preinsert         )/denominator,
          (double)(insert-preinsert  )/denominator,
          (double)(end_block         )/(double)5.0,
          (double)(schedule          )/denominator,
          (double)(skip0             )/(denominator*(double)(heap_sz    )/2.0),
          (double)(skip1-schedule    )/(denominator*(double)(heap_sz+2UL)/8.0),
          (double)(skip2-schedule    )/(denominator*(double)(heap_sz+2UL)/4.0) ));


    if( FD_LIKELY( wksp ) ) fd_wksp_free_laddr( _mem );
  }
  if( FD_LIKELY( wksp ) ) fd_wksp_delete_anon( wksp );
}

void performance_end_block( void ) {
  fd_wksp_t * wksp = fd_wksp_new_anonymous( FD_SHMEM_GIGANTIC_PAGE_SZ, 1UL, fd_log_cpu_id(), "test_pack", 0UL );

  if( FD_UNLIKELY( !wksp ) ) {
    FD_LOG_NOTICE(( "TEST END BLOCK PERFORMANCE skipped" ));
    return;
  }
  FD_LOG_NOTICE(( "TEST END BLOCK PERFORMANCE" ));

  fd_pack_limits_t limits[ 1 ] = { {
    .max_cost_per_block             = 13UL*FD_PACK_TEST_MAX_COST_PER_BLOCK,
      .max_write_cost_per_acct      = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT,
      .max_data_bytes_per_block     = ULONG_MAX/2UL,
      .max_txn_per_microblock       = MAX_TXN_PER_MICROBLOCK,
      .max_microblocks_per_block    = 16384UL,
      .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
      .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  } };
  ulong footprint = fd_pebble_footprint( 4096UL, 0UL, 8UL, limits );
  void * _mem = fd_wksp_alloc_laddr( wksp, fd_pebble_align(), footprint, 4UL );

  make_transaction( 0UL, 800U, 500U, 4.0, "", "", NULL, NULL );
  memcpy( txn_scratch    [ 0UL ], TXN( &txnp_scratch[ 0UL ] ), FD_TXN_MAX_SZ );
  memcpy( payload_scratch[ 0UL ], txnp_scratch[ 0UL ].payload, txnp_scratch[ 0UL ].payload_sz );
  payload_sz[ 0UL ] = txnp_scratch[ 0UL ].payload_sz;

  FD_LOG_NOTICE(( "Writers\tTime (ms/call)" ));
  fd_pebble_t * pack = fd_pebble_join( fd_pebble_new( _mem, 4096UL, 0UL, 8UL, limits, NULL, 0UL, rng ) );
  for( ulong writers_cnt=1UL; writers_cnt<=16*1024UL; writers_cnt *= 2UL ) {
    long end_block = 0L;

    for( ulong iter=0UL; iter<ITER_CNT; iter++ ) {
      for( ulong i=0UL; i<writers_cnt; i++ ) {
        /* Make signature and signer unique */
        for( int k=0UL; k<4; k++ ) {
          payload_scratch[ 0UL ][ 0x01+k ] = (uchar)((i+iter*writers_cnt)>>(8*k));
          payload_scratch[ 0UL ][ 0x45+k ] = (uchar)((i+iter*writers_cnt)>>(8*k));
        }
        fd_txn_e_t * slot      = fd_pebble_insert_txn_init( pack );
        fd_txn_t *   txn       = (fd_txn_t*) txn_scratch[ 0UL ];
        slot->txnp->payload_sz = (ushort)payload_sz[ 0UL ];
        fd_memcpy( slot->txnp->payload, payload_scratch[ 0UL ], payload_sz[ 0UL ]                                              );
        fd_memcpy( TXN(slot->txnp),     txn,                    fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );

        ulong _deleted;
        fd_pebble_insert_txn_fini( pack, slot, 0UL, &_deleted );
      }
      while( fd_pebble_avail_txn_cnt( pack )>0UL ) {
        FD_TEST( fd_pebble_schedule_next_microblock( pack, 5000000UL, 0UL, ALL, outcome.results ) );
        fd_pebble_microblock_complete( pack, 0UL );
      }

      if( FD_LIKELY( iter>=WARMUP ) ) end_block -= fd_log_wallclock( );
      fd_pebble_end_block( pack );
      if( FD_LIKELY( iter>=WARMUP ) ) end_block += fd_log_wallclock( );
    }
    FD_LOG_NOTICE(( "%8lu\t%2.3f", writers_cnt, (double)end_block/(1000000.0 * (double)(ITER_CNT-WARMUP)) ));
  }

  fd_wksp_free_laddr( _mem );
  fd_wksp_delete_anon( wksp );
#undef WARMUP
#undef ITER_CNT
}

void performance_expire( void ) {
  fd_wksp_t * wksp = fd_wksp_new_anonymous( FD_SHMEM_GIGANTIC_PAGE_SZ, 2UL, fd_log_cpu_id(), "test_pack", 0UL );

  if( FD_UNLIKELY( !wksp ) ) {
    FD_LOG_NOTICE(( "TEST EXPIRE PERFORMANCE skipped" ));
    return;
  }
  FD_LOG_NOTICE(( "TEST EXPIRE PERFORMANCE" ));

  fd_pack_limits_t limits[ 1 ] = { {
    .max_cost_per_block             = 13UL*FD_PACK_TEST_MAX_COST_PER_BLOCK,
      .max_write_cost_per_acct      = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT,
      .max_data_bytes_per_block     = ULONG_MAX/2UL,
      .max_txn_per_microblock       = MAX_TXN_PER_MICROBLOCK,
      .max_microblocks_per_block    = 16384UL,
      .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
      .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  } };
  ulong const depth = 65524UL;
  ulong footprint = fd_pebble_footprint( depth, 0UL, 2UL, limits );
  FD_TEST( footprint<=2UL*FD_SHMEM_GIGANTIC_PAGE_SZ );
  void * _mem = fd_wksp_alloc_laddr( wksp, fd_pebble_align(), footprint, 4UL );

  fd_txn_p_t base_txn[1];
  fd_memset( base_txn, 0, sizeof(base_txn) );
  fd_txn_t * t = TXN( base_txn );
  t->transaction_version = FD_TXN_V0;
  t->signature_cnt = 1;
  t->signature_off = 1;
  t->message_off = FD_TXN_SIGNATURE_SZ+1UL;
  t->readonly_signed_cnt = 0;
  t->readonly_unsigned_cnt = 0;
  t->acct_addr_cnt = 1;
  t->acct_addr_off = FD_TXN_SIGNATURE_SZ+1UL;
  t->addr_table_lookup_cnt = 1;
  t->addr_table_adtl_writable_cnt = 63;
  t->addr_table_adtl_cnt = 63;
  t->instr_cnt = 0;

  fd_memset( base_txn->payload, '\x01', 1UL+64UL+32UL );
  base_txn->payload_sz = 1UL+64UL+32UL;

  fd_pebble_t * pack = fd_pebble_join( fd_pebble_new( _mem, depth, 0UL, 2UL, limits, NULL, 0UL, rng ) );
  ulong k = 0UL;
  long insert_time = -fd_log_wallclock();
  for( ulong i=0UL; i<depth; i++ ) {
    fd_txn_e_t * slot      = fd_pebble_insert_txn_init( pack );
    fd_txn_p_copy( slot->txnp, base_txn );
    /* Change signature */
    FD_STORE( ulong, slot->txnp->payload+1UL, k );    k += 6262324777788087467UL;
    for( ulong j=0UL; j<63UL; j++ ) {
      FD_STORE( ulong, slot->alt_accts[j].b+ 0UL, k ); k += 6262324777788087467UL;
      FD_STORE( ulong, slot->alt_accts[j].b+ 8UL, k ); k += 6262324777788087467UL;
      FD_STORE( ulong, slot->alt_accts[j].b+16UL, k ); k += 6262324777788087467UL;
      FD_STORE( ulong, slot->alt_accts[j].b+24UL, k ); k += 6262324777788087467UL;
    }
    ulong _del[1] = { 0UL };
    FD_TEST( FD_PACK_INSERT_ACCEPT_NONVOTE_ADD==fd_pebble_insert_txn_fini( pack, slot, 10UL, _del ) );
    FD_TEST( *_del==0UL );
  }
  insert_time += fd_log_wallclock();
  FD_LOG_NOTICE(( "INSERT: %8li ns\t%2.3f ns/txn", insert_time, (double)insert_time/(double)depth ));
  long expire_time = -fd_log_wallclock();
  FD_TEST( depth==fd_pebble_expire_before( pack, 11UL ) );
  expire_time += fd_log_wallclock();
  FD_LOG_NOTICE(( "EXPIRE: %8li ns\t%2.3f ns/txn", expire_time, (double)expire_time/(double)depth ));

  fd_wksp_free_laddr( _mem );
  fd_wksp_delete_anon( wksp );
}


void heap_overflow_test( void ) {
  FD_LOG_NOTICE(( "TEST HEAP OVERFLOW" ));
  fd_pebble_t * pack = init_all( 1024UL, 1UL, 2UL, &outcome );
  /* Insert a bunch of low-paying transactions */
  for( ulong j=0UL; j<1024UL; j++ ) {
    fd_txn_e_t * slot = fd_pebble_insert_txn_init( pack );
    make_transaction1( slot->txnp, j, 800U, 500U, 3.0, "ABC", "DEF", NULL, NULL );  /* 11733 cus */
    ulong _deleted;
    fd_pebble_insert_txn_fini( pack, slot, 0UL, &_deleted );
  }
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==1024UL );

  /* Now insert higher-paying transactions. They should mostly take the
     place of the low-paying transactions, but it's probabilistic since
     the transactions conflict a lot. */
  ulong r_hi;
  for( ulong j=0UL; j<1024UL; j++ ) {
    fd_txn_e_t * slot = fd_pebble_insert_txn_init( pack );
    make_transaction1( slot->txnp, j, 500U, 500U, 10.0, "GHJ", "KLMNOP", &r_hi, NULL );  /* 11434 cus */
    ulong _deleted;
    fd_pebble_insert_txn_fini( pack, slot, 0UL, &_deleted );
  }

  FD_TEST( fd_pebble_avail_txn_cnt( pack )==1024UL );

  for( ulong j=0UL; j<1024UL; j++ ) {
    /* 30000 cannot fit more than 1 transaction. */
    schedule_validate_microblock( pack, 12000, j<900UL?1UL:0UL, j<900UL?r_hi:0UL, 0UL, &outcome );
  }

  FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

static void
test_gap( void ) {
  FD_LOG_NOTICE(( "TEST GAP" ));

  for( ulong gap=1UL; gap<=FD_PACK_MAX_EXECLE_TILES; gap++ ) {
    fd_pebble_t * pack = init_all( 1024UL, gap, 2UL, &outcome );
    ulong i=0UL;
    ulong reward1, reward2;
    make_transaction( i,  500U, 500U, 11.0, "A", "B", &reward1, NULL ); insert( i++, pack );  /* 11034 cus */
    make_transaction( i,  500U, 500U, 10.0, "B", "A", &reward2, NULL ); insert( i++, pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* 30000 in only enough to fit 1 transaction */
    schedule_validate_microblock( pack, 12000UL, 1UL, reward1, 0UL, &outcome );

    for( ulong j=1UL; j<gap; j++ ) schedule_validate_microblock( pack, 12000UL, 0UL, 0UL, j, &outcome );

    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );

    schedule_validate_microblock( pack, 12000UL, 1UL, reward2, 0UL, &outcome );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  }
}

static void
test_limits( void ) {
  FD_LOG_NOTICE(( "TEST LIMITS" ));

  fd_pack_rebate_sum_t _rebater[1];
  union{ fd_pack_rebate_t rebate[1]; uchar footprint[USHORT_MAX]; } report[1];
  fd_pack_rebate_sum_t * rebater = fd_pack_rebate_sum_join( fd_pack_rebate_sum_new( _rebater, 0x0123456789abcdefUL ) );
  fd_acct_addr_t const * rebate_alt[1] = { NULL };

  /* Test the max txn per microblock limit */
  for( ulong max=1UL; max<=15UL; max++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 1UL, max, &outcome );

    for( ulong i=0UL; i<max*2UL; i++ ) {
      /* The votes are all non-conflicting */
      make_vote_transaction( i );
      insert( i, pack );
    }
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==max*2UL );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, max, 0UL, 0UL, &outcome );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==max     );
  }


  /* All votes have the same cost estimate, which is determined by the
     cost model (i.e. fd_pack_compute_cost) */
  make_vote_transaction( 0UL );
  ulong const vote_cost = fd_pack_compute_cost( TXN( &txnp_scratch[ 0 ] ), txnp_scratch[ 0 ].payload, NULL, NULL, NULL, NULL, NULL );
  FD_TEST( vote_cost );

  /* Test the CU limit */
  if( 1 ) {
    fd_pebble_t * pack = init_all( 1024UL, 1UL, 1024UL, &outcome );

    for( ulong i=0UL; i<1024UL; i++ ) {
      /* The votes are all non-conflicting */
      make_vote_transaction( i );
      insert( i, pack );
    }

    /* Test that as we gradually increase the CU limit, the correct number of votes get scheduled. */
    for( ulong cu_limit=0UL; cu_limit<17UL*vote_cost; cu_limit += vote_cost ) {
      schedule_validate_microblock( pack, cu_limit, cu_limit/vote_cost, 0UL, 0UL, &outcome );
    }
    /* sum_{x=0}^16 x = 136, so there should be 888 transactions left */
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==888UL );
  }


  /* Test the block writer limit */
  if( 1 ) {
    fd_pebble_t * pack = init_all( 1024UL, 1UL, 1024UL, &outcome );
    /* The limit is based on cost units, which are determined by the cost model (i.e. fd_pack_compute_cost) */
    ulong j = 0UL;
    ulong total_cus;
    make_transaction( j, 20000UL, 500U, 11.0, "A", "B", NULL, &total_cus );  /* transaction cost estimate = total_cus*/
    insert( j++, pack );
    FD_TEST( 21334==total_cus );

    for( ; j<FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT/total_cus; j++ ) {
      make_transaction( j, 20000UL, 500U, 11.0, "A", "B", NULL, &total_cus );  /* transaction cost estimate = total_cus*/
      insert( j, pack );
      schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
    }
    /* Consumed total_cus*FD_PACK_TEST_MAX_COST_PER_BLOCK/(4*total_cus)=11,966,340
       cost units, so this next one can't fit (due to
       FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT) */

    make_transaction( j, 20000UL, 500U, 11.0, "A", "B", NULL, NULL );
    insert( j++, pack );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, 0UL, 0UL, &outcome );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );

    outcome.results->txnp->execle_cu.rebated_cus = (uint)((total_cus + (total_cus*FD_PACK_TEST_MAX_COST_PER_BLOCK/(4*total_cus))) - FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT);
    fd_pack_rebate_sum_add_txn( rebater, outcome.results->txnp, rebate_alt, 1UL );
    fd_pack_rebate_sum_report( rebater, report->rebate );
    fd_pebble_rebate_cus( pack, report->rebate );
    /* Now consumed CUs is 12M - total_cus, so it just fits. */
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );

    make_transaction( j, 20000UL, 500U, 11.0, "A", "B", NULL, NULL );
    insert( j++, pack );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, 0UL, 0UL, &outcome );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );

    fd_pebble_end_block( pack );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
  }


  /* Test the total cost block limit */
  if( 1 ) {
    fd_pebble_t * pack = init_all( 1024UL, 1UL, 512UL, &outcome );
    /* The limit is based on cost units, which are determined by the cost model (i.e. fd_pack_compute_cost). */
    ulong total_cus;
    make_transaction( 0UL, 20000UL, 500U, 11.0, "A", "B", NULL, &total_cus ); insert( 0UL, pack );
    const ulong almost_full_iter = (FD_PACK_TEST_MAX_COST_PER_BLOCK/( 8*total_cus ));

    ulong i = 1UL;
    for( ulong j=0UL; j<almost_full_iter; j++ ) {
      /* We do it in batches of 8 so that the writer cost limit doesn't dominate */
      make_transaction( i, 20000UL, 500U, 11.0, "A", "B", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "C", "D", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "E", "F", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "G", "H", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "J", "K", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "L", "M", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "N", "O", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "P", "Q", NULL, NULL );     insert( i++, pack );
      schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 8UL, 0UL, 0UL, &outcome );
      i = i%512UL;
    }

    /* We are at almost_full_iter*8*total_cus = 47988240
       The remaining 11760 will not be enough for any more txns */
    make_transaction( i, 20000UL, 500U, 11.0, "A", "B", NULL, NULL );     insert( i++, pack );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, 0UL, 0UL, &outcome );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );


    /* rebate just enough cus to have the total_cus needed for one more */
    outcome.results[ 0 ].txnp->execle_cu.rebated_cus = (uint)(total_cus - (FD_PACK_TEST_MAX_COST_PER_BLOCK - almost_full_iter*8UL*total_cus - 7UL*total_cus));
    fd_pack_rebate_sum_add_txn( rebater, outcome.results[0].txnp, rebate_alt, 1UL );
    fd_pack_rebate_sum_report( rebater, report->rebate );
    fd_pebble_rebate_cus( pack, report->rebate );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );

    fd_pebble_end_block( pack );
    make_transaction( i, 20000UL, 500U, 11.0, "J", "K", NULL, NULL );     insert( i++, pack );
    make_transaction( i, 20000UL, 500U, 11.0, "L", "M", NULL, NULL );     insert( i++, pack );
    make_transaction( i, 20000UL, 500U, 11.0, "N", "P", NULL, NULL );     insert( i++, pack );
    make_transaction( i, 20000UL, 500U, 10.0, "Q", "R", NULL, NULL );     insert( i++, pack );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 4UL, 0UL, 0UL, &outcome );
  }

  /* Test the data size limit */
  if( 1 ) {
    /* 1024 microblocks, each with 5 max size transactions */
    fd_pebble_t * pack = init_all( 1024UL, 1UL, 5UL, &outcome );

    /* Iterates 844 times, consuming all but 3328 bytes */
    ulong i=0UL;
    ulong almost_full_iter = (MAX_DATA_PER_BLOCK/(48 + 5UL*1232UL));
    for( ulong j=0UL; j<almost_full_iter; j++ ) {
      make_transaction( i, 1000UL, 500U, 11.0, "A", "B", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
      make_transaction( i, 1000UL, 500U, 11.0, "C", "D", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
      make_transaction( i, 1000UL, 500U, 11.0, "E", "F", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
      make_transaction( i, 1000UL, 500U, 11.0, "G", "H", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
      make_transaction( i, 1000UL, 500U, 11.0, "I", "J", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );

      schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 5UL, 0UL, 0UL, &outcome );
      i = i%512UL;
    }

    /* 3328 - 48 = 3280 */
    make_transaction( i, 1000UL, 500U, 11.0, "K", "L", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
    make_transaction( i, 1000UL, 500U, 11.0, "M", "N", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
    make_transaction( i, 1000UL, 500U, 10.0, "O", "P", NULL, NULL );  txnp_scratch[i].payload_sz= 816UL;  insert( i++, pack );
    make_transaction( i, 1000UL, 500U, 10.0, "Q", "R", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
    make_transaction( i, 1000UL, 500U, 10.0, "S", "T", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );

    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 3UL, 0UL, 0UL, &outcome );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==2UL );

    fd_pebble_end_block( pack );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 2UL, 0UL, 0UL, &outcome );
  }

  /* Test the allocation limit */
  if( 1 ) {
    char const * const datas[4] = {
      "AAAAAHACFbsIAAAANTVSAAAAAAACqPaRToihsOIQFT73Y64rAMK5PRbBJNLAU3oQBIAAAA==", /* 0 */
      "AwAAACa0Yz/y+oYmxj4NRKREJprpozQELcshW5i6Pdh//H9QIAAAAAAAAAA4amJwNTZ5eUtpc2RMQW41dkZxQVBDS2pjMXF2bkNUOEAPFAYAAAAAvDgAAAAAAAANB1GoKC2mEwX+KZw3uZjlhHHbETUDcxD4vhBFpgr27g==", /* 3 */
      "CAAAALgfAAAAAAAA", /* 8 */
      "CQAAAIyrlX3Ihr01wcMuQ7GOvogr7CJGC1XbVlqurZGpdX+dBwAAAAAAAABzbHVtZG9nyAAAAAAAAAAGodgXkTdUKpg0N73+KnqyVX9TXIp4citopJ3AAAAAAA==", /* 9 */
    };
    char const * const writable[4] = { "A", "B", "C", "D" };
    /* ulong const alloc[4] = { 5387573UL, 14524UL, 8120UL, 200UL }; */
    fd_pebble_t * pack = init_all( 1024UL, 1UL, 5UL, &outcome );
    for( ulong i=0UL; i<80UL; i++ ) {
      make_system_transaction( i, 10.0, datas[ i%4UL ], writable[ i%4UL ], "" );   insert( i, pack );
    }
    for( ulong i=0UL; i<18UL; i++ ) {
      schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 4UL, 0UL, 0UL, &outcome );
    }
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==80UL-18UL*4UL );

    /* 3 of the 4 fit */
    for( ulong i=0UL; i<2UL; i++ ) {
      schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 3UL, 0UL, 0UL, &outcome );
    }
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==2UL );
  }
}

static inline void
test_reject_writes_to_sysvars( void ) {
  FD_LOG_NOTICE(( "TEST SYSVARS" ));
  fd_pebble_t * pack = init_all( 1024UL, 1UL, 128UL, &outcome );
  /* list generated with:
        for x in ReservedAccountKeys::all_keys_iter() {
            println!("\"{:#?}\",", x);
        }
   */
#define N_ACCTS 31
  char const * sysvars[ N_ACCTS ] = {
    "AddressLookupTab1e1111111111111111111111111",
    "BPFLoader2111111111111111111111111111111111",
    "BPFLoader1111111111111111111111111111111111",
    "BPFLoaderUpgradeab1e11111111111111111111111",
    "ComputeBudget111111111111111111111111111111",
    "Config1111111111111111111111111111111111111",
    "Ed25519SigVerify111111111111111111111111111",
    "Feature111111111111111111111111111111111111",
    "LoaderV411111111111111111111111111111111111",
    "KeccakSecp256k11111111111111111111111111111",
    "Secp256r1SigVerify1111111111111111111111111",
    "StakeConfig11111111111111111111111111111111",
    "Stake11111111111111111111111111111111111111",
    "11111111111111111111111111111111",
    "Vote111111111111111111111111111111111111111",
    "ZkE1Gama1Proof11111111111111111111111111111",
    "ZkTokenProof1111111111111111111111111111111",
    "SysvarC1ock11111111111111111111111111111111",
    "SysvarEpochRewards1111111111111111111111111",
    "SysvarEpochSchedu1e111111111111111111111111",
    "SysvarFees111111111111111111111111111111111",
    "Sysvar1nstructions1111111111111111111111111",
    "SysvarLastRestartS1ot1111111111111111111111",
    "SysvarRecentB1ockHashes11111111111111111111",
    "SysvarRent111111111111111111111111111111111",
    "SysvarRewards111111111111111111111111111111",
    "SysvarS1otHashes111111111111111111111111111",
    "SysvarS1otHistory11111111111111111111111111",
    "SysvarStakeHistory1111111111111111111111111",
    "NativeLoader1111111111111111111111111111111",
    "Sysvar1111111111111111111111111111111111111"
  };
  for( ulong i=0UL; i<N_ACCTS; i++ ) {
    make_transaction( i, 1000001U, 500U, 11.0, "A", "B", NULL, NULL );
    /* Replace A with the sysvar */
    fd_base58_decode_32( sysvars[ i ], txnp_scratch[ i ].payload+97UL );
    txnp_scratch[ i ].payload[ 129UL ]++; /* so it no longer is the compute budget program */
    FD_TEST( insert( i, pack )==FD_PACK_INSERT_REJECT_WRITES_SYSVAR );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
  }
#undef N_ACCTS
}

/* The scheduled transaction is copied out of the pool with
   non-temporal stores, which only move whole cache lines.  Cover a
   payload past the V0 limit, sizes that are not a multiple of 64, and
   an odd number of ALT accounts, on both scheduling paths. */

static fd_txn_e_t copy_out_expected[ 3 ];

static void
make_wide_transaction( ulong        i,
                       ulong        payload_sz,
                       ulong        alt_cnt,
                       char const * writes,
                       char const * reads ) {
  fd_txn_e_t * e = copy_out_expected + i;
  fd_memset( e, 0, sizeof(fd_txn_e_t) );
  make_transaction1( e->txnp, i, 500U, 500U, 11.0, writes, reads, NULL, NULL );
  fd_txn_t * txn = TXN( e->txnp );
  for( ulong b=e->txnp->payload_sz; b<payload_sz; b++ ) e->txnp->payload[ b ] = (uchar)(b*7UL+i);
  e->txnp->payload_sz        = (ushort)payload_sz;
  txn->transaction_version   = FD_TXN_V1;
  txn->addr_table_lookup_cnt = (uchar)!!alt_cnt;
  txn->addr_table_adtl_cnt   = (uchar)alt_cnt;
  for( ulong a=0UL; a<alt_cnt; a++ ) fd_memset( e->alt_accts+a, (int)(16UL*i+a+1UL), sizeof(fd_acct_addr_t) );
}

static void
fill_slot( fd_txn_e_t * slot,
           ulong        i ) {
  fd_txn_e_t const * e = copy_out_expected + i;
  fd_memcpy( slot->txnp, e->txnp, sizeof(fd_txn_p_t) );
  fd_memcpy( slot->alt_accts, e->alt_accts, (ulong)TXN( e->txnp )->addr_table_adtl_cnt*sizeof(fd_acct_addr_t) );
}

#define COPY_OUT_CANARY (0xa5)

static void
check_slot( fd_txn_e_t const * out,
            ulong              i ) {
  fd_txn_e_t const * e         = copy_out_expected + i;
  ulong              payload_sz = e->txnp->payload_sz;
  ulong              alt_cnt    = (ulong)TXN( e->txnp )->addr_table_adtl_cnt;

  FD_TEST( out->txnp->payload_sz==payload_sz );
  FD_TEST( !memcmp( out->txnp->payload, e->txnp->payload, payload_sz ) );
  FD_TEST( !memcmp( out->alt_accts,     e->alt_accts,     alt_cnt*sizeof(fd_acct_addr_t) ) );

  /* Nothing past the end of either may be written, or an
     implementation that rounds up to a whole cache line passes the
     comparisons above. */
  for( ulong b=payload_sz; b<fd_ulong_min( payload_sz+64UL, FD_TPU_MTU ); b++ ) FD_TEST( out->txnp->payload[ b ]==COPY_OUT_CANARY );
  for( ulong a=alt_cnt; a<fd_ulong_min( alt_cnt+2UL, FD_TXN_ALT_ADDR_MAX ); a++ )
    for( ulong b=0UL; b<sizeof(fd_acct_addr_t); b++ ) FD_TEST( out->alt_accts[ a ].b[ b ]==COPY_OUT_CANARY );
}

static void
test_copy_out( void ) {
  FD_LOG_NOTICE(( "TEST COPY OUT" ));

  for( ulong payload_sz=1024UL; payload_sz<=FD_TPU_MTU; payload_sz+=311UL ) {
    for( ulong alt_cnt=0UL; alt_cnt<4UL; alt_cnt++ ) {
      ulong _deleted;

      /* One transaction, copied by fd_pebble_schedule_impl */
      fd_pebble_t * pack = init_all( 1024UL, 1UL, 8UL, &outcome );

      make_wide_transaction( 0UL, payload_sz, alt_cnt, "A", "B" );
      fd_txn_e_t * slot = fd_pebble_insert_txn_init( pack );
      fill_slot( slot, 0UL );
      FD_TEST( fd_pebble_insert_txn_fini( pack, slot, 0UL, &_deleted )>=0 );

      fd_pebble_microblock_complete( pack, 0UL );
      fd_memset( outcome.results, COPY_OUT_CANARY, sizeof(fd_txn_e_t) );
      FD_TEST( fd_pebble_schedule_next_microblock( pack, 1000000UL, 0UL, FD_PACK_SCHEDULE_TXN, outcome.results )==1UL );
      check_slot( outcome.results, 0UL );
      fd_pebble_delete( fd_pebble_leave( pack ) );

      /* A three transaction bundle, copied by fd_pack_try_schedule_bundle */
      pack = init_all( 1024UL, 1UL, 8UL, &outcome );

      make_wide_transaction( 0UL, payload_sz, alt_cnt, "A", "B" );
      make_wide_transaction( 1UL, payload_sz, alt_cnt, "C", "D" );
      make_wide_transaction( 2UL, payload_sz, alt_cnt, "E", "F" );

      fd_txn_e_t *        _bundle[ 3 ];
      fd_txn_e_t * const * bundle = fd_pebble_insert_bundle_init( pack, _bundle, 3UL );
      for( ulong j=0UL; j<3UL; j++ ) fill_slot( bundle[ j ], j );
      FD_TEST( fd_pebble_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted )>=0 );

      /* The previous iteration left pack_scratch READY */
      FD_TEST( fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_BUNDLE, outcome.results )==0UL );
      fd_pebble_set_initializer_bundles_ready( pack );
      fd_memset( outcome.results, COPY_OUT_CANARY, 3UL*sizeof(fd_txn_e_t) );
      FD_TEST( fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_BUNDLE, outcome.results )==3UL );
      for( ulong j=0UL; j<3UL; j++ ) check_slot( outcome.results+j, j );
      fd_pebble_delete( fd_pebble_leave( pack ) );
    }
  }
}

static inline void
test_reject( void ) {
  FD_LOG_NOTICE(( "TEST REJECT" ));
  fd_pebble_t * pack = init_all( 1024UL, 1UL, 128UL, &outcome );
  ulong i = 0UL;

  make_transaction( i, 1000001U, 500U, 11.0, "A", "B", NULL, NULL );
  fd_txn_t * txn = TXN( &txnp_scratch[ i ] );
  fd_memset( txnp_scratch[ i ].payload + txn->instr[ 0 ].data_off, 0xFF, 4 );
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_REJECT_ESTIMATION_FAIL );

  i++;
  make_transaction( i, 1000001U, 500U, 11.0, "ABC", "DEF", NULL, NULL ); /* 6 listed + fee payer + 2 programs */
  txn = TXN( &txnp_scratch[ i ] );
  txn->addr_table_lookup_cnt        = 1;
  txn->addr_table_adtl_writable_cnt = 20;
  txn->addr_table_adtl_cnt          = 56;
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_REJECT_ACCOUNT_CNT );

  /* 62 listed + fee payer + 2 programs = 65 accounts, one over the
     legacy/V0 limit and the pre-activation V1 limit. */
  char const * sixty_two = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  FD_TEST( strlen( sixty_two )==62UL );
  i++;
  make_transaction( i, 1000001U, 500U, 11.0, sixty_two, "", NULL, NULL );
  txn = TXN( &txnp_scratch[ i ] );
  txn->transaction_version = FD_TXN_V1;
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_REJECT_ACCOUNT_CNT );

  fd_pack_limits_t v1_limits[1];
  fd_pebble_get_block_limits( pack, NULL, v1_limits );
  v1_limits->max_cost_per_block      = fd_ulong_max( v1_limits->max_cost_per_block,      FD_PACK_MAX_COST_PER_BLOCK_LOWER_BOUND      );
  v1_limits->max_write_cost_per_acct = fd_ulong_max( v1_limits->max_write_cost_per_acct, FD_PACK_MAX_WRITE_COST_PER_ACCT_LOWER_BOUND );
  v1_limits->max_v1_account_locks    = MAX_TX_ACCOUNT_LOCKS;
  fd_pebble_set_block_limits( pack, v1_limits );

  i++;
  make_transaction( i, 1000001U, 500U, 11.0, sixty_two, "", NULL, NULL );
  txn = TXN( &txnp_scratch[ i ] );
  txn->transaction_version = FD_TXN_V1;
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD );

  i++;
  make_transaction( i, 1000001U, 500U, 11.0, sixty_two, "", NULL, NULL );
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_REJECT_ACCOUNT_CNT );

  v1_limits->max_v1_account_locks = MAX_TX_ACCOUNT_LOCKS_V0;
  fd_pebble_set_block_limits( pack, v1_limits );

  i++;
  make_transaction( i, 1000001U, 500U, 11.0, "A", "B", NULL, NULL );
  txn = TXN( &txnp_scratch[ i ] );
  txn->instr[ 0 ].acct_cnt = 255;
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD );

  i++;
  make_transaction( i, 1000001U, 500U, 11.0, "A", "A", NULL, NULL );
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_REJECT_DUPLICATE_ACCT );

  fd_txn_e_t * _bundle[1];
  ulong _deleted;
  fd_txn_e_t * const * bundle = fd_pebble_insert_bundle_init( pack, _bundle, 1UL );
  make_vote_transaction1( bundle[0]->txnp, 0UL );
  int result = fd_pebble_insert_bundle_fini( pack, bundle, 1UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD );


  for( ulong j=0UL; j<=i; j++ ) fd_memset( TXN( &txnp_scratch[ j ] ), (uchar)0, FD_TXN_MAX_SZ );
}

static inline void
test_reject_blocklist( void ) {
  FD_LOG_NOTICE(( "TEST REJECT BLOCKLIST" ));

  fd_pack_limits_t limits[1] = { {
    .max_cost_per_block           = FD_PACK_TEST_MAX_COST_PER_BLOCK,
    .max_write_cost_per_acct      = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT,
    .max_data_bytes_per_block     = MAX_DATA_PER_BLOCK,
    .max_txn_per_microblock       = 128UL,
    .max_microblocks_per_block    = MAX_TEST_TXNS,
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  } };
  fd_acct_addr_t blocklist[ FD_PACK_ACCT_BLOCKLIST_MAX+1UL ];

  fd_memset( blocklist+0, 'Z', 32UL );
  fd_memset( blocklist+1, 'Y', 32UL );

  fd_pebble_t * pack = fd_pebble_join( fd_pebble_new( pack_scratch, 1024UL, 1UL, 1UL, limits, blocklist, 2UL, rng ) );
  FD_TEST( pack );

  ulong i = 0UL;
  make_transaction( i, 1000001U, 500U, 11.0, "A", "B", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD    );
  make_transaction( i, 1000001U, 500U, 11.0, "Z", "B", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_REJECT_ACCT_BLOCKLIST );
  make_transaction( i, 1000001U, 500U, 11.0, "Z", "Y", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_REJECT_ACCT_BLOCKLIST );
  make_transaction( i, 1000001U, 500U, 11.0, "A", "Y", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_REJECT_ACCT_BLOCKLIST );
  make_transaction( i, 1000001U, 500U, 11.0, "Y", "Z", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_REJECT_ACCT_BLOCKLIST );
  make_transaction( i, 1000001U, 500U, 11.0, "YZ","A", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_REJECT_ACCT_BLOCKLIST );

  pack = fd_pebble_join( fd_pebble_new( pack_scratch, 1024UL, 1UL, 1UL, limits, blocklist, 1UL, rng ) );
  make_transaction( i, 1000001U, 500U, 11.0, "A", "Y", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD    );

  fd_memset( blocklist+2, 'Y', 32UL );
  FD_TEST( !fd_pebble_new( pack_scratch, 1024UL, 1UL, 1UL, limits, blocklist, 3UL, rng ) );

  for( ulong i=0UL; i<FD_PACK_ACCT_BLOCKLIST_MAX+1UL; i++ ) {
    fd_memset( blocklist+i, (char)('Z'-i), 32UL );
  }
  FD_TEST( fd_pebble_join( fd_pebble_new( pack_scratch, 1024UL, 1UL, 1UL, limits, blocklist, FD_PACK_ACCT_BLOCKLIST_MAX, rng ) ) );

  FD_TEST( !fd_pebble_new( pack_scratch, 1024UL, 1UL, 1UL, limits, blocklist, FD_PACK_ACCT_BLOCKLIST_MAX+1UL, rng ) );
}

static inline void
test_duplicate_sig( void ) {
  FD_LOG_NOTICE(( "TEST DUPLICATE SIGNATURE" ));
  fd_pebble_t * pack = init_all( 1024UL, 1UL, 128UL, &outcome );
  ulong i = 0UL;

  make_transaction( i, 1000001U, 500U, 11.0, "A", "B", NULL, NULL );
  FD_TEST( insert( i, pack )>=0 );
  FD_TEST( insert( i, pack )>=0 );
  FD_TEST( insert( i, pack )>=0 );

  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 3UL );

  fd_ed25519_sig_t const * sig0 = txnp_get_signatures( &txnp_scratch[0] );

  FD_TEST( fd_pebble_delete_transaction( pack, sig0 ) );  FD_TEST( !fd_pebble_delete_transaction( pack, sig0 ) );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 0UL );

  FD_TEST( insert( i, pack )>=0 );
  txnp_scratch[1] = txnp_scratch[0];

  i++;
  FD_TEST( insert( i, pack )>=0 ); /* inserted with expires_at==1 */
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 2UL );
  FD_TEST( 1UL==fd_pebble_expire_before( pack, 1 ) );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 1UL );
  FD_TEST( fd_pebble_delete_transaction( pack, sig0 ) );  FD_TEST( !fd_pebble_delete_transaction( pack, sig0 ) );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

static inline void
test_nonce( void ) {
  FD_LOG_NOTICE(( "TEST DUPLICATE NONCE" ));
  fd_pebble_t * pack = init_all( 1024UL, 1UL, 128UL, &outcome );
  ulong i = 0UL;

  fd_txn_p_t * p = txnp_scratch+i;

  make_nonce_transaction( i, 11.0, 4, 0, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD     ); i++; p++;
  make_nonce_transaction( i, 10.0, 4, 0, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_REJECT_NONCE_PRIORITY        ); i++; p++;
  make_nonce_transaction( i, 14.0, 4, 0, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE ); i++; p++;

  make_nonce_transaction( i, 11.0, 5, 0, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD     ); i++; p++;
  make_nonce_transaction( i, 11.0, 4, 1, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD     ); i++; p++;

  make_nonce_transaction( i, 11.0, 4, 5, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_REJECT_INVALID_NONCE         ); i++; p++;

  make_nonce_transaction( i, 11.0, 4, 0, 'h' );   FD_TEST( insert1( p, 1UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE ); i++; p++;
  make_nonce_transaction( i, 14.0, 4, 0, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_REJECT_NONCE_PRIORITY        ); i++; p++;

  /* A readonly nonce account makes this an ordinary, expired txn. */
  fd_pebble_expire_before( pack, 10UL );
  uchar readonly_nonce[] = { 1, 6, 7 };
  for( ulong j=0UL; j<sizeof(readonly_nonce); j++ ) {
    make_nonce_transaction( i, 11.0, readonly_nonce[j], 0, 'r' );
    FD_TEST( !fd_disco_tpu_is_durable_nonce( TXN( p ), p->payload ) );
    FD_TEST( insert1( p, 9UL, pack )==FD_PACK_INSERT_REJECT_EXPIRED ); i++; p++;
  }
  /* Only a static nonce account exempts a V0 transaction from expiry. */
  for( ulong use_alt=0UL; use_alt<2UL; use_alt++ ) {
    fd_txn_e_t * slot = fd_pebble_insert_txn_init( pack );
    make_nonce_transaction1( slot->txnp, MAX_TEST_TXNS+use_alt, 11.0, 2, 0, 'v' );
    fd_txn_t * txn = TXN( slot->txnp );
    txn->transaction_version          = FD_TXN_V0;
    txn->addr_table_lookup_cnt        = 1;
    txn->addr_table_adtl_cnt           = 1;
    txn->addr_table_adtl_writable_cnt  = 1;
    fd_memset( slot->alt_accts, 'z', sizeof(fd_acct_addr_t) );
    if( use_alt ) slot->txnp->payload[ txn->instr[ 0 ].acct_off ] = (uchar)txn->acct_addr_cnt;
    FD_TEST( fd_disco_tpu_is_durable_nonce( txn, slot->txnp->payload )==!use_alt );
    ulong deleted;
    int result = fd_pebble_insert_txn_fini( pack, slot, 9UL, &deleted );
    FD_TEST( result==(use_alt ? FD_PACK_INSERT_REJECT_EXPIRED : FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD) );
  }

  /* Use a nonce key distinct from the transactions already in pack. */
  make_nonce_transaction( i, 11.0, 5, 1, 'r' );
  FD_TEST( fd_disco_tpu_is_durable_nonce( TXN( p ), p->payload ) );
  FD_TEST( insert1( p, 9UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD ); i++; p++;
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

static void
test_bundle_nonce_conflict_detect( fd_pebble_t * pack,
                                   ulong       txn_cnt,
                                   ulong       dup_idx_0,
                                   ulong       dup_idx_1 ) {
  FD_TEST(
      txn_cnt>1 &&
      dup_idx_0!=dup_idx_1 &&
      dup_idx_0<txn_cnt &&
      dup_idx_1<txn_cnt
  );
  fd_swap_if( dup_idx_0>dup_idx_1, dup_idx_0, dup_idx_1 );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );

  fd_txn_e_t * _bundle[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  ulong _deleted;

  /* All transactions are nonce transactions */
  fd_txn_e_t * const * bundle = fd_pebble_insert_bundle_init( pack, _bundle, txn_cnt );
  for( ulong i=0UL; i<txn_cnt; i++ ) make_nonce_transaction1( bundle[ i ]->txnp, i, 11.0, 4, 0, (char)( 'a'+i ) );
  make_nonce_transaction1( bundle[ dup_idx_0 ]->txnp, dup_idx_0, 11.0, 4, 0, 'D' );
  make_nonce_transaction1( bundle[ dup_idx_1 ]->txnp, dup_idx_1, 11.0, 4, 0, 'D' );
  int result = fd_pebble_insert_bundle_fini( pack, bundle, txn_cnt, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_REJECT_NONCE_CONFLICT );

  /* Try again, but other transactions are non-nonce */
  bundle = fd_pebble_insert_bundle_init( pack, _bundle, txn_cnt );
  for( ulong i=0UL; i<txn_cnt; i++ ) make_transaction1( bundle[ i ]->txnp, i, 1000U, 100U, 12.0-(double)i, "A", "B", NULL, NULL );
  make_nonce_transaction1( bundle[ dup_idx_0 ]->txnp, dup_idx_0, 11.0, 4, 0, 'D' );
  make_nonce_transaction1( bundle[ dup_idx_1 ]->txnp, dup_idx_1, 11.0, 4, 0, 'D' );
  result = fd_pebble_insert_bundle_fini( pack, bundle, txn_cnt, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_REJECT_NONCE_CONFLICT );

  /* Rule out false positive */
  bundle = fd_pebble_insert_bundle_init( pack, _bundle, txn_cnt );
  for( ulong i=0UL; i<txn_cnt; i++ ) make_transaction1( bundle[ i ]->txnp, i, 1000U, 100U, 12.0-(double)i, "A", "B", NULL, NULL );
  make_nonce_transaction1( bundle[ dup_idx_0 ]->txnp, dup_idx_0, 11.0, 4, 0, 'D' );
  make_nonce_transaction1( bundle[ dup_idx_1 ]->txnp, dup_idx_1, 11.0, 5, 0, 'D' ); /* different */
  fd_ed25519_sig_t sig; memcpy( &sig, txnp_get_signatures( bundle[ dup_idx_1 ]->txnp ), sizeof(fd_ed25519_sig_t) );
  result = fd_pebble_insert_bundle_fini( pack, bundle, txn_cnt, 1000UL, 0, NULL, &_deleted );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==txn_cnt );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  FD_TEST( fd_pebble_delete_transaction( pack, fd_type_pun( &sig ) )>=1 );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
}

static void
test_bundle_nonce( void ) {
  ulong const pack_depth = 32UL;
  fd_pebble_t * pack = init_all( pack_depth, 1UL, 32UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* First bundle */
  fd_txn_e_t * _bundle[3];
  ulong _deleted;
  fd_txn_e_t * const * bundle = fd_pebble_insert_bundle_init( pack, _bundle, 3UL );
  make_nonce_transaction1( bundle[0]->txnp, 0UL, 11.0, 4, 0, 'a' );
  make_nonce_transaction1( bundle[1]->txnp, 1UL, 11.0, 5, 0, 'b' );
  make_nonce_transaction1( bundle[2]->txnp, 2UL, 11.0, 2, 0, 'c' );
  int result = fd_pebble_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 3UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Cannot insert bundle with same nonce, even with higher prio */
  bundle = fd_pebble_insert_bundle_init( pack, _bundle, 3UL );
  make_transaction1      ( bundle[0]->txnp, 0UL, 100U, 100U, 5.0, "A", "B", NULL, NULL );
  make_nonce_transaction1( bundle[1]->txnp, 1UL, 12.0, 5, 0, 'b' );
  make_transaction1      ( bundle[2]->txnp, 2UL, 100U, 100U, 4.0, "C", "D", NULL, NULL );
  result = fd_pebble_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_REJECT_NONCE_PRIORITY );

  /* Cannot insert transaction with same nonce, even with higher prio */
  fd_txn_e_t * txn = fd_pebble_insert_txn_init( pack );
  make_nonce_transaction1( txn->txnp, 1UL, 12.0, 5, 0, 'b' );
  result = fd_pebble_insert_txn_fini( pack, txn, 1000UL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_REJECT_NONCE_PRIORITY );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Schedule transactions */
  ulong txn_cnt = fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_BUNDLE, outcome.results );
  FD_TEST( txn_cnt == 3UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack ) == 0UL );
  for( ulong j = 0UL; j < 3UL; j++ ) {
    FD_TEST( outcome.results[j].txnp->flags & FD_TXN_P_FLAGS_BUNDLE );
    FD_TEST( outcome.results[j].txnp->flags & FD_TXN_P_FLAGS_DURABLE_NONCE );
  }
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
  fd_pebble_microblock_complete( pack, 0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Now, insert transaction (nonce free again) */
  txn = fd_pebble_insert_txn_init( pack );
  make_nonce_transaction1( txn->txnp, 3UL, 10.0, 5, 0, 'b' );
  result = fd_pebble_insert_txn_fini( pack, txn, 1000UL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Displace nonce txns using a bundle */
  bundle = fd_pebble_insert_bundle_init( pack, _bundle, 3UL );
  make_nonce_transaction1( bundle[0]->txnp, 0UL, 2.0, 5, 0, 'b' );
  make_transaction1      ( bundle[1]->txnp, 1UL, 100U, 100U, 5.0, "A", "B", NULL, NULL );
  make_nonce_transaction1( bundle[2]->txnp, 2UL, 2.0, 4, 0, 'c' );
  fd_ed25519_sig_t sig; memcpy( &sig, txnp_get_signatures( bundle[1]->txnp ), sizeof(fd_ed25519_sig_t) );
  result = fd_pebble_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Deleting one bundle txn should reap siblings too */
  FD_TEST( fd_pebble_delete_transaction( pack, fd_type_pun( &sig ) )>=1 );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Reject duplicate nonce in bundle */
  bundle = fd_pebble_insert_bundle_init( pack, _bundle, 3UL );
  make_nonce_transaction1( bundle[0]->txnp, 0UL, 2.0, 5, 0, 'b' );
  make_transaction1      ( bundle[1]->txnp, 1UL, 100U, 100U, 5.0, "A", "B", NULL, NULL );
  make_nonce_transaction1( bundle[2]->txnp, 2UL, 2.0, 5, 0, 'b' );
  result = fd_pebble_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_REJECT_NONCE_CONFLICT );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Displace nonce txns using a bundle */
  for( ulong j=0UL; j<pack_depth; j++ ) {
    fd_txn_e_t * txn = fd_pebble_insert_txn_init( pack );
    make_nonce_transaction1( txn->txnp, j, 2.0, 4, 0, (char)( 'A'+j ) );
    ulong _deleted;
    FD_TEST( fd_pebble_insert_txn_fini( pack, txn, 1000UL+j, &_deleted )==
        fd_int_if( j==0UL, FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD, FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE ) );
  }
  bundle = fd_pebble_insert_bundle_init( pack, _bundle, 3UL );
  make_nonce_transaction1( bundle[0]->txnp, 0UL, 2.0, 4, 0, 'a' );
  make_nonce_transaction1( bundle[1]->txnp, 1UL, 2.0, 5, 0, 'b' );
  make_nonce_transaction1( bundle[2]->txnp, 2UL, 2.0, 3, 0, 'c' );
  result = fd_pebble_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
  fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_BUNDLE|FD_PACK_SCHEDULE_TXN, outcome.results );
  fd_pebble_microblock_complete( pack, 0UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Test clear_all */
  bundle = fd_pebble_insert_bundle_init( pack, _bundle, 3UL );
  make_nonce_transaction1( bundle[0]->txnp, 0UL, 11.0, 4, 0, 'a' );
  make_nonce_transaction1( bundle[1]->txnp, 1UL, 11.0, 5, 0, 'b' );
  make_nonce_transaction1( bundle[2]->txnp, 2UL, 11.0, 2, 0, 'c' );
  result = fd_pebble_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_clear_all( pack );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Test custom nonce conflict-detection algorithm (generate every
     conflict possible), j,k indicate the conflicting indices. */
  for( ulong i=2UL; i<=FD_PACK_MAX_TXN_PER_BUNDLE; i++ ) {
    for( ulong j=0UL; j<i; j++ ) {
      for( ulong k=0UL; k<i; k++ ) {
        if( j==k ) continue;
        test_bundle_nonce_conflict_detect( pack, i, j, k );
      }
    }
  }
  fd_pebble_delete( fd_pebble_leave( pack ) );
}

/* The Jito tip accounts */
static char const * const TEST_TIP_ACCTS[ 8 ] = {
  "96gYZGLnJYVFmbjzopPSU6QiEV5fGqZNyN9nmNhvrZU5", "HFqU5x63VTqvQss8hp11i4wVV8bD44PvwucfZ2bU7gRe",
  "Cw8CFyM9FkoMi7K7Crf6HNQqf4uEMzpKw6QNghXLvLkY", "ADaUMid9yfUytqMBgopwjb2DTLSokTSzL1zt6iGPaS49",
  "DfXygSm4jCyNCybVYYK6DwvWqjKee8pbDmJGcLWNDXjh", "ADuUkR4vqLUMWXxW9gh6D6L8pMSawimctcNZ5pGwDcEt",
  "DttWaMuVvTiduZRnguLF7jNxTgiMBZ1hyAumKUiL2KRL", "3AVi9Tg9Uo68tJfuvoKvqKNWKkC5wPdSSdeBnizKZ6jT" };

/* Like make_transaction1, but with a System transfer of tip lamports
   to a tip account */
static void
make_tip_transaction1( fd_txn_p_t * txnp,
                       ulong        i,
                       uint         compute,
                       ulong        tip,
                       ulong        tip_acct_idx,
                       char const * writes ) {
  uchar *    p      = txnp->payload;
  uchar *    p_base = p;
  fd_txn_t * t      = TXN( txnp );
  ulong      w      = strlen( writes );

  *(p++) = (uchar)1;
  fd_memcpy( p,                                   &i,               sizeof(ulong)                                    );
  fd_memcpy( p+sizeof(ulong),                     SIGNATURE_SUFFIX, FD_TXN_SIGNATURE_SZ - sizeof(ulong)-sizeof(uint) );
  fd_memcpy( p+FD_TXN_SIGNATURE_SZ-sizeof(uint),  &compute,         sizeof(uint)                                     );
  p += FD_TXN_SIGNATURE_SZ;

  t->transaction_version   = FD_TXN_VLEGACY;
  t->signature_cnt         = 1;
  t->signature_off         = 1;
  t->message_off           = FD_TXN_SIGNATURE_SZ+1UL;
  t->readonly_signed_cnt   = 0;
  t->readonly_unsigned_cnt = 2;
  t->acct_addr_cnt         = (ushort)(1UL + w + 1UL + 2UL);
  t->acct_addr_off         = FD_TXN_SIGNATURE_SZ+1UL;

  *p = 's' + 0x80; fd_memcpy( p+1, &i, sizeof(ulong) ); memset( p+9, 'S', FD_TXN_ACCT_ADDR_SZ-9 ); p += FD_TXN_ACCT_ADDR_SZ;
  for( ulong k=0UL; k<w; k++ ) { memset( p, writes[ k ], FD_TXN_ACCT_ADDR_SZ ); p += FD_TXN_ACCT_ADDR_SZ; }
  FD_TEST( fd_base58_decode_32( TEST_TIP_ACCTS[ tip_acct_idx ], p ) );  p += FD_TXN_ACCT_ADDR_SZ;
  memset( p, 0, FD_TXN_ACCT_ADDR_SZ );                                  p += FD_TXN_ACCT_ADDR_SZ;
  fd_memcpy( p, FD_COMPUTE_BUDGET_PROGRAM_ID, FD_TXN_ACCT_ADDR_SZ );    p += FD_TXN_ACCT_ADDR_SZ;

  t->recent_blockhash_off         = 0;
  t->addr_table_lookup_cnt        = 0;
  t->addr_table_adtl_writable_cnt = 0;
  t->addr_table_adtl_cnt          = 0;
  t->instr_cnt                    = 2;

  uchar tip_idx = (uchar)(1UL+w);
  uchar sys_idx = (uchar)(2UL+w);
  uchar cb_idx  = (uchar)(3UL+w);

  t->instr[ 0 ].program_id = cb_idx;
  t->instr[ 0 ].acct_cnt   = 0;
  t->instr[ 0 ].data_sz    = 5;
  t->instr[ 0 ].acct_off   = (ushort)(p - p_base);
  t->instr[ 0 ].data_off   = (ushort)(p - p_base);
  *p = 2; fd_memcpy( p+1, &compute, sizeof(uint) ); p += 5UL;

  t->instr[ 1 ].program_id = sys_idx;
  t->instr[ 1 ].acct_cnt   = 2;
  t->instr[ 1 ].data_sz    = 12;
  t->instr[ 1 ].acct_off   = (ushort)(p - p_base);
  *(p++) = 0;
  *(p++) = tip_idx;
  t->instr[ 1 ].data_off   = (ushort)(p - p_base);
  FD_STORE( uint,  p,     2U  );
  FD_STORE( ulong, p+4UL, tip );
  p += 12UL;

  txnp->payload_sz = (ushort)(p-p_base);
}

static int
insert_tip_bundle( fd_pebble_t *  pack,
                   ulong        i,
                   ulong        tip,
                   ulong        tip_acct_idx,
                   char const * writes,
                   ulong        expires_at ) {
  fd_txn_e_t * _bundle[ 1 ];
  fd_txn_e_t * const * bundle = fd_pebble_insert_bundle_init( pack, _bundle, 1UL );
  make_tip_transaction1( bundle[ 0 ]->txnp, i, 10000U, tip, tip_acct_idx, writes );
  ulong deleted;
  return fd_pebble_insert_bundle_fini( pack, bundle, 1UL, expires_at, 0, NULL, &deleted );
}

static int
insert_tip_bundle2( fd_pebble_t * pack,
                    ulong       i0,
                    ulong       tip0,
                    ulong       i1,
                    ulong       tip1,
                    ulong       expires_at ) {
  fd_txn_e_t * _bundle[ 2 ];
  fd_txn_e_t * const * bundle = fd_pebble_insert_bundle_init( pack, _bundle, 2UL );
  make_tip_transaction1( bundle[ 0 ]->txnp, i0, 10000U, tip0, 6UL, "Y" );
  make_tip_transaction1( bundle[ 1 ]->txnp, i1, 10000U, tip1, 7UL, "Z" );
  ulong deleted;
  return fd_pebble_insert_bundle_fini( pack, bundle, 2UL, expires_at, 0, NULL, &deleted );
}

static ulong
result_id( fd_txn_e_t const * r ) {
  return FD_LOAD( ulong, r->txnp->payload+1UL );
}

/* Returns the id of the first txn of the scheduled bundle, or
   ULONG_MAX if nothing was scheduled */
static ulong
schedule_bundle_id( fd_pebble_t * pack ) {
  ulong cnt = fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_BUNDLE, outcome.results );
  if( !cnt ) return ULONG_MAX;
  fd_pebble_microblock_complete( pack, 0UL );
  return result_id( outcome.results );
}

static ulong
pre_rotation_bundle_cnt( fd_pebble_t const * pack ) {
  fd_pebble_metrics_write( pack );
  return FD_MGAUGE_GET( PACK, PRE_ROTATION_BUNDLE_PENDING );
}

static void
test_pre_rotation_bundles( void ) {
  FD_LOG_NOTICE(( "TEST PRE-ROTATION BUNDLES" ));

  /* Normal bundles first, then pre-rotation bundles by tip */
  fd_pebble_t * pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  FD_TEST( insert_tip_bundle( pack, 0UL, 1000UL, 0UL, "A", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 1UL, 9000UL, 1UL, "B", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 2UL, 5000UL, 2UL, "C", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 3UL, 9000UL, 3UL, "D", 1000UL )>=0 );
  fd_pebble_set_rotation_end_ns( pack, LONG_MAX );
  FD_TEST( insert_tip_bundle( pack, 4UL,    1UL, 4UL, "E", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 5UL,    2UL, 5UL, "F", 1000UL )>=0 );
  FD_TEST( pre_rotation_bundle_cnt( pack )==4UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==6UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  ulong sched0 = FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_SCHEDULED );
  ulong expect[ 6 ] = { 4UL, 5UL, 1UL, 3UL, 2UL, 0UL };
  for( ulong k=0UL; k<6UL; k++ ) {
    FD_TEST( schedule_bundle_id( pack )==expect[ k ] );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  }
  FD_TEST( schedule_bundle_id( pack )==ULONG_MAX );
  FD_TEST( pre_rotation_bundle_cnt( pack )==0UL );
  FD_TEST( FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_SCHEDULED )==sched0+4UL );

  /* Once full, a new bundle has to out-tip the worst one */
  pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  ulong inserted0 = FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_INSERTED );
  ulong rejected0 = FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_REJECTED );
  ulong evicted0  = FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_EVICTED  );
  FD_TEST( insert_tip_bundle( pack, 10UL, 100UL, 0UL, "A", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 11UL, 300UL, 1UL, "B", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 12UL, 200UL, 2UL, "C", 1000UL )>=0 );
  for( ulong k=0UL; k<13UL; k++ ) FD_TEST( insert_tip_bundle( pack, 40UL+k, 1000UL+k, 3UL, "D", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 13UL, 100UL, 3UL, "D", 1000UL )==FD_PACK_INSERT_REJECT_PRIORITY );
  FD_TEST( insert_tip_bundle( pack, 14UL,  50UL, 4UL, "E", 1000UL )==FD_PACK_INSERT_REJECT_PRIORITY );
  FD_TEST( insert_tip_bundle( pack, 15UL, 250UL, 5UL, "F", 1000UL )>=0 );
  FD_TEST( pre_rotation_bundle_cnt( pack )==16UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==16UL );
  FD_TEST( FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_INSERTED )==inserted0+17UL );
  FD_TEST( FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_REJECTED )==rejected0+ 2UL );
  FD_TEST( FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_EVICTED  )==evicted0 + 1UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  for( ulong k=0UL; k<13UL; k++ ) FD_TEST( schedule_bundle_id( pack )==52UL-k );
  FD_TEST( schedule_bundle_id( pack )==11UL );
  FD_TEST( schedule_bundle_id( pack )==15UL );
  FD_TEST( schedule_bundle_id( pack )==12UL );
  FD_TEST( schedule_bundle_id( pack )==ULONG_MAX );

  /* Pre-rotation bundles wait for the initializer bundle */
  pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pebble_end_block( pack );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  FD_TEST( insert_tip_bundle( pack, 30UL, 5000UL, 0UL, "A", 1000UL )>=0 );
  FD_TEST( fd_pebble_peek_bundle_meta( pack )!=NULL );
  FD_TEST( schedule_bundle_id( pack )==ULONG_MAX );
  {
    fd_txn_e_t * _ib[ 1 ];
    fd_txn_e_t * const * ib = fd_pebble_insert_bundle_init( pack, _ib, 1UL );
    make_transaction1( ib[ 0 ]->txnp, 31UL, 1000U, 100U, 5.0, "I", "J", NULL, NULL );
    ulong deleted;
    FD_TEST( fd_pebble_insert_bundle_fini( pack, ib, 1UL, 1000UL, 1, NULL, &deleted )>=0 );
  }
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==2UL );
  FD_TEST( fd_pebble_peek_bundle_meta( pack )==NULL );
  FD_TEST( schedule_bundle_id( pack )==31UL );
  FD_TEST( schedule_bundle_id( pack )==ULONG_MAX );
  fd_pebble_set_initializer_bundles_ready( pack );
  FD_TEST( schedule_bundle_id( pack )==30UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Pre-rotation bundle based on total tip */
  pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  FD_TEST( insert_tip_bundle ( pack, 40UL, 6000UL, 0UL, "A", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle2( pack, 41UL, 3000UL, 42UL, 4000UL, 1000UL )>=0 );
  FD_TEST( pre_rotation_bundle_cnt( pack )==2UL );
  FD_TEST( fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_BUNDLE, outcome.results )==2UL );
  FD_TEST( result_id( outcome.results+0 )==41UL );
  FD_TEST( result_id( outcome.results+1 )==42UL );
  fd_pebble_microblock_complete( pack, 0UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( schedule_bundle_id( pack )==40UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Pre-rotation bundles respect account conflicts */
  pack = init_all( 1024UL, 2UL, 8UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  FD_TEST( insert_tip_bundle( pack, 50UL, 9000UL, 0UL, "E", 1000UL )>=0 );
  fd_pebble_set_rotation_end_ns( pack, LONG_MAX );
  make_transaction( 51UL, 1000U, 100U, 11.0, "A", "Z", NULL, NULL );
  FD_TEST( insert( 51UL, pack )>=0 );
  FD_TEST( fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_TXN, outcome.results )==1UL );
  FD_TEST( insert_tip_bundle( pack, 52UL, 1UL, 1UL, "A", 1000UL )>=0 );
  FD_TEST( fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, FD_PACK_SCHEDULE_BUNDLE, outcome.results )==0UL );
  fd_pebble_microblock_complete( pack, 0UL );
  FD_TEST( schedule_bundle_id( pack )==52UL );
  FD_TEST( schedule_bundle_id( pack )==50UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Ties broken by arrival time */
  pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  fd_pebble_set_rotation_end_ns( pack, 1000L );
  ulong deleted;
  long  arrival[ 3 ] = { 999L, 1000L, 5000L };
  for( ulong k=0UL; k<3UL; k++ ) {
    fd_txn_e_t * _b[ 1 ];
    fd_txn_e_t * const * b = fd_pebble_insert_bundle_init( pack, _b, 1UL );
    make_tip_transaction1( b[ 0 ]->txnp, 60UL+k, 10000U, 100UL*(k+1UL), k, "A" );
    b[ 0 ]->txnp->scheduler_arrival_time_nanos = arrival[ k ];
    FD_TEST( fd_pebble_insert_bundle_fini( pack, b, 1UL, 1000UL, 0, NULL, &deleted )>=0 );
  }
  FD_TEST( pre_rotation_bundle_cnt( pack )==2UL );
  FD_TEST( schedule_bundle_id( pack )==60UL );
  FD_TEST( schedule_bundle_id( pack )==62UL );
  FD_TEST( schedule_bundle_id( pack )==61UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Reuse of a pre-rotation bundle's pool slot */
  pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  FD_TEST( insert_tip_bundle( pack, 70UL, 5000UL, 0UL, "A", 1000UL )>=0 );
  FD_TEST( schedule_bundle_id( pack )==70UL );
  fd_pebble_set_rotation_end_ns( pack, LONG_MAX );
  FD_TEST( insert_tip_bundle( pack, 71UL, 100UL, 1UL, "B", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 72UL, 100UL, 2UL, "C", 1000UL )>=0 );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  FD_TEST( schedule_bundle_id( pack )==71UL );
  FD_TEST( schedule_bundle_id( pack )==72UL );
}

static void
test_pre_rotation_bundle_lifecycle( void ) {
  FD_LOG_NOTICE(( "TEST PRE-ROTATION BUNDLE LIFECYCLE" ));

  fd_pebble_t * pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  FD_TEST( insert_tip_bundle2( pack, 60UL, 0UL, 61UL, 7000UL, 1000UL )>=0 );
  FD_TEST( insert_tip_bundle ( pack, 62UL, 1000UL, 0UL, "C", 5000UL )>=0 );
  FD_TEST( insert_tip_bundle2( pack, 63UL, 0UL, 64UL, 2000UL, 6000UL )>=0 );
  FD_TEST( pre_rotation_bundle_cnt( pack )==3UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Deleting one txn removes the whole bundle */
  make_tip_transaction1( &txnp_scratch[ 0 ], 61UL, 10000U, 7000UL, 7UL, "Z" );
  FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 0 ] ) )==2UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==2UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Expiration removes one txn at a time */
  FD_TEST( fd_pebble_expire_before( pack, 5500UL )==1UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  FD_TEST( fd_pebble_expire_before( pack, 7000UL )==2UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==0UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* clear_all drops pre-rotation bundles too */
  FD_TEST( insert_tip_bundle( pack, 65UL, 1000UL, 0UL, "A", 10000UL )>=0 );
  fd_pebble_clear_all( pack );
  FD_TEST( pre_rotation_bundle_cnt( pack )==0UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  FD_TEST( insert_tip_bundle( pack, 66UL, 1000UL, 0UL, "A", 10000UL )>=0 );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* delete_worst can evict pre-rotation bundles */
  pack = init_all( 16UL, 1UL, 8UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  for( ulong k=0UL; k<4UL; k++ ) {
    char writes[ 2 ] = { (char)('A'+k), '\0' };
    FD_TEST( insert_tip_bundle( pack, 70UL+k, 1UL+k, k, writes, 1000UL )>=0 );
  }
  fd_pebble_set_rotation_end_ns( pack, LONG_MAX );
  for( ulong k=0UL; k<40UL; k++ ) {
    make_transaction( 80UL+k, 1000U, 100U, 11.0+(double)(k%5UL), "Q", "", NULL, NULL );
    insert( 80UL+k, pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  }
  FD_TEST( pre_rotation_bundle_cnt( pack )<=4UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )<=16UL );

  /* A normal txn can't take a pre-rotation bundle's nonce */
  pack = init_all( 32UL, 1UL, 32UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  ulong deleted;
  fd_txn_e_t * _bundle[ 1 ];
  fd_txn_e_t * const * bundle = fd_pebble_insert_bundle_init( pack, _bundle, 1UL );
  make_nonce_transaction1( bundle[ 0 ]->txnp, 120UL, 11.0, 5, 0, 'b' );
  FD_TEST( fd_pebble_insert_bundle_fini( pack, bundle, 1UL, 1000UL, 0, NULL, &deleted )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  fd_txn_e_t * txn = fd_pebble_insert_txn_init( pack );
  make_nonce_transaction1( txn->txnp, 121UL, 12.0, 5, 0, 'b' );
  FD_TEST( fd_pebble_insert_txn_fini( pack, txn, 2000UL, &deleted )==FD_PACK_INSERT_REJECT_NONCE_PRIORITY );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Normal bundles take nonces from pre-rotation bundles */
  pack = init_all( 32UL, 1UL, 32UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  fd_txn_e_t * _held[ 2 ];
  fd_txn_e_t * const * held = fd_pebble_insert_bundle_init( pack, _held, 2UL );
  make_nonce_transaction1( held[ 0 ]->txnp, 122UL, 11.0, 5, 0, 'b' );
  make_tip_transaction1  ( held[ 1 ]->txnp, 123UL, 10000U, 1000UL, 1UL, "C" );
  FD_TEST( fd_pebble_insert_bundle_fini( pack, held, 2UL, 1000UL, 0, NULL, &deleted )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==2UL );
  fd_pebble_set_rotation_end_ns( pack, LONG_MAX );
  bundle = fd_pebble_insert_bundle_init( pack, _bundle, 1UL );
  make_nonce_transaction1( bundle[ 0 ]->txnp, 124UL, 11.0, 5, 0, 'b' );
  FD_TEST( fd_pebble_insert_bundle_fini( pack, bundle, 1UL, 1000UL, 0, NULL, &deleted )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE );
  FD_TEST( deleted==2UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==0UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  bundle = fd_pebble_insert_bundle_init( pack, _bundle, 1UL );
  make_nonce_transaction1( bundle[ 0 ]->txnp, 125UL, 11.0, 5, 0, 'b' );
  FD_TEST( fd_pebble_insert_bundle_fini( pack, bundle, 1UL, 1000UL, 0, NULL, &deleted )==FD_PACK_INSERT_REJECT_NONCE_PRIORITY );
  FD_TEST( deleted==0UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==0UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
  FD_TEST( schedule_bundle_id( pack )==124UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* A rejected bundle must not delete the nonce holder */
  pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  for( ulong k=0UL; k<16UL; k++ ) FD_TEST( insert_tip_bundle( pack, 200UL+k, 9000UL, 0UL, "A", 1000UL )>=0 );
  txn = fd_pebble_insert_txn_init( pack );
  make_nonce_transaction1( txn->txnp, 131UL, 11.0, 5, 0, 'b' );
  FD_TEST( fd_pebble_insert_txn_fini( pack, txn, 1000UL, &deleted )>=0 );
  fd_txn_e_t * _bundle2[ 2 ];
  fd_txn_e_t * const * bundle2 = fd_pebble_insert_bundle_init( pack, _bundle2, 2UL );
  make_nonce_transaction1( bundle2[ 0 ]->txnp, 132UL, 12.0, 5, 0, 'b' );
  make_tip_transaction1  ( bundle2[ 1 ]->txnp, 133UL, 10000U, 1000UL, 1UL, "C" );
  FD_TEST( fd_pebble_insert_bundle_fini( pack, bundle2, 2UL, 1000UL, 0, NULL, &deleted )==FD_PACK_INSERT_REJECT_PRIORITY );
  FD_TEST( deleted==0UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==16UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==17UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

static void
test_pre_rotation_bundle_size_limit( void ) {
  FD_LOG_NOTICE(( "TEST PRE-ROTATION BUNDLE SIZE LIMIT" ));

  /* Pre-rotation bundles also can't use more than half of pack */
  fd_pebble_t * pack = init_all( 4UL, 1UL, 8UL, &outcome );
  fd_pebble_set_initializer_bundles_ready( pack );
  fd_pebble_set_rotation_end_ns( pack, LONG_MIN );
  fd_txn_e_t * _bundle[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  fd_txn_e_t * const * bundle = fd_pebble_insert_bundle_init( pack, _bundle, FD_PACK_MAX_TXN_PER_BUNDLE );
  for( ulong k=0UL; k<FD_PACK_MAX_TXN_PER_BUNDLE; k++ ) make_tip_transaction1( bundle[ k ]->txnp, k, 10000U, 1000UL, k, "A" );
  ulong deleted;
  FD_TEST( fd_pebble_insert_bundle_fini( pack, bundle, FD_PACK_MAX_TXN_PER_BUNDLE, 1000UL, 0, NULL, &deleted )==FD_PACK_INSERT_REJECT_PRIORITY );
  FD_TEST( insert_tip_bundle2( pack, 5UL, 1000UL, 6UL, 1000UL, 1000UL )>=0 );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

/* BUNDLE_N in fd_pebble.c */
#define BUNDLE_ORDINAL_LIMIT (311843UL)

/* Inserts a bundle of cnt transactions with ids starting at id, and
   returns the signature of the middle one. */
static fd_ed25519_sig_t const *
insert_ordinal_bundle( fd_pebble_t * pack,
                       ulong       id,
                       ulong       cnt,
                       int         initializer ) {
  fd_txn_e_t * _bundle[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  fd_txn_e_t * const * bundle = fd_pebble_insert_bundle_init( pack, _bundle, cnt );
  for( ulong j=0UL; j<cnt; j++ ) make_transaction1( bundle[ j ]->txnp, id+j, (id+j)%2UL ? 1000U : 1400000U, 32U, 5.0, "", "", NULL, NULL );
  ulong deleted;
  FD_TEST( fd_pebble_insert_bundle_fini( pack, bundle, cnt, 1000UL, initializer, NULL, &deleted )>=0 );
  return txnp_get_signatures( bundle[ cnt/2UL ]->txnp );
}

/* Crossing the limit on ordinals with bundles pending keeps them separate
   and in order.  Just restarting the ordinals would merge some of them. */
static void
test_bundle_ordinal_limit( void ) {
  FD_LOG_NOTICE(( "TEST BUNDLE ORDINAL LIMIT" ));

  fd_pebble_t * pack = init_all( 64UL, 1UL, 8UL, &outcome );

  /* Ordinals 0 through 5, then the rest up to the two highest */
  insert_ordinal_bundle( pack, 3000UL, 3UL, 1 );
  for( ulong i=0UL; i<5UL; i++ ) insert_ordinal_bundle( pack, 1000UL+10UL*i, i+1UL, 0 );
  for( ulong i=6UL; i<BUNDLE_ORDINAL_LIMIT-1UL; i++ ) FD_TEST( fd_pebble_delete_transaction( pack, insert_ordinal_bundle( pack, 9000UL, 1UL, 0 ) )==1UL );
  insert_ordinal_bundle( pack, 2000UL, 4UL, 0 );
  fd_ed25519_sig_t const * sig = insert_ordinal_bundle( pack, 2010UL, 5UL, 0 );

  /* Renumbers to 28 and below.  The initializer bundle keeps ordinal 0, so
     the next one replaces it, and deleting only takes the one bundle. */
  insert_ordinal_bundle( pack, 2020UL, 1UL, 0 );
  insert_ordinal_bundle( pack, 3100UL, 3UL, 1 );
  FD_TEST( fd_pebble_delete_transaction( pack, sig )==5UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==23UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Replacing the initializer bundle renumbers again */
  for( ulong i=29UL; i<=BUNDLE_ORDINAL_LIMIT; i++ ) FD_TEST( fd_pebble_delete_transaction( pack, insert_ordinal_bundle( pack, 9000UL, 1UL, 0 ) )==1UL );
  insert_ordinal_bundle( pack, 3200UL, 3UL, 1 );
  insert_ordinal_bundle( pack, 2030UL, 1UL, 0 );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  FD_TEST( schedule_bundle_id( pack )==3200UL );
  fd_pack_rebate_t rebate[ 1 ] = {{ .ib_result = 1 }};
  fd_pebble_rebate_cus( pack, rebate );
  for( ulong i=0UL; i<5UL; i++ ) FD_TEST( schedule_bundle_id( pack )==1000UL+10UL*i );
  FD_TEST( schedule_bundle_id( pack )==2000UL );
  FD_TEST( schedule_bundle_id( pack )==2020UL );
  FD_TEST( schedule_bundle_id( pack )==2030UL );
  FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

/* PEBBLE: transactions held during an auction, auction locks from the rebates, and skipping transactions
   that conflict with a higher priority transaction skipped in the same
   scan. */

static ulong
pebble_scheduled_idx( void ) {
  ulong idx;
  memcpy( &idx, outcome.results[0].txnp->payload+1UL, sizeof(ulong) );
  return idx;
}

static ulong
pebble_schedule( fd_pebble_t * pack,
                 ulong       bank,
                 int         flags ) {
  fd_pebble_microblock_complete( pack, bank );
  return fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, bank, flags, outcome.results );
}

static void
test_pebble( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE" ));
  fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
  fd_pebble_set_enabled( pack, 1 );
  int const IN = FD_PACK_SCHEDULE_TXN;

  make_transaction( 1UL, 400000U, 500U, 8.0, "B", "", NULL, NULL );
  FD_TEST( insert( 1UL, pack )>=0 );
  make_transaction( 3UL, 400000U, 500U, 6.0, "DG", "", NULL, NULL );
  FD_TEST( insert( 3UL, pack )>=0 );
  /* Writes B too, lower priority than 1 */
  make_transaction( 4UL, 400000U, 500U, 7.0, "B", "", NULL, NULL );
  FD_TEST( insert( 4UL, pack )>=0 );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Out of auction, nothing */
  FD_TEST( pebble_schedule( pack, 0UL, 0 )==0UL );
  FD_TEST( fd_pebble_sched_status( pack )==0 );

  /* Auction: 2 and 11 arrive during it, the pack tile inserts them
     once it ended */
  fd_pebble_auction_begin( pack );
  uint auction_id = fd_pebble_round_id( pack );
  FD_TEST( auction_id && fd_pebble_auction_running( pack ) );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==1UL );
  FD_TEST( fd_pebble_sched_status( pack )==FD_PACK_PEBBLE_SCHED_STATUS_SCHEDULED );

  /* 1 changed B: no other auctioned transaction writing B */
  union { fd_pack_rebate_t rebate[1]; uchar footprint[ FD_PACK_REBATE_MAX_SZ ]; } r[1];
  memset( r, 0, sizeof(r) );
  r->rebate->total_consumed    = 1000U;
  r->rebate->round_id          = auction_id;
  r->rebate->writer_cnt        = 1U;
  memset( r->rebate->writer_rebates[0].key.b, 'B', 32UL );
  r->rebate->writer_rebates[0].changed = 1;
  fd_pebble_rebate_cus( pack, r->rebate );
  FD_TEST( fd_pebble_current_consumed( pack )==1000UL );

  /* 4 is locked, so 3 is next */
  FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==3UL );
  /* 4 locked: nothing left to auction */
  FD_TEST( pebble_schedule( pack, 2UL, IN )==0UL );
  FD_TEST( fd_pebble_sched_status( pack )==FD_PACK_PEBBLE_SCHED_STATUS_EXHAUSTED );

  /* Next auction: 2 and 11 are inserted, and B is unlocked */
  fd_pebble_auction_end( pack );
  FD_TEST( !fd_pebble_auction_running( pack ) );
  make_transaction( 2UL, 400000U, 500U, 12.0, "C", "", NULL, NULL );
  FD_TEST( insert( 2UL, pack )>=0 );
  make_transaction( 11UL, 400000U, 500U, 3.0, "I", "", NULL, NULL );
  FD_TEST( insert( 11UL, pack )>=0 );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* 5 uses E on bank 0.  6 (E, F) is skipped since E is in use, and 7
     (F) is skipped since it conflicts with 6, which has a higher
     priority. */
  make_transaction( 5UL, 400000U, 500U, 13.0, "E",  "", NULL, NULL );
  make_transaction( 6UL, 400000U, 500U, 12.5, "EF", "", NULL, NULL );
  make_transaction( 7UL, 400000U, 500U, 11.0, "F",  "", NULL, NULL );
  for( ulong i=5UL; i<8UL; i++ ) FD_TEST( insert( i, pack )>=0 );

  fd_pebble_auction_begin( pack );
  FD_TEST( fd_pebble_round_id( pack )!=auction_id );
  FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==5UL );
  FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==2UL ); /* C, nothing to do with E/F */
  FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==4UL ); /* B unlocked */
  FD_TEST( pebble_schedule( pack, 3UL, IN )==1UL && pebble_scheduled_idx()==11UL );
  FD_TEST( pebble_schedule( pack, 3UL, IN )==0UL );
  /* 6 may become schedulable when 5 completes, but the auction is
     exhausted for now: the tile waits for the microblocks in flight
     before ending it. */
  FD_TEST( fd_pebble_sched_status( pack )==FD_PACK_PEBBLE_SCHED_STATUS_EXHAUSTED );
  /* 5 completes without changing E */
  fd_pebble_microblock_complete( pack, 0UL );
  FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==6UL );
  FD_TEST( pebble_schedule( pack, 0UL, IN )==0UL ); /* 7 conflicts with 6 on bank 1 */
  FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==7UL );

  /* Metrics: in a new auction, 8 changes G.  Then 9 (G, H) is skipped
     because G is auction locked (TxnRoundLocked), and 10 (H) on the
     fast path because it conflicts with 9. */
  fd_pebble_auction_end( pack );
  make_transaction( 8UL,  400000U, 500U, 13.0, "G",  "", NULL, NULL );
  make_transaction( 9UL,  400000U, 500U, 12.0, "GH", "", NULL, NULL );
  make_transaction( 10UL, 400000U, 500U, 11.0, "H",  "", NULL, NULL );
  for( ulong i=8UL; i<11UL; i++ ) FD_TEST( insert( i, pack )>=0 );
  fd_pebble_auction_begin( pack );
  FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==8UL );
  memset( r, 0, sizeof(r) );
  r->rebate->round_id = fd_pebble_round_id( pack );
  r->rebate->writer_cnt = 1U;
  memset( r->rebate->writer_rebates[0].key.b, 'G', 32UL );
  r->rebate->writer_rebates[0].changed = 1;
  fd_pebble_rebate_cus( pack, r->rebate );
  fd_pebble_metrics_write( pack );
  ulong locked0 = fd_metrics_tl[ MIDX( COUNTER, PACK, TXN_ROUND_LOCKED ) ];
  FD_TEST( pebble_schedule( pack, 0UL, IN )==0UL );
  FD_TEST( fd_pebble_sched_status( pack )==FD_PACK_PEBBLE_SCHED_STATUS_EXHAUSTED );
  fd_pebble_metrics_write( pack );
  FD_TEST( fd_metrics_tl[ MIDX( COUNTER, PACK, TXN_ROUND_LOCKED ) ]==locked0+1UL );

  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_end_block( pack );
  FD_TEST( !fd_pebble_auction_running( pack ) );
  FD_TEST( fd_pebble_current_consumed( pack )==0UL );
}

/* PEBBLE: exceeding the write cost of an account that no microblock in
   flight writes is final for the block, the transaction is deferred
   for the slot at once, without FD_PACK_SKIP_CNT retries. */

static ulong
write_cost_metric( fd_pebble_t const * pack,
                   ulong             idx ) {
  ulong m[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_CNT ];
  fd_pebble_get_sched_metrics( pack, m );
  return m[ idx ];
}

static void
test_write_cost_final( void ) {
  FD_LOG_NOTICE(( "TEST WRITE COST FINAL" ));
  fd_pebble_t * pack = init_all( 1024UL, 1UL, 1UL, &outcome );
  ulong cost;
  make_transaction( 0UL, 1400000U, 500U, 11.0, "A", "", NULL, &cost );
  ulong fit = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT/cost;
  FD_TEST( fit+1UL<MAX_TEST_TXNS );
  for( ulong i=0UL; i<=fit; i++ ) {
    make_transaction( i, 1400000U, 500U, 11.0-0.01*(double)i, "A", "", NULL, NULL );
    FD_TEST( insert( i, pack )>=0 );
  }
  for( ulong i=0UL; i<fit; i++ ) {
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, ALL, outcome.results )==1UL );
  }
  fd_pebble_microblock_complete( pack, 0UL );

  /* A is not in use: the last one exceeds its write cost once ... */
  ulong wc0  = write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_IDX          );
  ulong def0 = write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_DEFERRED_IDX );
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, ALL, outcome.results ) );
  FD_TEST( write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_IDX )==wc0+1UL );

  /* ... and is deferred for the slot from the next scan */
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, ALL, outcome.results ) );
  FD_TEST( write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_IDX          )==wc0+1UL );
  FD_TEST( write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_DEFERRED_IDX )==def0+1UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* It is schedulable again in the next block */
  fd_pebble_end_block( pack );
  FD_TEST( fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, ALL, outcome.results )==1UL );
}

/* PEBBLE: fd_pebble_unchanged */
static void
test_pebble_unchanged( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE UNCHANGED" ));
  int   const IN  = FD_PACK_SCHEDULE_TXN;
  ulong const CUS = FD_PACK_TEST_MAX_COST_PER_BLOCK;

  /* Never without Pebble */
  fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, CUS, 0UL, IN, outcome.results ) );
  FD_TEST( !fd_pebble_unchanged( pack, CUS, IN ) );

  pack = init_all( 1024UL, 4UL, 1UL, &outcome );
  fd_pebble_set_enabled( pack, 1 );
  make_transaction( 0UL, 400000U, 500U, 13.0, "A", "", NULL, NULL );
  make_transaction( 1UL, 400000U, 500U, 12.0, "A", "", NULL, NULL );
  make_transaction( 2UL, 400000U, 500U, 11.0, "B", "", NULL, NULL );
  FD_TEST( insert( 0UL, pack )>=0 );
  FD_TEST( insert( 1UL, pack )>=0 );
  fd_pebble_auction_begin( pack );
  FD_TEST( !fd_pebble_unchanged( pack, CUS, IN ) );

  /* A call that scheduled something records nothing */
  FD_TEST( fd_pebble_schedule_next_microblock( pack, CUS, 0UL, IN, outcome.results )==1UL && pebble_scheduled_idx()==0UL );
  FD_TEST( !fd_pebble_unchanged( pack, CUS, IN ) );

  /* 1 conflicts with 0 on A: nothing, on any bank */
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, CUS, 1UL, IN, outcome.results ) );
  int status = fd_pebble_sched_status( pack );
  FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, CUS, 2UL, IN, outcome.results ) );
  FD_TEST( fd_pebble_sched_status( pack )==status );
  FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );

  /* Releasing accounts is a change: 1 can go once 0 completed */
  fd_pebble_microblock_complete( pack, 2UL ); /* nothing outstanding there, no change */
  FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );
  fd_pebble_microblock_complete( pack, 0UL );
  FD_TEST( !fd_pebble_unchanged( pack, CUS, IN ) );
  FD_TEST( fd_pebble_schedule_next_microblock( pack, CUS, 0UL, IN, outcome.results )==1UL && pebble_scheduled_idx()==1UL );
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, CUS, 2UL, IN, outcome.results ) );
  FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );

  /* The end of the auction is, and so is an insertion: 2, which arrived
     during the auction */
  fd_pebble_auction_end( pack );
  FD_TEST( !fd_pebble_unchanged( pack, CUS, IN ) );
  FD_TEST( fd_pebble_schedule_next_microblock( pack, CUS, 2UL, IN, outcome.results )==0UL );
  FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );
  FD_TEST( insert( 2UL, pack )>=0 );
  FD_TEST( !fd_pebble_unchanged( pack, CUS, IN ) );
  FD_TEST( fd_pebble_schedule_next_microblock( pack, CUS, 2UL, IN, outcome.results )==1UL && pebble_scheduled_idx()==2UL );
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, CUS, 3UL, IN, outcome.results ) );
  FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );

  /* And so is the end of the block */
  fd_pebble_end_block( pack );
  FD_TEST( !fd_pebble_unchanged( pack, CUS, IN ) );

  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

/* PEBBLE: an insertion or a deletion of a transaction too big for
   every budget the last call that scheduled nothing covers is no
   change: the insertion only narrows the range, see insert_change. */
static void
test_pebble_unchanged_insert( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE UNCHANGED INSERT" ));
  int   const PRE = FD_PACK_SCHEDULE_PREEXEC;
  int   const IN  = FD_PACK_SCHEDULE_TXN;
  ulong const CUS = FD_PACK_TEST_MAX_COST_PER_BLOCK;
  for( int park=0; park<2; park++ ) {

    /* Pre-execution: the range starts at 0.  1 and 2 are each smaller
       than the smallest skipped one when inserted: the range shrinks to
       below them, and a budget that reaches them is up to them. */
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );
    ulong cost0, cost1, cost2;
    make_transaction( 0UL, 400000U, 500U, 12.0, "A", "", NULL, &cost0 );
    make_transaction( 1UL, 300000U, 500U, 11.0, "B", "", NULL, &cost1 );
    make_transaction( 2UL, 200000U, 500U, 13.0, "C", "", NULL, &cost2 );
    ulong lim = cost2-1000UL;
    FD_TEST( cost2<cost1 && cost1<cost0 );
    FD_TEST( insert( 0UL, pack )>=0 );
    FD_TEST( !fd_pebble_schedule_next_microblock( pack, lim, 0UL, PRE, outcome.results ) );
    FD_TEST(  fd_pebble_unchanged( pack, cost1, PRE ) );
    FD_TEST( insert( 1UL, pack )>=0 );
    FD_TEST(  fd_pebble_unchanged( pack, lim,       PRE ) );
    FD_TEST(  fd_pebble_unchanged( pack, cost1-1UL, PRE ) );
    FD_TEST( !fd_pebble_unchanged( pack, cost1,     PRE ) );
    FD_TEST( fd_pebble_schedule_next_microblock( pack, cost1, 0UL, PRE, outcome.results )==1UL && pebble_scheduled_idx()==1UL );

    FD_TEST( !fd_pebble_schedule_next_microblock( pack, lim, 1UL, PRE, outcome.results ) );
    FD_TEST( insert( 2UL, pack )>=0 );
    FD_TEST(  fd_pebble_unchanged( pack, lim,   PRE ) );
    FD_TEST( !fd_pebble_unchanged( pack, cost2, PRE ) );
    FD_TEST( fd_pebble_schedule_next_microblock( pack, cost2, 1UL, PRE, outcome.results )==1UL && pebble_scheduled_idx()==2UL );
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 0UL, 0 )==1 );
    fd_pebble_microblock_complete( pack, 1UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 1UL, 0 )==1 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* Rounds, near the end of the block: the CUs left are below every
       pending transaction.  Inserting a bigger one, deleting the ones
       at or above the smallest skipped estimate change nothing. */
    pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );
    ulong fill = 0UL;
    for( ulong i=0UL; i<34UL; i++ ) {
      char  w[2] = { (char)('0'+i), '\0' };
      ulong c;
      make_transaction( i, 1400000U, 500U, 13.0, w, "", NULL, &c );
      fill += c;
      FD_TEST( insert( i, pack )>=0 );
    }
    ulong cost34, cost35, cost36;
    make_transaction( 34UL, 400000U, 500U,  9.0, "o", "", NULL, &cost34 );
    make_transaction( 35UL, 900000U, 500U, 14.0, "p", "", NULL, &cost35 );
    make_transaction( 36UL,   5000U, 500U,  8.0, "q", "", NULL, &cost36 );
    FD_TEST( insert( 34UL, pack )>=0 );
    ulong left = CUS-fill;
    FD_TEST( fill<=CUS && left<cost34 && cost34<cost35 && cost36<=left );
    fd_pebble_auction_begin( pack );
    for( ulong i=0UL; i<34UL; i++ ) FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL );
    FD_TEST( !pebble_schedule( pack, 0UL, IN ) );
    FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );

    FD_TEST( insert( 35UL, pack )>=0 );
    FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );
    FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[35] ) ) );
    FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );
    FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[34] ) ) );
    FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );

    /* 36 fits: a change */
    FD_TEST( insert( 36UL, pack )>=0 );
    FD_TEST( !fd_pebble_unchanged( pack, CUS, IN ) );
    FD_TEST( fd_pebble_schedule_next_microblock( pack, CUS, 1UL, IN, outcome.results )==1UL && pebble_scheduled_idx()==36UL );

    fd_pebble_microblock_complete( pack, 1UL );
    fd_pebble_auction_end( pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  }
}

/* PEBBLE: a call that scheduled nothing would schedule nothing either
   with a total_cus from its own to the smallest CU estimate of the
   transactions it skipped because they exceeded it, both capped by the
   CUs left in the block, see fd_pebble_unchanged.  The pack tile
   pre-executes within a budget, which can grow between calls. */
static void
test_pebble_unchanged_cus( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE UNCHANGED CUS" ));
  int const PRE = FD_PACK_SCHEDULE_PREEXEC;
  int const IN  = FD_PACK_SCHEDULE_TXN;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );
    ulong cost0, cost1;
    make_transaction( 0UL, 400000U, 500U, 12.0, "A", "", NULL, &cost0 );
    make_transaction( 1UL, 200000U, 500U, 11.0, "B", "", NULL, &cost1 );
    ulong lim = cost0-1000UL;
    FD_TEST( cost1<lim );

    /* 0, alone, exceeds lim: not even scanned.  A pre-execution blocks
       nothing it skips: a smaller budget only skips more. */
    FD_TEST( insert( 0UL, pack )>=0 );
    FD_TEST( !fd_pebble_schedule_next_microblock( pack, lim, 0UL, PRE, outcome.results ) );
    FD_TEST( fd_pebble_skipped_cus_min( pack )==cost0 );
    FD_TEST(  fd_pebble_unchanged( pack, lim,       PRE ) );
    FD_TEST(  fd_pebble_unchanged( pack, cost0-1UL, PRE ) );
    FD_TEST( !fd_pebble_unchanged( pack, cost0,     PRE ) );
    FD_TEST(  fd_pebble_unchanged( pack, lim-1UL,   PRE ) );
    FD_TEST(  fd_pebble_unchanged( pack, 0UL,       PRE ) );
    FD_TEST( !fd_pebble_unchanged( pack, lim,       IN  ) );

    /* 1 fits: pre-executed, its estimate counts in the block cost while
       in flight */
    FD_TEST( insert( 1UL, pack )>=0 );
    FD_TEST( !fd_pebble_unchanged( pack, lim, PRE ) );
    FD_TEST( fd_pebble_schedule_next_microblock( pack, lim, 0UL, PRE, outcome.results )==1UL && pebble_scheduled_idx()==1UL );
    FD_TEST( fd_pebble_skipped_cus_min( pack )==cost0 );
    FD_TEST( fd_pebble_current_block_cost( pack )==cost1 );

    /* The scan skips 0 for its estimate */
    FD_TEST( !fd_pebble_schedule_next_microblock( pack, lim, 1UL, PRE, outcome.results ) );
    FD_TEST( fd_pebble_skipped_cus_min( pack )==cost0 );
    FD_TEST(  fd_pebble_unchanged( pack, lim,       PRE ) );
    FD_TEST(  fd_pebble_unchanged( pack, cost0-1UL, PRE ) );
    FD_TEST( !fd_pebble_unchanged( pack, cost0,     PRE ) );
    FD_TEST(  fd_pebble_unchanged( pack, 1UL,       PRE ) );
    FD_TEST( fd_pebble_schedule_next_microblock( pack, cost0, 1UL, PRE, outcome.results )==1UL && pebble_scheduled_idx()==0UL );
    FD_TEST( fd_pebble_current_block_cost( pack )==cost0+cost1 );

    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 0UL, 0 )==1 );
    fd_pebble_microblock_complete( pack, 1UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 1UL, 0 )==1 );
    FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* Near the end of the block, the CUs left cap total_cus: an auction
       scan finds 34 too big for them, whatever total_cus */
    pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );
    ulong fill = 0UL;
    for( ulong i=0UL; i<34UL; i++ ) {
      char  w[2] = { (char)('0'+i), '\0' };
      ulong c;
      make_transaction( i, 1400000U, 500U, 13.0, w, "", NULL, &c );
      fill += c;
      FD_TEST( insert( i, pack )>=0 );
    }
    ulong cost34;
    make_transaction( 34UL, 400000U, 500U, 9.0, "o", "", NULL, &cost34 );
    FD_TEST( insert( 34UL, pack )>=0 );
    ulong left = FD_PACK_TEST_MAX_COST_PER_BLOCK-fill;
    FD_TEST( fill<=FD_PACK_TEST_MAX_COST_PER_BLOCK && left<cost34 );
    fd_pebble_auction_begin( pack );
    for( ulong i=0UL; i<34UL; i++ ) FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL );
    FD_TEST( fd_pebble_current_block_cost( pack )==fill );
    FD_TEST( !pebble_schedule( pack, 0UL, IN ) );
    FD_TEST( fd_pebble_skipped_cus_min( pack )==cost34 );
    FD_TEST(  fd_pebble_unchanged( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, IN ) );
    FD_TEST(  fd_pebble_unchanged( pack, left,                            IN ) );
    FD_TEST( !fd_pebble_unchanged( pack, left-1UL,                        IN ) );
    fd_pebble_auction_end( pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  }
}

/* PEBBLE preexec: with a deadline, a pre-execution scan lowers its CU
   limit as time goes, every 16 transactions it looks at, and stops
   once it fits no pending transaction.  deadline_pack returns a pack
   where 0, writing A, is pre-executing on bank 0, with pending, in
   priority order (of fees per CU): conflict_cnt transactions writing A
   (in use), 30, big, and 31, small. */

static fd_pebble_t *
deadline_pack( int     park,
               ulong   conflict_cnt,
               ulong * cost30,
               ulong * cost31 ) {
  fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
  fd_pebble_set_enabled( pack, 1 );
  fd_pebble_set_park_for_tests( pack, park );
  make_transaction( 0UL, 400000U, 500U, 13.0, "A", "", NULL, NULL );
  FD_TEST( insert( 0UL, pack )>=0 );
  FD_TEST( fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_PREEXEC, outcome.results )==1UL );
  FD_TEST( pebble_scheduled_idx()==0UL );
  for( ulong i=1UL; i<=conflict_cnt; i++ ) {
    make_transaction( i, 400000U, 500U, 12.0-0.01*(double)i, "A", "", NULL, NULL );
    FD_TEST( insert( i, pack )>=0 );
  }
  make_transaction( 30UL, 1000000U, 500U, 11.5, "B", "", NULL, cost30 );
  make_transaction( 31UL,   10000U, 500U, 4.0, "C", "", NULL, cost31 );
  FD_TEST( insert( 30UL, pack )>=0 );
  FD_TEST( insert( 31UL, pack )>=0 );
  FD_TEST( *cost31<*cost30 );
  return pack;
}

static ulong
scan_aborted( fd_pebble_t * pack ) {
  fd_pebble_metrics_write( pack );
  return FD_MCNT_GET( PACK, PREEXEC_SCAN_ABORTED );
}

static void
test_pebble_preexec_deadline( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE PREEXEC DEADLINE" ));
  int const   PRE = FD_PACK_SCHEDULE_PREEXEC;
  ulong const MAX = FD_PACK_TEST_MAX_COST_PER_BLOCK;
  for( int park=0; park<2; park++ ) {
    ulong cost30, cost31;

    /* Past the deadline: the scan looks at 1 to 15, all in use, then
       stops, having skipped every transaction left for its CUs */
    fd_pebble_t * pack = deadline_pack( park, 20UL, &cost30, &cost31 );
    fd_pebble_preexec_set_deadline( pack, fd_tickcount()-1000000L, 1. );
    FD_TEST( !fd_pebble_schedule_next_microblock( pack, MAX, 1UL, PRE, outcome.results ) );
    FD_TEST( fd_pebble_skipped_cus_min( pack )==cost31 );
    FD_TEST( scan_aborted( pack )==1UL );
    FD_TEST(  fd_pebble_unchanged( pack, cost31-1UL, PRE ) );
    FD_TEST(  fd_pebble_unchanged( pack, 0UL,        PRE ) );
    FD_TEST( !fd_pebble_unchanged( pack, cost31,     PRE ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    /* Without a deadline, 30 */
    fd_pebble_preexec_set_deadline( pack, LONG_MAX, 0. );
    FD_TEST( fd_pebble_schedule_next_microblock( pack, MAX, 1UL, PRE, outcome.results )==1UL && pebble_scheduled_idx()==30UL );
    FD_TEST( scan_aborted( pack )==1UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* The first 15 are looked at with the CU limit given: 30 is the
       15th */
    pack = deadline_pack( park, 14UL, &cost30, &cost31 );
    fd_pebble_preexec_set_deadline( pack, fd_tickcount()-1000000L, 1. );
    FD_TEST( fd_pebble_schedule_next_microblock( pack, MAX, 1UL, PRE, outcome.results )==1UL && pebble_scheduled_idx()==30UL );
    FD_TEST( !scan_aborted( pack ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* A CU limit lowered between the estimates of 31 and 30 (as good
       as constant, the deadline 2^40 ticks away): 30 is skipped for its
       CUs, 31 pre-executed */
    pack = deadline_pack( park, 20UL, &cost30, &cost31 );
    ulong mid = (cost30+cost31)/2UL;
    fd_pebble_preexec_set_deadline( pack, fd_tickcount()+(1L<<40), (double)mid/(double)(1L<<40) );
    FD_TEST( fd_pebble_schedule_next_microblock( pack, MAX, 1UL, PRE, outcome.results )==1UL && pebble_scheduled_idx()==31UL );
    FD_TEST( fd_pebble_skipped_cus_min( pack )==cost30 );
    FD_TEST( !scan_aborted( pack ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* A deadline only applies to pre-executions */
    pack = deadline_pack( park, 20UL, &cost30, &cost31 );
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 0UL, 0 )==1 );
    fd_pebble_preexec_set_deadline( pack, fd_tickcount()-1000000L, 1. );
    fd_pebble_auction_begin( pack );
    for( ulong i=1UL; i<=20UL; i++ ) {
      FD_TEST( pebble_schedule( pack, 0UL, FD_PACK_SCHEDULE_TXN )==1UL && pebble_scheduled_idx()==i );
    }
    FD_TEST( pebble_schedule( pack, 0UL, FD_PACK_SCHEDULE_TXN )==1UL && pebble_scheduled_idx()==30UL );
    FD_TEST( !scan_aborted( pack ) );
    fd_pebble_auction_end( pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  }
}

/* PEBBLE: the flush padding charge can take the block past its data
   limit, which then stops scheduling until the end of the block. */
static void
test_consume_data_bytes( void ) {
  FD_LOG_NOTICE(( "TEST CONSUME DATA BYTES" ));
  fd_pebble_t * pack = init_all( 1024UL, 1UL, 1UL, &outcome );
  make_transaction( 0UL, 500000U, 500U, 11.0, "A", "", NULL, NULL );
  make_transaction( 1UL, 500000U, 500U, 10.0, "B", "", NULL, NULL );
  FD_TEST( insert( 0UL, pack )>=0 );
  FD_TEST( insert( 1UL, pack )>=0 );
  FD_TEST( fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, ALL, outcome.results )==1UL );
  fd_pebble_microblock_complete( pack, 0UL );

  fd_pack_limits_usage_t usage[1];
  fd_pebble_get_block_limits( pack, usage, NULL );
  ulong used = usage->block_data_bytes;
  FD_TEST( used );

  /* Not capped at the limit ... */
  fd_pebble_consume_data_bytes( pack, MAX_DATA_PER_BLOCK );
  fd_pebble_get_block_limits( pack, usage, NULL );
  FD_TEST( usage->block_data_bytes==used+MAX_DATA_PER_BLOCK );

  /* ... nothing more is scheduled ... */
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, ALL, outcome.results ) );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* ... until the next block */
  fd_pebble_end_block( pack );
  FD_TEST( fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, ALL, outcome.results )==1UL );
  fd_pebble_microblock_complete( pack, 0UL );
  fd_pebble_end_block( pack );
}

/* PEBBLE: fd_pebble_set_data_bytes_limit moves the data limit alone.  It
   is a change for fd_pebble_unchanged only if the bytes left could
   keep a transaction out, before or after. */
static void
test_set_data_bytes_limit( void ) {
  FD_LOG_NOTICE(( "TEST SET DATA BYTES LIMIT" ));
  int   const IN  = FD_PACK_SCHEDULE_TXN;
  ulong const CUS = FD_PACK_TEST_MAX_COST_PER_BLOCK;
  ulong const HDR = 48UL; /* microblock header */
  fd_pebble_t * pack = init_all( 1024UL, 2UL, 1UL, &outcome );
  fd_pebble_set_enabled( pack, 1 );
  make_transaction( 0UL, 500000U, 500U, 11.0, "A", "", NULL, NULL );
  make_transaction( 1UL, 500000U, 500U, 10.0, "A", "", NULL, NULL );
  ulong sz = txnp_scratch[0].payload_sz;
  FD_TEST( sz>FD_TXN_MIN_SERIALIZED_SZ && sz==txnp_scratch[1].payload_sz );
  FD_TEST( insert( 0UL, pack )>=0 );
  fd_pebble_auction_begin( pack );

  /* One byte short of the transaction: it is skipped.  The other
     limits are untouched. */
  fd_pack_limits_t       limits[1];
  fd_pack_limits_usage_t usage[1];
  fd_pebble_set_data_bytes_limit( pack, HDR+sz-1UL );
  fd_pebble_get_block_limits( pack, usage, limits );
  FD_TEST( !usage->block_data_bytes );
  FD_TEST( limits->max_data_bytes_per_block==HDR+sz-1UL && limits->max_cost_per_block==CUS );
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, CUS, 0UL, IN, outcome.results ) );
  FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );

  /* The same limit is no change.  One more byte is one, and the
     transaction is scheduled. */
  fd_pebble_set_data_bytes_limit( pack, HDR+sz-1UL );
  FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );
  fd_pebble_set_data_bytes_limit( pack, HDR+sz );
  FD_TEST( !fd_pebble_unchanged( pack, CUS, IN ) );
  FD_TEST( fd_pebble_schedule_next_microblock( pack, CUS, 0UL, IN, outcome.results )==1UL && pebble_scheduled_idx()==0UL );
  fd_pebble_get_block_limits( pack, usage, NULL );
  ulong used = usage->block_data_bytes;
  FD_TEST( used==HDR+sz );

  /* 1 conflicts with 0, in flight: nothing is scheduled, with room for
     a transaction of any size */
  ulong roomy = used+HDR+FD_TXN_MTU;
  fd_pebble_set_data_bytes_limit( pack, roomy+1000UL );
  FD_TEST( insert( 1UL, pack )>=0 );
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, CUS, 1UL, IN, outcome.results ) );
  FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );

  /* With that room under both limits, moving it is no change, up or
     down */
  fd_pebble_set_data_bytes_limit( pack, MAX_DATA_PER_BLOCK );
  FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );
  fd_pebble_set_data_bytes_limit( pack, roomy );
  FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );

  /* One byte less room: lowering to it is a change, and so is raising
     from it */
  fd_pebble_set_data_bytes_limit( pack, roomy-1UL );
  FD_TEST( !fd_pebble_unchanged( pack, CUS, IN ) );
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, CUS, 1UL, IN, outcome.results ) );
  FD_TEST(  fd_pebble_unchanged( pack, CUS, IN ) );
  fd_pebble_set_data_bytes_limit( pack, roomy );
  FD_TEST( !fd_pebble_unchanged( pack, CUS, IN ) );

  /* A limit below what the block consumed stops scheduling, until it
     is raised again */
  fd_pebble_microblock_complete( pack, 0UL );
  fd_pebble_auction_end( pack );
  fd_pebble_auction_begin( pack );
  fd_pebble_set_data_bytes_limit( pack, used-1UL );
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, CUS, 0UL, IN, outcome.results ) );
  fd_pebble_get_block_limits( pack, usage, limits );
  FD_TEST( usage->block_data_bytes==used && limits->max_data_bytes_per_block==used-1UL );
  fd_pebble_set_data_bytes_limit( pack, MAX_DATA_PER_BLOCK );
  FD_TEST( fd_pebble_schedule_next_microblock( pack, CUS, 0UL, IN, outcome.results )==1UL && pebble_scheduled_idx()==1UL );
  fd_pebble_microblock_complete( pack, 0UL );
  fd_pebble_auction_end( pack );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

/* PEBBLE preexec: pebble_preexec_revert completes the pre-execution
   in flight on bank, reverted: its rebate gives back cost, and says it
   would have changed acct. */
static void
pebble_preexec_revert( fd_pebble_t * pack,
                       ulong       bank,
                       ulong       cost,
                       char        acct ) {
  union { fd_pack_rebate_t rebate[1]; uchar footprint[ FD_PACK_REBATE_MAX_SZ ]; } r[1];
  memset( r, 0, sizeof(r) );
  r->rebate->total_cost_rebate = cost;
  r->rebate->writer_cnt        = 1U;
  memset( r->rebate->writer_rebates[0].key.b, acct, 32UL );
  r->rebate->writer_rebates[0].rebate_cus = (uint)cost;
  r->rebate->writer_rebates[0].changed    = 1;
  fd_pebble_rebate_cus( pack, r->rebate );
  fd_pebble_microblock_complete( pack, bank );
  FD_TEST( fd_pebble_preexec_complete( pack, bank, 1 )==1 );
}

/* PEBBLE preexec: out of auction, pending auctioned transactions are
   pre-executed one per microblock.  One that execle did not revert is
   gone, a reverted one is pending again, but not pre-executed again
   before the next auction.  With and without parking. */

static void
test_pebble_preexec( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE PREEXEC" ));
  int const OUT = 0;
  int const PRE = FD_PACK_SCHEDULE_PREEXEC;
  int const IN  = FD_PACK_SCHEDULE_TXN;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );

    /* Without the flag, nothing out of auction */
    make_transaction( 11UL, 400000U, 500U, 12.0, "A", "", NULL, NULL );
    make_transaction( 12UL, 400000U, 500U, 11.0, "A", "", NULL, NULL );
    make_transaction( 13UL, 400000U, 500U, 10.0, "B", "", NULL, NULL );
    for( ulong i=11UL; i<14UL; i++ ) FD_TEST( insert( i, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 0UL, OUT )==0UL );

    /* 11 first.  It stays in pack while in flight, still counted as
       pending, and can't be deleted by its signature then */
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==11UL );
    FD_TEST( fd_pebble_preexec_inflight( pack, 0UL ) && !fd_pebble_preexec_inflight( pack, 1UL ) );
    FD_TEST( fd_pebble_sched_status( pack )==0 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
    FD_TEST( !fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[11] ) ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* 12 conflicts with 11 on A, 13 goes */
    FD_TEST( pebble_schedule( pack, 1UL, PRE )==1UL && pebble_scheduled_idx()==13UL );

    /* 11 reverted: pending again, but not pre-executed again before the
       next auction, so 12 is */
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 0UL, 1 )==1 );
    FD_TEST( !fd_pebble_preexec_complete( pack, 0UL, 1 ) ); /* nothing in flight anymore */
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==12UL );

    /* 13 and 12 landed (or were dropped): gone */
    fd_pebble_microblock_complete( pack, 1UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 1UL, 0 )==1 );
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 0UL, 0 )==1 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* Nothing to pre-execute: the flags count for the unchanged check */
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==0UL );
    FD_TEST(  fd_pebble_unchanged( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, PRE ) );
    FD_TEST( !fd_pebble_unchanged( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, OUT ) );

    /* 11 is in the next auction, with 14, and pre-execution stops */
    make_transaction( 14UL, 400000U, 500U, 9.0, "C", "", NULL, NULL );
    FD_TEST( insert( 14UL, pack )>=0 );
    fd_pebble_auction_begin( pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==0UL );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==11UL );
    FD_TEST( fd_pebble_sched_status( pack )==FD_PACK_PEBBLE_SCHED_STATUS_SCHEDULED );
    FD_TEST( !fd_pebble_preexec_complete( pack, 0UL, 1 ) ); /* not pre-executed */
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==14UL );
    fd_pebble_auction_end( pack );

    /* 16 in flight on bank 2 */
    make_transaction( 16UL, 400000U, 500U, 7.0, "D", "", NULL, NULL );
    FD_TEST( insert( 16UL, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 2UL, PRE )==1UL && pebble_scheduled_idx()==16UL );

    /* 17, reverted in this gap, is not pre-executed again in it, but the
       end of the block forgets that.  16, still in flight, completes
       after it, reverted: forgotten too, it ran on the state of that
       block. */
    make_transaction( 17UL, 400000U, 500U, 6.0, "E", "", NULL, NULL );
    FD_TEST( insert( 17UL, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 3UL, PRE )==1UL && pebble_scheduled_idx()==17UL );
    fd_pebble_microblock_complete( pack, 3UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 3UL, 1 )==1 );
    FD_TEST( pebble_schedule( pack, 3UL, PRE )==0UL );
    fd_pebble_end_block( pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    FD_TEST( fd_pebble_preexec_complete( pack, 2UL, 1 )==1 ); /* 16 */
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==2UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* Expiry: of a pending transaction, and of one in flight once it
       completes.  insert uses i as the expiration. */
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==16UL );
    FD_TEST( fd_pebble_expire_before( pack, 18UL )==1UL ); /* 17 */
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 0UL, 1 )==1 );
    FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* A reverted transaction locks nothing: the transactions writing
       the accounts it would have changed are still pre-executed.  30
       and 31 write H, 32 writes J.  30 runs in the next auction. */
    ulong cost30;
    make_transaction( 30UL, 400000U, 500U, 5.0, "H", "", NULL, &cost30 );
    make_transaction( 31UL, 400000U, 500U, 4.0, "H", "", NULL, NULL );
    make_transaction( 32UL, 400000U, 500U, 3.0, "J", "", NULL, NULL );
    for( ulong i=30UL; i<33UL; i++ ) FD_TEST( insert( i, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==30UL );
    pebble_preexec_revert( pack, 0UL, cost30, 'H' );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==31UL );
    FD_TEST( pebble_schedule( pack, 1UL, PRE )==1UL && pebble_scheduled_idx()==32UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    for( ulong bank=0UL; bank<2UL; bank++ ) {
      fd_pebble_microblock_complete( pack, bank );
      FD_TEST( fd_pebble_preexec_complete( pack, bank, 0 )==1 );
    }
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==30UL );
    fd_pebble_microblock_complete( pack, 0UL ); /* 30 landed */
    fd_pebble_auction_end( pack );
    FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* Pre-execution does not block the accounts of the transactions it
       skips.  41 writes K, 42 writes K and M, 43 writes M (parked
       behind 42 with parking).  While 41 runs, 42 is skipped, K being
       in use, but 43 is still pre-executed. */
    ulong cost41, cost42, cost43;
    make_transaction( 41UL, 400000U, 500U, 9.0, "K",  "", NULL, &cost41 );
    make_transaction( 42UL, 400000U, 500U, 8.0, "KM", "", NULL, &cost42 );
    make_transaction( 43UL, 400000U, 500U, 7.0, "M",  "", NULL, &cost43 );
    for( ulong i=41UL; i<44UL; i++ ) FD_TEST( insert( i, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==41UL );
    FD_TEST( pebble_schedule( pack, 1UL, PRE )==1UL && pebble_scheduled_idx()==43UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    /* 41 and 43 succeeded and changed K and M: pending again, then 42
       runs and is reverted too.  None is pre-executed again before the
       next auction, which blocks as usual: 41 first, then 42 (43 waits
       behind it on M), then 43. */
    pebble_preexec_revert( pack, 0UL, cost41, 'K' );
    pebble_preexec_revert( pack, 1UL, cost43, 'M' );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==42UL );
    pebble_preexec_revert( pack, 0UL, cost42, 'K' );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==0UL );
    fd_pebble_auction_begin( pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==41UL );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==0UL ); /* 42 waits for K, 43 behind it */
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==42UL );
    fd_pebble_microblock_complete( pack, 1UL );
    FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==43UL );
    fd_pebble_microblock_complete( pack, 2UL );
    fd_pebble_auction_end( pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* A transaction in flight is never evicted, and a cleared pack
       forgets the ones in flight */
    make_transaction( 20UL, 400000U, 500U, 5.0, "F", "", NULL, NULL );
    make_transaction( 21UL, 400000U, 500U, 4.0, "G", "", NULL, NULL );
    FD_TEST( insert( 20UL, pack )>=0 );
    FD_TEST( insert( 21UL, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==20UL );
    FD_TEST( pebble_schedule( pack, 1UL, PRE )==1UL && pebble_scheduled_idx()==21UL );
    fd_pebble_microblock_complete( pack, 1UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 1UL, 1 )==1 );
    fd_pebble_clear_all( pack );
    FD_TEST( !fd_pebble_avail_txn_cnt( pack ) && !fd_pebble_preexec_inflight( pack, 0UL ) );
    FD_TEST( !fd_pebble_preexec_complete( pack, 0UL, 1 ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  }

  /* Any number of reverted transactions leaves pre-execution going:
     each is pending again, but not pre-executed again before the next
     auction.  The last of 1101 lands. */
  fd_pebble_t * pack = init_all( 2048UL, 2UL, 1UL, &outcome );
  fd_pebble_set_enabled( pack, 1 );
  ulong const N = 1100UL;
  fd_pack_limits_t lim[1];
  fd_pebble_get_block_limits( pack, NULL, lim );
  lim->max_microblocks_per_block = 2UL*N; /* one per pre-execution */
  lim->max_cost_per_block        = fd_ulong_max( lim->max_cost_per_block,      FD_PACK_MAX_COST_PER_BLOCK_LOWER_BOUND      ); /* the test limits are below */
  lim->max_write_cost_per_acct   = fd_ulong_max( lim->max_write_cost_per_acct, FD_PACK_MAX_WRITE_COST_PER_ACCT_LOWER_BOUND );
  fd_pebble_set_block_limits( pack, lim );
  for( ulong i=0UL; i<=N; i++ ) {
    fd_txn_p_t txnp[1];
    char w[ 2 ] = { (char)('A'+(int)(i%26UL)), '\0' }; /* within the write cost limits */
    make_transaction1( txnp, 100000UL+i, 20000U, 500U, 3.0+0.001*(double)i, w, "", NULL, NULL );
    FD_TEST( insert1( txnp, 1000000UL, pack )>=0 );
  }
  for( ulong i=0UL; i<=N; i++ ) {
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL );
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 0UL, i<N )==1 );
  }
  FD_TEST( pebble_schedule( pack, 0UL, PRE )==0UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==N );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_auction_begin( pack );
  FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL );
  fd_pebble_auction_end( pack );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

/* PEBBLE preexec: a transaction reverted when pre-executed is not
   pre-executed again in the slot until an account it references, read
   or written, changes its data in an auction.  50 writes P and reads
   Q. */
/* pebble_auction_land runs txn idx (writing acct) alone in an auction
   on bank 1, and lands it, changing acct if changed. */
static void
pebble_auction_land( fd_pebble_t * pack,
                     ulong       idx,
                     char        acct,
                     int         changed ) {
  fd_pebble_auction_begin( pack );
  FD_TEST( pebble_schedule( pack, 1UL, FD_PACK_SCHEDULE_TXN )==1UL && pebble_scheduled_idx()==idx );
  union { fd_pack_rebate_t rebate[1]; uchar footprint[ FD_PACK_REBATE_MAX_SZ ]; } r[1];
  memset( r, 0, sizeof(r) );
  r->rebate->round_id          = fd_pebble_round_id( pack );
  r->rebate->writer_cnt        = 1U;
  memset( r->rebate->writer_rebates[0].key.b, acct, 32UL );
  r->rebate->writer_rebates[0].changed = changed;
  fd_pebble_rebate_cus( pack, r->rebate );
  fd_pebble_microblock_complete( pack, 1UL );
  fd_pebble_auction_end( pack );
}

static void
test_pebble_preexec_unchanged( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE PREEXEC UNCHANGED" ));
  int const PRE = FD_PACK_SCHEDULE_PREEXEC;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );

    ulong cost50;
    make_transaction( 50UL, 400000U, 500U, 5.0, "P", "Q", NULL, &cost50 );
    FD_TEST( insert( 50UL, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==50UL );
    pebble_preexec_revert( pack, 0UL, cost50, 'P' );

    /* Not in the next gap: nothing changed (an auction scheduling
       nothing releases its pre-exec lock on P) */
    fd_pebble_auction_begin( pack );
    fd_pebble_auction_end  ( pack );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==0UL );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* Nor after changes elsewhere (R), or without data change (Q
       lamports) */
    make_transaction( 51UL, 400000U, 500U, 9.0, "R", "", NULL, NULL );
    FD_TEST( insert( 51UL, pack )>=0 );
    pebble_auction_land( pack, 51UL, 'R', 1 );
    make_transaction( 52UL, 400000U, 500U, 9.0, "Q", "", NULL, NULL );
    FD_TEST( insert( 52UL, pack )>=0 );
    pebble_auction_land( pack, 52UL, 'Q', 0 );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==0UL );

    /* Again once Q, which it reads, changes */
    make_transaction( 53UL, 400000U, 500U, 9.0, "Q", "", NULL, NULL );
    FD_TEST( insert( 53UL, pack )>=0 );
    pebble_auction_land( pack, 53UL, 'Q', 1 );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==50UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* Reverted again, then P, which it writes, changes */
    pebble_preexec_revert( pack, 0UL, cost50, 'P' );
    fd_pebble_auction_begin( pack );
    fd_pebble_auction_end  ( pack );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==0UL );
    make_transaction( 54UL, 400000U, 500U, 9.0, "P", "", NULL, NULL );
    FD_TEST( insert( 54UL, pack )>=0 );
    pebble_auction_land( pack, 54UL, 'P', 1 );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==50UL );

    /* Reverted again: the next block forgets it */
    pebble_preexec_revert( pack, 0UL, cost50, 'P' );
    fd_pebble_auction_begin( pack );
    fd_pebble_auction_end  ( pack );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==0UL );
    fd_pebble_end_block( pack );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==50UL );

    /* Reverted after the end of the block it ran in (the pack tile
       drops the rebates of an older slot): forgotten too */
    fd_pebble_end_block( pack );
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 0UL, 1 )==1 );
    fd_pebble_auction_begin( pack );
    fd_pebble_auction_end  ( pack );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==50UL );
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 0UL, 0 )==1 );
    FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  }
}

/* PEBBLE preexec: a transaction not pre-executed again because nothing
   it references changed since execle reverted it counts as reverted
   again, once per gap, and locks nothing.  50 (9) writes P and R, and
   would change only P.  51 (8) writes P, 52 (7) writes R. */
static ulong
pebble_preexec_reverted_cnt( fd_pebble_t const * pack ) {
  fd_pebble_metrics_write( pack );
  return fd_metrics_tl[ MIDX( COUNTER, PACK, TXN_PREEXEC_REVERTED ) ];
}

static void
test_pebble_preexec_unchanged_count( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE PREEXEC UNCHANGED COUNT" ));
  int const PRE = FD_PACK_SCHEDULE_PREEXEC;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );

    ulong cost50;
    make_transaction( 50UL, 400000U, 500U, 9.0, "PR", "", NULL, &cost50 );
    make_transaction( 51UL, 400000U, 500U, 8.0, "P",  "", NULL, NULL );
    make_transaction( 52UL, 400000U, 500U, 7.0, "R",  "", NULL, NULL );
    FD_TEST( insert( 50UL, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==50UL );
    pebble_preexec_revert( pack, 0UL, cost50, 'P' );
    FD_TEST( pebble_preexec_reverted_cnt( pack )==1UL );

    /* In this gap, 51 and 52 run, and the scans don't count 50 again */
    FD_TEST( insert( 51UL, pack )>=0 );
    FD_TEST( insert( 52UL, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 1UL, PRE )==1UL && pebble_scheduled_idx()==51UL );
    FD_TEST( pebble_schedule( pack, 2UL, PRE )==1UL && pebble_scheduled_idx()==52UL );
    for( ulong bank=1UL; bank<3UL; bank++ ) {
      fd_pebble_microblock_complete( pack, bank );
      FD_TEST( fd_pebble_preexec_complete( pack, bank, 0 )==1 );
    }
    FD_TEST( pebble_schedule( pack, 1UL, PRE )==0UL );
    FD_TEST( pebble_preexec_reverted_cnt( pack )==1UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* In the next gaps, 50 is not pre-executed again, and counts as
       reverted again, once per gap */
    for( ulong gap=0UL; gap<2UL; gap++ ) {
      fd_pebble_auction_begin( pack );
      fd_pebble_auction_end  ( pack );
      FD_TEST( pebble_schedule( pack, 0UL, PRE )==0UL );
      FD_TEST( pebble_schedule( pack, 1UL, PRE )==0UL );
      FD_TEST( pebble_preexec_reverted_cnt( pack )==2UL+gap );
      FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    }

    /* Once P changes, 50 runs again */
    make_transaction( 53UL, 400000U, 500U, 10.0, "P", "", NULL, NULL );
    FD_TEST( insert( 53UL, pack )>=0 );
    pebble_auction_land( pack, 53UL, 'P', 1 );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==50UL );
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 0UL, 0 )==1 );
    FD_TEST( pebble_preexec_reverted_cnt( pack )==3UL );
    FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_delete( fd_pebble_leave( pack ) );
  }
}

/* PEBBLE preexec: a reverted transaction is pending again, so it can
   be evicted like any other.  60 (7) is pre-executed and reverted, then
   61 to 67 (8 to 8.6) fill pack, and 68 (9) evicts 60, the worst. */
static void
test_pebble_preexec_evict( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE PREEXEC EVICT" ));
  int const PRE = FD_PACK_SCHEDULE_PREEXEC;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 8UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );

    ulong cost60;
    make_transaction( 60UL, 400000U, 500U, 7.0, "P", "", NULL, &cost60 );
    FD_TEST( insert( 60UL, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==60UL );
    pebble_preexec_revert( pack, 0UL, cost60, 'P' );
    for( ulong i=61UL; i<68UL; i++ ) {
      char w[ 2 ] = { (char)('A'+(int)(i-61UL)), '\0' };
      make_transaction( i, 400000U, 500U, 8.0+0.1*(double)(i-61UL), w, "", NULL, NULL );
      FD_TEST( insert( i, pack )>=0 );
    }
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==8UL );
    make_transaction( 68UL, 400000U, 500U, 9.0, "Q", "", NULL, NULL );
    FD_TEST( insert( 68UL, pack )>=0 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==8UL );
    FD_TEST( !fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 60UL ] ) ) );
    FD_TEST(  fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 61UL ] ) ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_delete( fd_pebble_leave( pack ) );
  }
}

/* PEBBLE round marker: the address of the round accounts, the rejection
   of the transactions that write one, and fd_pebble_marker_schedule: while
   the marker of a round executes, its fee payer is write-locked, and
   the block is charged for it.  Accounts of make_transaction: signer,
   writes, compute budget, work program, reads. */
static void
test_pebble_round_marker( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE ROUND MARKER" ));
  int const IN = FD_PACK_SCHEDULE_TXN;

  /* The address of a round account is the prefix then the token, and
     reads PEBBLEround in base58, as does any address with the first 9
     bytes of the prefix */
  {
    fd_rng_t _rng[ 1 ];
    fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 77U, 0UL ) );
    char  b58[ FD_BASE58_ENCODED_32_SZ ];
    ulong b58_len;
    uchar acct[ 32 ];
    for( ulong i=0UL; i<100000UL; i++ ) {
      ulong token = i==0UL ? 0UL : i==1UL ? ULONG_MAX : fd_rng_ulong( rng );
      fd_pack_round_acct( acct, token );
      FD_TEST( fd_pack_round_acct_has_prefix( acct ) );
      FD_TEST( fd_pack_round_acct_token( acct )==token );
      fd_base58_encode_32( acct, &b58_len, b58 );
      FD_TEST( b58_len==43UL && !strncmp( b58, "PEBBLEround", 11UL ) );
      for( ulong j=9UL; j<32UL; j++ ) acct[ j ] = i==0UL ? (uchar)0 : i==1UL ? (uchar)0xff : fd_rng_uchar( rng );
      fd_base58_encode_32( acct, &b58_len, b58 );
      FD_TEST( b58_len==43UL && !strncmp( b58, "PEBBLEround", 11UL ) );
    }
    fd_pack_round_acct( acct, 0x0807060504030201UL );
    FD_TEST( !memcmp( acct, "\x05\xb1\xac\xe4\xec\x55\x08\xd7\xc9\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x02\x03\x04\x05\x06\x07\x08", 32UL ) );
    fd_pack_round_acct( acct, 0UL );
    fd_base58_encode_32( acct, &b58_len, b58 );
    FD_TEST( !strcmp( b58, "PEBBLEround3V5TAMjcuFhN6vzz9uwtTBYq8cLSkxNT" ) );
    /* A reserved byte set: not a round account */
    for( ulong j=9UL; j<FD_PACK_ROUND_ACCT_PREFIX_SZ; j++ ) {
      acct[ j ] = (uchar)1;
      FD_TEST( !fd_pack_round_acct_has_prefix( acct ) );
      acct[ j ] = (uchar)0;
    }
    FD_TEST( !fd_pack_round_acct_has_prefix( (uchar const *)FD_PACK_PEBBLE_ONE_ROUND_ACCT ) );
    fd_rng_delete( fd_rng_leave( rng ) );
  }

  /* The message of a marker is recognized, exactly */
  {
    uchar payer[ 32 ];     memset( payer,     'I', 32UL );
    uchar blockhash[ 32 ]; memset( blockhash, 'h', 32UL );
    for( int noop=0; noop<2; noop++ ) {
      uchar msg[ FD_PACK_ROUND_MARKER_SZ_MAX ];
      ulong sz = fd_pack_round_marker_msg( msg, noop, blockhash, payer, 42UL );
      FD_TEST( sz==fd_ulong_if( noop, FD_PACK_ROUND_MARKER_NOOP_MSG_SZ, FD_PACK_ROUND_MARKER_MSG_SZ ) );
      FD_TEST( fd_pack_round_marker_msg_is( msg, sz, payer ) );
      FD_TEST( fd_pack_round_acct_token( msg+FD_PACK_ROUND_MARKER_ROUND_OFF )==42UL );
      FD_TEST( !fd_pack_round_marker_msg_is( msg, sz,     blockhash ) ); /* another payer */
      FD_TEST( !fd_pack_round_marker_msg_is( msg, sz-1UL, payer     ) );
      for( ulong i=0UL; i<sz; i++ ) {
        if( (FD_PACK_ROUND_MARKER_BLOCKHASH_OFF<=i) & (i<FD_PACK_ROUND_MARKER_BLOCKHASH_OFF+32UL) ) continue;
        msg[ i ] ^= (uchar)1;
        /* Only the bytes of the token change it into another marker */
        int in_token = i>=FD_PACK_ROUND_MARKER_ROUND_OFF+FD_PACK_ROUND_ACCT_PREFIX_SZ && i<FD_PACK_ROUND_MARKER_ROUND_OFF+32UL;
        FD_TEST( fd_pack_round_marker_msg_is( msg, sz, payer )==in_token );
        FD_TEST( !in_token || fd_pack_round_acct_token( msg+FD_PACK_ROUND_MARKER_ROUND_OFF )!=42UL );
        msg[ i ] ^= (uchar)1;
      }

      /* It is a transaction of the cost pack charges, which requests
         no compute unit, and one page of loaded accounts data unless it
         is a no-op */
      uchar txn[ FD_PACK_ROUND_MARKER_SZ_MAX ];
      uchar parsed[ FD_TXN_MAX_SZ ] __attribute__((aligned(alignof(fd_txn_t))));
      memcpy( txn, msg, sz );
      memset( txn+sz, 0, FD_TXN_SIGNATURE_SZ );
      FD_TEST( fd_txn_parse( txn, sz+FD_TXN_SIGNATURE_SZ, parsed, NULL ) );
      fd_txn_t const * t = (fd_txn_t const *)parsed;
      FD_TEST( t->transaction_version==FD_TXN_V1 && t->signature_cnt==1 && t->acct_addr_cnt==2 && !t->instr_cnt );
      FD_TEST( t->signature_off==sz && t->recent_blockhash_off==FD_PACK_ROUND_MARKER_BLOCKHASH_OFF );
      FD_TEST( fd_txn_account_cnt( t, FD_TXN_ACCT_CAT_WRITABLE )==1UL );
      ulong exec_cus, fee, precompile_sigs, loaded_data_cus, alloc;
      FD_TEST( fd_pack_compute_cost( t, txn, &exec_cus, &fee, &precompile_sigs, &loaded_data_cus, &alloc )==fd_pack_round_marker_cost( noop ) );
      FD_TEST( !(exec_cus | precompile_sigs | alloc) );
      FD_TEST( loaded_data_cus==fd_ulong_if( noop, 0UL, FD_PACK_ROUND_MARKER_DATA_COST ) );
      FD_TEST( fd_pack_round_marker_cost( noop )==FD_PACK_ROUND_MARKER_FIXED_COST+loaded_data_cus );
      FD_TEST( FD_PACK_ROUND_MARKER_DATA_SZ==FD_COMPUTE_BUDGET_ACCOUNT_DATA_COST_PAGE_SIZE );
      FD_TEST( FD_PACK_ROUND_MARKER_FIXED_COST==FD_PACK_MIN_TXN_COST && FD_PACK_ROUND_MARKER_COST==1028UL );
      FD_TEST( fee==fd_ulong_if( noop, FD_PACK_ROUND_MARKER_NOOP_FEE, 0UL ) );
    }
  }

  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );

    /* A transaction that writes a round account is rejected, whatever
       the token */
    make_transaction( 70UL, 400000U, 500U, 5.0, "A", "R", NULL, NULL );
    uchar * w70 = txnp_scratch[ 70UL ].payload + TXN( &txnp_scratch[ 70UL ] )->acct_addr_off + 1UL*FD_TXN_ACCT_ADDR_SZ;
    uchar * r70 = txnp_scratch[ 70UL ].payload + TXN( &txnp_scratch[ 70UL ] )->acct_addr_off + 4UL*FD_TXN_ACCT_ADDR_SZ;
    fd_pack_round_acct( w70, 999UL );
    FD_TEST( insert( 70UL, pack )==FD_PACK_INSERT_REJECT_ROUND_WRITABLE );
    /* With a reserved byte set these are ordinary addresses, written or
       read */
    w70[ 23 ] = (uchar)1;
    fd_pack_round_acct( r70, 5UL );
    r70[ 9 ] = (uchar)0x80;
    FD_TEST( insert( 70UL, pack )>=0 );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 70UL ] ) ) );
    FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );

    /* Reading the round account of the last marker is how a transaction
       asks for the round that follows it.  Before the first marker
       there is none to name.  Nothing can write the account, so pack
       does not track it (fd_pebble_unwritable_contains): the transactions
       that read the same one are scheduled side by side, while a marker
       executes. */
    {
      ulong const t0 = 0xa1a2a3a4a5a6a7a8UL;
      ulong const t1 = 0xb1b2b3b4b5b6b7b8UL;
      ulong const sz = FD_PACK_ROUND_MARKER_MSG_SZ+FD_TXN_SIGNATURE_SZ;
      uchar round0[ 32 ];
      fd_pack_round_acct( round0, t0 );
      FD_TEST( fd_pebble_unwritable_contains( (fd_acct_addr_t const *)round0 ) );
      fd_acct_addr_t marker_payer[ 1 ];
      memset( marker_payer->b, 'I', FD_TXN_ACCT_ADDR_SZ );

      make_transaction( 71UL, 400000U, 500U, 6.0, "D", "R", NULL, NULL );
      memcpy( txnp_scratch[ 71UL ].payload + TXN( &txnp_scratch[ 71UL ] )->acct_addr_off + 4UL*FD_TXN_ACCT_ADDR_SZ, round0, 32UL );
      FD_TEST( insert( 71UL, pack )==FD_PACK_INSERT_REJECT_EXPIRED );

      /* A first round, whose marker has token t0 */
      make_transaction( 74UL, 400000U, 500U, 3.0, "G", "", NULL, NULL ); FD_TEST( insert( 74UL, pack )>=0 );
      fd_pebble_auction_begin( pack );
      fd_pebble_marker_reserve( pack, marker_payer, FD_PACK_ROUND_MARKER_COST*FD_PACK_ROUND_MARKER_PER_SLOT_MAX );
      FD_TEST( fd_pebble_marker_schedule( pack, 0UL, marker_payer, FD_PACK_ROUND_MARKER_COST, sz, t0 ) );
      FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==74UL );
      for( ulong b=0UL; b<2UL; b++ ) FD_TEST( fd_pebble_microblock_complete( pack, b ) );
      fd_pebble_auction_end( pack );
      FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );

      for( ulong i=71UL; i<74UL; i++ ) {
        static char const * const w[ 3 ] = { "D", "E", "F" };
        make_transaction( i, 400000U, 500U, 77.0-(double)i, w[ i-71UL ], "R", NULL, NULL );
        memcpy( txnp_scratch[ i ].payload + TXN( &txnp_scratch[ i ] )->acct_addr_off + 4UL*FD_TXN_ACCT_ADDR_SZ, round0, 32UL );
        FD_TEST( insert( i, pack )>=0 );
      }
      FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
      FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

      fd_pebble_auction_begin( pack );
      FD_TEST( fd_pebble_marker_schedule( pack, 0UL, marker_payer, FD_PACK_ROUND_MARKER_COST, sz, t1 ) );
      FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==71UL );
      FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==72UL );
      FD_TEST( pebble_schedule( pack, 3UL, IN )==1UL && pebble_scheduled_idx()==73UL );
      FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
      for( ulong b=0UL; b<4UL; b++ ) FD_TEST( fd_pebble_microblock_complete( pack, b ) );
      FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
      fd_pebble_auction_end( pack );
      fd_pebble_end_block( pack );
      FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );
    }

    fd_acct_addr_t payer[ 1 ];
    memset( payer->b, 'I', FD_TXN_ACCT_ADDR_SZ );
    ulong const marker_sz = FD_PACK_ROUND_MARKER_MSG_SZ+FD_TXN_SIGNATURE_SZ;

    /* Nothing pending: no marker, nothing changes */
    fd_pebble_auction_begin( pack );
    fd_pebble_marker_reserve( pack, payer, FD_PACK_ROUND_MARKER_COST*FD_PACK_ROUND_MARKER_PER_SLOT_MAX );
    FD_TEST( !fd_pebble_marker_schedule( pack, 0UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, 1UL ) );
    FD_TEST( !fd_pebble_current_block_cost( pack ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* 1 writes the payer, 2 reads it: its bit is a regular one.  3 and
       4 have nothing to do with it. */
    make_transaction( 1UL, 400000U, 500U, 9.0, "I", "",  NULL, NULL ); FD_TEST( insert( 1UL, pack )>=0 );
    make_transaction( 2UL, 400000U, 500U, 8.0, "J", "I", NULL, NULL ); FD_TEST( insert( 2UL, pack )>=0 );
    make_transaction( 3UL, 400000U, 500U, 7.0, "B", "",  NULL, NULL ); FD_TEST( insert( 3UL, pack )>=0 );
    make_transaction( 4UL, 400000U, 500U, 6.0, "C", "",  NULL, NULL ); FD_TEST( insert( 4UL, pack )>=0 );

    fd_pack_limits_usage_t usage[ 1 ];
    FD_TEST( fd_pebble_marker_schedule( pack, 0UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, 1UL ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_get_block_limits( pack, usage, NULL );
    FD_TEST( usage->block_cost==FD_PACK_ROUND_MARKER_COST && usage->block_data_bytes==marker_sz+48UL && usage->microblocks==1UL );

    /* While the marker executes on bank 0, 1 and 2 wait */
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==3UL );
    FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==4UL );
    FD_TEST( pebble_schedule( pack, 3UL, IN )==0UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* So does a transaction that arrives meanwhile */
    make_transaction( 5UL, 400000U, 500U, 10.0, "K", "I", NULL, NULL ); FD_TEST( insert( 5UL, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 3UL, IN )==0UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* The marker is done: the readers go, then the writer */
    FD_TEST( fd_pebble_microblock_complete( pack, 0UL ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==5UL );
    FD_TEST( pebble_schedule( pack, 3UL, IN )==0UL ); /* 1 was skipped, so 2 is too */
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==1UL );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==2UL );
    for( ulong b=0UL; b<4UL; b++ ) fd_pebble_microblock_complete( pack, b );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_auction_end( pack );

    /* The payer is referenced by one pending transaction (no regular
       bit yet), then by a second one while the marker executes, then by
       none: the lock holds throughout and is released cleanly. */
    fd_pebble_auction_begin( pack );
    make_transaction( 11UL, 400000U, 500U, 9.0, "L", "I", NULL, NULL ); FD_TEST( insert( 11UL, pack )>=0 );
    FD_TEST( fd_pebble_marker_schedule( pack, 2UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, 1UL ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==0UL );
    make_transaction( 12UL, 400000U, 500U, 8.0, "M", "I", NULL, NULL ); FD_TEST( insert( 12UL, pack )>=0 );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==0UL );
    FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 11UL ] ) ) );
    FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 12UL ] ) ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    FD_TEST( fd_pebble_microblock_complete( pack, 2UL ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* The payer is in use (which cannot happen at the start of a
       round): no marker */
    make_transaction( 13UL, 400000U, 500U, 9.0, "I", "", NULL, NULL ); FD_TEST( insert( 13UL, pack )>=0 );
    make_transaction( 14UL, 400000U, 500U, 8.0, "N", "", NULL, NULL ); FD_TEST( insert( 14UL, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==13UL );
    FD_TEST( !fd_pebble_marker_schedule( pack, 1UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, 1UL ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_microblock_complete( pack, 0UL );
    fd_pebble_auction_end( pack );

    /* The block has no room for the marker and the pending transaction
       after it: no marker.  With room, the rebate of a marker that did
       not land gives its cost back, write cost included. */
    fd_pebble_end_block( pack );
    fd_pebble_auction_begin( pack );
    fd_pebble_marker_reserve( pack, payer, FD_PACK_ROUND_MARKER_COST*FD_PACK_ROUND_MARKER_PER_SLOT_MAX );
    fd_pack_limits_t limits[ 1 ];
    fd_pebble_get_block_limits( pack, usage, limits );
    ulong const data_max = limits->max_data_bytes_per_block;
    ulong const txn_sz   = txnp_scratch[ 14UL ].payload_sz;
    fd_pebble_consume_data_bytes( pack, data_max-(marker_sz+2UL*48UL+txn_sz)+1UL );
    FD_TEST( !fd_pebble_marker_schedule( pack, 1UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, 1UL ) );
    fd_pebble_end_block( pack );
    fd_pebble_auction_begin( pack );
    fd_pebble_marker_reserve( pack, payer, FD_PACK_ROUND_MARKER_COST*FD_PACK_ROUND_MARKER_PER_SLOT_MAX );
    fd_pebble_consume_data_bytes( pack, data_max-(marker_sz+2UL*48UL+txn_sz) );
    FD_TEST( fd_pebble_marker_schedule( pack, 1UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, 1UL ) );
    {
      fd_txn_p_t marker[ 1 ];
      uchar blockhash[ 32 ] = { 0 };
      ulong sz = fd_pack_round_marker_msg( marker->payload, 0, blockhash, payer->b, 1UL );
      memset( marker->payload+sz, 0, FD_TXN_SIGNATURE_SZ );
      marker->payload_sz = (ushort)(sz+FD_TXN_SIGNATURE_SZ);
      FD_TEST( fd_txn_parse( marker->payload, marker->payload_sz, TXN( marker ), NULL ) );
      marker->flags                 = 0U; /* did not land */
      marker->execle_cu.rebated_cus = (uint)FD_PACK_ROUND_MARKER_COST;
      fd_pack_rebate_sum_t rebater[ 1 ];
      FD_TEST( fd_pack_rebate_sum_join( fd_pack_rebate_sum_new( rebater, 0UL ) ) );
      fd_acct_addr_t const * no_alt = NULL;
      fd_pack_rebate_sum_add_txn( rebater, marker, &no_alt, 1UL );
      union { fd_pack_rebate_t rebate[ 1 ]; uchar footprint[ FD_PACK_REBATE_MAX_SZ ]; } report[ 1 ];
      rebater->round_id = 0U;
      FD_TEST( fd_pack_rebate_sum_report( rebater, report->rebate ) );
      FD_TEST( !rebater->writer_cnt );
      fd_pebble_rebate_cus( pack, report->rebate );
    }
    FD_TEST( !fd_pebble_current_block_cost( pack ) );
    FD_TEST( fd_pebble_microblock_complete( pack, 1UL ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==14UL );
    fd_pebble_microblock_complete( pack, 0UL );
    fd_pebble_auction_end( pack );


    /* The reserve of the markers counts in the write cost of the payer.
       With its whole limit reserved, no transaction that writes the
       payer is scheduled, and the marker still is.  With the reserve
       of a slot, the transaction is scheduled in the next block. */
    fd_pebble_end_block( pack );
    fd_pebble_auction_begin( pack );
    fd_pebble_marker_reserve( pack, payer, limits->max_write_cost_per_acct );
    make_transaction( 15UL, 400000U, 500U, 9.0, "I", "", NULL, NULL ); FD_TEST( insert( 15UL, pack )>=0 );
    FD_TEST( fd_pebble_marker_schedule( pack, 1UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, 1UL ) );
    FD_TEST( fd_pebble_microblock_complete( pack, 1UL ) );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==0UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_auction_end( pack );
    fd_pebble_end_block( pack );
    fd_pebble_auction_begin( pack );
    fd_pebble_marker_reserve( pack, payer, FD_PACK_ROUND_MARKER_COST*FD_PACK_ROUND_MARKER_PER_SLOT_MAX );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==15UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_microblock_complete( pack, 0UL );
    fd_pebble_auction_end( pack );

    fd_pebble_delete( fd_pebble_leave( pack ) );
  }
}

/* PEBBLE one round: replaces account acct_idx of transaction i with
   FD_PACK_PEBBLE_ONE_ROUND_ACCT. */
static void
make_one_round( ulong i,
                ulong acct_idx ) {
  fd_txn_p_t * txnp = &txnp_scratch[ i ];
  memcpy( txnp->payload + TXN( txnp )->acct_addr_off + acct_idx*FD_TXN_ACCT_ADDR_SZ,
          FD_PACK_PEBBLE_ONE_ROUND_ACCT, FD_TXN_ACCT_ADDR_SZ );
}

/* PEBBLE round marker: replaces account acct_idx of transaction i with
   the round account of token token. */
static void
make_round_acct( ulong i,
                 ulong acct_idx,
                 ulong token ) {
  fd_txn_p_t * txnp = &txnp_scratch[ i ];
  fd_pack_round_acct( txnp->payload + TXN( txnp )->acct_addr_off + acct_idx*FD_TXN_ACCT_ADDR_SZ, token );
}

/* PEBBLE round marker: a transaction reading the round account of the
   last marker takes part in the next round that runs, and in that one
   only, like one reading the one round account.  It is rejected if it
   names another token.  A round that ends without running does not
   count, the round can be in the next block, and
   fd_pebble_round_begin_block drops the transactions waiting for a round
   if that block does not follow this one. */
static void
test_pebble_round_acct( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE ROUND ACCOUNT" ));
  int const IN  = FD_PACK_SCHEDULE_TXN;
  int const PRE = FD_PACK_SCHEDULE_PREEXEC;
  ulong const CUS = FD_PACK_TEST_MAX_COST_PER_BLOCK;
  ulong const TA = 0x1111111111111111UL, TB = 0x2222222222222222UL, TC = 0x3333333333333333UL, TD = 0x4444444444444444UL;
  fd_acct_addr_t payer[ 1 ];
  memset( payer->b, 'I', FD_TXN_ACCT_ADDR_SZ );
  ulong const marker_sz = FD_PACK_ROUND_MARKER_MSG_SZ+FD_TXN_SIGNATURE_SZ;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );

    /* No marker yet: no token to name.  80 is an ordinary transaction. */
    make_transaction( 79UL, 400000U, 500U, 9.5, "Z", "O", NULL, NULL ); make_round_acct( 79UL, 4UL, TA );
    FD_TEST( insert( 79UL, pack )==FD_PACK_INSERT_REJECT_EXPIRED );
    make_transaction( 80UL, 400000U, 500U, 1.0, "A", "O", NULL, NULL );
    FD_TEST( insert( 80UL, pack )>=0 );

    /* Round 1, of token TA, schedules nothing */
    fd_pebble_auction_begin( pack );
    fd_pebble_marker_reserve( pack, payer, FD_PACK_ROUND_MARKER_COST*FD_PACK_ROUND_MARKER_PER_SLOT_MAX );
    FD_TEST( fd_pebble_marker_schedule( pack, 0UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, TA ) );
    FD_TEST( fd_pebble_microblock_complete( pack, 0UL ) );
    fd_pebble_auction_end( pack );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );

    /* 81 names it.  82 names it and reads the one round account.  83
       names it and another token: two round accounts never pass.  84
       names a token pack does not know. */
    make_transaction( 81UL, 400000U, 500U, 9.0, "B", "O",  NULL, NULL ); make_round_acct( 81UL, 4UL, TA );
    make_transaction( 82UL, 400000U, 500U, 8.0, "C", "OP", NULL, NULL ); make_round_acct( 82UL, 4UL, TA ); make_one_round( 82UL, 5UL );
    make_transaction( 83UL, 400000U, 500U, 7.0, "D", "OP", NULL, NULL ); make_round_acct( 83UL, 4UL, TA ); make_round_acct( 83UL, 5UL, TB );
    make_transaction( 84UL, 400000U, 500U, 6.0, "E", "O",  NULL, NULL ); make_round_acct( 84UL, 4UL, TB );
    FD_TEST( insert( 81UL, pack )>=0 );
    FD_TEST( insert( 82UL, pack )>=0 );
    FD_TEST( insert( 83UL, pack )==FD_PACK_INSERT_REJECT_EXPIRED );
    FD_TEST( insert( 84UL, pack )==FD_PACK_INSERT_REJECT_EXPIRED );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* In a bundle: rejected, like the one round account */
    {
      fd_txn_e_t * _ib[ 1 ];
      fd_txn_e_t * const * ib = fd_pebble_insert_bundle_init( pack, _ib, 1UL );
      fd_txn_p_t * txnp = ib[ 0 ]->txnp;
      make_transaction1( txnp, 86UL, 400000U, 500U, 5.0, "T", "O", NULL, NULL );
      fd_pack_round_acct( txnp->payload + TXN( txnp )->acct_addr_off + 4UL*FD_TXN_ACCT_ADDR_SZ, TA );
      ulong deleted;
      FD_TEST( fd_pebble_insert_bundle_fini( pack, ib, 1UL, 1000UL, 1, NULL, &deleted )==FD_PACK_INSERT_REJECT_BUNDLE_BLACKLIST );
      FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
    }

    /* Round 2, of token TB: 81 is scheduled in it, 82 is dropped when
       it ends, 80 stays */
    fd_pebble_auction_begin( pack );
    FD_TEST( fd_pebble_marker_schedule( pack, 0UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, TB ) );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==81UL );
    FD_TEST( fd_pebble_microblock_complete( pack, 0UL ) );
    FD_TEST( fd_pebble_microblock_complete( pack, 1UL ) );
    fd_pebble_auction_end( pack );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* TA is now one round too old, TB is the one to name */
    make_transaction( 85UL, 400000U, 500U, 5.0, "F", "O", NULL, NULL ); make_round_acct( 85UL, 4UL, TA );
    FD_TEST( insert( 85UL, pack )==FD_PACK_INSERT_REJECT_EXPIRED );
    make_transaction( 87UL, 400000U, 500U, 4.0, "G", "O", NULL, NULL ); make_round_acct( 87UL, 4UL, TB );
    FD_TEST( insert( 87UL, pack )>=0 );
    make_transaction( 88UL, 400000U, 500U, 3.5, "H", "O", NULL, NULL ); make_one_round( 88UL, 4UL );
    FD_TEST( insert( 88UL, pack )>=0 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );

    /* A round that starts and ends at once did not run, nor did one
       with no room left for its marker: 87 and 88 wait, and TB can
       still be named */
    fd_pebble_auction_begin( pack );
    fd_pebble_auction_end( pack );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
    {
      fd_pack_limits_usage_t usage[ 1 ];
      fd_pack_limits_t       limits[ 1 ];
      fd_pebble_get_block_limits( pack, usage, limits );
      fd_pebble_auction_begin( pack );
      fd_pebble_consume_data_bytes( pack, limits->max_data_bytes_per_block-usage->block_data_bytes-marker_sz );
      FD_TEST( !fd_pebble_marker_schedule( pack, 0UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, TC ) );
      fd_pebble_auction_end( pack );
    }
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
    make_transaction( 89UL, 400000U, 500U, 3.0, "J", "O", NULL, NULL ); make_round_acct( 89UL, 4UL, TB );
    FD_TEST( insert( 89UL, pack )>=0 );
    make_transaction( 90UL, 400000U, 500U, 2.9, "K", "O", NULL, NULL ); make_round_acct( 90UL, 4UL, TC ); /* its marker never went out */
    FD_TEST( insert( 90UL, pack )==FD_PACK_INSERT_REJECT_EXPIRED );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* The block ends.  Their round is the first of the next block:
       they are scheduled in it, whatever its token. */
    fd_pebble_end_block( pack );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==4UL );
    fd_pebble_auction_begin( pack );
    fd_pebble_marker_reserve( pack, payer, FD_PACK_ROUND_MARKER_COST*FD_PACK_ROUND_MARKER_PER_SLOT_MAX );
    FD_TEST( fd_pebble_marker_schedule( pack, 0UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, TC ) );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==87UL );
    FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==88UL );
    FD_TEST( pebble_schedule( pack, 3UL, IN )==1UL && pebble_scheduled_idx()==89UL );
    for( ulong b=0UL; b<4UL; b++ ) FD_TEST( fd_pebble_microblock_complete( pack, b ) );
    fd_pebble_auction_end( pack );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL ); /* 80 */
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* The next block is not built on this one: the transactions waiting
       for a round are dropped, the one round one too, and TC is void.
       A one round transaction that arrives after it is for the next
       round, as ever. */
    make_transaction( 91UL, 400000U, 500U, 8.0, "L", "O", NULL, NULL ); make_round_acct( 91UL, 4UL, TC );
    make_transaction( 92UL, 400000U, 500U, 7.0, "M", "O", NULL, NULL ); make_one_round( 92UL, 4UL );
    FD_TEST( insert( 91UL, pack )>=0 );
    FD_TEST( insert( 92UL, pack )>=0 );
    fd_pebble_end_block( pack );
    fd_pebble_round_begin_block( pack, 0 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL ); /* 80 */
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    make_transaction( 93UL, 400000U, 500U, 6.0, "N", "O", NULL, NULL ); make_round_acct( 93UL, 4UL, TC );
    FD_TEST( insert( 93UL, pack )==FD_PACK_INSERT_REJECT_EXPIRED );
    make_transaction( 94UL, 400000U, 500U, 5.0, "Q", "O", NULL, NULL ); make_one_round( 94UL, 4UL );
    FD_TEST( insert( 94UL, pack )>=0 );
    fd_pebble_auction_begin( pack );
    fd_pebble_marker_reserve( pack, payer, FD_PACK_ROUND_MARKER_COST*FD_PACK_ROUND_MARKER_PER_SLOT_MAX );
    FD_TEST( fd_pebble_marker_schedule( pack, 0UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, TD ) );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==94UL );
    for( ulong b=0UL; b<2UL; b++ ) FD_TEST( fd_pebble_microblock_complete( pack, b ) );
    fd_pebble_auction_end( pack );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL ); /* 80 */

    /* Safeguard: a round that schedules without a marker is the round
       of the transactions waiting for one, and leaves no token to
       name */
    make_transaction( 95UL, 400000U, 500U, 8.0, "S", "O", NULL, NULL ); make_round_acct( 95UL, 4UL, TD );
    make_transaction( 96UL, 400000U, 500U, 7.0, "U", "O", NULL, NULL ); make_round_acct( 96UL, 4UL, TD );
    FD_TEST( insert( 95UL, pack )>=0 );
    FD_TEST( insert( 96UL, pack )>=0 );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==95UL );
    FD_TEST( fd_pebble_microblock_complete( pack, 1UL ) );
    fd_pebble_auction_end( pack );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL ); /* 96 went with its round */
    make_transaction( 97UL, 400000U, 500U, 6.0, "V", "O", NULL, NULL ); make_round_acct( 97UL, 4UL, TD );
    FD_TEST( insert( 97UL, pack )==FD_PACK_INSERT_REJECT_EXPIRED );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* Safeguard: a transaction waiting for a round is in flight,
       pre-executed, when fd_pebble_round_begin_block starts a window.  It
       is dropped when it comes back, even reverted. */
    FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 80UL ] ) ) );
    make_transaction( 98UL, 400000U, 500U, 6.0, "W", "O", NULL, NULL ); make_one_round( 98UL, 4UL );
    FD_TEST( insert( 98UL, pack )>=0 );
    FD_TEST( fd_pebble_schedule_next_microblock( pack, CUS, 0UL, PRE, outcome.results )==1UL && pebble_scheduled_idx()==98UL );
    fd_pebble_round_begin_block( pack, 0 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 0UL, 1 )==1 );
    FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    fd_pebble_end_block( pack );
    fd_pebble_delete( fd_pebble_leave( pack ) );
  }
}

/* PEBBLE one round: a transaction reading the one round account takes
   part in the next auction to run only, and is dropped once that
   auction is over.  An auction that ends before any schedule attempt
   did not run.  Writing it is rejected, and so is reading it in a
   bundle.  Accounts of
   make_transaction: signer, writes, compute budget, work program,
   reads. */
static void
test_pebble_one_round( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE ONE ROUND" ));
  int const IN  = FD_PACK_SCHEDULE_TXN;
  int const PRE = FD_PACK_SCHEDULE_PREEXEC;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );

    /* Writable: rejected */
    make_transaction( 70UL, 400000U, 500U, 5.0, "AO", "", NULL, NULL );
    make_one_round( 70UL, 2UL );
    FD_TEST( insert( 70UL, pack )==FD_PACK_INSERT_REJECT_ONE_ROUND_WRITABLE );

    /* In a bundle, even the initializer one: rejected */
    {
      fd_txn_e_t * _ib[ 1 ];
      fd_txn_e_t * const * ib = fd_pebble_insert_bundle_init( pack, _ib, 1UL );
      fd_txn_p_t * txnp = ib[ 0 ]->txnp;
      make_transaction1( txnp, 69UL, 400000U, 500U, 5.0, "T", "O", NULL, NULL );
      memcpy( txnp->payload + TXN( txnp )->acct_addr_off + 4UL*FD_TXN_ACCT_ADDR_SZ,
              FD_PACK_PEBBLE_ONE_ROUND_ACCT, FD_TXN_ACCT_ADDR_SZ );
      ulong deleted;
      FD_TEST( fd_pebble_insert_bundle_fini( pack, ib, 1UL, 1000UL, 1, NULL, &deleted )==FD_PACK_INSERT_REJECT_BUNDLE_BLACKLIST );
      FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
    }

    /* Lands in the next auction */
    make_transaction( 71UL, 400000U, 500U, 5.0, "A", "O", NULL, NULL );
    make_one_round( 71UL, 4UL );
    FD_TEST( insert( 71UL, pack )>=0 );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==71UL );
    fd_pebble_auction_end( pack );

    /* An auction that ends at once did not run: it waits.  Its auction
       runs without it (no CUs for it): the end of the auction drops
       it */
    make_transaction( 72UL, 400000U, 500U, 9.0, "B", "O", NULL, NULL );
    make_one_round( 72UL, 4UL );
    FD_TEST( insert( 72UL, pack )>=0 );
    fd_pebble_auction_begin( pack );
    fd_pebble_auction_end  ( pack );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_auction_begin( pack );
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( !fd_pebble_schedule_next_microblock( pack, 1UL, 0UL, IN, outcome.results ) );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
    fd_pebble_auction_end  ( pack );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
    make_transaction( 73UL, 400000U, 500U, 5.0, "C", "", NULL, NULL );
    FD_TEST( insert( 73UL, pack )>=0 );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==73UL );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* Received during an auction: the pack tile inserts it once the
       auction ended, it lands in the next one */
    fd_pebble_auction_end  ( pack );
    make_transaction( 74UL, 400000U, 500U, 5.0, "D", "O", NULL, NULL );
    make_one_round( 74UL, 4UL );
    FD_TEST( insert( 74UL, pack )>=0 );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==74UL );
    fd_pebble_auction_end  ( pack );

    /* Pre-executed before its auction, then reverted: pending again, it
       takes part in its auction */
    make_transaction( 75UL, 400000U, 500U, 5.0, "E", "O", NULL, NULL );
    make_one_round( 75UL, 4UL );
    FD_TEST( insert( 75UL, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 3UL, PRE )==1UL && pebble_scheduled_idx()==75UL );
    fd_pebble_microblock_complete( pack, 3UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 3UL, 1 )==1 ); /* reverted */
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 3UL, IN )==1UL && pebble_scheduled_idx()==75UL );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_auction_end( pack );

    /* Dropped while it parks a transaction of lower priority (with
       parking): that one is still scheduled by the same attempt */
    make_transaction( 76UL, 400000U, 500U, 9.0, "F", "O", NULL, NULL );
    make_one_round( 76UL, 4UL );
    FD_TEST( insert( 76UL, pack )>=0 );
    fd_pebble_auction_begin( pack );
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( !fd_pebble_schedule_next_microblock( pack, 1UL, 0UL, IN, outcome.results ) );
    fd_pebble_auction_end  ( pack );
    make_transaction( 77UL, 400000U, 500U, 5.0, "F", "", NULL, NULL );
    FD_TEST( insert( 77UL, pack )>=0 );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==77UL );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_auction_end( pack );
  }
}

/* PEBBLE first round: replaces account acct_idx of transaction i with
   FD_PACK_PEBBLE_FIRST_ROUND_ACCT. */
static void
make_first_round( ulong i,
                  ulong acct_idx ) {
  fd_txn_p_t * txnp = &txnp_scratch[ i ];
  memcpy( txnp->payload + TXN( txnp )->acct_addr_off + acct_idx*FD_TXN_ACCT_ADDR_SZ,
          FD_PACK_PEBBLE_FIRST_ROUND_ACCT, FD_TXN_ACCT_ADDR_SZ );
}

/* PEBBLE first round: inserts transaction i, of priority prio, writing
   account w and reading the first round account.  Returns what insert
   returns. */
static int
insert_first_round( fd_pebble_t *  pack,
                    ulong        i,
                    double       prio,
                    char const * w ) {
  make_transaction( i, 400000U, 500U, prio, w, "O", NULL, NULL );
  make_first_round( i, 4UL );
  return insert( i, pack );
}

/* PEBBLE first round: a transaction reading the first round account
   takes part in the first round that runs in a window only, whenever it
   arrived since the end of the previous one.  It is rejected once that
   round ran, and dropped if it arrives between two blocks of a
   window. */
static void
test_pebble_first_round( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE FIRST ROUND" ));
  int const IN  = FD_PACK_SCHEDULE_TXN;
  int const PRE = FD_PACK_SCHEDULE_PREEXEC;
  ulong const TA = 0x1111111111111111UL, TB = 0x2222222222222222UL;
  fd_acct_addr_t payer[ 1 ];
  memset( payer->b, 'I', FD_TXN_ACCT_ADDR_SZ );
  ulong const marker_sz = FD_PACK_ROUND_MARKER_MSG_SZ+FD_TXN_SIGNATURE_SZ;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );

    /* Writable, and in a bundle: rejected */
    make_transaction( 70UL, 400000U, 500U, 5.0, "AO", "", NULL, NULL ); make_first_round( 70UL, 2UL );
    FD_TEST( insert( 70UL, pack )==FD_PACK_INSERT_REJECT_ONE_ROUND_WRITABLE );
    {
      fd_txn_e_t * _ib[ 1 ];
      fd_txn_e_t * const * ib = fd_pebble_insert_bundle_init( pack, _ib, 1UL );
      fd_txn_p_t * txnp = ib[ 0 ]->txnp;
      make_transaction1( txnp, 69UL, 400000U, 500U, 5.0, "T", "O", NULL, NULL );
      memcpy( txnp->payload + TXN( txnp )->acct_addr_off + 4UL*FD_TXN_ACCT_ADDR_SZ,
              FD_PACK_PEBBLE_FIRST_ROUND_ACCT, FD_TXN_ACCT_ADDR_SZ );
      ulong deleted;
      FD_TEST( fd_pebble_insert_bundle_fini( pack, ib, 1UL, 1000UL, 1, NULL, &deleted )==FD_PACK_INSERT_REJECT_BUNDLE_BLACKLIST );
      FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );
    }

    /* Before the first window: 71 waits for it.  72 also reads the one
       round account, and 73 a round account pack does not know: only
       the first round account counts.  74 only reads the one round
       account: dropped when the window starts. */
    FD_TEST( insert_first_round( pack, 71UL, 9.0, "A" )>=0 );
    make_transaction( 72UL, 400000U, 500U, 8.0, "B", "OP", NULL, NULL ); make_first_round( 72UL, 4UL ); make_one_round ( 72UL, 5UL     );
    make_transaction( 73UL, 400000U, 500U, 7.0, "C", "OP", NULL, NULL ); make_first_round( 73UL, 4UL ); make_round_acct( 73UL, 5UL, TB );
    make_transaction( 74UL, 400000U, 500U, 6.0, "D", "O",  NULL, NULL ); make_one_round  ( 74UL, 4UL );
    for( ulong i=72UL; i<75UL; i++ ) FD_TEST( insert( i, pack )>=0 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==4UL );
    fd_pebble_round_begin_block( pack, 0 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* 75 arrives before the first round, 76 too.  A round that ends at
       once did not run: they wait, and 77 is still accepted.  75 is
       pre-executed and reverted: it still takes part in the round. */
    FD_TEST( insert_first_round( pack, 75UL, 9.5, "E" )>=0 );
    FD_TEST( insert_first_round( pack, 76UL, 1.0, "A" )>=0 );
    fd_pebble_auction_begin( pack );
    fd_pebble_auction_end  ( pack );
    FD_TEST( insert_first_round( pack, 77UL, 0.9, "A" )>=0 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==6UL );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==75UL );
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 0UL, 1 )==1 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==6UL );

    /* The first round, of token TA: 76 and 77 conflict with 71, and are
       dropped when it ends */
    fd_pebble_marker_reserve( pack, payer, FD_PACK_ROUND_MARKER_COST*FD_PACK_ROUND_MARKER_PER_SLOT_MAX );
    fd_pebble_auction_begin( pack );
    FD_TEST( fd_pebble_marker_schedule( pack, 0UL, payer, FD_PACK_ROUND_MARKER_COST, marker_sz, TA ) );
    FD_TEST( fd_pebble_microblock_complete( pack, 0UL ) );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==75UL );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==71UL );
    FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==72UL );
    FD_TEST( pebble_schedule( pack, 3UL, IN )==1UL && pebble_scheduled_idx()==73UL );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==2UL );
    for( ulong b=0UL; b<4UL; b++ ) FD_TEST( fd_pebble_microblock_complete( pack, b ) );
    fd_pebble_auction_end( pack );
    FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* Too late, even naming the last round */
    FD_TEST( insert_first_round( pack, 78UL, 5.0, "A" )==FD_PACK_INSERT_REJECT_EXPIRED );
    make_transaction( 79UL, 400000U, 500U, 5.0, "B", "OP", NULL, NULL ); make_first_round( 79UL, 4UL ); make_round_acct( 79UL, 5UL, TA );
    FD_TEST( insert( 79UL, pack )==FD_PACK_INSERT_REJECT_EXPIRED );

    /* Between two blocks, pack does not know if the next one follows.
       It does: 80 came too late for this window and is dropped, 81 and
       82 want the next round. */
    fd_pebble_end_block( pack );
    FD_TEST( insert_first_round( pack, 80UL, 9.0, "A" )>=0 );
    make_transaction( 81UL, 400000U, 500U, 8.0, "B", "O", NULL, NULL ); make_one_round ( 81UL, 4UL     );
    make_transaction( 82UL, 400000U, 500U, 7.0, "C", "O", NULL, NULL ); make_round_acct( 82UL, 4UL, TA );
    FD_TEST( insert( 81UL, pack )>=0 );
    FD_TEST( insert( 82UL, pack )>=0 );
    fd_pebble_round_begin_block( pack, 1 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==2UL );
    FD_TEST( insert_first_round( pack, 83UL, 9.0, "A" )==FD_PACK_INSERT_REJECT_EXPIRED );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==81UL );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==82UL );
    for( ulong b=0UL; b<2UL; b++ ) FD_TEST( fd_pebble_microblock_complete( pack, b ) );
    fd_pebble_auction_end( pack );
    FD_TEST( insert_first_round( pack, 84UL, 9.0, "A" )==FD_PACK_INSERT_REJECT_EXPIRED );

    /* The next block starts a window: 85 waited for it, 86 wanted the
       round after the last one.  No round runs in this block: 87 waits
       for the first round of the window, in the next block.  88 arrives
       between the two blocks: dropped, the window goes on.  89 is not
       too late. */
    fd_pebble_end_block( pack );
    FD_TEST( insert_first_round( pack, 85UL, 9.0, "A" )>=0 );
    make_transaction( 86UL, 400000U, 500U, 8.0, "B", "O", NULL, NULL ); make_one_round( 86UL, 4UL );
    FD_TEST( insert( 86UL, pack )>=0 );
    fd_pebble_round_begin_block( pack, 0 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
    FD_TEST( insert_first_round( pack, 87UL, 8.0, "C" )>=0 );
    fd_pebble_end_block( pack );
    FD_TEST( insert_first_round( pack, 88UL, 7.0, "D" )>=0 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==3UL );
    fd_pebble_round_begin_block( pack, 1 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==2UL );
    FD_TEST( insert_first_round( pack, 89UL, 6.0, "E" )>=0 );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==85UL );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==87UL );
    FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==89UL );
    for( ulong b=0UL; b<3UL; b++ ) FD_TEST( fd_pebble_microblock_complete( pack, b ) );
    fd_pebble_auction_end( pack );

    /* A window without any round.  90 wanted its first one: dropped when
       the next window starts.  91, arrived after the end, takes part in
       the first round of that one. */
    fd_pebble_end_block( pack );
    fd_pebble_round_begin_block( pack, 0 );
    FD_TEST( insert_first_round( pack, 90UL, 9.0, "A" )>=0 );
    fd_pebble_end_block( pack );
    FD_TEST( insert_first_round( pack, 91UL, 8.0, "B" )>=0 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==2UL );
    fd_pebble_round_begin_block( pack, 0 );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==91UL );
    FD_TEST( fd_pebble_microblock_complete( pack, 0UL ) );
    fd_pebble_auction_end( pack );
    FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    fd_pebble_end_block( pack );
    fd_pebble_delete( fd_pebble_leave( pack ) );
  }
}

/* PEBBLE: the initializer bundle of the tip crank, inserted with no
   other bundle, is scheduled during an auction only with
   FD_PACK_SCHEDULE_BUNDLE, while regular transactions keep being
   scheduled, before and after it completes. */
static void
test_pebble_initializer_bundle( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE INITIALIZER BUNDLE" ));
  int const IN = FD_PACK_SCHEDULE_TXN;
  int const BN = FD_PACK_SCHEDULE_TXN | FD_PACK_SCHEDULE_BUNDLE;
  fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
  fd_pebble_set_enabled( pack, 1 );

  make_transaction( 140UL, 400000U, 500U, 5.0, "Q", "", NULL, NULL );
  FD_TEST( insert( 140UL, pack )>=0 );
  make_transaction( 141UL, 400000U, 500U, 4.0, "R", "", NULL, NULL );
  FD_TEST( insert( 141UL, pack )>=0 );
  {
    fd_txn_e_t * _ib[ 1 ];
    fd_txn_e_t * const * ib = fd_pebble_insert_bundle_init( pack, _ib, 1UL );
    make_transaction1( ib[ 0 ]->txnp, 142UL, 400000U, 500U, 1.0, "T", "", NULL, NULL );
    ulong deleted;
    FD_TEST( fd_pebble_insert_bundle_fini( pack, ib, 1UL, 1000UL, 1, NULL, &deleted )>=0 );
  }
  FD_TEST( fd_pebble_peek_bundle_meta( pack )==NULL );

  fd_pebble_auction_begin( pack );
  /* Without the flag, only regular transactions */
  FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==140UL );
  /* With it, the initializer bundle first, despite its lower priority */
  FD_TEST( pebble_schedule( pack, 1UL, BN )==1UL && pebble_scheduled_idx()==142UL );
  FD_TEST( outcome.results[0].txnp->flags & FD_TXN_P_FLAGS_INITIALIZER_BUNDLE );
  /* While it is pending, regular transactions are still scheduled */
  FD_TEST( pebble_schedule( pack, 2UL, BN )==1UL && pebble_scheduled_idx()==141UL );
  FD_TEST( !(outcome.results[0].txnp->flags & FD_TXN_P_FLAGS_BUNDLE) );

  fd_pack_rebate_t rebate[ 1 ] = {{ .ib_result = 1 }};
  fd_pebble_rebate_cus( pack, rebate );
  FD_TEST( pebble_schedule( pack, 1UL, BN )==0UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==0UL );
  fd_pebble_auction_end( pack );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Ready: later regular transactions are scheduled with the flag */
  make_transaction( 143UL, 400000U, 500U, 5.0, "S", "", NULL, NULL );
  FD_TEST( insert( 143UL, pack )>=0 );
  fd_pebble_auction_begin( pack );
  FD_TEST( pebble_schedule( pack, 3UL, BN )==1UL && pebble_scheduled_idx()==143UL );
  fd_pebble_auction_end( pack );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
}

/* PEBBLE preexec: pre-execution locks nothing.  130 (5), writing P, is
   pre-executed and reverted: P, whose cost its rebate gave back, leaves
   writer_costs (the signer, with a cost, stays), and 131 (4), writing
   P, is pre-executed in the same gap. */
static void
test_pebble_preexec_no_lock( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE PREEXEC NO LOCK" ));
  int const PRE = FD_PACK_SCHEDULE_PREEXEC;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );

    ulong cost;
    make_transaction( 130UL, 400000U, 500U, 5.0, "P", "", NULL, &cost );
    FD_TEST( insert( 130UL, pack )>=0 );
    FD_TEST( fd_pebble_writer_cnt( pack )==0UL );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==130UL );
    FD_TEST( fd_pebble_writer_cnt( pack )==2UL ); /* signer and P */
    pebble_preexec_revert( pack, 0UL, cost, 'P' );
    FD_TEST( fd_pebble_writer_cnt( pack )==1UL );

    make_transaction( 131UL, 400000U, 500U, 4.0, "P", "", NULL, NULL );
    FD_TEST( insert( 131UL, pack )>=0 );
    fd_pebble_metrics_write( pack );
    ulong round_locked0 = fd_metrics_tl[ MIDX( COUNTER, PACK, TXN_ROUND_LOCKED ) ];
    FD_TEST( pebble_schedule( pack, 1UL, PRE )==1UL && pebble_scheduled_idx()==131UL );
    fd_pebble_metrics_write( pack );
    FD_TEST( fd_metrics_tl[ MIDX( COUNTER, PACK, TXN_ROUND_LOCKED ) ]==round_locked0 );
    fd_pebble_microblock_complete( pack, 1UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 1UL, 0 )==1 );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_end_block( pack );
    FD_TEST( fd_pebble_writer_cnt( pack )==0UL );
    fd_pebble_delete( fd_pebble_leave( pack ) );
  }
}

/* PEBBLE one round: X, whose auction is over, is parked behind Y and
   parks W (with parking).  The end of its auction deletes it, so W,
   which conflicts with nothing else, is scheduled in the next auction
   while Y is auction-locked. */
static void
test_pebble_one_round_parked( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE ONE ROUND PARKED" ));
  int const IN = FD_PACK_SCHEDULE_TXN;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );

    make_transaction( 120UL, 400000U, 500U, 11.0, "AC", "",  NULL, NULL ); /* Y */
    make_transaction( 121UL, 400000U, 500U,  9.0, "AB", "O", NULL, NULL ); /* X */
    make_one_round( 121UL, 5UL );
    make_transaction( 122UL, 400000U, 500U,  5.0, "B",  "",  NULL, NULL ); /* W */
    FD_TEST( insert( 120UL, pack )>=0 );
    FD_TEST( insert( 121UL, pack )>=0 );
    FD_TEST( insert( 122UL, pack )>=0 );

    /* X's auction runs and ends without it (no CUs for anything) */
    fd_pebble_auction_begin( pack );
    FD_TEST( !fd_pebble_schedule_next_microblock( pack, 1UL, 0UL, IN, outcome.results ) );
    fd_pebble_auction_end  ( pack );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==2UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* Next auction: Z changes C, which locks Y; W is scheduled */
    make_transaction( 123UL, 400000U, 500U, 13.0, "C",  "",  NULL, NULL ); /* Z */
    FD_TEST( insert( 123UL, pack )>=0 );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==123UL );
    union { fd_pack_rebate_t rebate[1]; uchar footprint[ FD_PACK_REBATE_MAX_SZ ]; } r[1];
    memset( r, 0, sizeof(r) );
    r->rebate->round_id          = fd_pebble_round_id( pack );
    r->rebate->writer_cnt        = 1U;
    memset( r->rebate->writer_rebates[0].key.b, 'C', 32UL );
    r->rebate->writer_rebates[0].changed = 1;
    fd_pebble_rebate_cus( pack, r->rebate );
    fd_pebble_microblock_complete( pack, 1UL );
    FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==122UL );
    FD_TEST( pebble_schedule( pack, 3UL, IN )==0UL ); /* Y locked */
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_auction_end( pack );
  }
}

/* PEBBLE one round: the list of one round transactions (round_list in
   fd_pebble.c) holds exactly the ones in pack, whichever way they leave
   it, as fd_pebble_verify checks.  So cycling more of them through pack
   than it holds without an auction, as between leader rotations, does
   not keep the end of the next auction from deleting a parked one: X,
   behind Y, which parks W, as in test_pebble_one_round_parked.  The
   small pack then checks eviction and expiration. */
static void
test_pebble_one_round_list( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE ONE ROUND LIST" ));
  int const IN  = FD_PACK_SCHEDULE_TXN;
  int const PRE = FD_PACK_SCHEDULE_PREEXEC;
  fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
  fd_pebble_set_enabled( pack, 1 );

  /* Deleted, more times than the pool holds */
  make_transaction( 150UL, 400000U, 500U, 5.0, "G", "O", NULL, NULL );
  make_one_round( 150UL, 4UL );
  for( ulong i=0UL; i<1100UL; i++ ) {
    FD_TEST( insert( 150UL, pack )>=0 );
    FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 150UL ] ) ) );
  }
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  make_transaction( 160UL, 400000U, 500U, 11.0, "AC", "",  NULL, NULL ); /* Y */
  make_transaction( 161UL, 400000U, 500U,  9.0, "AB", "O", NULL, NULL ); /* X */
  make_one_round( 161UL, 5UL );
  make_transaction( 162UL, 400000U, 500U,  5.0, "B",  "",  NULL, NULL ); /* W */
  FD_TEST( insert( 160UL, pack )>=0 );
  FD_TEST( insert( 161UL, pack )>=0 );
  FD_TEST( insert( 162UL, pack )>=0 );
  fd_pebble_auction_begin( pack ); /* its auction runs, with no CUs for anything */
  fd_pebble_microblock_complete( pack, 0UL );
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, 1UL, 0UL, IN, outcome.results ) );
  fd_pebble_auction_end  ( pack );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==2UL ); /* X deleted */
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  make_transaction( 163UL, 400000U, 500U, 13.0, "C",  "",  NULL, NULL ); /* Z */
  FD_TEST( insert( 163UL, pack )>=0 );
  fd_pebble_auction_begin( pack );
  FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==163UL );
  union { fd_pack_rebate_t rebate[1]; uchar footprint[ FD_PACK_REBATE_MAX_SZ ]; } r[1];
  memset( r, 0, sizeof(r) );
  r->rebate->round_id          = fd_pebble_round_id( pack );
  r->rebate->writer_cnt        = 1U;
  memset( r->rebate->writer_rebates[0].key.b, 'C', 32UL );
  r->rebate->writer_rebates[0].changed = 1;
  fd_pebble_rebate_cus( pack, r->rebate );
  fd_pebble_microblock_complete( pack, 1UL );
  FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==162UL );
  FD_TEST( pebble_schedule( pack, 3UL, IN )==0UL ); /* Y locked */
  fd_pebble_auction_end( pack );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* The first of two deleted: the second takes its place in the list */
  make_transaction( 151UL, 400000U, 500U, 5.0, "G", "O", NULL, NULL );
  make_one_round( 151UL, 4UL );
  make_transaction( 152UL, 400000U, 500U, 6.0, "G", "O", NULL, NULL );
  make_one_round( 152UL, 4UL );
  FD_TEST( insert( 151UL, pack )>=0 );
  FD_TEST( insert( 152UL, pack )>=0 );
  FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 151UL ] ) ) );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 152UL ] ) ) );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Scheduled in its auction */
  make_transaction( 164UL, 400000U, 500U, 20.0, "H", "O", NULL, NULL );
  make_one_round( 164UL, 4UL );
  FD_TEST( insert( 164UL, pack )>=0 );
  fd_pebble_auction_begin( pack );
  FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==164UL );
  fd_pebble_auction_end( pack );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Pre-executed: listed while in flight, gone once committed */
  make_transaction( 165UL, 400000U, 500U, 20.0, "J", "O", NULL, NULL );
  make_one_round( 165UL, 4UL );
  FD_TEST( insert( 165UL, pack )>=0 );
  FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==165UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_microblock_complete( pack, 0UL );
  FD_TEST( fd_pebble_preexec_complete( pack, 0UL, 0 )==1 );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Replaced on its nonce account (account 6 is read only) */
  make_nonce_transaction( 166UL, 11.0, 4, 0, 'h' );
  make_one_round( 166UL, 6UL );
  FD_TEST( insert( 166UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  make_nonce_transaction( 167UL, 14.0, 4, 0, 'h' );
  make_one_round( 167UL, 6UL );
  FD_TEST( insert( 167UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Several whose auction ends without them, 167 too: one sweep
     deletes them all */
  for( ulong i=175UL; i<178UL; i++ ) {
    char w[2] = { (char)('Q'+(i-175UL)), '\0' };
    make_transaction( i, 400000U, 500U, 3.0, w, "O", NULL, NULL );
    make_one_round( i, 4UL );
    FD_TEST( insert( i, pack )>=0 );
  }
  ulong avail = fd_pebble_avail_txn_cnt( pack );
  fd_pebble_auction_begin( pack );
  fd_pebble_microblock_complete( pack, 0UL );
  FD_TEST( !fd_pebble_schedule_next_microblock( pack, 1UL, 0UL, IN, outcome.results ) );
  fd_pebble_auction_end  ( pack );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==avail-4UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* fd_pebble_clear_all while one is pre-executed, another listed */
  make_transaction( 178UL, 400000U, 500U, 20.0, "J", "O", NULL, NULL );
  make_one_round( 178UL, 4UL );
  FD_TEST( insert( 178UL, pack )>=0 );
  make_transaction( 179UL, 400000U, 500U, 2.0, "T", "O", NULL, NULL );
  make_one_round( 179UL, 4UL );
  FD_TEST( insert( 179UL, pack )>=0 );
  FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==178UL );
  fd_pebble_clear_all( pack );
  FD_TEST( !fd_pebble_avail_txn_cnt( pack ) );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  FD_TEST( insert( 179UL, pack )>=0 );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  fd_pebble_end_block( pack );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_delete( fd_pebble_leave( pack ) );

  /* Evicted by a better transaction, then expired */
  pack = init_all( 4UL, 4UL, 1UL, &outcome );
  fd_pebble_set_enabled( pack, 1 );
  for( ulong i=170UL; i<174UL; i++ ) {
    char w[2] = { (char)('K'+(i-170UL)), '\0' };
    make_transaction( i, 400000U, 500U, 3.0, w, "O", NULL, NULL );
    make_one_round( i, 4UL );
    FD_TEST( insert( i, pack )>=0 );
  }
  make_transaction( 174UL, 400000U, 500U, 9.0, "P", "", NULL, NULL );
  FD_TEST( insert( 174UL, pack )>=0 );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==4UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  FD_TEST( fd_pebble_expire_before( pack, 174UL )==3UL );
  FD_TEST( fd_pebble_avail_txn_cnt( pack )==1UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_delete( fd_pebble_leave( pack ) );
}

/* PEBBLE: pack does not track the accounts no transaction can write:
   the stock ones, the one round account, the first round account and
   the round accounts.  The last three stay ordinary accounts for the
   other strategies. */
static void
test_pebble_unwritable( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE UNWRITABLE" ));
  uchar one_round  [ FD_TXN_ACCT_ADDR_SZ ];
  uchar first_round[ FD_TXN_ACCT_ADDR_SZ ];
  FD_TEST( fd_base58_decode_32( "PEBBLEoneRound11111111111111111111111111111", one_round   ) );
  FD_TEST( fd_base58_decode_32( "PEBBLEfirstRound111111111111111111111111111", first_round ) );
  FD_TEST( !memcmp( one_round,   FD_PACK_PEBBLE_ONE_ROUND_ACCT,   FD_TXN_ACCT_ADDR_SZ ) );
  FD_TEST( !memcmp( first_round, FD_PACK_PEBBLE_FIRST_ROUND_ACCT, FD_TXN_ACCT_ADDR_SZ ) );
  FD_TEST(  fd_pebble_unwritable_contains( (fd_acct_addr_t const *)one_round   ) );
  FD_TEST(  fd_pebble_unwritable_contains( (fd_acct_addr_t const *)first_round ) );
  FD_TEST( !fd_pack_unwritable_contains  ( (fd_acct_addr_t const *)one_round   ) );
  FD_TEST( !fd_pack_unwritable_contains  ( (fd_acct_addr_t const *)first_round ) );
  FD_TEST( !fd_pack_round_acct_has_prefix( first_round ) );

  ulong const tbl_sz = sizeof(fd_pack_unwritable_tbl)/sizeof(fd_pack_unwritable_tbl[0]);
  for( ulong i=0UL; i<tbl_sz; i++ ) FD_TEST( fd_pebble_unwritable_contains( fd_pack_unwritable_tbl+i ) ); /* empty slots hold the zero address, the system program */

  uchar other[ FD_TXN_ACCT_ADDR_SZ ];
  memcpy( other, one_round, FD_TXN_ACCT_ADDR_SZ );
  other[ 31 ] = 1;
  FD_TEST( !fd_pebble_unwritable_contains( (fd_acct_addr_t const *)other ) );

  /* PEBBLE round marker: any address with the prefix of the round
     accounts, and no other */
  uchar round[ FD_TXN_ACCT_ADDR_SZ ];
  fd_pack_round_acct( round, 42UL );
  FD_TEST( !fd_pack_unwritable_contains        ( (fd_acct_addr_t const *)round ) );
  FD_TEST(  fd_pebble_unwritable_contains      ( (fd_acct_addr_t const *)round ) );
  round[ 31 ] ^= (uchar)0xff; /* another token */
  FD_TEST(  fd_pebble_unwritable_contains      ( (fd_acct_addr_t const *)round ) );
  round[ FD_PACK_ROUND_ACCT_PREFIX_SZ-1UL ] ^= (uchar)1;
  FD_TEST( !fd_pebble_unwritable_contains      ( (fd_acct_addr_t const *)round ) );
}

/* PEBBLE: a transaction skipped as auction-locked on an account (K)
   is skipped as write-dead instead once an account it writes before K
   (J) exceeds its write cost: it then blocks nothing.  This holds when
   it was found locked by an earlier scan of the same auction.  V, of
   higher priority, is first skipped as too large for the microblock
   (which blocks nothing), then fills J.  Accounts of make_transaction:
   signer, writes, compute budget, work program, reads. */
static void
test_pebble_locked_then_write_dead( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE LOCKED THEN WRITE DEAD" ));
  int const IN = FD_PACK_SCHEDULE_TXN;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );

    ulong cost_v, cost_x;
    make_transaction( 100UL, 1400000U, 500U, 13.0, "J",  "",  NULL, &cost_v );
    make_transaction( 101UL,   20000U, 500U, 12.0, "K",  "",  NULL, NULL    );
    make_transaction( 102UL,  300000U, 500U,  9.0, "JK", "M", NULL, &cost_x );
    make_transaction( 103UL,  400000U, 500U,  1.0, "M",  "",  NULL, NULL    ); /* below X: the signature fee weighs on small ones */
    ulong const max_w = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT;

    /* Fill J up to about max_w - cost_v - cost_x/2, without locking it */
    ulong target = max_w - cost_v - cost_x/2UL;
    ulong filled = 0UL;
    for( ulong i=110UL; filled<target; i++ ) {
      ulong c;
      uint  cu = (uint)fd_ulong_min( 1400000UL, target-filled );
      make_transaction( i, cu, 500U, 13.0, "J", "", NULL, &c );
      FD_TEST( insert( i, pack )>=0 );
      pebble_auction_land( pack, i, 'J', 0 );
      filled += c;
    }
    FD_TEST( filled+cost_x<=max_w && filled+cost_v<=max_w && filled+cost_v+cost_x>max_w );

    FD_TEST( insert( 100UL, pack )>=0 );
    FD_TEST( insert( 101UL, pack )>=0 );
    FD_TEST( insert( 102UL, pack )>=0 );
    FD_TEST( insert( 103UL, pack )>=0 );
    fd_pebble_auction_begin( pack );

    /* Z lands and changes K: K is locked for the auction */
    fd_pebble_microblock_complete( pack, 1UL );
    FD_TEST( fd_pebble_schedule_next_microblock( pack, 500000UL, 1UL, IN, outcome.results )==1UL && pebble_scheduled_idx()==101UL );
    union { fd_pack_rebate_t rebate[1]; uchar footprint[ FD_PACK_REBATE_MAX_SZ ]; } r[1];
    memset( r, 0, sizeof(r) );
    r->rebate->round_id          = fd_pebble_round_id( pack );
    r->rebate->writer_cnt        = 1U;
    memset( r->rebate->writer_rebates[0].key.b, 'K', 32UL );
    r->rebate->writer_rebates[0].changed = 1;
    fd_pebble_rebate_cus( pack, r->rebate );
    fd_pebble_microblock_complete( pack, 1UL );

    /* V too large for this attempt, X locked on K, Y blocked by X (M),
       twice */
    for( int k=0; k<2; k++ ) {
      fd_pebble_microblock_complete( pack, 2UL );
      FD_TEST( fd_pebble_schedule_next_microblock( pack, 500000UL, 2UL, IN, outcome.results )==0UL );
    }

    /* V fills J */
    fd_pebble_microblock_complete( pack, 2UL );
    FD_TEST( fd_pebble_schedule_next_microblock( pack, 1600000UL, 2UL, IN, outcome.results )==1UL && pebble_scheduled_idx()==100UL );
    fd_pebble_microblock_complete( pack, 2UL );

    /* X now exceeds J's write cost: skipped without blocking Y */
    FD_TEST( pebble_schedule( pack, 3UL, IN )==1UL && pebble_scheduled_idx()==103UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_auction_end( pack );
  }
}

/* PEBBLE: for the priority of auctioned transactions, a writable
   account costs FD_PACK_PEBBLE_COST_PER_WRITABLE_ACCT.  61 pays about
   5% more than 60 for the same CUs, with 9 more writable accounts:
   about 0.7% more cost at FD_PACK_COST_PER_WRITABLE_ACCT, 11% more
   with Pebble. */
static void
test_pebble_writable_prio( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE WRITABLE PRIO" ));
  for( int pebble=0; pebble<2; pebble++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, pebble );
    ulong cost60, cost61;
    make_transaction( 60UL, 400000U, 500U, 10.0,   "A",          "", NULL, &cost60 );
    make_transaction( 61UL, 400000U, 500U, 10.031, "BCDEFGHIJK", "", NULL, &cost61 );
    FD_TEST( cost61==cost60+9UL*FD_PACK_COST_PER_WRITABLE_ACCT ); /* block cost unchanged */
    FD_TEST( insert( 60UL, pack )>=0 );
    FD_TEST( insert( 61UL, pack )>=0 );
    if( pebble ) fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 0UL, FD_PACK_SCHEDULE_TXN )==1UL );
    FD_TEST( pebble_scheduled_idx()==fd_ulong_if( pebble, 60UL, 61UL ) );
    FD_TEST( fd_pebble_current_block_cost( pack )==fd_ulong_if( pebble, cost60, cost61 ) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    if( pebble ) fd_pebble_auction_end( pack );
  }
}

/* PEBBLE: transactions writing a hot account go to a penalty treap
   once more than PENALTY_TREAP_THRESHOLD (64) of them are pending,
   except with Pebble, where they all stay in pending, so the best one
   is scheduled first. */
static void
test_pebble_no_penalty_treaps( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE NO PENALTY TREAPS" ));
  ulong const cnt = 64UL+16UL;
  for( int pebble=0; pebble<2; pebble++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 1UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, pebble );
    for( ulong i=0UL; i<cnt; i++ ) {
      make_transaction( i, 20000U, 500U, 3.0+0.1*(double)i, "Z", "", NULL, NULL ); /* increasing priority */
      FD_TEST( insert( i, pack )>=0 );
    }
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    FD_TEST( 1UL==fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_TXN, outcome.results ) );
    ulong idx; memcpy( &idx, outcome.results[0].txnp->payload+1UL, sizeof(ulong) );
    if( pebble ) FD_TEST( idx==cnt-1UL ); /* the best one */
    else         FD_TEST( idx< cnt-1UL ); /* the best one is in a penalty treap */
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    if( pebble ) {
      /* The next best one, not a promoted one */
      FD_TEST( 1UL==fd_pebble_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_TXN, outcome.results ) );
      memcpy( &idx, outcome.results[0].txnp->payload+1UL, sizeof(ulong) );
      FD_TEST( idx==cnt-2UL );
      fd_pebble_microblock_complete( pack, 0UL );
      FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    }
  }
}

/* PEBBLE: when all the bits are in use, accounts get no bit, and a
   transaction skipped in a scan must still block the lower priority
   transactions sharing such an account with it. */

/* PEBBLE: a V1 transaction references up to MAX_TX_ACCOUNT_LOCKS (96)
   accounts, past the 64 bits of a word: the domination masks of
   parking and the slow path masks have 128 bits.  R reads at index 70
   the account W writes, and W has a far higher priority, so R is
   dominated through account 70 and parked.  It is unparked once W
   leaves, and scheduled. */

static void
test_pebble_v1( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE V1" ));
  fd_pebble_t * pack = init_all( 1024UL, 1UL, 1UL, &outcome );
  fd_pebble_set_enabled( pack, 1 );
  int const IN = FD_PACK_SCHEDULE_TXN;
  fd_pack_limits_t lim[1];
  fd_pebble_get_block_limits( pack, NULL, lim );
  lim->max_cost_per_block      = fd_ulong_max( lim->max_cost_per_block,      FD_PACK_MAX_COST_PER_BLOCK_LOWER_BOUND      );
  lim->max_write_cost_per_acct = fd_ulong_max( lim->max_write_cost_per_acct, FD_PACK_MAX_WRITE_COST_PER_ACCT_LOWER_BOUND );
  lim->max_v1_account_locks    = MAX_TX_ACCOUNT_LOCKS;
  fd_pebble_set_block_limits( pack, lim );

  /* R: the signer, 62 writable accounts (1 to 62), the 2 programs (63,
     64), 31 readonly accounts (65 to 95) */
  char w[ 63 ]; for( ulong k=0UL; k<62UL; k++ ) w[ k ] = (char)(0x21UL+k); w[ 62 ] = '\0';
  char r[ 32 ]; for( ulong k=0UL; k<31UL; k++ ) r[ k ] = (char)(0x80UL+k); r[ 31 ] = '\0';
  make_transaction( 1UL, 400000U, 500U, 12.0, "\x85", "", NULL, NULL ); /* W writes r[ 5 ], account 70 of R */
  make_transaction( 2UL, 400000U, 500U,  1.0, w,       r,  NULL, NULL ); /* far below W */
  TXN( &txnp_scratch[ 2 ] )->transaction_version = FD_TXN_V1;
  FD_TEST( TXN( &txnp_scratch[ 2 ] )->acct_addr_cnt==MAX_TX_ACCOUNT_LOCKS );

  fd_pebble_park_stats_t const * s = fd_pebble_park_stats( pack );
  FD_TEST( insert( 1UL, pack )>=0 );
  FD_TEST( insert( 2UL, pack )>=0 );
  FD_TEST( s->parked==1UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) ); /* checks the 128-bit masks */

  /* R is the parked one: a scan finds only W.  Scheduling W takes it
     out of the orderings, which unparks R, scheduled once W is done
     (pebble_schedule completes the microblock of the bank first). */
  fd_pebble_auction_begin( pack );
  FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==1UL );
  FD_TEST( s->parked==0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==2UL );
  fd_pebble_auction_end( pack );
  fd_pebble_microblock_complete( pack, 0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_end_block( pack );

  for( ulong j=1UL; j<=2UL; j++ ) fd_memset( TXN( &txnp_scratch[ j ] ), (uchar)0, FD_TXN_MAX_SZ );
}

static void
test_pebble_slowpath( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE SLOWPATH" ));
  fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
  fd_pebble_set_enabled( pack, 1 );
  fd_pebble_set_park_for_tests( pack, 0 ); /* parking would keep 7 and 10 out of the scans */
  int const IN = FD_PACK_SCHEDULE_TXN;

  /* Fillers: pairs of transactions reading the same 20 accounts, so
     each account takes a bit, until there are none left.  They also
     write Z, which 99 holds on bank 3 for the whole test, so they are
     never scheduled.  (Transactions held for the next auction take no
     bit.) */
  make_transaction( 99UL, 400000U, 500U, 20.0, "Z", "", NULL, NULL );
  FD_TEST( insert( 99UL, pack )>=0 );
  fd_pebble_auction_begin( pack );
  FD_TEST( pebble_schedule( pack, 3UL, IN )==1UL && pebble_scheduled_idx()==99UL );
  fd_pebble_auction_end( pack );
  ulong const reads    = 20UL;
  ulong const pair_cnt = FD_PACK_BITSET_MAX/reads + 1UL;
  for( ulong j=0UL; j<pair_cnt; j++ ) {
    for( ulong k=0UL; k<2UL; k++ ) {
      ulong i = 100UL + 2UL*j + k;
      make_transaction( i, 1000U, 500U, 1.0, "Z", "abcdefghijklmnopqrst", NULL, NULL );
      /* The readonly accounts come after the signer, Z and the 2
         programs */
      uchar * acct = txnp_scratch[ i ].payload + TXN( &txnp_scratch[ i ] )->acct_addr_off + 4UL*FD_TXN_ACCT_ADDR_SZ;
      for( ulong r=0UL; r<reads; r++ ) acct[ r*FD_TXN_ACCT_ADDR_SZ+1UL ] = (uchar)(j+1UL);
      FD_TEST( insert( i, pack )>=0 );
    }
  }
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_metrics_write( pack );
  FD_TEST( fd_metrics_tl[ MIDX( GAUGE, PACK, BITSET_FREE_LOW_WATER ) ]==0UL );
  /* The work program, read by all the fillers, and Z take a bit too */
  ulong slowpath0 = fd_metrics_tl[ MIDX( COUNTER, PACK, BITSET_SLOWPATH_ASSIGNED ) ];
  FD_TEST( slowpath0==pair_cnt*reads+2UL-FD_PACK_BITSET_MAX );

  /* Same as in test_pebble, but E and F have no bit.  5 uses E on bank
     0.  6 (E, F) is skipped since E is in use, and 7 (F) is skipped
     since it conflicts with 6, which has a higher priority. */
  make_transaction( 5UL, 400000U, 500U, 13.0, "E",  "", NULL, NULL );
  make_transaction( 6UL, 400000U, 500U, 12.0, "EF", "", NULL, NULL );
  make_transaction( 7UL, 400000U, 500U, 11.0, "F",  "", NULL, NULL );
  for( ulong i=5UL; i<8UL; i++ ) FD_TEST( insert( i, pack )>=0 );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_auction_begin( pack );
  fd_pebble_metrics_write( pack );
  FD_TEST( fd_metrics_tl[ MIDX( COUNTER, PACK, BITSET_SLOWPATH_ASSIGNED ) ]==slowpath0+2UL );
  ulong blocked0 = fd_metrics_tl[ MIDX( COUNTER, PACK, TXN_SLOWPATH_SKIP_BLOCKED ) ];

  FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==5UL );
  FD_TEST( pebble_schedule( pack, 1UL, IN )==0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_metrics_write( pack );
  FD_TEST( fd_metrics_tl[ MIDX( COUNTER, PACK, TXN_SLOWPATH_SKIP_BLOCKED ) ]==blocked0+1UL );

  /* 5 completes without changing E */
  fd_pebble_microblock_complete( pack, 0UL );
  FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==6UL );
  FD_TEST( pebble_schedule( pack, 0UL, IN )==0UL ); /* 7 conflicts with 6 on bank 1 */
  FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==7UL );

  /* G has no bit either.  8 (writes F, reads G) is skipped since F is
     in use by 7.  9 only reads G, like 8, so it is not blocked.  10
     writes G, which 8 reads, so it is blocked, in the next scan.  They
     are inserted between two auctions, so they are not held. */
  fd_pebble_auction_end( pack );
  make_transaction(  8UL, 400000U, 500U, 10.0, "F", "G", NULL, NULL );
  make_transaction(  9UL, 400000U, 500U,  9.0, "",  "G", NULL, NULL );
  make_transaction( 10UL, 400000U, 500U,  8.0, "G", "",  NULL, NULL );
  for( ulong i=8UL; i<11UL; i++ ) FD_TEST( insert( i, pack )>=0 );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_auction_begin( pack );
  blocked0 = fd_metrics_tl[ MIDX( COUNTER, PACK, TXN_SLOWPATH_SKIP_BLOCKED ) ];

  FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==9UL );
  fd_pebble_microblock_complete( pack, 0UL );
  FD_TEST( pebble_schedule( pack, 0UL, IN )==0UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_metrics_write( pack );
  FD_TEST( fd_metrics_tl[ MIDX( COUNTER, PACK, TXN_SLOWPATH_SKIP_BLOCKED ) ]==blocked0+1UL );

  /* 7 completes: 8, then 10 */
  fd_pebble_microblock_complete( pack, 1UL );
  FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==8UL );
  fd_pebble_microblock_complete( pack, 1UL );
  FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==10UL );

  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_end_block( pack );
  fd_pebble_delete( fd_pebble_leave( pack ) );
}

/* PEBBLE park: a writer of an account read by many pending
   transactions records none of them, so replacing it again and again
   (a durable nonce transaction here, which writes e) costs the same
   however many readers there are, and parks nothing.  Readers arriving
   below it are recorded and parked, and back in pending when it
   leaves. */
static void
test_pebble_park_churn( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE PARK CHURN" ));
  int const IN = FD_PACK_SCHEDULE_TXN;
  fd_pebble_t * pack = init_all( 2048UL, 4UL, 1UL, &outcome );
  fd_pebble_set_enabled( pack, 1 );
  fd_pebble_park_stats_t const * s = fd_pebble_park_stats( pack );

  ulong const reader_cnt = 1000UL;
  fd_txn_p_t txnp[1];
  for( ulong i=0UL; i<reader_cnt; i++ ) {
    make_transaction1( txnp, 200000UL+i, 20000U, 500U, 3.0+0.001*(double)i, "", "e", NULL, NULL );
    FD_TEST( insert1( txnp, 1000000UL, pack )>=0 );
  }
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  ulong walk0  = s->walk_nodes;
  ulong parks0 = s->parks;
  for( ulong k=0UL; k<100UL; k++ ) {
    make_nonce_transaction( k, 13.0, 3, 0, 'x' );
    FD_TEST( insert( k, pack )==( k ? FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE : FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD ) );
  }
  FD_TEST( s->walk_nodes==walk0 && s->parks==parks0 && !s->parked );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* Readers arriving below it, of lower priority than the others */
  for( ulong i=0UL; i<10UL; i++ ) {
    make_transaction1( txnp, 300000UL+i, 20000U, 500U, 2.0, "", "e", NULL, NULL );
    FD_TEST( insert1( txnp, 1000000UL, pack )>=0 );
  }
  FD_TEST( s->parked==10UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  /* One of them deleted while recorded */
  FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( txnp ) )==1UL );
  FD_TEST( s->parked==9UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  ulong unparks0 = s->unparks;
  make_nonce_transaction( 100UL, 13.0, 3, 0, 'x' );
  FD_TEST( insert( 100UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE );
  FD_TEST( !s->parked && s->unparks==unparks0+9UL && s->walk_nodes==walk0+9UL );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

  /* The writer first, then a reader once it completes (the priorities
     of the best ones are rounded to the same) */
  fd_pebble_auction_begin( pack );
  FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==100UL );
  FD_TEST( pebble_schedule( pack, 1UL, IN )==0UL ); /* e in use */
  FD_TEST( !s->parked );
  FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL );
  FD_TEST( pebble_scheduled_idx()>=200000UL+reader_cnt/2UL && pebble_scheduled_idx()<200000UL+reader_cnt );
  fd_pebble_auction_end( pack );
  FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
  fd_pebble_delete( fd_pebble_leave( pack ) );
}

/* PEBBLE: pebble_tile_schedule schedules on bank as the pack tile
   does: not again while fd_pebble_unchanged.  Returns the number
   of transactions scheduled. */
static ulong
pebble_tile_schedule( fd_pebble_t * pack,
                      ulong       bank,
                      int         flags ) {
  for( ulong i=0UL; i<8UL && !fd_pebble_unchanged( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, flags ); i++ ) {
    ulong n = pebble_schedule( pack, bank, flags );
    if( n ) return n;
  }
  FD_TEST( fd_pebble_unchanged( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, flags ) );
  return 0UL;
}

/* PEBBLE park: a scan that could not record every transaction it
   skipped (see park_lazy_push) does not count as scheduling nothing for
   fd_pebble_unchanged: one left pending may be dominated by a
   parked writer, whose deletion is not counted as a change.  X (400,
   20) holds B on bank 3.  R (402, 16, writes B, reads A) is skipped, as
   B is in use, and P (401, 15, writes B and C) and W (403, 13, writes
   A) are parked behind it.  The 256 readers of C (500 to 755, 11) and the 50 readers
   of A (800 to 849, 10), pending before their writer arrived, are
   dominated by it: the scan of bank 0 skips them all, with room for the
   readers of C only.  (The priority fees exceed the signature fees,
   which would otherwise order them by cost.)  The tile scans again until all are recorded, so deleting W
   unparks the readers of A, and the best one is scheduled. */
static void
test_pebble_park_lazy_full( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE PARK LAZY FULL" ));
  int const IN = FD_PACK_SCHEDULE_TXN;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );
    fd_pebble_park_stats_t const * s = fd_pebble_park_stats( pack );

    make_transaction( 400UL, 10000U, 500U, 20.0, "B", "", NULL, NULL );
    FD_TEST( insert( 400UL, pack )>=0 );
    for( ulong i=500UL; i<756UL; i++ ) {
      make_transaction( i, 10000U, 500U, 11.0+0.001*(double)(i-500UL), "", "C", NULL, NULL );
      FD_TEST( insert( i, pack )>=0 );
    }
    make_transaction( 401UL, 10000U, 500U, 15.0, "BC", "",  NULL, NULL );
    FD_TEST( insert( 401UL, pack )>=0 );
    make_transaction( 402UL, 10000U, 500U, 16.0, "B",  "A", NULL, NULL );
    FD_TEST( insert( 402UL, pack )>=0 );
    for( ulong i=800UL; i<850UL; i++ ) {
      make_transaction( i, 10000U, 500U, 10.0+0.001*(double)(i-800UL), "", "A", NULL, NULL );
      FD_TEST( insert( i, pack )>=0 );
    }
    make_transaction( 403UL, 10000U, 500U, 13.0, "A",  "",  NULL, NULL );
    FD_TEST( insert( 403UL, pack )>=0 );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 3UL, IN )==1UL && pebble_scheduled_idx()==400UL );
    FD_TEST( pebble_tile_schedule( pack, 0UL, IN )==0UL );
    FD_TEST( s->parked==(ulong)park*(2UL+256UL+50UL) ); /* P, W and all the readers */
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 403UL ] ) )==1UL );
    FD_TEST( s->parked==(ulong)park*(1UL+256UL) );
    FD_TEST( pebble_tile_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==849UL );
    fd_pebble_auction_end( pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_end_block( pack );
    fd_pebble_delete( fd_pebble_leave( pack ) );
  }
}

/* PEBBLE: holds Z on bank 3 and inserts transactions writing Z and
   reading accounts that use all the bits, so that the next accounts
   have none (see test_pebble_slowpath). */
static void
pebble_use_all_bits( fd_pebble_t * pack ) {
  make_transaction( 99UL, 400000U, 500U, 20.0, "Z", "", NULL, NULL );
  FD_TEST( insert( 99UL, pack )>=0 );
  fd_pebble_auction_begin( pack );
  FD_TEST( pebble_schedule( pack, 3UL, FD_PACK_SCHEDULE_TXN )==1UL && pebble_scheduled_idx()==99UL );
  fd_pebble_auction_end( pack );
  ulong const reads    = 20UL;
  ulong const pair_cnt = FD_PACK_BITSET_MAX/reads + 1UL;
  for( ulong j=0UL; j<pair_cnt; j++ ) {
    for( ulong k=0UL; k<2UL; k++ ) {
      ulong i = 100UL + 2UL*j + k;
      make_transaction( i, 1000U, 500U, 1.0, "Z", "abcdefghijklmnopqrst", NULL, NULL );
      uchar * acct = txnp_scratch[ i ].payload + TXN( &txnp_scratch[ i ] )->acct_addr_off + 4UL*FD_TXN_ACCT_ADDR_SZ;
      for( ulong r=0UL; r<reads; r++ ) acct[ r*FD_TXN_ACCT_ADDR_SZ+1UL ] = (uchar)(j+1UL);
      FD_TEST( insert( i, pack )>=0 );
    }
  }
}

/* PEBBLE preexec: an auction that ends on its target or its duration
   can leave a microblock in flight, whose rebate comes in the gap after
   it.  M (30) writes W, an account without a bit, and still runs on
   bank 0 when its auction ends.  R (31), reverted in an earlier gap
   because it would change W, and unchanged since, is not pre-executed
   by the first scan of the gap.  M's rebate then changes W, without
   locking it (its round is over): R is pre-executed again in this gap,
   and T (32), writing W, once R is done.  R runs in the next
   auction. */
static void
test_pebble_preexec_late_rebate( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE PREEXEC LATE REBATE" ));
  int const PRE = FD_PACK_SCHEDULE_PREEXEC;
  int const IN  = FD_PACK_SCHEDULE_TXN;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );
    pebble_use_all_bits( pack );

    ulong cost;
    make_transaction( 31UL, 400000U, 500U, 5.0, "W", "", NULL, &cost );
    FD_TEST( insert( 31UL, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 0UL, PRE )==1UL && pebble_scheduled_idx()==31UL );
    pebble_preexec_revert( pack, 0UL, cost, 'W' );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    make_transaction( 30UL, 400000U, 500U, 9.0, "W", "", NULL, NULL );
    FD_TEST( insert( 30UL, pack )>=0 );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==30UL );
    fd_pebble_auction_end( pack );

    FD_TEST( pebble_schedule( pack, 1UL, PRE )==0UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    union { fd_pack_rebate_t rebate[1]; uchar footprint[ FD_PACK_REBATE_MAX_SZ ]; } r[1];
    memset( r, 0, sizeof(r) );
    r->rebate->round_id          = fd_pebble_round_id( pack );
    r->rebate->writer_cnt        = 1U;
    memset( r->rebate->writer_rebates[0].key.b, 'W', 32UL );
    r->rebate->writer_rebates[0].changed = 1;
    fd_pebble_rebate_cus( pack, r->rebate );
    fd_pebble_microblock_complete( pack, 0UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    make_transaction( 32UL, 400000U, 500U, 4.0, "W", "", NULL, NULL );
    FD_TEST( insert( 32UL, pack )>=0 );
    FD_TEST( pebble_schedule( pack, 1UL, PRE )==1UL && pebble_scheduled_idx()==31UL );
    FD_TEST( pebble_schedule( pack, 2UL, PRE )==0UL ); /* W in use */
    pebble_preexec_revert( pack, 1UL, cost, 'W' );
    FD_TEST( pebble_schedule( pack, 2UL, PRE )==1UL && pebble_scheduled_idx()==32UL );
    fd_pebble_microblock_complete( pack, 2UL );
    FD_TEST( fd_pebble_preexec_complete( pack, 2UL, 0 )==1 );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==31UL );
    fd_pebble_auction_end( pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_end_block( pack );
    fd_pebble_delete( fd_pebble_leave( pack ) );
  }
}

/* PEBBLE park: transactions already pending when a writer of higher
   priority arrives are not recorded below it, but a scan that skips
   them because of it records and parks them.  W1 (24) and W2 (25)
   write H, R1 to R3 (20 to 22) read it and are inserted first.  W1 runs
   on bank 0.  The scan of bank 1 skips W2, since H is in use, then R1
   to R3, blocked by W2, and schedules 23: R1 to R3 are parked, and the
   next scan looks at W2 only.  W2 leaving unparks them.  With and
   without parking, the same transactions are scheduled.  In the
   slowpath case, H has no bit. */
static void
test_pebble_park_lazy( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE PARK LAZY" ));
  int const IN = FD_PACK_SCHEDULE_TXN;
  for( int slowpath=0; slowpath<2; slowpath++ ) {
    for( int park=0; park<2; park++ ) {
      fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
      fd_pebble_set_enabled( pack, 1 );
      fd_pebble_set_park_for_tests( pack, park );
      fd_pebble_park_stats_t const * s = fd_pebble_park_stats( pack );
      if( slowpath ) pebble_use_all_bits( pack );
      ulong parked0 = s->parked;

      make_transaction( 20UL, 400000U, 500U,  9.0, "",  "H", NULL, NULL ); /* R1 */
      make_transaction( 21UL, 400000U, 500U,  8.0, "",  "H", NULL, NULL ); /* R2 */
      make_transaction( 22UL, 400000U, 500U,  7.0, "",  "H", NULL, NULL ); /* R3 */
      make_transaction( 23UL, 400000U, 500U,  6.0, "J", "",  NULL, NULL );
      make_transaction( 24UL, 400000U, 500U, 12.0, "H", "",  NULL, NULL ); /* W1 */
      make_transaction( 25UL, 400000U, 500U, 11.0, "H", "",  NULL, NULL ); /* W2 */
      for( ulong i=20UL; i<26UL; i++ ) FD_TEST( insert( i, pack )>=0 );
      FD_TEST( s->parked==parked0+(ulong)park ); /* W2, behind W1 */
      FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

      fd_pebble_auction_begin( pack );
      FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==24UL );
      FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==23UL );
      FD_TEST( s->lazy==3UL*(ulong)park && s->parked==parked0+3UL*(ulong)park );
      FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

      /* The next scan looks at W2 only with parking */
      fd_pebble_metrics_write( pack );
      ulong fast0    = write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_FAST_IDX );
      ulong blocked0 = fd_metrics_tl[ MIDX( COUNTER, PACK, TXN_SLOWPATH_SKIP_BLOCKED ) ];
      FD_TEST( pebble_schedule( pack, 2UL, IN )==0UL );
      fd_pebble_metrics_write( pack );
      ulong fast1    = write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_FAST_IDX );
      ulong blocked1 = fd_metrics_tl[ MIDX( COUNTER, PACK, TXN_SLOWPATH_SKIP_BLOCKED ) ];
      if( slowpath ) FD_TEST( blocked1-blocked0==fd_ulong_if( park, 0UL, 3UL ) );
      else           FD_TEST( fast1-fast0      ==fd_ulong_if( park, 1UL, 4UL ) );

      /* W1 completes, W2 runs: R1 to R3 are back, and run once W2
         completes */
      FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==25UL );
      FD_TEST( s->parked==parked0 );
      FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
      FD_TEST( pebble_schedule( pack, 1UL, IN )==0UL ); /* H in use */
      FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==20UL );
      FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==21UL );
      FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==22UL );
      FD_TEST( s->lazy==3UL*(ulong)park );
      fd_pebble_auction_end( pack );
      FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
      fd_pebble_delete( fd_pebble_leave( pack ) );
    }
  }
}

/* PEBBLE: the transactions that exceed a write cost for the block wait
   in dead until its end, out of the scans and of the park orderings.
   E1 to E8 (20, 1.4M CUs) write A, one per auction, which leaves less
   than 1.4M of its write cost, so that D1 to D40 (10 to 9.61, 1.4M
   CUs), which write A too, all exceed it.  Y (14) runs on bank 1 and
   writes Z, so that 2 and 3 (13, 12), which read Z, are skipped by
   every scan.  With parking, only D1 is in pending, behind the others:
   the scan of bank 2 finds D1 dead and scans again, full, which finds
   D2 to D40 dead and schedules 4 (5).  Without parking, one scan does
   the same.  The next scan looks at 2 and 3 only.  D40 is deleted
   while dead.  At the end of the block D1 to D39 are back (D2 to D39
   parked), and D1 runs in the next one, after 2 and 3. */
static void
test_pebble_park_dead( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE PARK DEAD" ));
  int   const IN = FD_PACK_SCHEDULE_TXN;
  ulong const E  = 8UL;
  ulong const D  = 40UL;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );
    fd_pebble_park_stats_t const * s = fd_pebble_park_stats( pack );

    ulong cost;
    make_transaction( 100UL, 1400000U, 500U, 20.0, "A", "", NULL, &cost );
    FD_TEST( E*cost<=(ulong)FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT && (E+1UL)*cost>(ulong)FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT );
    for( ulong i=0UL; i<E; i++ ) {
      make_transaction( 100UL+i, 1400000U, 500U, 20.0-0.01*(double)i, "A", "", NULL, NULL );
      FD_TEST( insert( 100UL+i, pack )>=0 );
    }
    for( ulong i=0UL; i<D; i++ ) {
      make_transaction( 200UL+i, 1400000U, 500U, 10.0-0.01*(double)i, "A", "", NULL, NULL );
      FD_TEST( insert( 200UL+i, pack )>=0 );
    }
    for( ulong i=0UL; i<E; i++ ) {
      fd_pebble_auction_begin( pack );
      FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==100UL+i );
      fd_pebble_microblock_complete( pack, 0UL );
      fd_pebble_auction_end( pack );
    }

    make_transaction( 1UL, 400000U, 500U, 14.0, "Z", "",  NULL, NULL ); /* Y */
    make_transaction( 2UL, 400000U, 500U, 13.0, "",  "Z", NULL, NULL );
    make_transaction( 3UL, 400000U, 500U, 12.0, "",  "Z", NULL, NULL );
    make_transaction( 4UL, 400000U, 500U,  5.0, "J", "",  NULL, NULL );
    for( ulong i=1UL; i<5UL; i++ ) FD_TEST( insert( i, pack )>=0 );
    FD_TEST( s->parked==(ulong)park*(D+1UL) ); /* D2 to D40, 2 and 3 */
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==1UL );
    FD_TEST( s->parked==(ulong)park*(D-1UL) );
    ulong wc0       = write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_IDX );
    ulong restarts0 = s->restarts;
    FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==4UL );
    FD_TEST( write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_IDX )==wc0+D );
    FD_TEST( s->restarts==restarts0+(ulong)park );
    FD_TEST( !s->parked );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* The next scan looks at 2 and 3 only */
    ulong def0  = write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_DEFERRED_IDX );
    ulong fast0 = write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_FAST_IDX );
    FD_TEST( pebble_schedule( pack, 3UL, IN )==0UL );
    FD_TEST( write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_IDX          )==wc0+D   );
    FD_TEST( write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_DEFERRED_IDX )==def0    );
    FD_TEST( write_cost_metric( pack, FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_FAST_IDX       )==fast0+2UL );

    /* D40 is deleted while dead */
    ulong avail0 = fd_pebble_avail_txn_cnt( pack );
    FD_TEST( fd_pebble_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 200UL+D-1UL ] ) ) );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==avail0-1UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* The end of the block puts D1 to D39 back */
    for( ulong b=1UL; b<3UL; b++ ) fd_pebble_microblock_complete( pack, b );
    fd_pebble_auction_end( pack );
    fd_pebble_end_block( pack );
    FD_TEST( s->parked==(ulong)park*(D-2UL) );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==2UL   );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==3UL   );
    FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==200UL );
    FD_TEST( s->parked==(ulong)park*(D-3UL) );
    fd_pebble_auction_end( pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_delete( fd_pebble_leave( pack ) );
  }
}

/* PEBBLE: a transaction that exceeds the allocation left blocks
   nothing, so a scan of pending restarts full.  It goes to dead once it
   exceeds the allocation left even if the microblocks in flight give
   theirs back (alloc_inflight), and the scans that follow look at
   pending only, however little allocation is left. */

static void
alloc_rebate( fd_pebble_t * pack,
              ulong       not_landed ) {
  union { fd_pack_rebate_t rebate[1]; uchar footprint[ FD_PACK_REBATE_MAX_SZ ]; } r[1];
  memset( r, 0, sizeof(r) );
  r->rebate->alloc_rebate = not_landed;
  fd_pebble_rebate_cus( pack, r->rebate );
}

static void
test_pebble_alloc_dead( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE ALLOC DEAD" ));
  int          const IN       = FD_PACK_SCHEDULE_TXN;
  ulong        const ALLOC    = 8120UL;
  char const * const allocate = "CAAAALgfAAAAAAAA"; /* Allocate( 8120 ) */
  ulong        const AL       = FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_ALLOC_LIMIT_IDX;
  for( int park=0; park<2; park++ ) {
    fd_pebble_t * pack = init_all( 1024UL, 4UL, 1UL, &outcome );
    fd_pebble_set_enabled( pack, 1 );
    fd_pebble_set_park_for_tests( pack, park );
    fd_pebble_park_stats_t const * s = fd_pebble_park_stats( pack );

    make_system_transaction( 1UL, 20.0, allocate, "A", "" );
    make_system_transaction( 2UL, 19.0, allocate, "B", "" );
    make_system_transaction( 3UL, 18.0, allocate, "C", "" );
    make_system_transaction( 4UL, 17.0, allocate, "D", "" );
    make_transaction( 5UL, 400000U, 500U, 5.0, "C", "", NULL, NULL ); /* dominated by 3 */
    make_transaction( 6UL, 400000U, 500U, 4.0, "D", "", NULL, NULL ); /* dominated by 4 */
    make_transaction( 7UL, 400000U, 500U, 3.0, "E", "", NULL, NULL );
    for( ulong i=1UL; i<8UL; i++ ) FD_TEST( insert( i, pack )>=0 );
    FD_TEST( s->parked==(ulong)park*2UL );

    /* Room for 2 and a half */
    fd_pack_limits_t lim[1];
    fd_pebble_get_block_limits( pack, NULL, lim );
    lim->max_allocated_data_per_block = 2UL*ALLOC + ALLOC/2UL;
    lim->max_cost_per_block           = fd_ulong_max( lim->max_cost_per_block,      FD_PACK_MAX_COST_PER_BLOCK_LOWER_BOUND      ); /* the test limits are below */
    lim->max_write_cost_per_acct      = fd_ulong_max( lim->max_write_cost_per_acct, FD_PACK_MAX_WRITE_COST_PER_ACCT_LOWER_BOUND );
    fd_pebble_set_block_limits( pack, lim );

    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==1UL );
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==2UL );

    /* 3 and 4 exceed the allocation left, but not for good: 1 or 2 may
       not land.  They block nothing, so 5 goes. */
    ulong al0       = write_cost_metric( pack, AL );
    ulong restarts0 = s->restarts;
    FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==5UL );
    FD_TEST( write_cost_metric( pack, AL )==al0+2UL+(ulong)park ); /* with parking, 3 then 3 and 4 again */
    FD_TEST( s->restarts==restarts0+(ulong)park );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==4UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* 2 did not land: 3 fits again, once 5 completed */
    alloc_rebate( pack, ALLOC );
    fd_pebble_microblock_complete( pack, 1UL );
    FD_TEST( pebble_schedule( pack, 2UL, IN )==1UL && pebble_scheduled_idx()==3UL );

    /* 1 and 3 landed: 4 exceeds the allocation left for good.  It goes
       to dead, and 6 is next. */
    fd_pebble_microblock_complete( pack, 0UL );
    fd_pebble_microblock_complete( pack, 2UL );
    al0       = write_cost_metric( pack, AL );
    restarts0 = s->restarts;
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==6UL );
    FD_TEST( write_cost_metric( pack, AL )==al0+1UL );
    FD_TEST( s->restarts==restarts0+(ulong)park );
    FD_TEST( !s->parked );
    FD_TEST( fd_pebble_avail_txn_cnt( pack )==2UL );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* The next scans don't look at 4, and look at pending only */
    ulong full0 = s->full_scans;
    FD_TEST( pebble_schedule( pack, 1UL, IN )==1UL && pebble_scheduled_idx()==7UL );
    FD_TEST( pebble_schedule( pack, 2UL, IN )==0UL );
    FD_TEST( write_cost_metric( pack, AL )==al0+1UL );
    FD_TEST( s->full_scans==full0 );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );

    /* The end of the block puts 4 back */
    for( ulong b=0UL; b<3UL; b++ ) fd_pebble_microblock_complete( pack, b );
    fd_pebble_auction_end( pack );
    fd_pebble_end_block( pack );
    FD_TEST( !fd_pebble_verify( pack, pack_verify_scratch ) );
    fd_pebble_auction_begin( pack );
    FD_TEST( pebble_schedule( pack, 0UL, IN )==1UL && pebble_scheduled_idx()==4UL );
    fd_pebble_auction_end( pack );
    fd_pebble_delete( fd_pebble_leave( pack ) );
  }
}

/* PEBBLE park: random operations on two packs, without and with
   parking, must schedule the same transactions: inserts (some durable
   nonce replacements), deletions, expirations, auctions with rebates
   changing accounts, pre-execution with reverts, ends of block.  A
   transaction gets up to 2 writes and 3 reads among 12 accounts, 4 of
   which nonce transactions write. */

static int
park_random_insert( fd_pebble_t * pack, fd_txn_p_t const * txnp, ulong expires_at ) {
  fd_txn_e_t * slot = fd_pebble_insert_txn_init( pack );
  memcpy( slot->txnp, txnp, sizeof(fd_txn_p_t) );
  ulong deleted;
  return fd_pebble_insert_txn_fini( pack, slot, expires_at, &deleted );
}

static void
test_pebble_park_random( void ) {
  FD_LOG_NOTICE(( "TEST PEBBLE PARK RANDOM" ));
  static char const univ[] = "ABCDEFGHefgh";
  static fd_txn_e_t out[ 2 ][ 1 ];
  ulong const depth = 256UL;
  ulong const banks = 4UL;
  fd_pack_limits_t limits[1] = { {
    .max_cost_per_block        = FD_PACK_TEST_MAX_COST_PER_BLOCK,
    .max_write_cost_per_acct   = 2000000UL, /* reached */
    .max_data_bytes_per_block  = MAX_DATA_PER_BLOCK,
    .max_txn_per_microblock    = 1UL,
    .max_microblocks_per_block = MAX_TEST_TXNS*64UL,
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
  } };
  ulong footprint = fd_ulong_align_up( fd_pebble_footprint( depth, 1UL, banks, limits ), 128UL );
  FD_TEST( 2UL*footprint<=PACK_SCRATCH_SZ );

  for( ulong seed=1UL; seed<=3UL; seed++ ) {
    fd_rng_t _prng[ 2 ][ 1 ];
    fd_pebble_t * pk[ 2 ];
    for( int x=0; x<2; x++ ) {
      fd_rng_t * prng = fd_rng_join( fd_rng_new( _prng[ x ], (uint)seed, 0UL ) );
      pk[ x ] = fd_pebble_join( fd_pebble_new( pack_scratch+(ulong)x*footprint, depth, 1UL, banks, limits, NULL, 0UL, prng ) );
      fd_pebble_set_rotation_end_ns( pk[ x ], LONG_MAX );
      fd_pebble_set_enabled( pk[ x ], 1 );
      fd_pebble_set_park_for_tests( pk[ x ], x );
    }
    fd_rng_t _r[1]; fd_rng_t * r = fd_rng_join( fd_rng_new( _r, (uint)(seed*7919UL), 0UL ) );
    int   inflight[ 4 ] = {0};
    int   preexec [ 4 ] = {0};
    int   in_auction    = 0;
    ulong t             = 1000UL;
    ulong id            = 1000000UL*seed;
    fd_ed25519_sig_t recent[ 64 ];
    ulong recent_cnt = 0UL;
    fd_txn_p_t txnp[1];

    for( ulong op=0UL; op<6000UL; op++ ) {
      ulong o = fd_rng_ulong_roll( r, 100UL );
      ulong b = fd_rng_ulong_roll( r, banks );
      if( o<55UL ) { /* insert */
        if( o<45UL ) {
          char w[ 4 ], rd[ 4 ]; int used[ 12 ] = {0}; ulong k = 0UL;
          for( ulong i=fd_rng_ulong_roll( r, 3UL ); i; i-- ) { ulong j = fd_rng_ulong_roll( r, 12UL ); if( !used[ j ] ) { used[ j ] = 1; w[ k++ ] = univ[ j ]; } }
          w[ k ] = '\0'; k = 0UL;
          for( ulong i=fd_rng_ulong_roll( r, 4UL ); i; i-- ) { ulong j = fd_rng_ulong_roll( r, 12UL ); if( !used[ j ] ) { used[ j ] = 1; rd[ k++ ] = univ[ j ]; } }
          rd[ k ] = '\0';
          make_transaction1( txnp, id++, (uint)(10000UL+fd_rng_ulong_roll( r, 400000UL )), 500U, 1.0+11.0*fd_rng_double_o( r ), w, rd, NULL, NULL );
        } else {
          make_nonce_transaction1( txnp, id++, 1.0+12.0*fd_rng_double_o( r ), (uchar)(2UL+fd_rng_ulong_roll( r, 2UL )), (uchar)fd_rng_ulong_roll( r, 2UL ), (char)('k'+fd_rng_ulong_roll( r, 4UL )) );
        }
        ulong exp = o<45UL ? t+fd_rng_ulong_roll( r, 64UL ) : t;
        int res0 = park_random_insert( pk[ 0 ], txnp, exp );
        FD_TEST( park_random_insert( pk[ 1 ], txnp, exp )==res0 );
        if( res0>=0 ) memcpy( recent[ (recent_cnt++)%64UL ], txnp_get_signatures( txnp ), 64UL );
      } else if( o<60UL ) { /* delete */
        if( !recent_cnt ) continue;
        fd_ed25519_sig_t const * sig = (fd_ed25519_sig_t const *)recent[ fd_rng_ulong_roll( r, fd_ulong_min( recent_cnt, 64UL ) ) ];
        ulong d0 = fd_pebble_delete_transaction( pk[ 0 ], sig );
        FD_TEST( fd_pebble_delete_transaction( pk[ 1 ], sig )==d0 );
      } else if( o<90UL ) { /* complete (with a revert if pre-executed), then maybe schedule */
        if( inflight[ b ] ) {
          int rev = preexec[ b ] && fd_rng_ulong_roll( r, 2UL );
          for( int x=0; x<2; x++ ) {
            fd_pebble_microblock_complete( pk[ x ], b );
            FD_TEST( fd_pebble_preexec_complete( pk[ x ], b, rev )==preexec[ b ] );
          }
          inflight[ b ] = 0;
        }
        if( o>=85UL ) continue;
        int flags = in_auction ? FD_PACK_SCHEDULE_TXN : FD_PACK_SCHEDULE_PREEXEC;
        ulong n0 = fd_pebble_schedule_next_microblock( pk[ 0 ], FD_PACK_TEST_MAX_COST_PER_BLOCK, b, flags, out[ 0 ] );
        FD_TEST( fd_pebble_schedule_next_microblock( pk[ 1 ], FD_PACK_TEST_MAX_COST_PER_BLOCK, b, flags, out[ 1 ] )==n0 );
        if( !n0 ) continue;
        FD_TEST( !memcmp( txnp_get_signatures( out[ 0 ]->txnp ), txnp_get_signatures( out[ 1 ]->txnp ), 64UL ) );
        inflight[ b ] = 1;
        preexec [ b ] = !in_auction;
        /* It changed some of the accounts of univ it writes */
        fd_txn_t const *       txn   = TXN( out[ 0 ]->txnp );
        fd_acct_addr_t const * accts = fd_txn_get_acct_addrs( txn, out[ 0 ]->txnp->payload );
        union { fd_pack_rebate_t rebate[1]; uchar footprint[ FD_PACK_REBATE_MAX_SZ ]; } rb[ 2 ];
        memset( rb, 0, sizeof(rb) );
        for( ushort i=0; i<txn->acct_addr_cnt; i++ ) {
          uchar c = accts[ i ].b[ 0 ];
          if( !fd_txn_is_writable( txn, i ) || !strchr( univ, (int)c ) || accts[ i ].b[ 31 ]!=c || !fd_rng_ulong_roll( r, 2UL ) ) continue;
          for( int x=0; x<2; x++ ) {
            fd_pack_rebate_t * rebate = rb[ x ].rebate;
            memset( rebate->writer_rebates[ rebate->writer_cnt ].key.b, c, 32UL );
            rebate->writer_rebates[ rebate->writer_cnt++ ].changed = 1;
          }
        }
        for( int x=0; x<2; x++ ) {
          rb[ x ].rebate->round_id = in_auction ? fd_pebble_round_id( pk[ x ] ) : 0U;
          if( rb[ x ].rebate->writer_cnt ) fd_pebble_rebate_cus( pk[ x ], rb[ x ].rebate );
        }
      } else if( o<94UL ) {
        /* An auction starts once every execle is idle (see
           pebble_auction_poll) */
        for( ulong c=0UL; c<banks; c++ ) {
          if( in_auction || !inflight[ c ] ) continue;
          int rev = preexec[ c ] && fd_rng_ulong_roll( r, 2UL );
          for( int x=0; x<2; x++ ) {
            fd_pebble_microblock_complete( pk[ x ], c );
            FD_TEST( fd_pebble_preexec_complete( pk[ x ], c, rev )==preexec[ c ] );
          }
          inflight[ c ] = 0;
        }
        for( int x=0; x<2; x++ ) { if( in_auction ) fd_pebble_auction_end( pk[ x ] ); else fd_pebble_auction_begin( pk[ x ] ); }
        in_auction = !in_auction;
      } else if( o<95UL ) {
        for( ulong c=0UL; c<banks; c++ ) {
          if( !inflight[ c ] ) continue;
          for( int x=0; x<2; x++ ) { fd_pebble_microblock_complete( pk[ x ], c ); fd_pebble_preexec_complete( pk[ x ], c, 0 ); }
          inflight[ c ] = 0;
        }
        for( int x=0; x<2; x++ ) fd_pebble_end_block( pk[ x ] );
        in_auction = 0;
      } else if( o<97UL ) {
        t += 8UL;
        ulong d0 = fd_pebble_expire_before( pk[ 0 ], t );
        FD_TEST( fd_pebble_expire_before( pk[ 1 ], t )==d0 );
      } else {
        for( int x=0; x<2; x++ ) FD_TEST( !fd_pebble_verify( pk[ x ], pack_verify_scratch ) );
      }
      FD_TEST( fd_pebble_avail_txn_cnt( pk[ 0 ] )==fd_pebble_avail_txn_cnt( pk[ 1 ] ) );
    }
    for( int x=0; x<2; x++ ) FD_TEST( !fd_pebble_verify( pk[ x ], pack_verify_scratch ) );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );
  fd_metrics_register( (ulong *)fd_metrics_new( metrics_scratch, 0UL ) );

  int extra_benchmark = fd_env_strip_cmdline_contains( &argc, &argv, "--extra-bench" );
  extra_verify = fd_env_strip_cmdline_contains( &argc, &argv, "--extra-verify" );

  test0();
  test1();
  test2();
  test_vote();
  heap_overflow_test();
  test_delete();
  test_expiration();
  test_gap();
  test_limits();
  test_reject_writes_to_sysvars();
  test_copy_out();
  test_reject();
  test_reject_blocklist();
  test_duplicate_sig();
  test_nonce();
  test_bundle_nonce();
  test_pre_rotation_bundles();
  test_pre_rotation_bundle_lifecycle();
  test_pre_rotation_bundle_size_limit();
  test_bundle_ordinal_limit();
  test_pebble();
  test_write_cost_final();
  test_consume_data_bytes();
  test_set_data_bytes_limit();
  test_pebble_unchanged();
  test_pebble_unchanged_cus();
  test_pebble_unchanged_insert();
  test_pebble_preexec_deadline();
  test_pebble_slowpath();
  test_pebble_v1();
  test_pebble_no_penalty_treaps();
  test_pebble_preexec();
  test_pebble_preexec_unchanged();
  test_pebble_preexec_unchanged_count();
  test_pebble_preexec_evict();
  test_pebble_preexec_no_lock();
  test_pebble_preexec_late_rebate();
  test_pebble_initializer_bundle();
  test_pebble_round_marker();
  test_pebble_first_round();
  test_pebble_one_round();
  test_pebble_round_acct();
  test_pebble_one_round_parked();
  test_pebble_one_round_list();
  test_pebble_unwritable();
  test_pebble_locked_then_write_dead();
  test_pebble_writable_prio();
  test_pebble_park_churn();
  test_pebble_park_lazy();
  test_pebble_park_lazy_full();
  test_pebble_park_dead();
  test_pebble_alloc_dead();
  test_pebble_park_random();
  if( extra_benchmark ) {
    performance_test( extra_benchmark );
    performance_test2();
    performance_end_block();
    performance_expire();
  }

  fd_rng_delete( fd_rng_leave( rng ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
