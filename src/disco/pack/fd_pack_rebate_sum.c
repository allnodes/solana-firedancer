#include "fd_pack_rebate_sum.h"
#include "fd_pack.h"
#include "../../util/fd_hash32.h"
#include "../../flamenco/runtime/fd_runtime.h"

#if FD_HAS_AVX
#include "../../util/simd/fd_avx.h"
#endif

static const fd_acct_addr_t null_addr = { 0 };

#define MAP_NAME        rmap
#define MAP_T           fd_pack_rebate_entry_t
#define MAP_LG_SLOT_CNT 14
#define MAP_KEY_T       fd_acct_addr_t
#define MAP_KEY_NULL    null_addr
#if FD_HAS_AVX
# define MAP_KEY_INVAL(k)      _mm256_testz_si256( wb_ldu( (k).b ), wb_ldu( (k).b ) )
#else
# define MAP_KEY_INVAL(k)      MAP_KEY_EQUAL(k, null_addr)
#endif
#define MAP_KEY_EQUAL(k0,k1)   (!memcmp((k0).b,(k1).b, FD_TXN_ACCT_ADDR_SZ))
#define MAP_KEY_EQUAL_IS_SLOW  1
#define MAP_MEMOIZE            0
#define MAP_KEY_HASH(key,seed) ((uint)fd_hash32( (key).b, (seed) ))
#define MAP_MOVE(d,s)          (__extension__({ FD_LOG_CRIT(( "Tried to move a map value" )); (d)=(s); }))

#include "../../util/tmpl/fd_map_dynamic.c"

FD_STATIC_ASSERT( (1UL<<MAP_LG_SLOT_CNT)==16384UL, map_slot_cnt );

void *
fd_pack_rebate_sum_new( void * mem,
                        ulong  seed ) {
  fd_pack_rebate_sum_t * s = (fd_pack_rebate_sum_t *)mem;

  s->total_cost_rebate        = 0UL;
  s->data_bytes_rebate        = 0UL;
  s->microblock_cnt_rebate    = 0UL;
  s->alloc_rebate             = 0UL;
  s->total_consumed           = 0U; /* PEBBLE */
  s->round_id                 = 0U; /* PEBBLE */
  s->ib_result                = 0;
  s->writer_cnt               = 0U;

  s->map = rmap_join( rmap_new( s->map_mem, MAP_LG_SLOT_CNT, seed ) );
  FD_TEST( s->map );

  /* Not a good place to put this, but there's not really a better place
     for it either.  The compiler should eliminate it. */
  FD_TEST( rmap_align()==FD_PACK_REBATE_SUM_MAP_ALIGN );
  FD_TEST( rmap_footprint( MAP_LG_SLOT_CNT )==FD_PACK_REBATE_SUM_MAP_FOOTPRINT );
  return mem;
}


#define HEADROOM (FD_PACK_REBATE_SUM_CAPACITY-FD_PACK_REBATE_MAX_ENTRIES)

ulong
fd_pack_rebate_sum_add_txn( fd_pack_rebate_sum_t         * s,
                            fd_txn_p_t     const         * txns,
                            fd_acct_addr_t const * const * adtl_writable,
                            ulong                          txn_cnt ) {
  /* See end of function for this equation */
  if( FD_UNLIKELY( txn_cnt==0UL ) ) return (ulong)((fd_int_max( 0, (int)s->writer_cnt - (int)HEADROOM ) + (int)FD_PACK_REBATE_MAX_ENTRIES-1) / (int)FD_PACK_REBATE_MAX_ENTRIES);

  int is_initializer_bundle = 1;
  int ib_success            = 1;
  int any_in_block          = 0;

  for( ulong i=0UL; i<txn_cnt; i++ ) {
    fd_txn_p_t const * txn = txns+i;
    ulong rebated_cus   = txn->execle_cu.rebated_cus;
    int   in_block      = !!(txn->flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS);

    /* For IB purposes, treat AlreadyProcessed (7) as success.  If one
       transaction is an initializer bundle, they all must be, so it's
       unclear if the first line should be an |= or an &=, but &= seems
       more right. */
    is_initializer_bundle &= !!(txn->flags & FD_TXN_P_FLAGS_INITIALIZER_BUNDLE);
    ib_success            &= in_block | ((txn->flags&FD_TXN_P_FLAGS_RESULT_MASK)==(7U<<24));
    any_in_block          |= in_block;

    s->total_cost_rebate += rebated_cus;
    s->total_consumed    += txn->execle_cu.actual_consumed_cus; /* PEBBLE */
    s->data_bytes_rebate += fd_ulong_if( !in_block,                                  txn->payload_sz, 0UL );
    s->alloc_rebate      += fd_ulong_if( !in_block,                                  txn->pack_alloc, 0UL );

    /* PEBBLE: a changed account has its own entry, see
       fd_pack_rebate_sum_mark_changed */
    if( FD_UNLIKELY( rebated_cus==0UL ) ) continue;

    fd_acct_addr_t const * accts = fd_txn_get_acct_addrs( TXN(txn), txn->payload );
    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( TXN(txn), FD_TXN_ACCT_CAT_WRITABLE & FD_TXN_ACCT_CAT_IMM );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {

      ulong j=fd_txn_acct_iter_idx( iter );

      fd_pack_rebate_entry_t * in_table = rmap_query( s->map, accts[j], NULL );
      if( FD_UNLIKELY( !in_table ) ) {
        in_table = rmap_insert( s->map, accts[j] );
        in_table->rebate_cus = 0U;
        in_table->changed = 0; /* PEBBLE */
        s->inserted[ s->writer_cnt++ ] = in_table;
      }
      in_table->rebate_cus += (uint)rebated_cus; /* PEBBLE: see fd_pack_rebate_entry_t */
    }
    /* ALT accounts are pre-resolved by resolv_tile and passed via
       fd_txn_e_t, so we always rebate even if bank sanitization
       failed (e.g. due to LUT deactivation).  If adtl_writable[i] is
       NULL, we do not rebate ALT accounts. */
    accts = adtl_writable[i];
    if( FD_LIKELY( accts ) ) {
      for( ulong j=0UL; j<(ulong)TXN(txn)->addr_table_adtl_writable_cnt; j++ ) {
        fd_pack_rebate_entry_t * in_table = rmap_query( s->map, accts[j], NULL );
        if( FD_UNLIKELY( !in_table ) ) {
          in_table = rmap_insert( s->map, accts[j] );
          in_table->rebate_cus = 0U;
          in_table->changed = 0; /* PEBBLE */
          s->inserted[ s->writer_cnt++ ] = in_table;
        }
        in_table->rebate_cus += (uint)rebated_cus; /* PEBBLE: see fd_pack_rebate_entry_t */
      }
    }
    FD_TEST( s->writer_cnt<=FD_PACK_REBATE_SUM_CAPACITY );
  }

  int is_bundle = txns->flags & FD_TXN_P_FLAGS_BUNDLE; /* can't mix bundle and non-bundle */
  ulong microblock_cnt_rebate = fd_ulong_if( any_in_block, 0UL, fd_ulong_if( is_bundle, txn_cnt, 1UL ) );
  s->microblock_cnt_rebate += microblock_cnt_rebate;
  s->data_bytes_rebate     += microblock_cnt_rebate*48UL; /* microblock headers */

  if( FD_UNLIKELY( is_initializer_bundle & (s->ib_result!=-1) ) ) { /* if in -1 state, stay. Shouldn't be possible */
    s->ib_result = fd_int_if( ib_success, 1, -1 );
  }

  /* We want to make sure that we have enough capacity to insert
     FD_PACK_REBATE_MAX_ENTRIES addresses without hitting
     FD_PACK_REBATE_SUM_CAPACITY.  Thus, if x is the current value of
     writer_cnt, we need to call report at least y times to ensure
                        x-y*FD_PACK_REBATE_MAX_ENTRIES <= HEADROOM
                               y >= (x-HEADROOM)/FD_PACK_REBATE_MAX_ENTRIES
     but y is an integer, so
     y >= ceiling( (x-HEADROOM)/FD_PACK_REBATE_MAX_ENTRIES ) */
  return (ulong)((fd_int_max( 0, (int)s->writer_cnt - (int)HEADROOM ) + (int)FD_PACK_REBATE_MAX_ENTRIES-1) / (int)FD_PACK_REBATE_MAX_ENTRIES);
}


/* PEBBLE */
FD_STATIC_ASSERT( FD_TXN_ACCT_ADDR_MAX<=128UL, changed_mask );

uint128
fd_pack_rebate_sum_mark_changed( fd_pack_rebate_sum_t       * s,
                                 fd_txn_out_t         const * txn_out ) {
  if ( FD_UNLIKELY( txn_out->err.is_fees_only || txn_out->err.txn_err ) ) {
    /* A failed tx does not change any account */
    return 0;
  }

  uint128 changed_mask = 0;
  ulong nonce_idx    = txn_out->accounts.nonce_idx_in_txn; /* ULONG_MAX if not a durable nonce transaction */

  for( ulong j=0UL; j<txn_out->accounts.cnt; j++ ) {
    fd_acc_t const * acc = txn_out->accounts.account[ j ];
    if( FD_UNLIKELY( !acc ) ) continue;
    if( !txn_out->accounts.is_writable[ j ] ) continue;
    /* The nonce account never counts as changed: advancing the nonce
       is the transaction's replay protection, of no use to searchers,
       and pack keeps a single transaction per nonce account. */
    if( FD_UNLIKELY( j==nonce_idx ) ) continue;

    /* An account left without lamports is deleted when the
       transaction commits, after this call: fd_runtime_lthash_account
       clears its data, owner and executable flag, so the next
       transactions see its data empty.  An account loaded without
       lamports is already empty (see the tombstone reset of
       fd_accdb_acquire_inner), so prior_data_len is what the
       transaction saw. */
    ulong data_len = fd_ulong_if( !!acc->lamports, acc->data_len, 0UL );

    /* We consider lamports, executable and owner changes useless for searchers  */
    int changed = // ( acc->prior_lamports   != acc->lamports   ) ||
                  // ( acc->prior_executable != acc->executable ) ||
                  // ( memcmp( acc->prior_owner, acc->owner, 32UL )!=0 ) ||
                  ( acc->prior_data_len   != data_len         );

    if( !changed && acc->prior_data && acc->data &&
        memcmp( acc->prior_data, acc->data, data_len )!=0 ) {
      changed = 1;
    }

    if( FD_LIKELY( changed ) ) {
      /* Execle calls this before fd_pack_rebate_sum_add_txn, which
         then adds the rebate of the account to this entry.  An address
         loaded from a lookup table is the one resolv found, which pack
         tracks and add_txn uses (alt_accts): resolv reads the tables at
         the root, an ancestor of the bank execle runs on, and table
         entries never change (extending appends, and a closed table
         can't be created again at its address).  A transaction whose
         table can no longer be used fails to load, which returns
         above. */
      fd_pack_rebate_entry_t * in_table = rmap_query( s->map, *(fd_acct_addr_t *)acc->pubkey, NULL );
      if( FD_UNLIKELY( !in_table ) ) {
        in_table = rmap_insert( s->map, *(fd_acct_addr_t *)acc->pubkey );
        in_table->rebate_cus = 0U;
        s->inserted[ s->writer_cnt++ ] = in_table;
      }
      in_table->changed = 1;
      changed_mask |= ((uint128)1)<<j;
    }
  }
  return changed_mask;
}


ulong
fd_pack_rebate_sum_report( fd_pack_rebate_sum_t * s,
                           fd_pack_rebate_t     * out ) {
  if( FD_UNLIKELY( (s->ib_result==0) & (s->total_cost_rebate==0UL) & (s->writer_cnt==0U) & (s->total_consumed==0U) ) ) return 0UL;
  out->total_cost_rebate       = s->total_cost_rebate;          s->total_cost_rebate       = 0UL;
  out->data_bytes_rebate       = s->data_bytes_rebate;          s->data_bytes_rebate       = 0UL;
  out->microblock_cnt_rebate   = s->microblock_cnt_rebate;      s->microblock_cnt_rebate   = 0UL;
  out->alloc_rebate            = s->alloc_rebate;               s->alloc_rebate            = 0UL;
  out->ib_result               = s->ib_result;                  s->ib_result               = 0;
  out->total_consumed          = s->total_consumed;             s->total_consumed          = 0U;  /* PEBBLE */
  out->round_id                = s->round_id;                   s->round_id                = 0U;  /* PEBBLE */

  out->writer_cnt = 0U;
  ulong writer_cnt = fd_ulong_min( s->writer_cnt, FD_PACK_REBATE_MAX_ENTRIES );
  for( ulong i=0UL; i<writer_cnt; i++ ) {
    fd_pack_rebate_entry_t * e = s->inserted[ --(s->writer_cnt) ];
    out->writer_rebates[ out->writer_cnt++ ] = *e;
    rmap_remove( s->map, e );
  }

  return sizeof(*out)-sizeof(fd_pack_rebate_entry_t)+(out->writer_cnt)*sizeof(fd_pack_rebate_entry_t);
}

void
fd_pack_rebate_sum_clear( fd_pack_rebate_sum_t * s ) {
  s->total_cost_rebate       = 0UL;
  s->data_bytes_rebate       = 0UL;
  s->microblock_cnt_rebate   = 0UL;
  s->alloc_rebate            = 0UL;
  s->total_consumed          = 0U; /* PEBBLE */
  s->round_id                = 0U; /* PEBBLE */
  s->ib_result               = 0;

  ulong writer_cnt = s->writer_cnt;
  for( ulong i=0UL; i<writer_cnt; i++ ) {
    fd_pack_rebate_entry_t * e = s->inserted[ --(s->writer_cnt) ];
    rmap_remove( s->map, e );
  }
}
