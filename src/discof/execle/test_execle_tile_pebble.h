/* The execle tests of the pebble strategy, included by
   test_execle_tile.c, whose environment and helpers they use. */

#include "../../disco/pack/fd_pack_round_marker.h"

/* If set, test_execle_run sends the microblock as a pre-executed one,
   or as the one of a round marker. */
static int test_preexec;
static int test_round_marker;

/* test_pebble_topo adds to the topology of the tile what it has with
   the pebble strategy: the area it writes its rebates to. */
static void
test_pebble_topo( test_env_t *     env,
                  fd_topo_tile_t * topo_tile ) {
  ulong data_sz = sizeof(fd_pack_execle_rebate_t);
  void * mem = fd_wksp_alloc_laddr( env->mini->wksp, fd_dcache_align(), fd_dcache_footprint( data_sz, 0UL ), TOPO_TAG );
  FD_TEST( fd_dcache_new( mem, data_sz, 0UL ) );
  fd_topo_obj_t * obj = test_topo_obj_laddr( topo, "dcache", "execle", mem );
  FD_TEST( fd_pod_insertf_ulong( topo->props, obj->id, "execle_rebate.%lu", topo_tile->kind_id ) );
}

/* test_pebble_trailer sets the Pebble fields of a microblock.  Any
   distinct round id works. */
static void
test_pebble_trailer( fd_microblock_execle_trailer_t * trailer,
                     ulong                            pack_txn_idx ) {
  trailer->round_id     = fd_uint_if( test_preexec|test_round_marker, 0U, (uint)pack_txn_idx );
  trailer->preexec      = test_preexec;
  trailer->round_marker = test_round_marker;
}

static test_env_t *
test_pebble_env_create( void ) {
  test_pebble = 1;
  test_env_t * env = test_env_create();
  test_pebble = 0;
  FD_TEST( env->execle->rebate_out );
  return env;
}

/* test_rebate returns the rebate execle wrote for its last microblock,
   before it updated its busy fseq.  It publishes none on execle_pack,
   now or later. */
static fd_pack_execle_rebate_t const *
test_rebate( test_env_t * env ) {
  FD_TEST( !env->execle->rebate_microblock_cnt );
  FD_TEST( !prevent_park( env->execle ) );
  FD_TEST( fd_frag_meta_seq_query( test_out_pack_meta( 0UL ) )==ULONG_MAX );
  return env->execle->rebate_out;
}

/* test_build_durable_nonce_alloc_txn builds a durable nonce transaction
   that also allocates 10 bytes of data to alloc. */
static void
test_build_durable_nonce_alloc_txn( fd_txn_p_t *        out,
                                    fd_pubkey_t         fee_payer,
                                    fd_pubkey_t         nonce_key,
                                    fd_pubkey_t         recipient,
                                    fd_hash_t const *   durable_nonce,
                                    ulong               lamports,
                                    ulong               seed,
                                    fd_pubkey_t const * alloc ) {
  fd_system_program_instruction_t instrs[ 2 ] = {
    { .discriminant = FD_SYSTEM_PROGRAM_INSTR_TRANSFER, .inner.transfer = lamports },
    { .discriminant = FD_SYSTEM_PROGRAM_INSTR_ALLOCATE, .inner.allocate = 10UL     },
  };
  uchar data   [ 2 ][ 16 ];
  ulong data_sz[ 2 ] = {0};
  for( ulong i=0UL; i<2UL; i++ ) FD_TEST( !fd_system_program_instruction_encode( &instrs[ i ], data[ i ], sizeof(data[ i ]), &data_sz[ i ] ) );

  fd_txn_builder_t builder[1];
  FD_TEST( fd_txn_builder_new( builder, seed ) );
  FD_TEST( fd_txn_builder_fee_payer_set( builder, &fee_payer ) );
  fd_txn_builder_blockhash_set( builder, durable_nonce );
  FD_TEST( fd_txn_builder_nonce_set( builder, &nonce_key, &fee_payer ) );
  FD_TEST( fd_txn_builder_instr_open( builder, &fd_solana_system_program_id, data[ 0 ], data_sz[ 0 ] ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, &fee_payer, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, &recipient, FD_TXN_ACCT_CAT_WRITABLE ) );
  fd_txn_builder_instr_close( builder );
  FD_TEST( fd_txn_builder_instr_open( builder, &fd_solana_system_program_id, data[ 1 ], data_sz[ 1 ] ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, alloc, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER ) );
  fd_txn_builder_instr_close( builder );

  fd_memset( out, 0, sizeof(fd_txn_p_t) );
  FD_TEST( fd_txn_build_p( builder, out ) );
  out->pack_cu.non_execution_cus                 = 1000U;
  out->pack_cu.requested_exec_plus_acct_data_cus = 300000U;
  out->flags = FD_TXN_P_FLAGS_DURABLE_NONCE;
  fd_txn_builder_delete( builder );
}

/* The rebate of each microblock is in the shared area when execle marks
   it done, tagged with its slot and round id. */
FD_UNIT_TEST( execle_pebble_rebate_before_done ) {
  test_env_t * env = test_pebble_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t missing_fee_payer = { .ul = { 0x1234UL } };
  fd_pubkey_t writable_acct     = { .ul = { 0x5678UL } };
  fd_txn_p_t txn[1];
  test_build_empty_txn( txn, bank, missing_fee_payer, writable_acct, 1UL, 0 );
  test_execle_run( env, txn, 1UL, 3U, 42UL, 0 );

  fd_pack_execle_rebate_t const * rebate = test_rebate( env );
  FD_TEST( rebate->bank_seq==bank->bank_seq );
  FD_TEST( rebate->sz==FD_PACK_REBATE_MIN_SZ+2UL*sizeof(fd_pack_rebate_entry_t) );
  FD_TEST( rebate->rebate->round_id==42U );
  FD_TEST( rebate->rebate->writer_cnt==2U );
  FD_TEST( rebate->rebate->data_bytes_rebate ); /* did not land */
  FD_TEST( !rebate->exec_cus );                 /* it executed nothing */
  FD_TEST( !env->execle->rebater->writer_cnt );

  test_env_destroy( env );
}

/* Each microblock overwrites the rebate of the previous one, pack read
   it before sending the next microblock.  The rebate is keyed by bank:
   a slot that switches parent (fast leader handover) goes on on a new
   bank. */
FD_UNIT_TEST( execle_pebble_rebate_per_microblock ) {
  test_env_t * env = test_pebble_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  fd_pubkey_t writable_acct = { .ul = { 0xabcdUL } };

  fd_pubkey_t first_fee_payer = { .ul = { 0x1111UL } };
  fd_txn_p_t first_txn[1];
  test_build_empty_txn( first_txn, bank, first_fee_payer, writable_acct, 20UL, 0 );
  test_execle_run( env, first_txn, 1UL, 0U, 7UL, 0 );
  FD_TEST( test_rebate( env )->bank_seq==bank->bank_seq );

  bank->f.slot++; /* a new slot is on a new bank */
  bank->bank_seq++;
  fd_pubkey_t second_fee_payer = { .ul = { 0x2222UL } };
  fd_txn_p_t second_txn[1];
  test_build_empty_txn( second_txn, bank, second_fee_payer, writable_acct, 21UL, 0 );
  test_execle_run( env, second_txn, 1UL, 1U, 8UL, 0 );

  fd_pack_execle_rebate_t const * rebate = test_rebate( env );
  FD_TEST( rebate->bank_seq==bank->bank_seq );
  FD_TEST( rebate->rebate->round_id==8U );
  FD_TEST( rebate->rebate->writer_cnt==2U );
  for( ulong i=0UL; i<rebate->rebate->writer_cnt; i++ ) {
    FD_TEST( memcmp( rebate->rebate->writer_rebates[ i ].key.b, first_fee_payer.uc, 32UL ) );
  }

  bank->bank_seq++; /* same slot, new bank */
  fd_pubkey_t third_fee_payer = { .ul = { 0x3333UL } };
  fd_txn_p_t third_txn[1];
  test_build_empty_txn( third_txn, bank, third_fee_payer, writable_acct, 22UL, 0 );
  test_execle_run( env, third_txn, 1UL, 2U, 9UL, 0 );
  rebate = test_rebate( env );
  FD_TEST( rebate->bank_seq==bank->bank_seq );
  FD_TEST( rebate->rebate->round_id==9U );

  test_env_destroy( env );
}

FD_UNIT_TEST( execle_pebble_rebate_initializer_bundle ) {
  test_env_t * env = test_pebble_env_create();

  fd_txn_p_t txn[1] = {0};
  txn->flags = FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_INITIALIZER_BUNDLE | FD_TXN_P_FLAGS_EXECUTE_SUCCESS;
  fd_acct_addr_t const * alt_ptr[1] = { NULL };
  FD_TEST( !fd_pack_rebate_sum_add_txn( env->execle->rebater, txn, alt_ptr, 1UL ) );

  env->execle->_bank_seq = 5UL;
  publish_rebate( env->execle, fd_tickcount(), 0UL );

  fd_pack_execle_rebate_t const * rebate = test_rebate( env );
  FD_TEST( rebate->bank_seq==5UL );
  FD_TEST( rebate->sz==FD_PACK_REBATE_MIN_SZ );
  FD_TEST( rebate->rebate->ib_result==1 );
  FD_TEST( !rebate->exec_cus );

  test_env_destroy( env );
}

/* Nothing to rebate */
FD_UNIT_TEST( execle_pebble_rebate_empty ) {
  test_env_t * env = test_pebble_env_create();

  env->execle->_bank_seq = 6UL;
  publish_rebate( env->execle, fd_tickcount(), 0UL );

  fd_pack_execle_rebate_t const * rebate = test_rebate( env );
  FD_TEST( rebate->bank_seq==6UL );
  FD_TEST( !rebate->sz );
  FD_TEST( !rebate->exec_cus );

  test_env_destroy( env );
}

/* A pre-executed transaction that succeeds without changing account
   data lands as usual. */
FD_UNIT_TEST( execle_pebble_preexec_unchanged ) {
  test_env_t * env = test_pebble_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer = { .ul = { 0x7171UL } };
  fd_pubkey_t recipient = { .ul = { 0x7272UL } };
  ulong const payer_start     = 1000000000UL;
  ulong const recipient_start = 1UL;
  ulong const transfer        = 1234567UL;
  ulong const fee             = 5000UL;

  fd_blockhash_info_t * blockhash_info = (fd_blockhash_info_t *)fd_blockhashes_peek_last( &bank->f.block_hash_queue );
  FD_TEST( blockhash_info );
  blockhash_info->lamports_per_signature = fee;
  test_fund_account( env, &fee_payer, payer_start );
  test_fund_account( env, &recipient, recipient_start );

  fd_txn_p_t txn[1];
  test_build_system_transfer_txn( txn, bank, fee_payer, recipient, transfer );
  test_preexec = 1;
  test_execle_run( env, txn, 1UL, 3U, 17UL, 0 );
  test_preexec = 0;

  fd_txn_p_t const * out_txn = fd_chunk_to_laddr( env->execle->out_poh->mem, test_out_poh_meta( 0UL )->chunk );
  FD_TEST( out_txn->flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS );
  FD_TEST( test_read_lamports( env, &fee_payer )==payer_start-fee-transfer );
  FD_TEST( test_read_lamports( env, &recipient )==recipient_start+transfer );
  fd_microblock_trailer_t const * trailer = test_out_poh_trailer_nonbundle( env, 1UL );
  FD_TEST( !trailer->round_id && !trailer->changed_acct_mask[ 0 ] && !trailer->changed_acct_mask[ 1 ] );
  FD_TEST( !test_rebate( env )->preexec_reverted );
  FD_TEST( fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_LANDING )+FD_METRICS_ENUM_TXN_LANDING_RESULT_V_SUCCESS_IDX ]==1UL );
  FD_TEST( !fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PREEXEC_REVERTED ) ] );

  test_env_destroy( env );
}

/* A pre-executed transaction that fails lands as usual. */
FD_UNIT_TEST( execle_pebble_preexec_failed ) {
  test_env_t * env = test_pebble_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer = { .ul = { 0x7373UL } };
  fd_pubkey_t recipient = { .ul = { 0x7474UL } };
  ulong const payer_start     = 1000000UL;
  ulong const recipient_start = 1234UL;
  ulong const fee             = 5000UL;

  fd_blockhash_info_t * blockhash_info = (fd_blockhash_info_t *)fd_blockhashes_peek_last( &bank->f.block_hash_queue );
  FD_TEST( blockhash_info );
  blockhash_info->lamports_per_signature = fee;
  test_fund_account( env, &fee_payer, payer_start );
  test_fund_account( env, &recipient, recipient_start );

  fd_txn_p_t txn[1];
  test_build_system_transfer_txn( txn, bank, fee_payer, recipient, payer_start ); /* can't pay it and the fee */
  test_preexec = 1;
  test_execle_run( env, txn, 1UL, 5U, 19UL, 0 );
  test_preexec = 0;

  fd_txn_p_t const * out_txn = fd_chunk_to_laddr( env->execle->out_poh->mem, test_out_poh_meta( 0UL )->chunk );
  FD_TEST( env->execle->txn_out[0].err.txn_err==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR );
  FD_TEST( out_txn->flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS );
  FD_TEST( test_read_lamports( env, &fee_payer )==payer_start-fee );
  fd_microblock_trailer_t const * trailer = test_out_poh_trailer_nonbundle( env, 1UL );
  FD_TEST( !trailer->round_id && !trailer->changed_acct_mask[ 0 ] && !trailer->changed_acct_mask[ 1 ] );
  FD_TEST( !test_rebate( env )->preexec_reverted );
  FD_TEST( !fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PREEXEC_REVERTED ) ] );

  test_env_destroy( env );
}

/* test_acct_idx returns the index of key in the account list of txn
   (static keys only). */
static ulong
test_acct_idx( fd_txn_p_t const *  txn,
               fd_pubkey_t const * key ) {
  uchar const * addrs = txn->payload+TXN( txn )->acct_addr_off;
  for( ulong j=0UL; j<(ulong)TXN( txn )->acct_addr_cnt; j++ ) {
    if( !memcmp( addrs+32UL*j, key->uc, 32UL ) ) return j;
  }
  FD_LOG_ERR(( "account not in txn" ));
}

/* A pre-executed transaction that succeeds and changes account data
   (here an allocated account) is reverted: nothing lands, every CU is
   rebated, and it can run again.  In the round, only the allocated
   account counts as changed, not the nonce account. */
FD_UNIT_TEST( execle_pebble_preexec_reverted ) {
  test_env_t * env = test_pebble_env_create();

  fd_pubkey_t fee_payer = { .ul = { 0x7575UL } };
  fd_pubkey_t nonce_key = { .ul = { 0x7676UL } };
  fd_pubkey_t recipient = { .ul = { 0x7777UL } };
  fd_pubkey_t alloc_key = { .ul = { 0x7878UL } };
  ulong const fee_payer_start = 10000000000UL;
  ulong const nonce_start     = 10000000000UL;
  ulong const recipient_start = 1000000000UL;
  ulong const alloc_start     = 1000000000UL;
  ulong const transfer        = 12345UL;
  ulong const fee             = 5000UL;

  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  fd_blockhash_info_t * blockhash_info = (fd_blockhash_info_t *)fd_blockhashes_peek_last( &bank->f.block_hash_queue );
  FD_TEST( blockhash_info );
  blockhash_info->lamports_per_signature = fee;

  fd_hash_t stale_blockhash = {0};
  fd_memset( stale_blockhash.uc, 0x43, sizeof(fd_hash_t) );
  fd_hash_t durable_nonce;
  test_durable_nonce_from_blockhash( &durable_nonce, &stale_blockhash );
  test_fund_account( env, &fee_payer, fee_payer_start );
  test_fund_account( env, &recipient, recipient_start );
  test_fund_account( env, &alloc_key, alloc_start     );
  test_put_nonce_account_rooted( env, &nonce_key, &fee_payer, &durable_nonce, nonce_start );

  fd_txn_p_t txn[1];
  test_build_durable_nonce_alloc_txn( txn, fee_payer, nonce_key, recipient, &durable_nonce, transfer, 55UL, &alloc_key );
  test_preexec = 1;
  test_execle_run( env, txn, 1UL, 7U, 23UL, 0 );
  test_preexec = 0;

  test_assert_nonbundle_out( env, 1UL, 7U );
  fd_txn_p_t const * out_txn = fd_chunk_to_laddr( env->execle->out_poh->mem, test_out_poh_meta( 0UL )->chunk );
  FD_TEST( env->execle->txn_out[0].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  FD_TEST( !env->execle->txn_out[0].err.is_committable );
  FD_TEST( !(out_txn->flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS) );
  FD_TEST( out_txn->execle_cu.actual_consumed_cus==0U );
  FD_TEST( out_txn->execle_cu.rebated_cus==txn->pack_cu.requested_exec_plus_acct_data_cus + txn->pack_cu.non_execution_cus );
  FD_TEST( test_read_lamports( env, &fee_payer )==fee_payer_start );
  FD_TEST( test_read_lamports( env, &recipient )==recipient_start );
  FD_TEST( test_read_lamports( env, &nonce_key )==nonce_start );

  fd_microblock_trailer_t const * trailer = test_out_poh_trailer_nonbundle( env, 1UL );
  FD_TEST( !trailer->changed_acct_mask[ 0 ] && !trailer->changed_acct_mask[ 1 ] );
  FD_TEST( test_rebate( env )->preexec_reverted );
  /* What it executed, though nothing landed */
  ulong reverted_cus = test_rebate( env )->exec_cus;
  FD_TEST( reverted_cus>txn->pack_cu.non_execution_cus );
  FD_TEST( fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_LANDING )+FD_METRICS_ENUM_TXN_LANDING_RESULT_V_DROPPED_IDX ]==1UL );
  FD_TEST( fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED )+FD_METRICS_ENUM_TXN_RESULT_V_SUCCESS_IDX ]==1UL );
  FD_TEST( fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PREEXEC_REVERTED ) ]==1UL );

  /* The nonce was not advanced: it runs again, in a round, and
     lands */
  test_execle_run( env, txn, 1UL, 8U, 24UL, 0 );
  /* test_stem starts publishing at the mcache's sync seq, which
     publishing doesn't advance: this frag is at seq 0 again */
  test_assert_nonbundle_out( env, 1UL, 8U );
  out_txn = fd_chunk_to_laddr( env->execle->out_poh->mem, test_out_poh_meta( 0UL )->chunk );
  FD_TEST( env->execle->txn_out[0].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  FD_TEST( out_txn->flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS );
  FD_TEST( !test_rebate( env )->preexec_reverted );
  FD_TEST( out_txn->execle_cu.actual_consumed_cus==reverted_cus ); /* the same execution */
  FD_TEST( test_rebate( env )->exec_cus==reverted_cus );
  FD_TEST( test_rebate( env )->exec_ns>0UL && test_rebate( env )->exec_ns<1000UL*1000UL*1000UL );
  FD_TEST( test_read_lamports( env, &recipient )==recipient_start+transfer );
  trailer = test_out_poh_trailer_nonbundle( env, 1UL );
  FD_TEST( trailer->changed_acct_mask[ 0 ]==(1UL<<test_acct_idx( txn, &alloc_key )) && !trailer->changed_acct_mask[ 1 ] );

  test_env_destroy( env );
}

/* A pre-executed durable nonce transaction that only moves lamports
   lands as usual: advancing its nonce is not a data change. */
FD_UNIT_TEST( execle_pebble_preexec_nonce_unchanged ) {
  test_env_t * env = test_pebble_env_create();

  fd_pubkey_t fee_payer = { .ul = { 0x7979UL } };
  fd_pubkey_t nonce_key = { .ul = { 0x7a7aUL } };
  fd_pubkey_t recipient = { .ul = { 0x7b7bUL } };
  ulong const fee_payer_start = 10000000000UL;
  ulong const nonce_start     = 10000000000UL;
  ulong const recipient_start = 1000000000UL;
  ulong const transfer        = 12345UL;
  ulong const fee             = 5000UL;

  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  fd_blockhash_info_t * blockhash_info = (fd_blockhash_info_t *)fd_blockhashes_peek_last( &bank->f.block_hash_queue );
  FD_TEST( blockhash_info );
  blockhash_info->lamports_per_signature = fee;

  fd_hash_t stale_blockhash = {0};
  fd_memset( stale_blockhash.uc, 0x44, sizeof(fd_hash_t) );
  fd_hash_t durable_nonce;
  test_durable_nonce_from_blockhash( &durable_nonce, &stale_blockhash );
  test_fund_account( env, &fee_payer, fee_payer_start );
  test_fund_account( env, &recipient, recipient_start );
  test_put_nonce_account_rooted( env, &nonce_key, &fee_payer, &durable_nonce, nonce_start );

  fd_txn_p_t txn[1];
  test_build_durable_nonce_transfer_txn( txn, fee_payer, nonce_key, recipient, &durable_nonce, transfer, 56UL );
  test_preexec = 1;
  test_execle_run( env, txn, 1UL, 9U, 25UL, 0 );
  test_preexec = 0;

  test_assert_nonbundle_out( env, 1UL, 9U );
  fd_txn_p_t const * out_txn = fd_chunk_to_laddr( env->execle->out_poh->mem, test_out_poh_meta( 0UL )->chunk );
  FD_TEST( env->execle->txn_out[0].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  FD_TEST( out_txn->flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS );
  FD_TEST( test_read_lamports( env, &recipient )==recipient_start+transfer );
  fd_microblock_trailer_t const * trailer = test_out_poh_trailer_nonbundle( env, 1UL );
  FD_TEST( !trailer->changed_acct_mask[ 0 ] && !trailer->changed_acct_mask[ 1 ] );
  FD_TEST( !test_rebate( env )->preexec_reverted );
  FD_TEST( !fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PREEXEC_REVERTED ) ] );

  test_env_destroy( env );
}

/* test_build_round_marker builds the marker of the round of token token
   as pack sends it, paid by identity. */
static void
test_build_round_marker( fd_txn_p_t * out,
                         fd_bank_t *  bank,
                         fd_pubkey_t  identity,
                         int          noop,
                         ulong        token ) {
  fd_hash_t const * recent_blockhash = fd_blockhashes_peek_last_hash( &bank->f.block_hash_queue );
  FD_TEST( recent_blockhash );
  fd_memset( out, 0, sizeof(fd_txn_p_t) );
  ulong sz = fd_pack_round_marker_msg( out->payload, noop, recent_blockhash->uc, identity.uc, token );
  fd_memset( out->payload+sz, 0, FD_TXN_SIGNATURE_SZ );
  sz += FD_TXN_SIGNATURE_SZ;
  FD_TEST( fd_txn_parse( out->payload, sz, TXN( out ), NULL ) );
  out->payload_sz                                = (ushort)sz;
  out->pack_cu.non_execution_cus                 = (uint)FD_PACK_ROUND_MARKER_FIXED_COST;
  out->pack_cu.requested_exec_plus_acct_data_cus = (uint)( fd_pack_round_marker_cost( noop )-FD_PACK_ROUND_MARKER_FIXED_COST );
}

/* Until relax_fee_payer_constraint is active, the marker succeeds: the
   identity pays the base fee, and the block is charged what pack
   charged. */
FD_UNIT_TEST( execle_pebble_round_marker_paying ) {
  test_env_t * env = test_pebble_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  fd_features_set( &bank->f.features, fd_feature_id_query( 0x9c92e629e8d74f0dUL ), 0UL ); /* enable_tx_v1 */
  FD_TEST( !FD_FEATURE_ACTIVE_BANK( bank, relax_fee_payer_constraint ) );

  fd_pubkey_t identity = { .ul = { 0x6161UL } };
  ulong const identity_start = 1000000000UL;
  ulong const fee            = 5000UL;
  fd_blockhash_info_t * blockhash_info = (fd_blockhash_info_t *)fd_blockhashes_peek_last( &bank->f.block_hash_queue );
  FD_TEST( blockhash_info );
  blockhash_info->lamports_per_signature = fee;
  test_fund_account( env, &identity, identity_start );

  fd_txn_p_t txn[1];
  test_build_round_marker( txn, bank, identity, 0, 7UL );
  test_round_marker = 1;
  test_execle_run( env, txn, 1UL, 3U, 61UL, 0 );
  test_round_marker = 0;

  test_assert_nonbundle_out( env, 1UL, 3U );
  fd_txn_p_t const * out_txn = fd_chunk_to_laddr( env->execle->out_poh->mem, test_out_poh_meta( 0UL )->chunk );
  FD_TEST( env->execle->txn_out[0].err.is_committable );
  FD_TEST( !env->execle->txn_out[0].err.is_fees_only  );
  FD_TEST( !env->execle->txn_out[0].err.is_noop       );
  FD_TEST( !env->execle->txn_out[0].err.txn_err       );
  FD_TEST( out_txn->flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS );
  FD_TEST( !( out_txn->flags>>24 ) ); /* no error for pack and the GUI */
  FD_TEST( test_read_lamports( env, &identity )==identity_start-fee );
  FD_TEST( FD_PACK_ROUND_MARKER_COST==1028UL && fd_pack_round_marker_cost( 0 )==FD_PACK_ROUND_MARKER_COST );
  FD_TEST( out_txn->execle_cu.actual_consumed_cus==(uint)FD_PACK_ROUND_MARKER_COST );
  FD_TEST( out_txn->execle_cu.rebated_cus==0U );
  FD_TEST( fd_cost_tracker_store_peek( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id )->block_cost==FD_PACK_ROUND_MARKER_COST );
  fd_microblock_trailer_t const * trailer = test_out_poh_trailer_nonbundle( env, 1UL );
  FD_TEST( !trailer->round_id && !trailer->changed_acct_mask[ 0 ] && !trailer->changed_acct_mask[ 1 ] );
  fd_pack_execle_rebate_t const * rebate = test_rebate( env );
  FD_TEST( !rebate->rebate->round_id && !rebate->rebate->total_cost_rebate );
  for( ulong i=0UL; i<rebate->rebate->writer_cnt; i++ ) {
    FD_TEST( !rebate->rebate->writer_rebates[ i ].rebate_cus && !rebate->rebate->writer_rebates[ i ].changed );
  }

  FD_TEST( fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_LANDING )+FD_METRICS_ENUM_TXN_LANDING_RESULT_V_SUCCESS_IDX ]==1UL );
  FD_TEST( !fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_LANDING )+FD_METRICS_ENUM_TXN_LANDING_RESULT_V_FEES_ONLY_IDX ] );
  FD_TEST( !fd_metrics_tl[ MIDX( COUNTER, EXECLE, ROUND_MARKER_DROPPED ) ] );
  FD_TEST( env->execle->runtime->metrics.instr_cum==0UL );

  test_env_destroy( env );
}

/* Once relax_fee_payer_constraint is active, the marker is a no-op
   transaction, which lands all the same, pays nothing and changes no
   account.  Any other no-op is dropped (see
   execle_simple_fee_payer_fail_relaxed). */
FD_UNIT_TEST( execle_pebble_round_marker_noop ) {
  test_env_t * env = test_pebble_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  fd_features_set( &bank->f.features, fd_feature_id_query( 0x9c92e629e8d74f0dUL ), 0UL ); /* enable_tx_v1 */
  FD_FEATURE_SET_ACTIVE( &bank->f.features, relax_fee_payer_constraint, 0UL );

  fd_pubkey_t identity = { .ul = { 0x6262UL } };
  ulong const identity_start = 1000000000UL;
  fd_blockhash_info_t * blockhash_info = (fd_blockhash_info_t *)fd_blockhashes_peek_last( &bank->f.block_hash_queue );
  FD_TEST( blockhash_info );
  blockhash_info->lamports_per_signature = 5000UL;
  test_fund_account( env, &identity, identity_start );

  fd_txn_p_t txn[1];
  test_build_round_marker( txn, bank, identity, 1, 999UL );

  /* Not as a marker: dropped */
  test_execle_run( env, txn, 1UL, 3U, 62UL, 0 );
  fd_txn_p_t const * out_txn = fd_chunk_to_laddr( env->execle->out_poh->mem, test_out_poh_meta( 0UL )->chunk );
  FD_TEST( env->execle->txn_out[0].err.is_noop );
  FD_TEST( !env->execle->txn_out[0].err.is_committable );
  FD_TEST( !(out_txn->flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS) );
  FD_TEST( fd_cost_tracker_store_peek( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id )->block_cost==0UL );
  FD_TEST( !fd_metrics_tl[ MIDX( COUNTER, EXECLE, ROUND_MARKER_DROPPED ) ] );

  /* As a marker: lands */
  test_round_marker = 1;
  test_execle_run( env, txn, 1UL, 4U, 63UL, 0 );
  test_round_marker = 0;
  test_assert_nonbundle_out( env, 1UL, 4U ); /* the test stem publishes every microblock at seq 0 */
  out_txn = fd_chunk_to_laddr( env->execle->out_poh->mem, test_out_poh_meta( 0UL )->chunk );
  FD_TEST( env->execle->txn_out[0].err.is_noop        );
  FD_TEST( env->execle->txn_out[0].err.is_committable );
  FD_TEST( !env->execle->txn_out[0].err.is_fees_only  );
  FD_TEST( out_txn->flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS );
  FD_TEST( test_read_lamports( env, &identity )==identity_start );
  FD_TEST( fd_pack_round_marker_cost( 1 )==FD_PACK_ROUND_MARKER_FIXED_COST );
  FD_TEST( out_txn->execle_cu.actual_consumed_cus==(uint)FD_PACK_ROUND_MARKER_FIXED_COST );
  FD_TEST( out_txn->execle_cu.rebated_cus==0U );
  FD_TEST( fd_cost_tracker_store_peek( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id )->block_cost==FD_PACK_ROUND_MARKER_FIXED_COST );
  fd_pack_execle_rebate_t const * rebate = test_rebate( env );
  FD_TEST( !rebate->rebate->round_id && !rebate->rebate->total_cost_rebate );
  for( ulong i=0UL; i<rebate->rebate->writer_cnt; i++ ) {
    FD_TEST( !rebate->rebate->writer_rebates[ i ].rebate_cus && !rebate->rebate->writer_rebates[ i ].changed );
  }
  FD_TEST( !fd_metrics_tl[ MIDX( COUNTER, EXECLE, ROUND_MARKER_DROPPED ) ] );
  FD_TEST( env->execle->runtime->metrics.instr_cum==0UL );

  test_env_destroy( env );
}

/* A marker the identity cannot pay for does not land, which is counted. */
FD_UNIT_TEST( execle_pebble_round_marker_dropped ) {
  test_env_t * env = test_pebble_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  fd_features_set( &bank->f.features, fd_feature_id_query( 0x9c92e629e8d74f0dUL ), 0UL ); /* enable_tx_v1 */

  fd_pubkey_t identity = { .ul = { 0x6363UL } }; /* no such account */
  fd_blockhash_info_t * blockhash_info = (fd_blockhash_info_t *)fd_blockhashes_peek_last( &bank->f.block_hash_queue );
  FD_TEST( blockhash_info );
  blockhash_info->lamports_per_signature = 5000UL;

  fd_txn_p_t txn[1];
  test_build_round_marker( txn, bank, identity, 0, 1UL );
  test_round_marker = 1;
  test_execle_run( env, txn, 1UL, 3U, 64UL, 0 );
  test_round_marker = 0;

  fd_txn_p_t const * out_txn = fd_chunk_to_laddr( env->execle->out_poh->mem, test_out_poh_meta( 0UL )->chunk );
  FD_TEST( !env->execle->txn_out[0].err.is_committable );
  FD_TEST( !(out_txn->flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS) );
  FD_TEST( out_txn->execle_cu.rebated_cus==(uint)FD_PACK_ROUND_MARKER_COST );
  FD_TEST( test_rebate( env )->rebate->total_cost_rebate==FD_PACK_ROUND_MARKER_COST );
  FD_TEST( fd_metrics_tl[ MIDX( COUNTER, EXECLE, ROUND_MARKER_DROPPED ) ]==1UL );

  test_env_destroy( env );
}

/* The rebate of a bundle, such as the one of the tip crank, is in the
   shared area too, whole, and belongs to no round. */
FD_UNIT_TEST( execle_pebble_rebate_bundle ) {
  test_env_t * env = test_pebble_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  fd_pubkey_t writable_acct = { .ul = { 0xaaaaUL } };

  fd_txn_p_t txns[2];
  ulong rebated_cus = 0UL;
  for( ulong i=0UL; i<2UL; i++ ) {
    fd_pubkey_t missing_fee_payer = { .ul = { 0x2000UL+i } };
    test_build_empty_txn( txns+i, bank, missing_fee_payer, writable_acct, 30UL+i, 0 );
    rebated_cus += txns[ i ].pack_cu.requested_exec_plus_acct_data_cus + txns[ i ].pack_cu.non_execution_cus;
  }
  test_execle_run( env, txns, 2UL, 3U, 0UL, 1 );

  fd_pack_execle_rebate_t const * rebate = test_rebate( env );
  FD_TEST( rebate->bank_seq==bank->bank_seq );
  FD_TEST( rebate->rebate->total_cost_rebate==rebated_cus );
  FD_TEST( rebate->rebate->microblock_cnt_rebate==2UL );
  FD_TEST( rebate->rebate->writer_cnt==3U );
  FD_TEST( !rebate->rebate->round_id && !rebate->preexec_reverted && !rebate->exec_cus );

  test_env_destroy( env );
}

/* With the other strategies, a transaction that changes account data
   lands whatever the round, its accounts are not compared, and its
   rebate goes through execle_pack. */
FD_UNIT_TEST( execle_no_pebble ) {
  test_env_t * env = test_env_create();
  FD_TEST( !env->execle->rebate_out );

  fd_pubkey_t fee_payer = { .ul = { 0x7c7cUL } };
  fd_pubkey_t nonce_key = { .ul = { 0x7d7dUL } };
  fd_pubkey_t recipient = { .ul = { 0x7e7eUL } };
  fd_pubkey_t alloc_key = { .ul = { 0x7f7fUL } };
  fd_hash_t stale_blockhash = {0};
  fd_memset( stale_blockhash.uc, 0x45, sizeof(fd_hash_t) );
  fd_hash_t durable_nonce;
  test_durable_nonce_from_blockhash( &durable_nonce, &stale_blockhash );
  test_fund_account( env, &fee_payer, 10000000000UL );
  test_fund_account( env, &recipient, 1000000000UL  );
  test_fund_account( env, &alloc_key, 1000000000UL  );
  test_put_nonce_account_rooted( env, &nonce_key, &fee_payer, &durable_nonce, 10000000000UL );

  fd_txn_p_t txn[1];
  test_build_durable_nonce_alloc_txn( txn, fee_payer, nonce_key, recipient, &durable_nonce, 12345UL, 57UL, &alloc_key );
  test_execle_run( env, txn, 1UL, 7U, 23UL, 0 );

  fd_txn_p_t const * out_txn = fd_chunk_to_laddr( env->execle->out_poh->mem, test_out_poh_meta( 0UL )->chunk );
  FD_TEST( env->execle->txn_out[0].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  FD_TEST( out_txn->flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS );
  fd_microblock_trailer_t const * trailer = test_out_poh_trailer_nonbundle( env, 1UL );
  FD_TEST( !trailer->round_id && !trailer->changed_acct_mask[ 0 ] && !trailer->changed_acct_mask[ 1 ] );

  FD_TEST( env->execle->rebate_microblock_cnt==1UL && prevent_park( env->execle ) );
  test_execle_flush_rebate( env );
  fd_pack_rebate_t const * rebate = fd_chunk_to_laddr( env->execle->out_pack->mem, test_out_pack_meta( 0UL )->chunk );
  FD_TEST( rebate->total_cost_rebate==out_txn->execle_cu.rebated_cus && !rebate->round_id );
  for( ulong i=0UL; i<rebate->writer_cnt; i++ ) FD_TEST( !rebate->writer_rebates[ i ].changed );

  test_env_destroy( env );
}
