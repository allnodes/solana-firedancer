#include "fd_motor_tile.c"
#include "../../util/pod/fd_pod_format.h"

int volatile const fd_startup_skip_checks = 1;

static void *
test_dcache_new( fd_wksp_t * wksp,
                 ulong       depth,
                 ulong       mtu ) {
  ulong data_sz = fd_dcache_req_data_sz( mtu, depth, 1UL, 1 );
  void * mem = fd_wksp_alloc_laddr( wksp, fd_dcache_align(), fd_dcache_footprint( data_sz, 0UL ), 1UL );
  FD_TEST( mem );
  void * dcache = fd_dcache_join( fd_dcache_new( mem, data_sz, 0UL ) );
  FD_TEST( dcache );
  return dcache;
}

static fd_frag_meta_t *
test_mcache_new( fd_wksp_t * wksp,
                 ulong       depth ) {
  void * mem = fd_wksp_alloc_laddr( wksp, fd_mcache_align(), fd_mcache_footprint( depth, 0UL ), 1UL );
  FD_TEST( mem );
  fd_frag_meta_t * mcache = fd_mcache_join( fd_mcache_new( mem, depth, 0UL, 0UL ) );
  FD_TEST( mcache );
  return mcache;
}

static fd_pack_vclock_t
test_deps( uint execle0,
           uint execle1,
           uint pack_poh ) {
  /* Entries past the live ones are never read, fill them with junk. */
  fd_pack_vclock_t deps;
  fd_memset( &deps, 0xA5, sizeof(deps) );
  deps.execle[ 0 ] = execle0;
  deps.execle[ 1 ] = execle1;
  deps.pack_poh    = pack_poh;
  return deps;
}

/* Counters wrap, so readiness must compare through the signed
   difference. */

static void
test_deps_wrap( void ) {
  fd_pack_vclock_t seen = test_deps( 0xFFFFFFFEU, 0U, 0U );
  fd_pack_vclock_t deps = test_deps( 1U,          0U, 0U ); /* 3 frags ahead, across the wrap */
  FD_TEST( !fd_pack_vclock_covers( &seen, &deps, 2UL ) );
  seen = test_deps( 1U,          0U, 0U );
  deps = test_deps( 0xFFFFFFFFU, 0U, 0U ); /* 2 frags behind, across the wrap */
  FD_TEST( fd_pack_vclock_covers( &seen, &deps, 2UL ) );
  FD_TEST( fd_pack_vclock_admit( &seen, &deps, 0UL, 2UL ) );
  FD_TEST( seen.execle[ 0 ]==2U );

  /* A pack_poh frag waits for its pack_idx frags, counted across the
     wrap. */
  seen = test_deps( 0xFFFFFFFFU, 1U, 0U );
  FD_TEST( !fd_pack_vclock_admit_pack_poh( &seen, 1U, 2UL ) );
  FD_TEST( fd_pack_vclock_admit_pack_poh( &seen, 0U, 2UL ) );
  FD_TEST( seen.pack_poh==1U );

  /* fd_pack_vclock_copy copies the live entries only. */
  fd_pack_vclock_t dst;
  fd_memset( &dst, 0, sizeof(dst) );
  fd_pack_vclock_copy( &dst, &deps, 2UL );
  FD_TEST( dst.pack_poh==0U && dst.execle[ 0 ]==0xFFFFFFFFU );
  FD_TEST( dst.execle[ 1 ]==0U && dst.execle[ 2 ]==0U );
}

/* test_microblock sends Motor a microblock with one executed txn on
   input link in_idx, of round round_id if it is not 0, and
   returns what returnable_frag returned. */

static int
test_microblock( fd_motor_tile_t *        ctx,
                 fd_stem_context_t *      stem,
                 ulong                    in_idx,
                 ulong                    slot,
                 uint                     pack_idx,
                 fd_pack_vclock_t const * deps,
                 uint                     round_id ) {
  ulong chunk = ctx->in[ in_idx ].chunk0;
  fd_txn_p_t * txn = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
  fd_memset( txn, 0, sizeof(*txn) );
  txn->flags      = FD_TXN_P_FLAGS_EXECUTE_SUCCESS;
  txn->payload_sz = FD_TXN_SIGNATURE_SZ;
  fd_microblock_trailer_t * trailer = (fd_microblock_trailer_t *)(txn+1);
  fd_memset( trailer, 0, sizeof(*trailer) );
  trailer->deps     = *deps;
  trailer->round_id = round_id;
  ulong sig = fd_disco_execle_sig( slot, pack_idx );
  FD_TEST( !before_frag( ctx, in_idx, 0UL, sig ) );
  return returnable_frag( ctx, in_idx, 0UL, sig, chunk, sizeof(*txn)+sizeof(*trailer), 0UL, 0UL, 0UL, stem );
}

/* test_flush sends Motor pack's request to flush the shreds after the
   cnt microblocks of round round_id.  Its payload goes in the chunk
   after the one done_packing uses. */

static void
test_flush( fd_motor_tile_t *   ctx,
            fd_stem_context_t * stem,
            uint                round_id,
            uint                cnt ) {
  ulong chunk = fd_dcache_compact_next( ctx->in[1].chunk0, sizeof(fd_done_packing_t), ctx->in[1].chunk0, ctx->in[1].wmark );
  FD_TEST( chunk!=ctx->in[1].chunk0 );
  fd_pack_flush_t * flush = fd_chunk_to_laddr( ctx->in[1].mem, chunk );
  flush->round_id = round_id;
  flush->cnt      = cnt;
  FD_TEST( !before_frag( ctx, 1UL, 0UL, FD_PACK_MSG_FLUSH ) );
  FD_TEST( !returnable_frag( ctx, 1UL, 0UL, FD_PACK_MSG_FLUSH, chunk, sizeof(*flush), 0UL, 0UL, 0UL, stem ) );
}

/* Pack reads replay_out and Motor replay_slot, independently.
   Exercise work that reaches Motor before its leader notice, then
   retry after the notice.  Then check that microblocks are held only
   behind the frags pack says they depend on. */

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_deps_wrap();
  fd_wksp_t * wksp = fd_wksp_new_anonymous( FD_SHMEM_NORMAL_PAGE_SZ, 4096UL, fd_shmem_cpu_idx( 0UL ), "motor_test", 0UL );
  FD_TEST( wksp );

  ulong const depth = 16UL;
  static fd_topo_t topo[1];
  fd_topo_tile_t * tile = topo->tiles;
  topo->workspaces[0].wksp = wksp;
  FD_TEST( fd_pod_new( topo->props, sizeof(topo->props) ) );

  void * scratch = fd_wksp_alloc_laddr( wksp, scratch_align(), scratch_footprint( tile ), 1UL );
  FD_TEST( scratch );
  fd_memset( scratch, 0xA5, scratch_footprint( tile ) );
  topo->objs[0].offset = fd_wksp_gaddr( wksp, scratch );

  /* Two execle tiles: input links 0 and 3. */
  char const * names[6] = { "execle_poh", "pack_poh", "replay_slot", "execle_poh", "poh_shred", "poh_replay" };
  ulong const mtus[6] = { FD_EXECLE_POH_MTU, sizeof(fd_done_packing_t), sizeof(fd_replay_message_t),
                         FD_EXECLE_POH_MTU, FD_POH_SHRED_MTU, sizeof(fd_poh_leader_slot_ended_t) };
  for( ulong i=0UL; i<6UL; i++ ) {
    fd_topo_link_t * link = topo->links+i;
    fd_cstr_ncpy( link->name, names[i], sizeof(link->name) );
    link->kind_id       = fd_ulong_if( i==3UL, 1UL, 0UL );
    link->mtu           = mtus[i];
    link->dcache_obj_id = i+1UL;
    link->dcache        = test_dcache_new( wksp, depth, mtus[i] );
    topo->objs[i+1UL].id = i+1UL;
    if( i<4UL ) tile->in_link_id[i] = i;
    else        tile->out_link_id[i-4UL] = i;
  }
  tile->in_cnt  = 4UL;
  tile->out_cnt = 2UL;

  /* The topology provides the leader timing tables. */
  ulong const timing_table_max = 4UL;
  void * tables = fd_wksp_alloc_laddr( wksp, alignof(fd_leader_txn_timing_table_t), FD_LEADER_TXN_TIMING_TABLE_CNT*fd_leader_txn_timing_table_footprint( timing_table_max ), 1UL );
  FD_TEST( tables );
  topo->objs[7].id     = 7UL;
  topo->objs[7].offset = fd_wksp_gaddr( wksp, tables );
  FD_TEST( fd_pod_insertf_ulong( topo->props, 7UL, "ldr_tt" ) );
  tile->motor.max_txn_per_slot = timing_table_max;

  unprivileged_init( topo, tile );
  fd_motor_tile_t * ctx = scratch;
  FD_TEST( ctx->slot==ULONG_MAX && ctx->execle_cnt==2UL );
  FD_TEST( ctx->in_execle_idx[0]==0UL && ctx->in_execle_idx[3]==1UL );
  FD_TEST( !ctx->seen.pack_poh );
  FD_TEST( !ctx->round_id && !ctx->round_cnt && !ctx->flush_round_id && !ctx->flush_cnt ); /* PEBBLE */
  for( ulong i=0UL; i<FD_PACK_MAX_EXECLE_TILES; i++ ) FD_TEST( !ctx->seen.execle[ i ] );

  fd_frag_meta_t * mcaches[2] = { test_mcache_new( wksp, depth ), test_mcache_new( wksp, depth ) };
  ulong seqs[2]             = { 0UL, 0UL };
  ulong depths[2]           = { depth, depth };
  int out_reliable[2]       = { 0, 0 };
  fd_stem_context_t stem[1] = {{ .mcaches=mcaches, .seqs=seqs, .depths=depths, .out_reliable=out_reliable }};

  ulong execle_chunk = ctx->in[0].chunk0;
  ulong pack_chunk   = ctx->in[1].chunk0;
  ulong replay_chunk = ctx->in[2].chunk0;
  fd_txn_p_t * txn          = fd_chunk_to_laddr( wksp, execle_chunk );
  fd_done_packing_t * done   = fd_chunk_to_laddr( wksp, pack_chunk );
  void * replay_frag        = fd_chunk_to_laddr( wksp, replay_chunk );

  /* Slot zero must also wait for the first leader notice. */
  FD_TEST( before_frag( ctx, 0UL, 0UL, fd_disco_execle_sig( 0UL, 0UL ) )==-1 );
  FD_TEST( before_frag( ctx, 1UL, 0UL, fd_disco_execle_sig( 0UL, 0UL ) )==-1 );
  FD_TEST( before_frag( ctx, 1UL, 0UL, FD_PACK_MSG_FLUSH )==-1 ); /* PEBBLE */

  uint pack_idx = 0U;
  for( ulong slot=1UL; slot<=2UL; slot++ ) {
    uint e0 = ctx->seen.execle[ 0 ];
    uint e1 = ctx->seen.execle[ 1 ];
    uint pk = ctx->seen.pack_poh;
    uint round_b = (uint)( 2UL*slot+5UL ); /* PEBBLE */
    uint round_c = round_b+1U;

    FD_TEST( before_frag( ctx, 0UL, 0UL, fd_disco_execle_sig( slot, pack_idx ) )==-1 );
    FD_TEST( before_frag( ctx, 1UL, 0UL, fd_disco_execle_sig( slot, pack_idx ) )==-1 );
    FD_TEST( before_frag( ctx, 1UL, 0UL, FD_PACK_MSG_DONE_DRAINING )==1 );

    /* The leader notice carries the parent: the header names it, the
       first entry batch chains to its last FEC set, and its blockhash
       seeds the PoH hash. */
    fd_became_leader_t * leader = replay_frag;
    fd_memset( leader, 0, sizeof(*leader) );
    leader->slot        = slot;
    leader->parent_slot = slot-1UL;
    fd_memset( leader->parent_cmr.uc,       (int)( 0x10UL+slot ), sizeof(fd_hash_t) );
    fd_memset( leader->parent_dmr.uc,       (int)( 0x20UL+slot ), sizeof(fd_hash_t) );
    fd_memset( leader->parent_blockhash.uc, (int)( 0x30UL+slot ), sizeof(fd_hash_t) );
    FD_TEST( !returnable_frag( ctx, 2UL, 0UL, REPLAY_SIG_BECAME_LEADER, replay_chunk, sizeof(*leader), 0UL, 0UL, 0UL, stem ) );
    FD_TEST( ctx->slot==slot );
    FD_TEST( ctx->parent_slot==slot-1UL );
    FD_TEST( fd_hash_eq( &ctx->poh_hash, &leader->parent_blockhash ) );
    ulong s0 = seqs[0];
    ulong s1 = seqs[1];
    fd_frag_meta_t const *        header_frag = mcaches[0] + fd_mcache_line_idx( s0-1UL, depth );
    fd_entry_batch_meta_t const * header_meta = fd_chunk_to_laddr_const( wksp, header_frag->chunk );
    FD_TEST( header_meta->parent_offset==1UL && header_meta->parent_block_id_valid );
    FD_TEST( !memcmp( header_meta->parent_block_id, leader->parent_cmr.uc, sizeof(fd_hash_t) ) );
    fd_block_marker_t header[1];
    FD_TEST( fd_block_marker_de( header, (uchar const *)( header_meta+1 ), header_frag->sz-sizeof(fd_entry_batch_meta_t) )==FD_BLOCK_MARKER_DE_SUCCESS );
    FD_TEST( header->kind==FD_BLOCK_MARKER_KIND_HEADER && header->header.parent_slot==slot-1UL );
    FD_TEST( fd_hash_eq( &header->header.parent_block_id, &leader->parent_dmr ) );

    /* Stale work is counted without being processed. */
    ulong stale_sig = fd_disco_execle_sig( slot-1UL, pack_idx );
    FD_TEST( !before_frag( ctx, 1UL, 0UL, stale_sig ) );
    fd_memset( done, 0, sizeof(*done) );
    FD_TEST( !returnable_frag( ctx, 1UL, 0UL, stale_sig, pack_chunk, sizeof(*done), 0UL, 0UL, 0UL, stem ) );
    FD_TEST( ctx->seen.pack_poh==pk+1U && seqs[0]==s0 && seqs[1]==s1 );
    pack_idx++;
    pk++;

    /* Pack schedules A on execle 0, then B on execle 1 while A is still
       executing, so B does not depend on A.  Once A completes, pack
       schedules C on execle 1, which depends on A (and B). */
    fd_pack_vclock_t deps_a = test_deps( e0,     e1,     pk );
    fd_pack_vclock_t deps_b = test_deps( e0,     e1,     pk );
    fd_pack_vclock_t deps_c = test_deps( e0+1U,  e1+1U,  pk );
    uint idx_a = pack_idx;
    uint idx_b = pack_idx+1U;
    uint idx_c = pack_idx+2U;
    uint idx_d = pack_idx+3U;
    pack_idx += 4U;

    /* done_packing waits for every microblock of the slot. */
    ulong done_sig = fd_disco_execle_sig( slot, idx_d );
    fd_memset( done, 0, sizeof(*done) );
    done->end_slot_reason     = FD_PACK_END_SLOT_REASON_TIME;
    done->microblocks_in_slot = 3UL;
    FD_TEST( !before_frag( ctx, 1UL, 0UL, done_sig ) );
    FD_TEST( returnable_frag( ctx, 1UL, 0UL, done_sig, pack_chunk, sizeof(*done), 0UL, 0UL, 0UL, stem )==1 );
    FD_TEST( ctx->seen.pack_poh==pk && seqs[1]==s1 );

    /* PEBBLE: B and C are the only microblocks of rounds round_b and
       round_c, A was scheduled between rounds.  Pack asks to flush
       round_b before Motor received B: the request goes with B's
       entry. */
    test_flush( ctx, stem, round_b, 1U );
    FD_TEST( seqs[0]==s0 );

    /* B overtakes A, which is still executing. */
    FD_TEST( !test_microblock( ctx, stem, 3UL, slot, idx_b, &deps_b, round_b ) );
    FD_TEST( ctx->seen.execle[ 1 ]==e1+1U && seqs[0]==s0+1UL );
    fd_entry_batch_meta_t const * b_meta = fd_chunk_to_laddr_const( wksp, mcaches[0][ fd_mcache_line_idx( seqs[0]-1UL, depth ) ].chunk );
    FD_TEST( b_meta->round_id==round_b );
    FD_TEST( mcaches[0][ fd_mcache_line_idx( seqs[0]-1UL, depth ) ].sz>sizeof(fd_entry_batch_meta_t) );

    /* C is held until A is processed. */
    FD_TEST( test_microblock( ctx, stem, 3UL, slot, idx_c, &deps_c, round_c )==1 );
    FD_TEST( ctx->seen.execle[ 1 ]==e1+1U && seqs[0]==s0+1UL );
    FD_TEST( !test_microblock( ctx, stem, 0UL, slot, idx_a, &deps_a, 0U ) );
    FD_TEST( ctx->seen.execle[ 0 ]==e0+1U && seqs[0]==s0+2UL );
    fd_entry_batch_meta_t const * a_meta = fd_chunk_to_laddr_const( wksp, mcaches[0][ fd_mcache_line_idx( seqs[0]-1UL, depth ) ].chunk );
    FD_TEST( !a_meta->round_id );
    FD_TEST( !test_microblock( ctx, stem, 3UL, slot, idx_c, &deps_c, round_c ) );
    FD_TEST( ctx->seen.execle[ 1 ]==e1+2U && seqs[0]==s0+3UL );
    fd_entry_batch_meta_t const * c_meta = fd_chunk_to_laddr_const( wksp, mcaches[0][ fd_mcache_line_idx( seqs[0]-1UL, depth ) ].chunk );
    FD_TEST( !c_meta->round_id );

    /* PEBBLE: the flush of round_c is requested once Motor already
       received C: a bare flush, an entry with no transaction. */
    test_flush( ctx, stem, round_c, 1U );
    FD_TEST( seqs[0]==s0+4UL );
    fd_frag_meta_t const *        bare_frag = mcaches[0] + fd_mcache_line_idx( seqs[0]-1UL, depth );
    fd_entry_batch_meta_t const * bare_meta = fd_chunk_to_laddr_const( wksp, bare_frag->chunk );
    FD_TEST( bare_frag->sz==sizeof(fd_entry_batch_meta_t) );
    FD_TEST( bare_meta->round_id==round_c && !bare_meta->block_complete );

    /* The transactions' timing records name the execle tile whose link
       each microblock came in on. */
    fd_leader_txn_timing_table_t const * table = fd_leader_txn_timing_table_const( tables, ctx->timing_table_idx, timing_table_max );
    FD_TEST( table->slot==slot && table->cnt==3UL );
    FD_TEST( table->rec[ 0 ].exec_tile_idx==1 && table->rec[ 1 ].exec_tile_idx==0 && table->rec[ 2 ].exec_tile_idx==1 );

    FD_TEST( !returnable_frag( ctx, 1UL, 0UL, done_sig, pack_chunk, sizeof(*done), 0UL, 0UL, 0UL, stem ) );
    FD_TEST( ctx->seen.pack_poh==pk+1U && seqs[1]==s1+1UL );
    fd_poh_leader_slot_ended_t const * ended = fd_chunk_to_laddr_const( wksp, mcaches[1][ seqs[1]-1UL ].chunk );
    FD_TEST( ended->completed && ended->slot==slot && ended->microblock_count==3UL );

    fd_replay_leader_footer_t * footer = replay_frag;
    fd_memset( footer, 0, sizeof(*footer) );
    footer->slot = slot;
    FD_TEST( !returnable_frag( ctx, 2UL, 0UL, REPLAY_SIG_LEADER_FOOTER, replay_chunk, sizeof(*footer), 0UL, 0UL, 0UL, stem ) );
    FD_TEST( seqs[0]==s0+6UL && seqs[1]==s1+1UL );
    fd_entry_batch_meta_t const * meta = fd_chunk_to_laddr_const( wksp, mcaches[0][ seqs[0]-1UL ].chunk );
    FD_TEST( meta->block_complete==1 );
  }

  /* Fast leader handover: a slot pack gave up (its optimistic parent
     never confirmed) ends with no alpentick, reported aborted. */
  {
    ulong slot = 3UL;
    fd_became_leader_t * leader = replay_frag;
    fd_memset( leader, 0, sizeof(*leader) );
    leader->slot        = slot;
    leader->parent_slot = 2UL;
    fd_memset( leader->parent_blockhash.uc, 0x33, sizeof(fd_hash_t) );
    FD_TEST( !returnable_frag( ctx, 2UL, 0UL, REPLAY_SIG_BECAME_LEADER, replay_chunk, sizeof(*leader), 0UL, 0UL, 0UL, stem ) );
    fd_hash_t poh0 = ctx->poh_hash;

    uint  pack_idx = fd_pack_vclock_total( &ctx->seen, ctx->execle_cnt );
    ulong rseq0    = seqs[1];
    fd_memset( done, 0, sizeof(*done) );
    done->end_slot_reason = FD_PACK_END_SLOT_REASON_ABANDONED;
    FD_TEST( !returnable_frag( ctx, 1UL, 0UL, fd_disco_execle_sig( slot, pack_idx ), pack_chunk, sizeof(*done), 0UL, 0UL, 0UL, stem ) );
    FD_TEST( seqs[1]==rseq0+1UL );
    FD_TEST( !memcmp( ctx->poh_hash.uc, poh0.uc, sizeof(fd_hash_t) ) ); /* no alpentick */
    fd_poh_leader_slot_ended_t const * ended = fd_chunk_to_laddr_const( wksp, mcaches[1][ fd_mcache_line_idx( rseq0, depth ) ].chunk );
    FD_TEST( !ended->completed && ended->slot==slot && ended->pack_end_reason==FD_PACK_END_SLOT_REASON_ABANDONED );
  }

  /* Fast leader handover, sad path: our slot switches parent.  Pack's
     PACK_UPDATE_PARENT, after the old bank's last microblock, makes motor
     send the UpdateParent marker naming the new parent as a batch of
     its own, with the header's parent offset, and tell replay the old
     bank is drained. */
  {
    ulong slot = 4UL;
    fd_became_leader_t * leader = replay_frag;
    fd_memset( leader, 0, sizeof(*leader) );
    leader->slot        = slot;
    leader->parent_slot = 3UL;
    leader->bank_seq    = 40UL;
    fd_memset( leader->parent_blockhash.uc, 0x44, sizeof(fd_hash_t) );
    ulong sseq0 = seqs[0];
    FD_TEST( !returnable_frag( ctx, 2UL, 0UL, REPLAY_SIG_BECAME_LEADER, replay_chunk, sizeof(*leader), 0UL, 0UL, 0UL, stem ) );
    FD_TEST( seqs[0]==sseq0+1UL ); /* the header */

    /* An old bank microblock goes into the prefix. */
    uint pack_idx = fd_pack_vclock_total( &ctx->seen, ctx->execle_cnt );
    fd_memset( txn, 0, sizeof(*txn) );
    txn->flags      = FD_TXN_P_FLAGS_EXECUTE_SUCCESS;
    txn->payload_sz = FD_TXN_SIGNATURE_SZ;
    fd_microblock_trailer_t * trailer = (fd_microblock_trailer_t *)(txn+1);
    fd_memset( trailer, 0, sizeof(*trailer) );
    trailer->bank_seq = 40UL;
    trailer->deps     = ctx->seen;
    ulong prefix_sig  = fd_disco_execle_sig( slot, pack_idx );
    pack_idx++;

    ulong rseq0 = seqs[1];
    fd_pack_update_parent_t * drained = (fd_pack_update_parent_t *)done;
    fd_memset( drained, 0, sizeof(*drained) );
    drained->slot        = slot;
    drained->parent_slot = 1UL;
    fd_memset( drained->parent_dmr, 0x55, sizeof(fd_hash_t) );
    drained->bank_idx    = 7UL;
    drained->bank_seq    = 40UL;
    uint  pk          = ctx->seen.pack_poh;
    ulong drained_sig = fd_disco_execle_sig( slot, pack_idx );
    /* It waits for the old bank's microblock. */
    FD_TEST( returnable_frag( ctx, 1UL, 0UL, drained_sig, pack_chunk, sizeof(*drained), 0UL, 0UL, 0UL, stem )==1 );
    FD_TEST( !ctx->parent_updating && seqs[0]==sseq0+1UL && seqs[1]==rseq0 );
    FD_TEST( !returnable_frag( ctx, 0UL, 0UL, prefix_sig, execle_chunk, sizeof(*txn)+sizeof(*trailer), 0UL, 0UL, 0UL, stem ) );
    FD_TEST( seqs[0]==sseq0+2UL );
    FD_TEST( !returnable_frag( ctx, 1UL, 0UL, drained_sig, pack_chunk, sizeof(*drained), 0UL, 0UL, 0UL, stem ) );
    FD_TEST( ctx->seen.pack_poh==pk+1U );

    FD_TEST( seqs[0]==sseq0+3UL );
    fd_frag_meta_t const *        mfrag = mcaches[0] + fd_mcache_line_idx( sseq0+2UL, depth );
    fd_entry_batch_meta_t const * mmeta = fd_chunk_to_laddr_const( wksp, mfrag->chunk );
    FD_TEST( mmeta->block_complete==-1 && mmeta->parent_offset==1UL );
    fd_block_marker_t marker[1];
    FD_TEST( fd_block_marker_de( marker, (uchar const *)( mmeta+1 ), mfrag->sz-sizeof(fd_entry_batch_meta_t) )==FD_BLOCK_MARKER_DE_SUCCESS );
    FD_TEST( marker->kind==FD_BLOCK_MARKER_KIND_UPDATE_PARENT && marker->update_parent.new_parent_slot==1UL );
    FD_TEST( !memcmp( marker->update_parent.new_parent_block_id.uc, drained->parent_dmr, sizeof(fd_hash_t) ) );

    FD_TEST( seqs[1]==rseq0+1UL );
    fd_frag_meta_t const * rfrag = mcaches[1] + fd_mcache_line_idx( rseq0, depth );
    FD_TEST( rfrag->sig==FD_POH_SIG_PREFIX_DRAINED && rfrag->sz==sizeof(fd_motor_prefix_drained_t) );
    fd_motor_prefix_drained_t const * report = fd_chunk_to_laddr_const( wksp, rfrag->chunk );
    FD_TEST( report->slot==slot && report->bank_idx==7UL && report->bank_seq==40UL );
    FD_TEST( ctx->parent_updating );
    pack_idx++;

    /* The new bank's microblock waits for the resume, which pack sent
       before it. */
    fd_pack_vclock_t new_deps = test_deps( ctx->seen.execle[ 0 ], ctx->seen.execle[ 1 ], pk+2U );
    FD_TEST( test_microblock( ctx, stem, 3UL, slot, pack_idx+1U, &new_deps, 0U )==1 );
    FD_TEST( ctx->parent_updating && seqs[0]==sseq0+3UL );

    /* resume: the new bank's entries chain from the new parent's
       alpentick, and its microblocks go after the marker. */
    fd_pack_resume_t * resume = (fd_pack_resume_t *)done;
    fd_memset( resume, 0, sizeof(*resume) );
    resume->slot = slot;
    fd_memset( resume->parent_blockhash, 0x66, sizeof(fd_hash_t) );
    FD_TEST( !returnable_frag( ctx, 1UL, 0UL, fd_disco_execle_sig( slot, pack_idx ), pack_chunk, sizeof(*resume), 0UL, 0UL, 0UL, stem ) );
    FD_TEST( !memcmp( ctx->poh_hash.uc, resume->parent_blockhash, sizeof(fd_hash_t) ) );
    FD_TEST( !ctx->parent_updating );
    FD_TEST( seqs[0]==sseq0+3UL && seqs[1]==rseq0+1UL ); /* nothing published */
    pack_idx++;

    fd_hash_t poh_before = ctx->poh_hash;
    FD_TEST( !test_microblock( ctx, stem, 3UL, slot, pack_idx, &new_deps, 0U ) );
    FD_TEST( seqs[0]==sseq0+4UL );
    fd_entry_batch_meta_t const * emeta = fd_chunk_to_laddr_const( wksp, mcaches[0][ fd_mcache_line_idx( sseq0+3UL, depth ) ].chunk );
    fd_entry_batch_header_t const * entry = (fd_entry_batch_header_t const *)( emeta+1 );
    uchar data[ 64 ]; fd_hash_t expect;
    memcpy( data,      poh_before.uc,  sizeof(fd_hash_t) );
    memcpy( data+32UL, trailer->hash, sizeof(fd_hash_t) );
    fd_sha256_hash( data, sizeof(data), expect.uc );
    FD_TEST( !memcmp( entry->hash, expect.uc, sizeof(fd_hash_t) ) );
  }

  /* The window is skipped while our slot switches parent.  Pack still
     sends PACK_UPDATE_PARENT, so the marker goes out and replay releases the
     old bank, then ends the slot as abandoned without resuming: no
     alpentick, and replay sees it aborted. */
  {
    ulong slot = 8UL;
    fd_became_leader_t * leader = replay_frag;
    fd_memset( leader, 0, sizeof(*leader) );
    leader->slot        = slot;
    leader->parent_slot = 7UL;
    fd_memset( leader->parent_blockhash.uc, 0x77, sizeof(fd_hash_t) );
    FD_TEST( !returnable_frag( ctx, 2UL, 0UL, REPLAY_SIG_BECAME_LEADER, replay_chunk, sizeof(*leader), 0UL, 0UL, 0UL, stem ) );

    uint pack_idx = fd_pack_vclock_total( &ctx->seen, ctx->execle_cnt );
    fd_pack_update_parent_t * drained = (fd_pack_update_parent_t *)done;
    fd_memset( drained, 0, sizeof(*drained) );
    drained->slot        = slot;
    drained->parent_slot = 6UL;
    drained->bank_idx    = 9UL;
    drained->bank_seq    = 50UL;
    ulong sseq0 = seqs[0];
    ulong rseq0 = seqs[1];
    FD_TEST( !returnable_frag( ctx, 1UL, 0UL, fd_disco_execle_sig( slot, pack_idx ), pack_chunk, sizeof(*drained), 0UL, 0UL, 0UL, stem ) );
    FD_TEST( ctx->parent_updating && seqs[0]==sseq0+1UL && seqs[1]==rseq0+1UL ); /* the marker, the drain report */
    pack_idx++;

    fd_hash_t poh0 = ctx->poh_hash;
    fd_memset( done, 0, sizeof(*done) );
    done->end_slot_reason = FD_PACK_END_SLOT_REASON_ABANDONED;
    FD_TEST( !returnable_frag( ctx, 1UL, 0UL, fd_disco_execle_sig( slot, pack_idx ), pack_chunk, sizeof(*done), 0UL, 0UL, 0UL, stem ) );
    FD_TEST( !ctx->parent_updating );
    FD_TEST( !memcmp( ctx->poh_hash.uc, poh0.uc, sizeof(fd_hash_t) ) ); /* no alpentick */
    FD_TEST( seqs[0]==sseq0+1UL && seqs[1]==rseq0+2UL );
    fd_poh_leader_slot_ended_t const * ended = fd_chunk_to_laddr_const( wksp, mcaches[1][ fd_mcache_line_idx( rseq0+1UL, depth ) ].chunk );
    FD_TEST( !ended->completed && ended->slot==slot && ended->pack_end_reason==FD_PACK_END_SLOT_REASON_ABANDONED );
  }

  /* PEBBLE: a flush request is for a round, not a slot.  Between leader
     slots, one for the next slot is processed at once, however far that
     slot is, and waits for the last microblock of its round, which
     waits for the leader notice. */
  FD_TEST( ctx->slot==8UL && ctx->round_id==10U && !ctx->flush_round_id );
  pack_idx   = fd_pack_vclock_total( &ctx->seen, ctx->execle_cnt );
  ulong slot = 8UL+0x10000UL;
  ulong s0   = seqs[0];
  fd_pack_vclock_t deps = test_deps( ctx->seen.execle[ 0 ], ctx->seen.execle[ 1 ], ctx->seen.pack_poh );
  test_flush( ctx, stem, 11U, 1U );
  FD_TEST( ctx->flush_round_id==11U && ctx->flush_cnt==1U && seqs[0]==s0 );
  FD_TEST( before_frag( ctx, 0UL, 0UL, fd_disco_execle_sig( slot, pack_idx ) )==-1 );

  fd_became_leader_t * leader = replay_frag;
  fd_memset( leader, 0, sizeof(*leader) );
  leader->slot        = slot;
  leader->parent_slot = slot-1UL;
  FD_TEST( !returnable_frag( ctx, 2UL, 0UL, REPLAY_SIG_BECAME_LEADER, replay_chunk, sizeof(*leader), 0UL, 0UL, 0UL, stem ) );
  FD_TEST( ctx->slot==slot && seqs[0]==s0+1UL );
  FD_TEST( !test_microblock( ctx, stem, 0UL, slot, pack_idx, &deps, 11U ) );
  FD_TEST( seqs[0]==s0+2UL && !ctx->flush_round_id );
  fd_entry_batch_meta_t const * meta = fd_chunk_to_laddr_const( wksp, mcaches[0][ fd_mcache_line_idx( seqs[0]-1UL, depth ) ].chunk );
  FD_TEST( meta->round_id==11U );

  /* PEBBLE: a flush request for a round Motor already left (pack
     stopped waiting for it) goes out at once, bare. */
  test_flush( ctx, stem, 10U, 1U );
  FD_TEST( seqs[0]==s0+3UL );
  fd_frag_meta_t const *        late_frag = mcaches[0] + fd_mcache_line_idx( seqs[0]-1UL, depth );
  fd_entry_batch_meta_t const * late_meta = fd_chunk_to_laddr_const( wksp, late_frag->chunk );
  FD_TEST( late_frag->sz==sizeof(fd_entry_batch_meta_t) && late_meta->round_id==10U );

  fd_wksp_delete_anonymous( wksp );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
