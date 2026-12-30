#ifndef HEADER_fd_src_disco_shred_fd_pebble_shred_batch_h
#define HEADER_fd_src_disco_shred_fd_pebble_shred_batch_h

/* How the shred tile batches a block, and what pack can put in it, with
   schedule_strategy "pebble".  See fd_shred_batch.h for the other
   strategies. */

#include "fd_shred_batch.h"

/* The watermark is 1 FEC set instead of FD_SHRED_BATCH_FEC_SETS_WMARK,
   so that a batch is sent as soon as possible.  A batch then needs at
   most 1+2 FEC sets, within FD_SHRED_BATCH_FEC_SETS_MAX, which every
   buffer and pool is sized from. */
#define FD_PEBBLE_SHRED_BATCH_FEC_SETS_WMARK ( 1UL )
#define FD_PEBBLE_SHRED_BATCH_WMARK_CHAINED  ( FD_PEBBLE_SHRED_BATCH_FEC_SETS_WMARK * FD_SHREDDER_CHAINED_FEC_SET_PAYLOAD_SZ - 8UL )
FD_STATIC_ASSERT( FD_PEBBLE_SHRED_BATCH_FEC_SETS_WMARK<=FD_SHRED_BATCH_FEC_SETS_WMARK, pebble_wmark );
FD_STATIC_ASSERT( FD_PEBBLE_SHRED_BATCH_WMARK_CHAINED > FD_POH_SHRED_MTU,              pebble_wmark );

/* fd_pebble_shred_batch_data_left returns how many more entry bytes
   pack can emit in a slot without producing more than
   slot_max_data_shreds, with a watermark of wmark_fec_cnt FEC sets,
   once data_shreds_used data shreds of the slot have been produced.
   All of them must belong to closed batches, with no entry waiting in
   the pending one.  max_microblock_sz is as in
   fd_shred_batch_pack_data_max.

   What the shreds produced hold no longer matters.  The rest of the
   block is counted at the worst case, as fd_shred_batch_pack_data_max
   does for the whole of it: each batch left holds min_batch entry
   bytes, except the last one, and 2 FEC sets are reserved.  The first
   batch is among the FEC sets used as soon as there is one, so with no
   shred used, or the first FEC set only, this is the budget of the
   whole slot: fd_shred_batch_pack_data_max for its watermark.
   Returns 0 if the shreds left cannot cover the reserved FEC sets. */
FD_FN_CONST static inline ulong
fd_pebble_shred_batch_data_left( ulong wmark_fec_cnt,
                                 ulong slot_max_data_shreds,
                                 ulong max_microblock_sz,
                                 ulong data_shreds_used ) {
  ulong const C     = FD_SHREDDER_CHAINED_FEC_SET_PAYLOAD_SZ;
  ulong const wmark = wmark_fec_cnt*C - 8UL;

  if( FD_UNLIKELY( max_microblock_sz>=wmark ) ) return 0UL;

  ulong fec_set_cnt         = slot_max_data_shreds / FD_FEC_SHRED_CNT;
  ulong first_batch_fec_cnt = ( 8UL + max_microblock_sz + C - 1UL ) / C;
  ulong last_batch_fec_cnt  = ( wmark + 8UL + max_microblock_sz + C - 1UL ) / C;
  ulong used_fec_cnt        = fd_ulong_max( data_shreds_used/FD_FEC_SHRED_CNT + (ulong)!!(data_shreds_used%FD_FEC_SHRED_CNT), first_batch_fec_cnt );
  if( FD_UNLIKELY( used_fec_cnt>fec_set_cnt || fec_set_cnt-used_fec_cnt<last_batch_fec_cnt+2UL ) ) return 0UL;

  ulong middle_batch_fec_cnt = fec_set_cnt - used_fec_cnt - last_batch_fec_cnt - 2UL;
  ulong min_batch            = wmark - max_microblock_sz;
  return ( middle_batch_fec_cnt / wmark_fec_cnt ) * min_batch;
}

/* fd_pebble_shred_batch_pack_data_left is
   fd_pebble_shred_batch_data_left with the watermark of Pebble, and
   fd_pebble_shred_batch_pack_data_max the budget of a whole slot. */
FD_FN_CONST static inline ulong
fd_pebble_shred_batch_pack_data_left( ulong slot_max_data_shreds,
                                      ulong max_microblock_sz,
                                      ulong data_shreds_used ) {
  return fd_pebble_shred_batch_data_left( FD_PEBBLE_SHRED_BATCH_FEC_SETS_WMARK, slot_max_data_shreds, max_microblock_sz, data_shreds_used );
}

FD_FN_CONST static inline ulong
fd_pebble_shred_batch_pack_data_max( ulong slot_max_data_shreds,
                                     ulong max_microblock_sz ) {
  return fd_pebble_shred_batch_pack_data_left( slot_max_data_shreds, max_microblock_sz, 0UL );
}

/* PEBBLE: fd_shred_batch_usage_t counts the bytes of the entries pack
   accounts in its data budget, as the shred tile batches them:
   closed_sz in the batches closed so far in the slot, pending_sz in
   the pending one.  Pack accounts the entries that carry transactions,
   for their whole size, header included.  It accounts neither the
   block markers nor the ticks, which the FEC sets
   fd_pebble_shred_batch_pack_data_max reserves cover.

   fd_shred_batch_usage_reset starts a slot.
   fd_shred_batch_usage_add counts the entry of entry_sz bytes at
   entry, which joins the pending batch.  is_marker is non-zero if it
   is a block marker instead of a fd_entry_batch_header_t followed by
   its transactions.  entry_sz may be 0 (no entry).
   fd_shred_batch_usage_close closes the pending batch. */
struct fd_shred_batch_usage {
  ulong closed_sz;
  ulong pending_sz;
};
typedef struct fd_shred_batch_usage fd_shred_batch_usage_t;

static inline void
fd_shred_batch_usage_reset( fd_shred_batch_usage_t * usage ) {
  usage->closed_sz  = 0UL;
  usage->pending_sz = 0UL;
}

static inline void
fd_shred_batch_usage_add( fd_shred_batch_usage_t * usage,
                          uchar const *            entry,
                          ulong                    entry_sz,
                          int                      is_marker ) {
  if( FD_UNLIKELY( is_marker || entry_sz<sizeof(fd_entry_batch_header_t) ) ) return;
  usage->pending_sz += fd_ulong_if( !!FD_LOAD( ulong, entry+offsetof(fd_entry_batch_header_t, txn_cnt) ), entry_sz, 0UL );
}

static inline void
fd_shred_batch_usage_close( fd_shred_batch_usage_t * usage ) {
  usage->closed_sz += usage->pending_sz;
  usage->pending_sz = 0UL;
}

#endif /* HEADER_fd_src_disco_shred_fd_pebble_shred_batch_h */
