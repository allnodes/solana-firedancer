#include "../tiles.h"
#include "fd_pebble.h"

/* The pack tile of the topology.  schedule_strategy chooses what it
   runs: fd_pebble_tile.c for "pebble", upstream's fd_pack_tile.c for
   the other strategies. */

extern fd_topo_run_tile_t fd_tile_pack_stock;
extern fd_topo_run_tile_t fd_tile_pack_pebble;

static inline fd_topo_run_tile_t const *
select_tile( fd_topo_tile_t const * tile ) {
  return tile->pack.schedule_strategy==FD_PACK_STRATEGY_PEBBLE ? &fd_tile_pack_pebble : &fd_tile_pack_stock;
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  return select_tile( tile )->populate_allowed_seccomp( topo, tile, out_cnt, out );
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  return select_tile( tile )->populate_allowed_fds( topo, tile, out_fds_cnt, out_fds );
}

static ulong
scratch_align( void ) {
  return fd_ulong_max( fd_tile_pack_stock.scratch_align(), fd_tile_pack_pebble.scratch_align() );
}

static ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  return select_tile( tile )->scratch_footprint( tile );
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  select_tile( tile )->privileged_init( topo, tile );
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  select_tile( tile )->unprivileged_init( topo, tile );
}

static void
run( fd_topo_t *      topo,
     fd_topo_tile_t * tile ) {
  select_tile( tile )->run( topo, tile );
}

fd_topo_run_tile_t fd_tile_pack = {
  .name                     = "pack",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = run,
};
