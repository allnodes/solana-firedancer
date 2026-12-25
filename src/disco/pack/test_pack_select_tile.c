#include "../tiles.h"
#include "fd_pebble.h"

/* Checks that fd_tile_pack runs fd_pebble_tile.c for the pebble
   strategy only, and that it forwards every callback the two tiles
   have. */

extern fd_topo_run_tile_t fd_tile_pack;
extern fd_topo_run_tile_t fd_tile_pack_stock;
extern fd_topo_run_tile_t fd_tile_pack_pebble;

/* check_forwarded fails if impl sets a field that fd_tile_pack leaves
   out, such as one a new upstream version adds to its tile. */

static void
check_forwarded( fd_topo_run_tile_t const * impl ) {
  FD_TEST( !strcmp( impl->name, fd_tile_pack.name ) );
  fd_topo_run_tile_t rest[1];
  memcpy( rest, impl, sizeof(fd_topo_run_tile_t) );
#define FORWARDED( field ) do { FD_TEST( rest->field && fd_tile_pack.field ); rest->field = NULL; } while(0)
  FORWARDED( name                     );
  FORWARDED( populate_allowed_seccomp );
  FORWARDED( populate_allowed_fds     );
  FORWARDED( scratch_align            );
  FORWARDED( scratch_footprint        );
  FORWARDED( privileged_init          );
  FORWARDED( unprivileged_init        );
  FORWARDED( run                      );
#undef FORWARDED
  for( ulong i=0UL; i<sizeof(fd_topo_run_tile_t); i++ ) FD_TEST( !((uchar const *)rest)[ i ] );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  check_forwarded( &fd_tile_pack_stock  );
  check_forwarded( &fd_tile_pack_pebble );

  static fd_topo_tile_t tile[1];
  tile->pack.max_pending_transactions = 1024UL;
  tile->pack.execle_tile_count        = 2UL;
  tile->pack.max_cost_per_block       = 100000000UL;
  tile->pack.max_shreds_per_block     = FD_SHRED_BLK_MAX;

  ulong stock  = fd_tile_pack_stock .scratch_footprint( tile );
  ulong pebble = fd_tile_pack_pebble.scratch_footprint( tile );
  FD_TEST( stock!=pebble ); /* or the checks below prove nothing */
  for( int strategy=0; strategy<FD_PACK_STRATEGY_PEBBLE; strategy++ ) {
    tile->pack.schedule_strategy = strategy;
    FD_TEST( fd_tile_pack.scratch_footprint( tile )==stock );
  }
  tile->pack.schedule_strategy = FD_PACK_STRATEGY_PEBBLE;
  FD_TEST( fd_tile_pack.scratch_footprint( tile )==pebble );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
