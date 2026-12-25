/* Checks that [tiles.pack.schedule_strategy] "pebble" builds the links
   and the shared objects of the Pebble scheduler, and that the other
   strategies build none of them and keep theirs. */

/* The callbacks and the tiles are those of the validator */
#define main firedancer_main
#include "main.c"
#undef main

#include "../../disco/pack/fd_pebble.h"
#include "../../util/pod/fd_pod.h"

static config_t config[1];

static void
load( char const * strategy,
      int          bundle ) {
  char toml[ 1024 ];
  ulong toml_sz;
  FD_TEST( fd_cstr_printf_check( toml, sizeof(toml), &toml_sz,
      "[net]\n"
      "  provider = \"socket\"\n"
      "[layout]\n"
      "  affinity = \"f200\"\n" /* does not depend on the CPUs of the host */
      "[tiles.pack]\n"
      "  schedule_strategy = \"%s\"\n"
      "[tiles.bundle]\n"
      "  enabled = %s\n"
      "  url = \"http://127.0.0.1:1\"\n"
      "  tip_distribution_program_addr = \"4R3gSG8BpU4t19KYj8CfnbtRpnT8gtk4dvTHxVRwc2r7\"\n"
      "  tip_payment_program_addr = \"T1pyyaTNZsKv2WcRAB8oVnk93mLJw2XzjtVYqCsaHqt\"\n"
      "  tip_distribution_authority = \"GZctHpWXmsZC1YHACTGGcHhYxjdRqQvTpYkb9LMvxDib\"\n",
      strategy, bundle ? "true" : "false" ) );

  fd_config_file_t def = fd_config_file_default();
  fd_config_load( 0, (char const *)def.data, def.data_sz, NULL, NULL, 0UL, toml, toml_sz, "test", config, 0 );
  fd_topo_initialize( config );
}

static ulong
link_cnt( char const * name ) {
  ulong cnt = 0UL;
  while( fd_topo_find_link( &config->topo, name, cnt )!=ULONG_MAX ) cnt++;
  return cnt;
}

/* obj_exists returns 1 if the topology has the object recorded under
   the property name. */

static int
obj_exists( char const * name ) {
  return fd_pod_query_ulong( config->topo.props, name, ULONG_MAX )!=ULONG_MAX;
}

static void
test_strategy( char const * strategy,
               int          pebble,
               int          bundle ) {
  load( strategy, bundle );
  ulong execle_cnt = config->firedancer.layout.execle_tile_count;
  FD_TEST( execle_cnt && config->tiles.pack.use_consumed_cus );
  FD_TEST( ( config->tiles.pack.schedule_strategy_enum==FD_PACK_STRATEGY_PEBBLE )==pebble );

  /* Rebates */
  FD_TEST( link_cnt( "execle_pack" )==fd_ulong_if( pebble, 0UL, execle_cnt ) );
  for( ulong i=0UL; i<execle_cnt; i++ ) {
    char name[ 32 ];
    FD_TEST( fd_cstr_printf_check( name, sizeof(name), NULL, "execle_rebate.%lu", i ) );
    FD_TEST( obj_exists( name )==pebble );
  }

  /* Flushes, whose object also selects the batch size of shred */
  FD_TEST( obj_exists( "shred_flush" )==pebble );

  /* Block builder info: with this link the bundle tile discards the
     bundles */
  FD_TEST( link_cnt( "bundle_pack" )==(ulong)( pebble && bundle ) );

  /* The sign tile signs for pack, once: the tip crank, the round
     markers */
  FD_TEST( link_cnt( "pack_sign" )==(ulong)( pebble || bundle ) );
  FD_TEST( link_cnt( "sign_pack" )==(ulong)( pebble || bundle ) );

  fd_topo_tile_t const * pack = &config->topo.tiles[ fd_topo_find_tile( &config->topo, "pack", 0UL ) ];
  FD_TEST( ( pack->id_keyswitch_obj_id!=ULONG_MAX )==( pebble || bundle ) );
  FD_TEST( ( pack->pack.schedule_strategy==FD_PACK_STRATEGY_PEBBLE )==pebble );
  FD_TEST( ( !!pack->pack.bundle.identity_key_path[ 0 ] )==( pebble || bundle ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  for( int bundle=0; bundle<2; bundle++ ) {
    test_strategy( "perf",     0, bundle );
    test_strategy( "balanced", 0, bundle );
    test_strategy( "auction",  0, bundle );
    test_strategy( "pebble",   1, bundle );
  }

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
