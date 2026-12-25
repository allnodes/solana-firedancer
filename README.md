<p align="center">
    <br /><br />
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="allnodes/images/firedancer-dark-mode.png" />
      <img alt="Firedancer Allnodes Edition" src="allnodes/images/firedancer-light-mode.png" style="width: 16em" />
    </picture>
</p>

# Firedancer Solana validator with modifications from Allnodes

# [Firedancer](https://jumpcrypto.com/firedancer/) 🔥💃

Firedancer is a new validator client for Solana.

* **Fast** Designed from the ground up to be *fast*. The concurrency
  model draws from experience in the low latency trading space, and the code
  contains many novel high-performance reimplementations of core Solana
  primitives.
* **Secure** The architecture of the validator allows it to run with a
  highly restrictive sandbox and almost no system calls.
* **Independent** Firedancer is written from scratch. This brings client
  diversity to the Solana network and helps it stay resilient to supply
  chain attacks in build tooling or dependencies.

## Modifications made by Allnodes

This repository features the following enhancements to the Firedancer codebase:

### Fast snapshot distribution

✅ Only on [Allnodes Bare-Metal Servers](https://www.allnodes.com/hosting/solana)

Our infrastructure includes modifications that improve default snapshot downloading, which combined with
ultra-high-speed channels deliver ultra-fast snapshot downloads. This dramatically reduces the initial sync time for
new validators and enables faster deployment and recovery scenarios.

### Pebble V3 block scheduler

Our build includes [Pebble V3](https://puffin-validator.xyz/pebble-v3), a new block scheduler from Puffin. It fills your
blocks in rapid rounds, 5 ms apart, and the best-paying transactions go first in each round. Searchers compete for a
place in the block with priority fees, and those fees go to you, with no third party taking a cut.

Pebble runs inside the validator, so there is no sidecar or external block builder to maintain. It takes a few lines of
configuration to turn on, and all the stock Firedancer strategies remain available. See
[Enabling Pebble V3](#enabling-pebble-v3).

## Documentation
If you are an operator or looking to run the validator, see the Getting
Started guide in the [Firedancer
docs](https://docs.firedancer.io/)

## Releases
If you are an operator looking to run the validator, see the [Releases
Guide](https://docs.firedancer.io/guide/getting-started.html#releases)
in the documentation.

## Enabling Pebble V3

Add these lines to your configuration file and restart the validator:

```toml
[layout]
    execle_tile_count = 4

[tiles.pack]
    schedule_strategy = "pebble"
```

## Developing
Firedancer currently only supports Linux and requires a relatively new
kernel, at least v4.18 to build.

```console
$ git clone https://github.com/allnodes/solana-firedancer.git
$ cd solana-firedancer
$ ./deps.sh                        # install system dependencies
$ make -j                          # build `firedancer-dev`
$ ./build/firedancer-dev --testnet # join testnet
```

`firedancer-dev` (without args) configures your system for validator
operation and creates a new local development cluster. First it creates
a genesis block, some keys, a faucet, and then it starts a validator on
the local machine. `firedancer-dev` will use `sudo` to make privileged
changes to system configuration where needed. If `sudo` is not available,
you may need to run the command as root.

If you wish to join this cluster with other validators, you can define
`[gossip.entrypoints]` in the configuration file to point at your first
validator and join with `firedancer-dev run`.

## License
Firedancer is available under the [Apache 2
license](https://www.apache.org/licenses/LICENSE-2.0). Firedancer also
includes external libraries that are available under a variety of
licenses. See [LICENSE](LICENSE) for the full license text.
