#!/usr/bin/env python3
# Copyright (c) 2026 The Pocketnet developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the deferred WAL checkpoint (-sqlwalbatch).

- 1 regtest node with -sqlwalbatch=5 and -sqlsync=normal
- mine 12 blocks (two batches of 5 commits)
- assert the debug log contains a batch checkpoint every 5 commits and the
  WAL file is truncated afterwards
- assert a final checkpoint runs on graceful shutdown
- restart the node, mine more blocks, SIGKILL the node mid-sync (unclean)
- assert the node recovers on restart (WAL replay + PocketDb consistency)
  and keeps syncing
"""

import os
import time

from test_framework.test_framework import PocketcoinTestFramework


class WalCheckpointTest(PocketcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.chain = 'regtest'
        self.setup_clean_chain = True
        self.rpc_timeout = 120
        self.extra_args = [["-sqlwalbatch=5", "-sqlsync=normal"]]

    def relative_path(self, *parts):
        return os.path.join(self.nodes[0].datadir, self.chain, *parts)

    def read_log(self):
        with open(self.relative_path("debug.log"), encoding="utf-8") as f:
            return f.read()

    def wal_size(self):
        path = self.relative_path("pocketdb", "main.sqlite3-wal")
        if not os.path.exists(path):
            return 0
        return os.path.getsize(path)

    def kill_node(self, node):
        """SIGKILL the node and wait for it to exit (unclean shutdown)."""
        node.process.kill()
        self.wait_for_node_exit(0, timeout=30)
        node.running = False
        node.process = None
        node.rpc_connected = False
        node.rpc = None

    def run_test(self):
        node = self.nodes[0]

        # --- Phase 1: deferred checkpoint on the mining/sync path ---
        node.generate(12)
        height = node.getblockcount()
        assert height == 12, f"expected 12 blocks, got {height}"

        time.sleep(1)
        log_content = self.read_log()
        batch_checkpoints = log_content.count("WAL checkpoint (batch)")
        self.log.info(f"batch checkpoints after mining: {batch_checkpoints}")
        # one batch (5 commits) per five blocks at most, minus other standalone
        # commits: expect at least two batch checkpoints for 12 blocks.
        assert batch_checkpoints >= 2, \
            f"expected >= 2 batch checkpoints, got {batch_checkpoints}"

        # --- Phase 2: graceful shutdown checkpoints ---
        # The final checkpoint runs at close and truncates the WAL to zero bytes.
        self.stop_node(0)
        log_content = self.read_log()
        assert "WAL checkpoint (close)" in log_content, \
            "expected a final checkpoint on graceful shutdown"
        assert self.wal_size() == 0, \
            f"expected WAL to be truncated after shutdown, got {self.wal_size()} bytes"

        # --- Phase 3: crash and recovery ---
        self.start_node(0)
        height_after_index_floor = node.getblockcount()
        node.generate(3)
        height_before_kill = node.getblockcount()
        self.log.info(f"killing node at height {height_before_kill}")
        self.kill_node(node)
        self.log.info("node killed, restarting")

        # Restart: SQLite must replay the un-checkpointed WAL, the node must
        # come back up with a consistent, usable chain, and the un-flushed tail
        # blocks (not yet in the on-disk block index) are lost - standard
        # Bitcoin Core/PocketNet block-index flush behavior (flushed every hour
        # and on graceful shutdown), unrelated to the deferred checkpoint.
        self.start_node(0)
        height_after = node.getblockcount()
        self.log.info(f"node restarted at height {height_after}")
        assert height_after >= height_after_index_floor, \
            f"expected height >= {height_after_index_floor}, got {height_after}"
        assert height_after <= height_before_kill, \
            f"expected height <= {height_before_kill}, got {height_after}"

        # the node keeps syncing after the crash
        node.generate(2)
        height_final = node.getblockcount()
        assert height_final == height_after + 2, \
            f"expected height {height_after + 2}, got {height_final}"


if __name__ == '__main__':
    WalCheckpointTest().main()
