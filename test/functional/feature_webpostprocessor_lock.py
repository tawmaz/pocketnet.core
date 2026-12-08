#!/usr/bin/env python3
# Copyright (c) 2026 The Pocketnet developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regression test for the WebPostProcessor lock decoupling.

The WebPostProcessor worker used to open main.sqlite3 read-write, so its
per-height write transaction (including the collective account statistics
that run on every height in regtest) held the single SQLite write lock that
the chain indexing path needs on every block. A long web-processor transaction
could slip past the busy timeout, failing the block's PocketDb index and
rejecting the block - the "database is locked" / "Error indexing social data"
stall seen in the debug log.

The worker now opens main read-only (URI mode=ro) and writes only the attached
web database, which must never contend with the chain indexing path.

This test mines regtest blocks and verifies that the web processor keeps up
(Height-Web reaches Height-Node) with no indexing or web-processor SQL errors
in the debug log.
"""

import os

from test_framework.test_framework import PocketcoinTestFramework


class WebPostProcessorLockTest(PocketcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.chain = 'regtest'
        self.setup_clean_chain = True
        self.rpc_timeout = 60

    def relative_path(self, *parts):
        return os.path.join(self.nodes[0].datadir, self.chain, *parts)

    def read_log(self):
        with open(self.relative_path("debug.log"), encoding="utf-8") as f:
            return f.read()

    def get_web_height(self):
        stat = self.nodes[0].public().getlateststat()
        return stat["General"]["Height-Web"]

    def run_test(self):
        node = self.nodes[0]

        # Mine blocks - in regtest the web processor runs CollectAccountStatistic
        # on every height (period == 1), which is the exact scenario that
        # contended for the write lock in production.
        node.generate(5)
        node_height = node.getblockcount()
        assert node_height == 5, f"expected height 5, got {node_height}"

        # The web processor should catch up to the chain tip.
        def web_caught_up():
            try:
                return self.get_web_height() >= node_height
            except Exception:
                return False

        self.wait_until(web_caught_up, timeout=60)

        # The debug log must not contain indexing or web-processor SQL errors
        log_content = self.read_log()
        assert "Error indexing social data" not in log_content, \
            "expected no indexing errors in the debug log"
        assert "WebPostProcessor::ProcessNextHeight - Run: Failed execute SQL statement" not in log_content
        assert "WebPostProcessor::ProcessTags - Run: Failed execute SQL statement" not in log_content
        assert "WebPostProcessor::ProcessSearchContent - Run: Failed execute SQL statement" not in log_content

        # The final web height must be at (or beyond) the chain tip
        web_height = self.get_web_height()
        assert web_height >= node_height, \
            f"web height {web_height} lags chain height {node_height}"


if __name__ == '__main__':
    WebPostProcessorLockTest().main()
