#!/usr/bin/env python3
# Copyright (c) 2026 The Pocketnet developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regression test for the WebPostProcessor lock decoupling.

The web processor used to open main.sqlite3 read-write, so its per-height write
transaction (including the collective account statistics that run on every height
in regtest) held the single SQLite write lock that the chain indexing path needs
on every block. A long web-processor transaction could slip past the busy
timeout, failing the block's PocketDb index and rejecting the block - the
"database is locked" / "Error indexing social data" stall seen in the debug log.

The worker now opens main read-only (URI mode=ro) and writes only the attached
web database, which must never contend with the chain indexing path.

The test mines regtest blocks and checks, through the debug log, that neither the
indexer nor the web processor hit a SQLite error while they were running
concurrently, and that the web processor caught up with the chain tip.
"""

import os

from test_framework.test_framework import PocketcoinTestFramework


class WebPostProcessorLockTest(PocketcoinTestFramework):
    # Errors that must never appear in the log. The tokens are the ones the code
    # itself produces, not sentences a test can reword: SQLite's own busy text,
    # the single wrapper every failed statement goes through, the prefix every
    # web-processor failure shares, and the indexer's failure line.
    FORBIDDEN_LOG_TOKENS = [
        "database is locked",
        "database table is locked",
        "Failed execute SQL statement",
        "Warning: WebPostProcessor::",
        "Error indexing social data",
    ]

    def set_test_params(self):
        self.num_nodes = 1
        self.chain = 'regtest'
        self.setup_clean_chain = True
        self.rpc_timeout = 180
        # -sqltimeout is both sqlite3_busy_timeout() and the read-only query
        # watchdog. Its default of 10 s lets SQLite hide contention by waiting:
        # a node that serialises on the write lock still looks healthy, it is
        # just slow. Shortening it to 2 s narrows the window in which a real
        # collision can hide, while staying far above the time a regtest query or
        # a lock handover actually takes, so the test does not manufacture the
        # errors it is looking for.
        self.extra_args = [['-sqltimeout=2']]

    def relative_path(self, *parts):
        return os.path.join(self.nodes[0].datadir, self.chain, *parts)

    def read_log(self):
        with open(self.relative_path("debug.log"), encoding="utf-8", errors="replace") as f:
            return f.read()

    def get_web_height(self):
        stat = self.nodes[0].public().getlateststat()
        return stat["General"]["Height-Web"]

    def run_test(self):
        node = self.nodes[0]

        # Mine enough blocks that the web processor is still working behind the
        # chain tip while later blocks are being indexed. That overlap is the
        # scenario that used to fail; a single block tells nothing, because both
        # halves run one after the other. In regtest the web processor also runs
        # CollectAccountStatistic on every height (period == 1), its longest
        # transaction.
        self.log.info("Mining 30 blocks")
        node.generate(30)
        node_height = node.getblockcount()
        assert node_height == 30, f"expected height 30, got {node_height}"

        # The web processor should catch up to the chain tip.
        def web_caught_up():
            try:
                return self.get_web_height() >= node_height
            except Exception:
                return False

        self.wait_until(web_caught_up, timeout=120)

        log_content = self.read_log()

        # The negative checks below only mean something if the log actually holds
        # a running node: an empty or truncated file passes every "not in" test.
        # The web worker announces itself unconditionally at startup, so its line
        # is both proof that the log is live and that the subsystem under test ran.
        assert "WebPostProcessor: starting thread worker" in log_content, \
            "expected the web processor's startup line in the debug log, so the checks below are not vacuous"
        assert len(log_content) > 1000, f"the debug log holds only {len(log_content)} bytes"

        web_height = self.get_web_height()
        assert web_height >= node_height, \
            f"web height {web_height} lags chain height {node_height}"

        # No SQLite error surfaced anywhere: neither the indexer's path nor the
        # web processor's.
        for token in self.FORBIDDEN_LOG_TOKENS:
            assert token not in log_content, f"unexpected '{token}' in the debug log"


if __name__ == '__main__':
    WebPostProcessorLockTest().main()
