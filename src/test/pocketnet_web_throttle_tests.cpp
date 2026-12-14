// Copyright (c) 2018-2022 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

// Unit tests for the WebPostProcessor IBD pause decision (sync-perf S1:
// keep the reporting-only web indexer idle during initial block download so
// it does not compete with the consensus path for CPU, WAL commits, cs_main).
// The web.* schema is never consensus-read and never rolled back
// (doc/consensus.md §3), so pausing cannot change consensus outcomes.

#include <boost/test/unit_test.hpp>

#include "pocketdb/services/WebPostProcessing.h"

BOOST_AUTO_TEST_SUITE(pocketnet_web_throttle_tests)

using PocketServices::WebPostProcessor;

BOOST_AUTO_TEST_CASE(pause_decision_truth_table)
{
    // Gate on + syncing: worker must stay paused.
    BOOST_CHECK(WebPostProcessor::ShouldPauseForIBD(true, true));

    // Gate on + synced: normal indexing resumes.
    BOOST_CHECK(!WebPostProcessor::ShouldPauseForIBD(false, true));

    // Opt-out (-webpauseibd=0) restores the legacy always-indexing loop.
    BOOST_CHECK(!WebPostProcessor::ShouldPauseForIBD(true, false));
    BOOST_CHECK(!WebPostProcessor::ShouldPauseForIBD(false, false));
}

BOOST_AUTO_TEST_CASE(default_is_to_pause_during_ibd)
{
    BOOST_CHECK(PocketServices::DEFAULT_WEB_PAUSE_IBD);
}

BOOST_AUTO_TEST_SUITE_END()
