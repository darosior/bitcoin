// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <tripwire.h>

#include <coins.h>
#include <consensus/params.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <versionbits.h>

#include <algorithm>

bool SignalsTrip(int32_t version, const Consensus::Params& params)
{
    return (version & VERSIONBITS_TOP_MASK) == VERSIONBITS_TOP_BITS &&
           ((version >> params.vDeployments[Consensus::DEPLOYMENT_TRIPWIRE_TRIP].bit) & 1) != 0;
}

bool IsTriggerScript(const CScript& script, const Consensus::Params& params)
{
    return script.size() == 2 + params.tripwire_key.size() && script[0] == OP_1 &&
           script[1] == params.tripwire_key.size() &&
           std::equal(params.tripwire_key.begin(), params.tripwire_key.end(), script.begin() + 2);
}

bool IsTriggerSpend(const CTransaction& tx, const CCoinsViewCache& view, const Consensus::Params& params)
{
    return std::ranges::any_of(tx.vin, [&](const CTxIn& txin) {
        return IsTriggerScript(view.AccessCoin(txin.prevout).out.scriptPubKey, params);
    });
}
