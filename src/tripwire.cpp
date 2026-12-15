// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <tripwire.h>

#include <coins.h>
#include <consensus/params.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <versionbits.h>

#include <algorithm>
#include <vector>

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

bool IsTripwireLeafSpend(const CScript& spent_script, const CScriptWitness& witness)
{
    int version;
    std::vector<unsigned char> program;
    if (!spent_script.IsWitnessProgram(version, program) || version != 1 || program.size() != WITNESS_V1_TAPROOT_SIZE) {
        return false;
    }
    // As in the interpreter: once an annex is dropped, a script path spend has the control block on top.
    size_t size{witness.size()};
    if (size >= 2 && !witness.back().empty() && witness.back()[0] == ANNEX_TAG) --size;
    if (size < 2) return false;
    const auto control{witness[size - 1]};
    return !control.empty() && (control[0] & TAPROOT_LEAF_MASK) == TAPROOT_LEAF_TRIPWIRE;
}
