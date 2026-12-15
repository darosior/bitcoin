// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TRIPWIRE_H
#define BITCOIN_TRIPWIRE_H

#include <cstdint>

class CCoinsViewCache;
class CScript;
class CScriptWitness;
class CTransaction;
namespace Consensus {
struct Params;
} // namespace Consensus

/** Whether a block with this nVersion signals the trip deployment. */
bool SignalsTrip(int32_t version, const Consensus::Params& params);

/** Whether script is OP_1 <tripwire_key>: the Tripwire output, a P2TR output keyed by a point nobody knows the
 *  discrete log of. Spending it proves the discrete log problem broken. */
bool IsTriggerScript(const CScript& script, const Consensus::Params& params);

/** Whether tx spends a Tripwire output. Needs the spent coins in view, but no script execution. */
bool IsTriggerSpend(const CTransaction& tx, const CCoinsViewCache& view, const Consensus::Params& params);

/** Whether witness spends spent_script through Taproot leaf version 0xc4, which tripping the wire disables. */
bool IsTripwireLeafSpend(const CScript& spent_script, const CScriptWitness& witness);

#endif // BITCOIN_TRIPWIRE_H
