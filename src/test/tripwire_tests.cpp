// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <kernel/chainparams.h>
#include <key.h>
#include <node/miner.h>
#include <policy/policy.h>
#include <pow.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/signingprovider.h>
#include <sync.h>
#include <test/util/chainstate.h>
#include <test/util/setup_common.h>
#include <tripwire.h>
#include <uint256.h>
#include <validation.h>
#include <versionbits.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {
/** The key of the regtest Tripwire output: the secret SHA256("Tripwire/regtest"). */
CKey RegtestTripwireKey()
{
    constexpr std::string_view tag{"Tripwire/regtest"};
    uint256 secret;
    CSHA256().Write(UCharCast(tag.data()), tag.size()).Finalize(secret.begin());
    CKey key;
    key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    return key;
}

/** Sign input 0 of tx, which spends `spent`, with the untweaked key: through the key path, or through the leaf
 *  with tapleaf_hash. */
std::vector<unsigned char> SignTaproot(const CMutableTransaction& tx, const CTxOut& spent, const CKey& key,
                                       std::optional<uint256> tapleaf_hash = {})
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {spent}, /*force=*/true);
    ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    if (tapleaf_hash) {
        execdata.m_tapleaf_hash_init = true;
        execdata.m_tapleaf_hash = *tapleaf_hash;
        execdata.m_codeseparator_pos_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFF;
    }
    uint256 sighash;
    BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, 0, SIGHASH_DEFAULT, tapleaf_hash ? SigVersion::TAPSCRIPT : SigVersion::TAPROOT,
                                       txdata, MissingDataBehavior::FAIL));
    std::vector<unsigned char> sig(64);
    BOOST_REQUIRE(key.SignSchnorr(sighash, sig, /*merkle_root=*/nullptr, /*aux=*/{}));
    return sig;
}

/** Spend a single-leaf Taproot output through the leaf `<key> CHECKSIGVERIFY <tail>`, signing with the
 *  Tapscript sighash of sighash_leaf_version, and return the verification result. */
ScriptError SpendLeaf(uint8_t leaf_version, script_verify_flags flags, const CScript& tail = CScript() << OP_1,
                      std::optional<uint8_t> sighash_leaf_version = {})
{
    const CKey key{GenerateRandomKey()};
    CScript leaf{CScript() << ToByteVector(XOnlyPubKey{key.GetPubKey()}) << OP_CHECKSIGVERIFY};
    leaf.insert(leaf.end(), tail.begin(), tail.end());
    const std::vector<unsigned char> leaf_bytes{leaf.begin(), leaf.end()};

    TaprootBuilder builder;
    builder.Add(/*depth=*/0, leaf_bytes, leaf_version);
    builder.Finalize(XOnlyPubKey{GenerateRandomKey().GetPubKey()});
    const CTxOut spent{1000, GetScriptForDestination(builder.GetOutput())};
    const std::vector<unsigned char> control{*builder.GetSpendData().scripts.at({leaf_bytes, leaf_version}).begin()};

    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid{}, 0});
    tx.vout.emplace_back(900, CScript() << OP_TRUE);
    const auto sig{SignTaproot(tx, spent, key, ComputeTapleafHash(sighash_leaf_version.value_or(leaf_version), leaf_bytes))};
    tx.vin[0].scriptWitness = CScriptWitness{{sig, leaf_bytes, control}};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {spent}, /*force=*/true);

    ScriptError err;
    const bool ok{VerifyScript(CScript{}, spent.scriptPubKey, &tx.vin[0].scriptWitness, flags,
                               MutableTransactionSignatureChecker{&tx, 0, spent.nValue, txdata, MissingDataBehavior::FAIL}, &err)};
    BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
    return err;
}

struct TripwireHeadersSetup : public TestingSetup {
    explicit TripwireHeadersSetup(std::vector<const char*> extra_args = {})
        : TestingSetup{ChainType::REGTEST, {.extra_args = std::move(extra_args)}} {}

    /** Version of a header signalling the given deployments. */
    int32_t Signal(std::initializer_list<Consensus::DeploymentPos> deployments) const
    {
        int32_t version{VERSIONBITS_TOP_BITS};
        for (const auto dep : deployments) version |= 1 << m_node.chainman->GetConsensus().vDeployments[dep].bit;
        return version;
    }

    /** Add headers on prev up to height, the last one signalling the trip deployment if trip, the others with
     *  version. */
    const CBlockIndex* AddHeaders(const CBlockIndex* prev, int height, bool trip = false, int32_t version = VERSIONBITS_TOP_BITS)
    {
        LOCK(cs_main);
        CBlockIndex* best_header{nullptr};
        while (prev->nHeight < height) {
            CBlockHeader header;
            header.nVersion = trip && prev->nHeight + 1 == height ? Signal({Consensus::DEPLOYMENT_TRIPWIRE_TRIP}) : version;
            header.hashPrevBlock = prev->GetBlockHash();
            header.nTime = prev->nTime + 1;
            header.nBits = prev->nBits;
            header.nNonce = m_nonce++;
            prev = m_node.chainman->m_blockman.AddToBlockIndex(header, best_header);
        }
        return prev;
    }

    /** State of the trip deployment for the block after prev. */
    std::string NextState(const CBlockIndex* prev)
    {
        return m_node.chainman->m_versionbitscache.Info(*prev, m_node.chainman->GetConsensus(), Consensus::DEPLOYMENT_TRIPWIRE_TRIP).next_state;
    }

    uint32_t m_nonce{0};
};

struct TripwireLockdownSetup : public TripwireHeadersSetup {
    TripwireLockdownSetup() : TripwireHeadersSetup{{"-vbparams=tripwire_lockdown:0:9223372036854775807"}} {}
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(tripwire_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(tripwire_params)
{
    // Public networks use the first TaggedHash("Tripwire/secp256k1", le32(i)) that is a valid x coordinate.
    XOnlyPubKey nums;
    for (uint32_t i{0};; ++i) {
        HashWriter hasher{TaggedHash("Tripwire/secp256k1")};
        hasher << i; // Serialized little-endian.
        nums = XOnlyPubKey{hasher.GetSHA256()};
        if (nums.IsFullyValid()) break;
    }
    for (const auto& params : {CChainParams::Main(), CChainParams::TestNet(), CChainParams::TestNet4(), CChainParams::SigNet()}) {
        const auto& consensus{params->GetConsensus()};
        BOOST_CHECK(std::ranges::equal(consensus.tripwire_key, nums));
    }

    // Regtest uses a key with a known secret, so that tests can trip the wire.
    const auto regtest{CChainParams::RegTest()};
    BOOST_CHECK(std::ranges::equal(regtest->GetConsensus().tripwire_key, XOnlyPubKey{RegtestTripwireKey().GetPubKey()}));
}

BOOST_AUTO_TEST_CASE(tripwire_leaf_version)
{
    const script_verify_flags taproot{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};
    const CScript checkmultisig{CScript() << OP_0 << OP_0 << OP_CHECKMULTISIG};
    constexpr uint8_t unknown_leaf_version{0xc2};

    // 0xc4 follows the Tapscript rules: signatures are checked, against a sighash that commits to 0xc4...
    BOOST_CHECK_EQUAL(SpendLeaf(TAPROOT_LEAF_TRIPWIRE, taproot), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(SpendLeaf(TAPROOT_LEAF_TRIPWIRE, taproot, CScript() << OP_1, TAPROOT_LEAF_TAPSCRIPT), SCRIPT_ERR_SCHNORR_SIG);
    BOOST_CHECK_EQUAL(SpendLeaf(TAPROOT_LEAF_TAPSCRIPT, taproot, CScript() << OP_1, TAPROOT_LEAF_TRIPWIRE), SCRIPT_ERR_SCHNORR_SIG);
    // ... and Tapscript-specific rules apply.
    BOOST_CHECK_EQUAL(SpendLeaf(TAPROOT_LEAF_TRIPWIRE, taproot, checkmultisig), SCRIPT_ERR_TAPSCRIPT_CHECKMULTISIG);
    // It is not an upgradable leaf version.
    BOOST_CHECK_EQUAL(SpendLeaf(TAPROOT_LEAF_TRIPWIRE, taproot | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION), SCRIPT_ERR_OK);
    // Other unknown leaf versions are unaffected.
    BOOST_CHECK_EQUAL(SpendLeaf(unknown_leaf_version, taproot, checkmultisig, TAPROOT_LEAF_TAPSCRIPT), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(SpendLeaf(unknown_leaf_version, taproot | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION),
                      SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);

    // Once tripped, any 0xc4 spend fails, and only those.
    const script_verify_flags tripped{taproot | SCRIPT_VERIFY_TRIPWIRE_TRIPPED};
    BOOST_CHECK_EQUAL(SpendLeaf(TAPROOT_LEAF_TRIPWIRE, tripped), SCRIPT_ERR_TRIPWIRE_TRIPPED);
    BOOST_CHECK_EQUAL(SpendLeaf(TAPROOT_LEAF_TAPSCRIPT, tripped), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(SpendLeaf(unknown_leaf_version, tripped, checkmultisig, TAPROOT_LEAF_TAPSCRIPT), SCRIPT_ERR_OK);
    // The standard flags do not assume it tripped: what uses them without a chain at hand accepts 0xc4 spends.
    BOOST_CHECK_EQUAL(SpendLeaf(TAPROOT_LEAF_TRIPWIRE, STANDARD_SCRIPT_VERIFY_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(tripwire_flags_only_restrict)
{
    // As for any soft fork, setting a flag never makes a failing spend pass, whatever the other flags.
    const std::array flags{SCRIPT_VERIFY_TRIPWIRE_TRIPPED, SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION};
    for (const uint8_t sighash_leaf_version : {TAPROOT_LEAF_TRIPWIRE, TAPROOT_LEAF_TAPSCRIPT}) {
        std::array<bool, 1 << flags.size()> passes;
        for (size_t set{0}; set < passes.size(); ++set) {
            script_verify_flags verify_flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};
            for (size_t i{0}; i < flags.size(); ++i) {
                if (set >> i & 1) verify_flags |= flags[i];
            }
            passes[set] = SpendLeaf(TAPROOT_LEAF_TRIPWIRE, verify_flags, CScript() << OP_1, sighash_leaf_version) == SCRIPT_ERR_OK;
        }
        for (size_t set{0}; set < passes.size(); ++set) {
            for (size_t i{0}; i < flags.size(); ++i) {
                BOOST_CHECK(passes[set & ~(size_t{1} << i)] || !passes[set]);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(tripwire_leaf_standardness)
{
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const COutPoint outpoint{Txid::FromUint256(m_rng.rand256()), 0};
    view.AddCoin(outpoint, Coin{CTxOut{1000, GetScriptForDestination(WitnessV1Taproot{XOnlyPubKey{GenerateRandomKey().GetPubKey()}})}, 1, false}, false);
    const auto spend{[&](uint8_t leaf_version, size_t item_size) {
        CMutableTransaction tx;
        tx.vin.emplace_back(outpoint);
        std::vector<unsigned char> control(TAPROOT_CONTROL_BASE_SIZE);
        control[0] = leaf_version;
        tx.vin[0].scriptWitness = CScriptWitness{{std::vector<unsigned char>(item_size), {OP_TRUE}, control}};
        return CTransaction{tx};
    }};

    // Spends through 0xc4 are standard, within the Tapscript limits.
    BOOST_CHECK(IsWitnessStandard(spend(TAPROOT_LEAF_TRIPWIRE, MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE), view));
    BOOST_CHECK(!IsWitnessStandard(spend(TAPROOT_LEAF_TRIPWIRE, MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE + 1), view));
    // Unknown leaf versions are unaffected.
    BOOST_CHECK(IsWitnessStandard(spend(0xc2, MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE + 1), view));
}

BOOST_AUTO_TEST_CASE(tripwire_trigger)
{
    const auto regtest{CChainParams::RegTest()};
    const auto& params{regtest->GetConsensus()};
    const XOnlyPubKey key{params.tripwire_key};
    const CScript trigger{GetScriptForDestination(WitnessV1Taproot{key})};
    BOOST_CHECK(trigger == (CScript() << OP_1 << ToByteVector(key)));
    BOOST_CHECK(IsTriggerScript(trigger, params));
    // Only that exact output: not under another key, witness version, or network.
    BOOST_CHECK(!IsTriggerScript(GetScriptForDestination(WitnessV1Taproot{XOnlyPubKey{GenerateRandomKey().GetPubKey()}}), params));
    BOOST_CHECK(!IsTriggerScript(CScript() << OP_0 << ToByteVector(key), params));
    BOOST_CHECK(!IsTriggerScript(CScript() << OP_2 << ToByteVector(key), params));
    BOOST_CHECK(!IsTriggerScript(CScript() << OP_1 << ToByteVector(key) << OP_DROP, params));
    BOOST_CHECK(!IsTriggerScript(GetScriptForDestination(ScriptHash{trigger}), params));
    BOOST_CHECK(!IsTriggerScript(trigger, CChainParams::Main()->GetConsensus()));
    BOOST_CHECK(!IsTriggerScript(CScript{}, params));

    // A transaction is a trigger spend if any of its inputs spends the Tripwire output.
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const COutPoint other_outpoint{Txid::FromUint256(m_rng.rand256()), 0};
    const COutPoint trigger_outpoint{Txid::FromUint256(m_rng.rand256()), 1};
    view.AddCoin(other_outpoint, Coin{CTxOut{1000, CScript() << OP_TRUE}, 1, false}, false);
    view.AddCoin(trigger_outpoint, Coin{CTxOut{1000, trigger}, 1, false}, false);
    CMutableTransaction tx;
    tx.vin.emplace_back(other_outpoint);
    BOOST_CHECK(!IsTriggerSpend(CTransaction{tx}, view, params));
    tx.vin.emplace_back(trigger_outpoint);
    BOOST_CHECK(IsTriggerSpend(CTransaction{tx}, view, params));
}

BOOST_AUTO_TEST_CASE(tripwire_leaf_spend)
{
    const CScript p2tr{GetScriptForDestination(WitnessV1Taproot{XOnlyPubKey{GenerateRandomKey().GetPubKey()}})};
    const std::vector<unsigned char> sig(64, 1), script{OP_TRUE}, annex{ANNEX_TAG, 0x01};
    const auto control{[](uint8_t leaf_version) { std::vector<unsigned char> c(33, 2); c[0] = leaf_version | 1; return c; }};
    const CScriptWitness c4_spend{{sig, script, control(TAPROOT_LEAF_TRIPWIRE)}};
    BOOST_CHECK(IsTripwireLeafSpend(p2tr, c4_spend));
    BOOST_CHECK(IsTripwireLeafSpend(p2tr, CScriptWitness{{sig, script, control(TAPROOT_LEAF_TRIPWIRE), annex}}));
    BOOST_CHECK(!IsTripwireLeafSpend(p2tr, CScriptWitness{{sig, script, control(TAPROOT_LEAF_TAPSCRIPT)}}));
    BOOST_CHECK(!IsTripwireLeafSpend(p2tr, CScriptWitness{{sig, script, control(0xc2)}}));
    // Key path spends, with or without an annex.
    BOOST_CHECK(!IsTripwireLeafSpend(p2tr, CScriptWitness{{sig}}));
    BOOST_CHECK(!IsTripwireLeafSpend(p2tr, CScriptWitness{{sig, annex}}));
    BOOST_CHECK(!IsTripwireLeafSpend(p2tr, CScriptWitness{{control(TAPROOT_LEAF_TRIPWIRE)}}));
    // Only Taproot outputs have leaf versions.
    BOOST_CHECK(!IsTripwireLeafSpend(GetScriptForDestination(WitnessV0ScriptHash{CScript{script.begin(), script.end()}}), c4_spend));
    BOOST_CHECK(!IsTripwireLeafSpend(GetScriptForDestination(ScriptHash{p2tr}), c4_spend));
}

BOOST_AUTO_TEST_CASE(tripwire_signal)
{
    const auto& params{CChainParams::RegTest()->GetConsensus()};
    BOOST_CHECK(SignalsTrip(0x20000004, params));
    BOOST_CHECK(SignalsTrip(0x3fffffff, params));
    BOOST_CHECK(!SignalsTrip(0x20000000, params));
    BOOST_CHECK(!SignalsTrip(0x3ffffffb, params));
    // Only with the BIP9 top bits.
    BOOST_CHECK(!SignalsTrip(0x40000004, params));
    BOOST_CHECK(!SignalsTrip(4, params));
}

BOOST_AUTO_TEST_CASE(tripwire_trip_deployment)
{
    for (const auto& params : {CChainParams::Main(), CChainParams::TestNet(), CChainParams::TestNet4(), CChainParams::SigNet(), CChainParams::RegTest()}) {
        const auto& dep{params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_TRIPWIRE_TRIP]};
        BOOST_CHECK_EQUAL(dep.bit, 2);
        BOOST_CHECK_EQUAL(dep.nStartTime, params->GetChainType() == ChainType::REGTEST ? 0 : Consensus::BIP9Deployment::NEVER_ACTIVE);
        BOOST_CHECK_EQUAL(dep.nTimeout, Consensus::BIP9Deployment::NO_TIMEOUT);
        BOOST_CHECK_EQUAL(dep.min_activation_height, 0);
        BOOST_CHECK_EQUAL(dep.threshold, 1U);
        BOOST_CHECK_EQUAL(dep.period, params->GetChainType() == ChainType::REGTEST ? 144U : 2016U);
    }
}

BOOST_AUTO_TEST_CASE(tripwire_lockdown_deployment)
{
    for (const auto& params : {CChainParams::Main(), CChainParams::TestNet(), CChainParams::TestNet4(), CChainParams::SigNet(), CChainParams::RegTest()}) {
        const auto& dep{params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_TRIPWIRE_LOCKDOWN]};
        BOOST_CHECK_EQUAL(dep.nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);
        BOOST_CHECK_EQUAL(dep.nTimeout, Consensus::BIP9Deployment::NO_TIMEOUT);
    }
}

BOOST_FIXTURE_TEST_CASE(tripwire_lockdown, TripwireLockdownSetup)
{
    ChainstateManager& chainman{*m_node.chainman};
    const auto& params{chainman.GetConsensus()};
    const int32_t signal{Signal({Consensus::DEPLOYMENT_TRIPWIRE_LOCKDOWN})};
    const CBlockIndex* genesis{WITH_LOCK(cs_main, return chainman.ActiveChain().Genesis())};
    const auto* started{AddHeaders(genesis, 143)};
    BOOST_CHECK_EQUAL(chainman.m_versionbitscache.ComputeBlockVersion(started, params) & signal, signal);
    BOOST_CHECK(chainman.m_versionbitscache.GBTStatus(*started, params).signalling.contains("tripwire_lockdown"));

    // Once active, it trips the wire while the trip deployment is still STARTED.
    const auto* a{AddHeaders(started, 287, /*trip=*/false, signal)};
    a = AddHeaders(a, 430);
    BOOST_CHECK(!IsTrippedAfter(a, chainman));
    a = AddHeaders(a, 431);
    BOOST_CHECK(IsTrippedAfter(a, chainman));
    BOOST_CHECK_EQUAL(NextState(a), "started");
    BOOST_CHECK(IsArmedAfter(a, chainman));
}

BOOST_FIXTURE_TEST_CASE(tripwire_tripped_state, TripwireHeadersSetup)
{
    ChainstateManager& chainman{*m_node.chainman};
    const auto& params{chainman.GetConsensus()};
    const CBlockIndex* genesis{WITH_LOCK(cs_main, return chainman.ActiveChain().Genesis())};
    BOOST_CHECK(!IsTrippedAfter(nullptr, chainman));

    // A signal does not count in the first period, which BIP9 has DEFINED.
    const auto* fork{AddHeaders(AddHeaders(genesis, 100, /*trip=*/true), 143)};
    BOOST_CHECK_EQUAL(NextState(fork->GetAncestor(100)), "defined");
    BOOST_CHECK_EQUAL(NextState(fork), "started");
    const auto* a{AddHeaders(fork, 287)};
    BOOST_CHECK_EQUAL(NextState(a), "started");
    // The signal rules apply exactly when a signal counts.
    BOOST_CHECK(!IsArmedAfter(fork->GetAncestor(100), chainman));
    BOOST_CHECK(!IsArmedAfter(fork->GetAncestor(142), chainman));
    BOOST_CHECK(IsArmedAfter(fork, chainman));
    BOOST_CHECK(IsArmedAfter(a, chainman));

    // While STARTED, versionbits sets its bit like any other's, but getblocktemplate does not show it: the miner
    // decides whether to signal from the transactions in the block.
    BOOST_CHECK_EQUAL(chainman.m_versionbitscache.ComputeBlockVersion(fork, params),
                      Signal({Consensus::DEPLOYMENT_TESTDUMMY, Consensus::DEPLOYMENT_TRIPWIRE_TRIP}));
    const auto gbt{chainman.m_versionbitscache.GBTStatus(*fork, params)};
    BOOST_CHECK(gbt.signalling.contains("testdummy"));
    BOOST_CHECK(!gbt.signalling.contains("tripwire_trip"));

    // A single signal locks it in at the end of the period, and it is active, so tripped, one period later.
    const auto* b{AddHeaders(AddHeaders(fork, 200, /*trip=*/true), 287)};
    BOOST_CHECK_EQUAL(NextState(b), "locked_in");
    BOOST_CHECK(IsArmedAfter(b->GetAncestor(286), chainman));
    BOOST_CHECK(!IsArmedAfter(b, chainman));
    b = AddHeaders(b, 430);
    BOOST_CHECK(!IsTrippedAfter(b, chainman));
    b = AddHeaders(b, 431);
    BOOST_CHECK(IsTrippedAfter(b, chainman));
    BOOST_CHECK(!IsArmedAfter(b, chainman));
    // The script flags of a block follow, from headers alone: no block of this chain was validated, as on top of
    // an assumeutxo snapshot or when blocks are validated out of order.
    BOOST_CHECK(!(GetBlockScriptFlags(*b, chainman) & SCRIPT_VERIFY_TRIPWIRE_TRIPPED));
    BOOST_CHECK(GetBlockScriptFlags(*AddHeaders(b, 432), chainman) & SCRIPT_VERIFY_TRIPWIRE_TRIPPED);

    // It is a property of each branch.
    a = AddHeaders(AddHeaders(a, 300, /*trip=*/true), 574);
    BOOST_CHECK(!IsTrippedAfter(a, chainman));
    BOOST_CHECK(!IsTrippedAfter(b->GetAncestor(430), chainman));
    a = AddHeaders(a, 575);
    BOOST_CHECK(IsTrippedAfter(a, chainman));
}

BOOST_FIXTURE_TEST_CASE(tripwire_assumeutxo, TestChain100Setup)
{
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    const auto& consensus{chainman.GetConsensus()};
    const CScript coinbase_spk{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};

    // A fixed key keeps the chain deterministic, and so the snapshot hash pinned in the regtest chain params.
    const CKey tripwire_key{RegtestTripwireKey()};
    CKey tap_key;
    constexpr std::array<unsigned char, 32> tap_secret{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}};
    tap_key.Set(tap_secret.begin(), tap_secret.end(), /*fCompressedIn=*/true);
    const XOnlyPubKey tap_pub{tap_key.GetPubKey()};
    const CScript leaf_script{CScript() << ToByteVector(tap_pub) << OP_CHECKSIG};
    const std::vector<unsigned char> leaf{leaf_script.begin(), leaf_script.end()};
    TaprootBuilder builder;
    builder.Add(/*depth=*/1, leaf, TAPROOT_LEAF_TAPSCRIPT).Add(/*depth=*/1, leaf, TAPROOT_LEAF_TRIPWIRE).Finalize(tap_pub);
    const TaprootSpendData spenddata{builder.GetSpendData()};
    const CScript tap_spk{GetScriptForDestination(builder.GetOutput())};
    const CScript trigger_spk{GetScriptForDestination(WitnessV1Taproot{XOnlyPubKey{consensus.tripwire_key}})};

    // Block 101 creates the Tripwire output and two outputs with 0xc0 and 0xc4 leaves. Block 150, in the first
    // STARTED period, trips the wire: the trip deployment is LOCKED_IN from block 288 and active from block 432.
    const auto [fund_tx, fee]{CreateValidTransaction({m_coinbase_txns[0]}, {COutPoint{m_coinbase_txns[0]->GetHash(), 0}}, 1, {coinbaseKey},
                                                     {CTxOut{10 * COIN, trigger_spk}, CTxOut{10 * COIN, tap_spk}, CTxOut{10 * COIN, tap_spk}},
                                                     std::nullopt, std::nullopt)};
    CreateAndProcessBlock({fund_tx}, coinbase_spk);
    mineBlocks(48);
    CMutableTransaction trigger_tx;
    trigger_tx.vin.emplace_back(COutPoint{fund_tx.GetHash(), 0});
    trigger_tx.vout.emplace_back(fund_tx.vout[0].nValue - 1000, CScript() << OP_TRUE);
    trigger_tx.vin[0].scriptWitness = CScriptWitness{{SignTaproot(trigger_tx, fund_tx.vout[0], tripwire_key)}};
    CBlock trip_block{CreateBlock({trigger_tx}, coinbase_spk)};
    BOOST_CHECK(!SignalsTrip(trip_block.nVersion, consensus));
    WITH_LOCK(cs_main, node::UpdateTripwireSignal(trip_block, chainman.ActiveChainstate()));
    BOOST_CHECK(SignalsTrip(trip_block.nVersion, consensus));
    while (!CheckProofOfWork(trip_block.GetHash(), trip_block.nBits, consensus)) ++trip_block.nNonce;
    BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(trip_block), /*force_processing=*/true, /*min_pow_checked=*/true, /*new_block=*/nullptr));
    const int snapshot_height{290};
    mineBlocks(snapshot_height - 150);
    std::vector<std::shared_ptr<CBlock>> blocks;
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(chainman.ActiveHeight(), snapshot_height);
        BOOST_REQUIRE(chainman.ActiveChain()[150]->GetBlockHash() == trip_block.GetHash());
        for (int height{1}; height <= snapshot_height; ++height) {
            blocks.push_back(std::make_shared<CBlock>());
            BOOST_REQUIRE(chainman.m_blockman.ReadBlock(*blocks.back(), *chainman.ActiveChain()[height]));
        }
    }

    // Load a snapshot taken after the lock-in into a chainstate that has not validated any block.
    BOOST_REQUIRE(CreateAndActivateUTXOSnapshot(this, NoMalleation, /*reset_chainstate=*/true));
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.CurrentChainstate().m_from_snapshot_blockhash);
        BOOST_CHECK_EQUAL(chainman.m_versionbitscache.Info(*chainman.ActiveTip(), consensus, Consensus::DEPLOYMENT_TRIPWIRE_TRIP).next_state, "locked_in");
        BOOST_CHECK(!IsTrippedAfter(chainman.ActiveTip(), chainman));
    }

    // On top of the snapshot, spending through 0xc4 is valid until the trip deployment is active, which the snapshot
    // chainstate knows from the headers alone. Then it is invalid, and spending through 0xc0 is not.
    const auto leaf_spend{[&](uint32_t vout, uint8_t leaf_version) {
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint{fund_tx.GetHash(), vout});
        tx.vout.emplace_back(fund_tx.vout[vout].nValue - 1000, CScript() << OP_TRUE);
        const auto sig{SignTaproot(tx, fund_tx.vout[vout], tap_key, ComputeTapleafHash(leaf_version, leaf))};
        tx.vin[0].scriptWitness = CScriptWitness{{sig, leaf, *spenddata.scripts.at({leaf, leaf_version}).begin()}};
        return tx;
    }};
    BOOST_CHECK(WITH_LOCK(cs_main, return TestBlockValidity(chainman.ActiveChainstate(), CreateBlock({leaf_spend(2, TAPROOT_LEAF_TRIPWIRE)}, coinbase_spk),
                                                            /*check_pow=*/false, /*check_merkle_root=*/true)).IsValid());
    mineBlocks(431 - snapshot_height);
    BOOST_CHECK(WITH_LOCK(cs_main, return IsTrippedAfter(chainman.ActiveTip(), chainman)));
    const auto c4_block{std::make_shared<CBlock>(CreateBlock({leaf_spend(2, TAPROOT_LEAF_TRIPWIRE)}, coinbase_spk))};
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return TestBlockValidity(chainman.ActiveChainstate(), *c4_block, /*check_pow=*/true, /*check_merkle_root=*/true)).GetRejectReason(),
                      "block-script-verify-flag-failed (Leaf version 0xc4 is disabled since the Tripwire tripped)");
    BOOST_CHECK(chainman.ProcessNewBlock(c4_block, /*force_processing=*/true, /*min_pow_checked=*/true, /*new_block=*/nullptr));
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveHeight()), 431);
    const CBlock c0_block{CreateAndProcessBlock({leaf_spend(1, TAPROOT_LEAF_TAPSCRIPT)}, coinbase_spk)};
    BOOST_CHECK(WITH_LOCK(cs_main, return chainman.ActiveTip()->GetBlockHash()) == c0_block.GetHash());

    // Background validation goes through the tripping block, with its signal and trigger rules, and validates the snapshot.
    Chainstate& background{*Assert(WITH_LOCK(cs_main, return chainman.HistoricalChainstate()))};
    for (const auto& block : blocks) {
        BlockValidationState state;
        {
            LOCK(cs_main);
            BOOST_REQUIRE(chainman.AcceptBlock(block, state, /*ppindex=*/nullptr, /*fRequested=*/true, /*dbp=*/nullptr,
                                               /*fNewBlock=*/nullptr, /*min_pow_checked=*/true));
        }
        BOOST_REQUIRE(background.ActivateBestChain(state, block));
    }
    LOCK(cs_main);
    BOOST_CHECK(!chainman.HistoricalChainstate());
    BOOST_CHECK(chainman.CurrentChainstate().m_assumeutxo == Assumeutxo::VALIDATED);
}

BOOST_AUTO_TEST_SUITE_END()
