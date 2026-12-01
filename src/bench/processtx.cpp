// Copyright (c) 2025 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <bench/bench.h>
#include <consensus/merkle.h>
#include <node/mining_types.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <test/util/mining.h>
#include <test/util/script.h>
#include <test/util/setup_common.h>
#include <test/util/transaction_utils.h>
#include <validation.h>

#include <secp256k1.h>

#include <vector>

//! Dummy secp context necessary cause we overwrite CKey::Sign.
static secp256k1_context* secp256k1_ctx{nullptr};

/** A hacky nonce function which returns an RFC6979 nonce but will tweak it slightly on every call with the same tx and key (up to 256 calls). */
extern "C" int nonce_function_yolo(unsigned char *nonce32, const unsigned char *msg32, const unsigned char *key32, const unsigned char *algo16, void *data, unsigned int counter)
{
    Assert(secp256k1_nonce_function_rfc6979(nonce32, msg32, key32, algo16, data, counter) == 1);
    static unsigned char modifier{0};
    nonce32[31] = modifier++;
    return 1;
}

/** Copied from src/key.cpp */
static bool SigHasLowR(const secp256k1_ecdsa_signature* sig)
{
    unsigned char compact_sig[64];
    secp256k1_ecdsa_signature_serialize_compact(secp256k1_ctx, compact_sig, sig);

    // In DER serialization, all values are interpreted as big-endian, signed integers. The highest bit in the integer indicates
    // its signed-ness; 0 is positive, 1 is negative. When the value is interpreted as a negative integer, it must be converted
    // to a positive value by prepending a 0x00 byte so that the highest bit is 0. We can avoid this prepending by ensuring that
    // our highest bit is always 0, and thus we must check that the first byte is less than 0x80.
    return compact_sig[0] < 0x80;
}

/**
 * Re-define CKey::Sign() to return a different signature when called with the same tx and key. This is achieved by using a
 * tweaked version nonce function than secp256k1's RC6979.
 */
static void SignYOLO(const CKey& key, const uint256 &hash, std::vector<unsigned char>& out_sig)
{
    out_sig.resize(CPubKey::SIGNATURE_SIZE);
    size_t nSigLen = CPubKey::SIGNATURE_SIZE;
    unsigned char extra_entropy[32] = {0};
    secp256k1_ecdsa_signature sig;
    uint32_t counter = 0;
    Assert(secp256k1_ecdsa_sign(secp256k1_ctx, &sig, hash.begin(), UCharCast(key.begin()), nonce_function_yolo, nullptr) == 1);

    // Grind for low R
    while (!SigHasLowR(&sig)) {
        WriteLE32(extra_entropy, ++counter);
        Assert(secp256k1_ecdsa_sign(secp256k1_ctx, &sig, hash.begin(), UCharCast(key.begin()), nonce_function_yolo, extra_entropy) == 1);
    }
    secp256k1_ecdsa_signature_serialize_der(secp256k1_ctx, out_sig.data(), &nSigLen, &sig);
    out_sig.resize(nSigLen);
    // Additional verification step to prevent using a potentially corrupted signature
    secp256k1_pubkey pk;
    Assert(secp256k1_ec_pubkey_create(secp256k1_ctx, &pk, UCharCast(key.begin())));
    Assert(secp256k1_ecdsa_verify(secp256k1_context_static, &sig, hash.begin(), &pk));
}

/** Create a SIGHASH_DEFAULT Tapscript signature with provided aux data. Ported from src/script/sign. */
static void CreateTapSig(const CMutableTransaction& tx, const PrecomputedTransactionData& tx_data, const int input_idx, const CKey& key, std::vector<unsigned char>& sig, const XOnlyPubKey& pubkey, const uint256& leaf_hash, const uint256& aux)
{
    assert(tx_data.m_bip341_taproot_ready && tx_data.m_spent_outputs_ready);

    ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false; // Only support annex-less signing.
    execdata.m_codeseparator_pos_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF; // Only support non-OP_CODESEPARATOR signing.
    execdata.m_tapleaf_hash_init = true;
    execdata.m_tapleaf_hash = leaf_hash;
    uint256 hash;
    assert(SignatureHashSchnorr(hash, execdata, tx, input_idx, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, tx_data, MissingDataBehavior::FAIL));
    sig.resize(64);
    assert(key.SignSchnorr(hash, sig, /* merkle_root = */nullptr, aux));
}

/**
 * Benchmark the time it takes to ProcessTransaction() a standard tx spending legacy inputs.
 *
 * In this benchmark we are focused on trying to evade caching. Our transaction will spend as many inputs as optimal. It will fail on
 * a CLEANSTACK check in the very last input to maximize the number of CheckInputScripts() calls. It will have as many signature checks
 * as possible per input (15). To optimize for space we reuse the same pubkey for each of the 15 checks. We can't reuse signatures, as
 * they are cached. Therefore we create 15 different signatures for the same pubkey, hence the secp hacks above.
 */
static void ProcessTxLegacy(benchmark::Bench& bench)
{
    auto test_setup{MakeNoLogFileContext<TestingSetup>()};
    secp256k1_ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    const unsigned input_count{45};

    // To impose a validation burden we have to provide valid signatures. But we can use the same pubkey for each!
    const auto key{GenerateRandomKey()};
    const auto pubkey{key.GetPubKey()};

    // Create a first P2SH script with as many sig checks as is standard.
    const auto redeem_script{CScript() << OP_15 << pubkey << OP_DUP << OP_2DUP << OP_2DUP << OP_3DUP << OP_3DUP << OP_3DUP << OP_15 << OP_CHECKMULTISIG};
    const CScript spk{GetScriptForDestination(ScriptHash(redeem_script))};

    // Create the same P2SH script but make it end with a CLEANSTACK failure.
    auto unclean_redeem_script{redeem_script};
    unclean_redeem_script << OP_1;
    const CScript unclean_spk{GetScriptForDestination(ScriptHash(unclean_redeem_script))};

    // Mine enough output to cover the number of inputs in the attack tx.
    auto block{PrepareBlock(test_setup->m_node, {})};
    auto coinbase_tx{(CMutableTransaction*)block->vtx[0].get()};
    coinbase_tx->vout.clear();
    coinbase_tx->vout.resize(input_count, CTxOut(50 * COIN / input_count, spk));
    coinbase_tx->vout[coinbase_tx->vout.size() - 1].scriptPubKey = unclean_spk;
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    assert(!MineBlock(test_setup->m_node, block).IsNull());

    // Make the outputs mature.
    for (int i{0}; i < 99; ++i) Assert(!MineBlock(test_setup->m_node, {}).IsNull());

    // Create the script to use in all outputs of the attack transaction. A dummy p2wpkh.
    std::vector<unsigned char> dummy_hash(WITNESS_V0_KEYHASH_SIZE, 0);
    const auto dummy_p2wpkh{CScript() << OP_0 << dummy_hash};
    const CTxOut dummy_txo{294, dummy_p2wpkh};

    // Before creating the attack transaction estimate how many outputs we can fit.
    std::vector<unsigned char> dummy_sig(CPubKey::SIGNATURE_SIZE, 0);
    const std::vector<unsigned char> redeem_script_ser{redeem_script.begin(), redeem_script.end()};
    CTxIn dummy_txin;
    dummy_txin.scriptSig << EMPTY;
    for (unsigned j{0}; j < MAX_P2SH_SIGOPS; ++j) dummy_txin.scriptSig << dummy_sig;
    dummy_txin.scriptSig << redeem_script_ser;
    CMutableTransaction dummy_tx;
    dummy_tx.vin.resize(input_count, dummy_txin);
    dummy_tx.vout.push_back(dummy_txo);
    // +1 because we expect the vout length compact size to be 3 bytes not 1 (so +2) but also we
    // did not count the unclean redeem script additional byte above (so only +1).
    const auto available_weight{MAX_STANDARD_TX_WEIGHT - GetTransactionWeight(CTransaction(dummy_tx)) - 1 * WITNESS_SCALE_FACTOR};
    const auto out_count{available_weight / (GetSerializeSize(dummy_txo) * WITNESS_SCALE_FACTOR)};

    // Create the attack transaction.
    const auto prev_txid{block->vtx[0]->GetHash()};
    CMutableTransaction attack_tx;
    attack_tx.vin.reserve(input_count);
    for (unsigned i{0}; i < input_count; ++i) {
        attack_tx.vin.push_back(CTxIn(COutPoint(prev_txid, i)));
    }
    attack_tx.vout.resize(out_count, dummy_txo);

    // Create the 15 signatures per input.
    std::vector<unsigned char> sig;
    for (unsigned i{0}; i < input_count; ++i) {
        const auto& script_code{[&] {
            if (i < input_count - 1) return redeem_script;
            return unclean_redeem_script;
        }()};
        const auto hash{SignatureHash(script_code, attack_tx, i, SIGHASH_ALL, /*dummy*/0, SigVersion::BASE)};
        attack_tx.vin[i].scriptSig << EMPTY;
        for (unsigned j{0}; j < MAX_P2SH_SIGOPS; ++j) {
            SignYOLO(key, hash, sig);
            sig.push_back((unsigned char)SIGHASH_ALL);
            attack_tx.vin[i].scriptSig << sig;
        }
        std::vector<uint8_t> ser_script{script_code.begin(), script_code.end()};
        attack_tx.vin[i].scriptSig << ser_script;
    }

    // Measure how long it takes to process the transaction.
    const auto tx{MakeTransactionRef(attack_tx)};
    std::cout << "In " << tx->vin.size() << " out " << tx->vout.size() << " Weight " << GetTransactionWeight(*tx) << std::endl;
    bench.run([&] {
        const auto result{test_setup->m_node.chainman->ProcessTransaction(tx)};
        Assert(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    });
}

/**
 * Benchmark the time it takes to ProcessTransaction() a standard tx spending legacy inputs.
 *
 * In this benchmark we give up on avoiding signature caching to maximize the amount of data hashed in validating the scripts,
 * which is really the expensive operation here, not the secp verification. To this end we create a single signature per input
 * and have the redeem script DUP it 15 times. This is otherwise doing the same as the previous benchmark.
 */
static void ProcessTxLegacySameSig(benchmark::Bench& bench)
{
    auto test_setup{MakeNoLogFileContext<TestingSetup>()};
    secp256k1_ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    // BIP54 caps the legacy sigops of a transaction at MAX_TX_LEGACY_SIGOPS, and every input here has MAX_P2SH_SIGOPS.
    const unsigned input_count{MAX_TX_LEGACY_SIGOPS / MAX_P2SH_SIGOPS};

    // To impose a validation burden we have to provide valid signatures. But we can use the same pubkey for each!
    const auto key{GenerateRandomKey()};
    const auto pubkey{key.GetPubKey()};

    // Create a first P2SH script with as many sig checks as is standard.
    const auto redeem_script{CScript()
        << OP_DUP << OP_2DUP << OP_2DUP << OP_3DUP << OP_3DUP << OP_3DUP // Duplicate the signature 15 times
        << OP_15 << pubkey << OP_DUP << OP_2DUP << OP_2DUP << OP_3DUP << OP_3DUP << OP_3DUP << OP_15 << OP_CHECKMULTISIG};
    const CScript spk{GetScriptForDestination(ScriptHash(redeem_script))};

    // Create the same P2SH script but make it end with a CLEANSTACK failure.
    auto unclean_redeem_script{redeem_script};
    unclean_redeem_script << OP_1;
    const CScript unclean_spk{GetScriptForDestination(ScriptHash(unclean_redeem_script))};

    // Mine enough output to cover the number of inputs in the attack tx.
    auto block{PrepareBlock(test_setup->m_node, {})};
    auto coinbase_tx{(CMutableTransaction*)block->vtx[0].get()};
    coinbase_tx->vout.clear();
    coinbase_tx->vout.resize(input_count, CTxOut(50 * COIN / input_count, spk));
    coinbase_tx->vout[coinbase_tx->vout.size() - 1].scriptPubKey = unclean_spk;
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    assert(!MineBlock(test_setup->m_node, block).IsNull());

    // Make the outputs mature.
    for (int i{0}; i < 99; ++i) Assert(!MineBlock(test_setup->m_node, {}).IsNull());

    // Create the script to use in all outputs of the attack transaction. A dummy p2wpkh.
    std::vector<unsigned char> dummy_hash(WITNESS_V0_KEYHASH_SIZE, 0);
    const auto dummy_p2wpkh{CScript() << OP_0 << dummy_hash};
    const CTxOut dummy_txo{294, dummy_p2wpkh};

    // Before creating the attack transaction estimate how many outputs we can fit.
    std::vector<unsigned char> dummy_sig(CPubKey::SIGNATURE_SIZE, 0);
    const std::vector<unsigned char> redeem_script_ser{redeem_script.begin(), redeem_script.end()};
    CTxIn dummy_txin;
    dummy_txin.scriptSig << EMPTY << dummy_sig << redeem_script_ser;
    CMutableTransaction dummy_tx;
    dummy_tx.vin.resize(input_count, dummy_txin);
    dummy_tx.vout.push_back(dummy_txo);
    // +1 because we expect the vout length compact size to be 3 bytes not 1 (so +2) but also we
    // did not count the unclean redeem script additional byte above (so only +1).
    const auto available_weight{MAX_STANDARD_TX_WEIGHT - GetTransactionWeight(CTransaction(dummy_tx)) - 1 * WITNESS_SCALE_FACTOR};
    const auto out_count{available_weight / (GetSerializeSize(dummy_txo) * WITNESS_SCALE_FACTOR)};

    // Create the attack transaction.
    const auto prev_txid{block->vtx[0]->GetHash()};
    CMutableTransaction attack_tx;
    attack_tx.vin.reserve(input_count);
    for (unsigned i{0}; i < input_count; ++i) {
        attack_tx.vin.push_back(CTxIn(COutPoint(prev_txid, i)));
    }
    attack_tx.vout.resize(out_count, dummy_txo);

    // Create a signature per input.
    std::vector<unsigned char> sig;
    for (unsigned i{0}; i < input_count; ++i) {
        const auto& script_code{[&] {
            if (i < input_count - 1) return redeem_script;
            return unclean_redeem_script;
        }()};
        std::vector<uint8_t> ser_script{script_code.begin(), script_code.end()};
        const auto hash{SignatureHash(script_code, attack_tx, i, SIGHASH_ALL, /*dummy*/0, SigVersion::BASE)};
        Assert(key.Sign(hash, sig));
        sig.push_back((unsigned char)SIGHASH_ALL);
        attack_tx.vin[i].scriptSig << EMPTY << sig << ser_script;
    }

    // Measure how long it takes to process the transaction.
    const auto tx{MakeTransactionRef(attack_tx)};
    std::cout << "In " << tx->vin.size() << " out " << tx->vout.size() << " Weight " << GetTransactionWeight(*tx) << std::endl;
    bench.run([&] {
        const auto result{test_setup->m_node.chainman->ProcessTransaction(tx)};
        Assert(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    });
}

/** Benchmark a transaction spending p2wsh outputs. We try to exploit the witnessScript re-hashing. */
static void ProcessTxP2WSH(benchmark::Bench& bench)
{
    auto test_setup{MakeNoLogFileContext<TestingSetup>()};

    // By standardness we need to provide valid signatures to trigger a sighash computation.
    const auto key{GenerateRandomKey()};
    const auto pubkey{key.GetPubKey()};

    // A witness script which maximizes the number of signature operations subject to the limitation on the number
    // of opcodes (201), the maximum size of a witness script (3600) and the maximum size of the witness stack (100).
    // We also need to take into consideration the maximum standard tx size: it's not the optimal thing to just have
    // a stack full of 71-byte sigs. It's better to use 1 opcode from our budget to duplicate it 3 times. Note also
    // we can't use minimal size signatures as they need to be valid.
    // The solution taken here was not formally analyzed to be the absolute worst case, but should be fairly close. We
    // use CHECKMULTISIGs for the highest sigops / op ratio. We duplicate a single signature provided on the stack as
    // needed. This results in 125 signature checks, each requiring to hash the whole 3600 bytes witness script. This
    // is 450KB hashed per input, and 104 of them fit in a standard tx: that's 46.8MB hashed per tx.
    auto witness_script{CScript()};
    for (int i{0}; i < 6; ++i) {
        // From a stack of <<> <sig>> get a copy <<> {<sig>}*20> on top.
        witness_script << OP_2DUP << OP_DUP << OP_2DUP << OP_3DUP << OP_3DUP << OP_3DUP << OP_3DUP << OP_3DUP << OP_DUP;
        // Execute a CMS using those 20 sigs, resetting the stack to <<> <sig>>. To not run into the witness script size
        // limit we 3DUP the last 3 pubkeys.
        witness_script << 20;
        for (int j{0}; j < 14; ++j) witness_script << pubkey;
        witness_script << OP_3DUP << OP_3DUP << 20 << OP_CHECKMULTISIGVERIFY;
    }
    // Create as large a multisig as possible before running into the 201 opcodes limit. That's a 5-of-5.
    witness_script << OP_DUP << OP_2DUP << OP_DUP << 5;
    for (int i{0}; i < 5; ++i) witness_script << pubkey; // space isn't the binding constraint.
    witness_script << 5 << OP_CHECKMULTISIGVERIFY;

    // Finish with an element that cast to true that is as large as possible. We assume a PUSHDATA2
    // push because i calculated the script size by hand first.
    Assert(ToByteVector(witness_script).size() < MAX_STANDARD_P2WSH_SCRIPT_SIZE);
    const auto elem_size{MAX_STANDARD_P2WSH_SCRIPT_SIZE - ToByteVector(witness_script).size() - 3};
    const std::vector<uint8_t> large_true_elem(elem_size, 1);
    witness_script << large_true_elem;
    Assert(ToByteVector(witness_script).size() == MAX_STANDARD_P2WSH_SCRIPT_SIZE);
    const CScript spk{GetScriptForDestination(WitnessV0ScriptHash(witness_script))};

    // Construct a dummy witness which satisfies the above script. This is used for size calculations.
    std::vector<uint8_t> dummy_sig(71);
    std::vector<std::vector<unsigned char>> witness_stack;
    witness_stack.push_back({});
    witness_stack.push_back(dummy_sig);
    witness_stack.push_back(ToByteVector(witness_script));
    CScriptWitness witness{witness_stack};

    // Create the attack transaction with the smallest output and with as many inputs as is standard.
    CMutableTransaction attack_tx;
    attack_tx.vout.emplace_back(0, CScript() << OP_RETURN);
    while (true) {
        attack_tx.vin.emplace_back();
        attack_tx.vin.back().scriptWitness = witness;
        if (GetTransactionWeight(CTransaction(attack_tx)) > MAX_STANDARD_TX_WEIGHT) {
            attack_tx.vin.pop_back();
            break;
        }
    }
    const auto input_count{attack_tx.vin.size()};

    // Mine enough output to cover the number of inputs in the attack tx.
    auto block{PrepareBlock(test_setup->m_node, {})};
    auto coinbase_tx{(CMutableTransaction*)block->vtx[0].get()};
    const auto coin_value{50 * COIN / input_count};
    coinbase_tx->vout.clear();
    coinbase_tx->vout.resize(input_count, CTxOut(coin_value, spk));
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    assert(!MineBlock(test_setup->m_node, block).IsNull());

    // Make the outputs mature.
    for (int i{0}; i < 99; ++i) Assert(!MineBlock(test_setup->m_node, {}).IsNull());

    // Link the inputs of the attack transaction to the created outputs.
    const auto prev_txid{block->vtx[0]->GetHash()};
    for (uint32_t i{0}; i < input_count; ++i) {
        attack_tx.vin[i].prevout = COutPoint(prev_txid, i);
    }

    // Rewrite the witness for each input with valid signatures.
    std::vector<uint8_t> sig;
    for (uint32_t i{0}; i < input_count; ++i) {
        // Create a signature for this input.
        const auto hash{SignatureHash(witness_script, attack_tx, i, SIGHASH_ALL, coin_value, SigVersion::WITNESS_V0)};
        Assert(key.Sign(hash, sig));
        sig.push_back((unsigned char)SIGHASH_ALL);

        // Re-create the witness with the correct signature. If this is the last input
        // of the transaction make it fail with a CLEANSTACK error.
        std::vector<std::vector<unsigned char>> witness_stack;
        if (i == input_count - 1) {
            witness_stack.push_back({});
        }
        witness_stack.push_back({});
        witness_stack.push_back(sig);
        witness_stack.push_back(ToByteVector(witness_script));
        attack_tx.vin[i].scriptWitness = CScriptWitness{witness_stack};
    }

    // Measure how long it takes to process the transaction.
    const auto tx{MakeTransactionRef(attack_tx)};
    std::cout << "In " << tx->vin.size() << " out " << tx->vout.size() << " Weight " << GetTransactionWeight(*tx) << std::endl;
    bench.run([&] {
        const auto result{test_setup->m_node.chainman->ProcessTransaction(tx)};
        Assert(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    });
}

/**
 * Benchmark the time it takes to ProcessTransaction() a standard tx spending legacy inputs when sighashes are cached.
 */
static void ProcessTxLegacyCached(benchmark::Bench& bench)
{
    auto test_setup{MakeNoLogFileContext<TestingSetup>()};
    secp256k1_ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    const unsigned input_count{650};

    // To impose a validation burden we have to provide valid signatures. But we can use the same pubkey for each!
    const auto key{GenerateRandomKey()};
    const auto pubkey{key.GetPubKey()};

    // Since the victim is caching sighashes, we might as well use a single sigop per output, which allows us to use
    // P2PK preparation outputs and therefore save the size of the script in each of the attack tx's inputs.
    const CScript spk{CScript() << pubkey << OP_CHECKSIG};

    // We still need the last script to result in a CLEANSTACK failure, and we have to use a p2sh for that.
    auto unclean_redeem_script{CScript() << pubkey << OP_CHECKSIG << OP_1};
    const CScript unclean_spk{GetScriptForDestination(ScriptHash(unclean_redeem_script))};

    // Mine enough output to cover the number of inputs in the attack tx.
    auto block{PrepareBlock(test_setup->m_node, {})};
    auto coinbase_tx{(CMutableTransaction*)block->vtx[0].get()};
    coinbase_tx->vout.clear();
    coinbase_tx->vout.resize(input_count, CTxOut(50 * COIN / input_count, spk));
    coinbase_tx->vout[coinbase_tx->vout.size() - 1].scriptPubKey = unclean_spk;
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    assert(!MineBlock(test_setup->m_node, block).IsNull());

    // Make the outputs mature.
    for (int i{0}; i < 99; ++i) Assert(!MineBlock(test_setup->m_node, {}).IsNull());

    // Create the script to use in all outputs of the attack transaction. A dummy p2wpkh.
    std::vector<unsigned char> dummy_hash(WITNESS_V0_KEYHASH_SIZE, 0);
    const auto dummy_p2wpkh{CScript() << OP_0 << dummy_hash};
    const CTxOut dummy_txo{294, dummy_p2wpkh};

    // Before creating the attack transaction estimate how many outputs we can fit.
    std::vector<unsigned char> dummy_sig(CPubKey::SIGNATURE_SIZE, 0);
    const std::vector<unsigned char> unclean_redeem_script_ser{unclean_redeem_script.begin(), unclean_redeem_script.end()};
    CTxIn dummy_txin;
    dummy_txin.scriptSig << dummy_sig;
    CMutableTransaction dummy_tx;
    dummy_tx.vin.resize(input_count, dummy_txin);
    dummy_tx.vin.emplace_back(COutPoint(), CScript() << dummy_sig<< unclean_redeem_script_ser);
    dummy_tx.vout.push_back(dummy_txo);
    // +1 because we expect the vout length compact size to be 3 bytes not 1 (so +2).
    const auto available_weight{MAX_STANDARD_TX_WEIGHT - GetTransactionWeight(CTransaction(dummy_tx)) - 2 * WITNESS_SCALE_FACTOR};
    const auto out_count{available_weight / (GetSerializeSize(dummy_txo) * WITNESS_SCALE_FACTOR)};

    // Create the attack transaction.
    const auto prev_txid{block->vtx[0]->GetHash()};
    CMutableTransaction attack_tx;
    attack_tx.vin.reserve(input_count);
    for (unsigned i{0}; i < input_count; ++i) {
        attack_tx.vin.push_back(CTxIn(COutPoint(prev_txid, i)));
    }
    attack_tx.vout.resize(out_count, dummy_txo);

    // Create a valid signature for each input.
    std::vector<unsigned char> sig;
    for (unsigned i{0}; i < input_count; ++i) {
        const auto& script_code{[&] {
            if (i < input_count - 1) return spk;
            return unclean_redeem_script;
        }()};
        const auto hash{SignatureHash(script_code, attack_tx, i, SIGHASH_ALL, /*dummy*/0, SigVersion::BASE)};
        Assert(key.Sign(hash, sig));
        sig.push_back((unsigned char)SIGHASH_ALL);
        attack_tx.vin[i].scriptSig << sig;
        if (i == input_count - 1) {
            std::vector<uint8_t> ser_script{script_code.begin(), script_code.end()};
            attack_tx.vin[i].scriptSig << ser_script;
        }
    }

    // Measure how long it takes to process the transaction.
    const auto tx{MakeTransactionRef(attack_tx)};
    std::cout << "In " << tx->vin.size() << " out " << tx->vout.size() << " Weight " << GetTransactionWeight(*tx) << std::endl;
    bench.run([&] {
        const auto result{test_setup->m_node.chainman->ProcessTransaction(tx)};
        Assert(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    });
}

/**
 * Benchmark the maximum time it takes to ProcessTransaction() a standard tx spending a massive Taproot input.
 *
 * I think the worst case in Taproot is to take advantage of the lifted maximum script size to construct an
 * almost-4MB script. The longest validation time per op i could come up with was by using RIPEMD160 on a
 * maximum size stack element. This is an interesting case because it uses a single-input transaction and
 * therefore cannot be improved by parallel script validation.
 *
 * Another interesting fact is how since all the work is in a single input the double call to script validation
 * on standardness failure in `CheckInputScripts()` becomes quite expensive. With the legacy-multi-inputs version
 * only the very last input, that is non-standard, would be repeated. Here we fully exploit the 2x calls to `CScriptCheck()`.
 *
 * Finally, i wasn't sure i could turn this transaction into a nonstandard-but-consensus-valid transaction,
 * to avoid the attacker getting marked as `Misbehaving()`. Obviously the CLEANSTACK technique used for legacy
 * isn't possible here since it's consensus in Segwit. But turns out OP_NOP's are still available in Tapscript
 * and trigger a standardness failure, so i just add one at the very end of my script.
 */
static void ProcessTxTaproot(benchmark::Bench& bench, opcodetype hash_op)
{
    auto test_setup{MakeNoLogFileContext<TestingSetup>()};

    // Create the large Script which requires tons of hash opcodes, given by hash_op.
    std::vector<uint8_t> dummy_max_elem(MAX_SCRIPT_ELEMENT_SIZE, 1);
    auto attack_script{CScript() << dummy_max_elem << OP_DUP << OP_DUP};
    const auto ops_batch_count{57'024}; // Maximum that fits.
    for (int i{0}; i < ops_batch_count; ++i) {
        attack_script << OP_3DUP << hash_op << OP_DROP << hash_op << OP_DROP << hash_op << OP_DROP;
    }
    attack_script << OP_DROP << OP_DROP << OP_NOP10; // Make it consensus valid but non-standard.

    // Create a Taproot with a dummy internal key.
    XOnlyPubKey nums{ParseHex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")};
    TaprootBuilder builder;
    builder.Add(0, attack_script, TAPROOT_LEAF_TAPSCRIPT);
    builder.Finalize(nums);

    // Mine the preparation output.
    auto block{PrepareBlock(test_setup->m_node, {})};
    auto coinbase_tx{(CMutableTransaction*)block->vtx[0].get()};
    coinbase_tx->vout.clear();
    coinbase_tx->vout.emplace_back(50 * COIN, GetScriptForDestination(builder.GetOutput()));
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    assert(!MineBlock(test_setup->m_node, block).IsNull());

    // Get it to mature.
    for (int i{0}; i < 99; ++i) Assert(!MineBlock(test_setup->m_node, {}).IsNull());

    // Craft the attack tx. We use the smallest standard output possible.
    const auto prev_txid{block->vtx[0]->GetHash()};
    const auto control_blocks{builder.GetSpendData().scripts.begin()->second};
    const auto& cb{*control_blocks.begin()};
    CMutableTransaction attack_tx;
    attack_tx.vin.emplace_back(COutPoint(prev_txid, 0));
    std::vector<std::vector<unsigned char>> witness_stack;
    witness_stack.emplace_back(attack_script.begin(), attack_script.end());
    witness_stack.emplace_back(cb.begin(), cb.end());
    attack_tx.vin[0].scriptWitness = CScriptWitness{witness_stack};
    attack_tx.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<uint8_t>(3));

    // Measure how long it takes to process the transaction.
    const auto tx{MakeTransactionRef(attack_tx)};
    std::cout << "Weight: " << GetTransactionWeight(*tx) << std::endl;
    bench.run([&] {
        const auto result{test_setup->m_node.chainman->ProcessTransaction(tx)};
        Assert(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    });
}

/** Benchmark ProcessTxTaproot() hashing with RIPEMD160, as it's the least optimized hash. */
static void ProcessTxTaprootRipemd160(benchmark::Bench& bench)
{
    ProcessTxTaproot(bench, OP_RIPEMD160);
}

/** Benchmark ProcessTxTaproot() hashing with HASH256. */
static void ProcessTxTaprootHash256(benchmark::Bench& bench)
{
    ProcessTxTaproot(bench, OP_HASH256);
}

/**
 * Benchmark the maximum time it takes to ProcessTransaction() a standard tx spending a massive Taproot input that casts
 * a maximum size stack element to a bool as many times as possible. In Tapscript OP_IF and OP_NOTIF only accept an
 * empty or a 1 argument, so OP_IFDUP and OP_VERIFY are the only opcodes that scan an arbitrary element. The element
 * only has a 1 in its last byte, so every cast scans all of it.
 */
static void ProcessTxTaprootCastToBool(benchmark::Bench& bench)
{
    auto test_setup{MakeNoLogFileContext<TestingSetup>()};

    // Create the large Script. A max sized element which is true only because of its last byte. Each cycle pushes 999
    // copies of it with OP_IFDUP, which casts each one, and then casts all of them with OP_VERIFY. That keeps the
    // stack at 1000 elements, the limit.
    std::vector<uint8_t> max_elem(MAX_SCRIPT_ELEMENT_SIZE, 0);
    max_elem.back() = 1;
    auto attack_script{CScript() << max_elem};
    const auto cycle_count{199}; // Maximum that fits.
    for (int i{0}; i < cycle_count; ++i) {
        for (int j{0}; j < 999; ++j) attack_script << OP_IFDUP;
        for (int j{0}; j < 999; ++j) attack_script << OP_VERIFY;
    }
    attack_script << OP_NOP10; // Make it consensus valid but non-standard.

    // Create a Taproot with a dummy internal key.
    XOnlyPubKey nums{ParseHex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")};
    TaprootBuilder builder;
    builder.Add(0, attack_script, TAPROOT_LEAF_TAPSCRIPT);
    builder.Finalize(nums);

    // Mine the preparation output.
    auto block{PrepareBlock(test_setup->m_node, {})};
    auto coinbase_tx{(CMutableTransaction*)block->vtx[0].get()};
    coinbase_tx->vout.clear();
    coinbase_tx->vout.emplace_back(50 * COIN, GetScriptForDestination(builder.GetOutput()));
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    assert(!MineBlock(test_setup->m_node, block).IsNull());

    // Get it to mature.
    for (int i{0}; i < 99; ++i) Assert(!MineBlock(test_setup->m_node, {}).IsNull());

    // Craft the attack tx. We use the smallest standard output possible.
    const auto prev_txid{block->vtx[0]->GetHash()};
    const auto control_blocks{builder.GetSpendData().scripts.begin()->second};
    const auto& cb{*control_blocks.begin()};
    CMutableTransaction attack_tx;
    attack_tx.vin.emplace_back(COutPoint(prev_txid, 0));
    std::vector<std::vector<unsigned char>> witness_stack;
    witness_stack.emplace_back(attack_script.begin(), attack_script.end());
    witness_stack.emplace_back(cb.begin(), cb.end());
    attack_tx.vin[0].scriptWitness = CScriptWitness{witness_stack};
    attack_tx.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<uint8_t>(3));

    // Measure how long it takes to process the transaction.
    const auto tx{MakeTransactionRef(attack_tx)};
    std::cout << "Weight: " << GetTransactionWeight(*tx) << std::endl;
    bench.run([&] {
        const auto result{test_setup->m_node.chainman->ProcessTransaction(tx)};
        Assert(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    });
}

/**
 * Benchmark the maximum time it takes to ProcessTransaction() a standard tx spending a massive Taproot input
 * with OP_ROLLs.
 */
static void ProcessTxTaprootRoll(benchmark::Bench& bench)
{
    auto test_setup{MakeNoLogFileContext<TestingSetup>()};

    // Create the large Script which requires tons of OP_ROLLs. First create a max sized stack. OP_ROLL the bottom
    // element as many times as possible and then DROP most of the stack to pass the consensus-CLEANSTACK. Finally
    // append an OP_NOP to make it non-standard.
    auto attack_script{CScript() << OP_1 << OP_DUP << OP_2DUP};
    for (int i{0}; i < 331; ++i) attack_script << OP_3DUP;
    attack_script << OP_DUP << 998 << OP_SWAP;
    const auto ops_batch_count{132'786}; // Maximum that fits.
    for (int i{0}; i < ops_batch_count; ++i) attack_script << OP_SWAP << OP_DUP << OP_ROLL;
    for (int i{0}; i < 998; ++i) attack_script << OP_DROP;
    attack_script << OP_NOP10;

    // Create a Taproot with a dummy internal key.
    XOnlyPubKey nums{ParseHex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")};
    TaprootBuilder builder;
    builder.Add(0, attack_script, TAPROOT_LEAF_TAPSCRIPT);
    builder.Finalize(nums);

    // Mine the preparation output.
    auto block{PrepareBlock(test_setup->m_node, {})};
    auto coinbase_tx{(CMutableTransaction*)block->vtx[0].get()};
    coinbase_tx->vout.clear();
    coinbase_tx->vout.emplace_back(50 * COIN, GetScriptForDestination(builder.GetOutput()));
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    assert(!MineBlock(test_setup->m_node, block).IsNull());

    // Get it to mature.
    for (int i{0}; i < 99; ++i) Assert(!MineBlock(test_setup->m_node, {}).IsNull());

    // Craft the attack tx. We use the smallest standard output possible.
    const auto prev_txid{block->vtx[0]->GetHash()};
    const auto control_blocks{builder.GetSpendData().scripts.begin()->second};
    const auto& cb{*control_blocks.begin()};
    CMutableTransaction attack_tx;
    attack_tx.vin.emplace_back(COutPoint(prev_txid, 0));
    std::vector<std::vector<unsigned char>> witness_stack;
    witness_stack.emplace_back(attack_script.begin(), attack_script.end());
    witness_stack.emplace_back(cb.begin(), cb.end());
    attack_tx.vin[0].scriptWitness = CScriptWitness{witness_stack};
    attack_tx.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<uint8_t>(3));

    // Measure how long it takes to process the transaction.
    const auto tx{MakeTransactionRef(attack_tx)};
    std::cout << "Weight: " << GetTransactionWeight(*tx) << std::endl;
    bench.run([&] {
        const auto result{test_setup->m_node.chainman->ProcessTransaction(tx)};
        Assert(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    });
}

/**
 * Benchmark the maximum time it takes to ProcessTransaction() a standard tx spending a massive Taproot input
 * with OP_CHECKSIGs. Note the hashing incurred on a node for a Tapscript sighash is only less than half the
 * amount of data we can hash on the stack with a maximum sized element, so we try to also maximize the signature
 * validation cost.
 */
static void ProcessTxTaprootSig(benchmark::Bench& bench)
{
    auto test_setup{MakeNoLogFileContext<TestingSetup>()};

    const auto key{GenerateRandomKey()};
    const XOnlyPubKey pubkey{key.GetPubKey()};
    FillableSigningProvider keystore;
    keystore.AddKey(key);

    // Create the Tapscript which requires a maximum amount of validation incurred by only CHECKSIG. This
    // maximizes both sig validation and sighash calculation. We can only escape the valid sig cache for
    // the first 997 signatures due to the stack size constraint. We reuse the last (998th) signature for
    // all the other checks. The number of checks is limited by the budget, which we maximize by padding the
    // leaf script to achieve almost 8000 checks (not quite due to non-witness tx data).
    const auto max_sigs{MAX_STANDARD_TX_WEIGHT / VALIDATION_WEIGHT_PER_SIGOP_PASSED - 5};
    auto attack_script{CScript() << pubkey};
    for (int i{0}; i < max_sigs; ++i) {
        if (i < MAX_STACK_SIZE - 3) {
            // For the first 997 signatures, consume the sig while saving the pubkey for the next check.
            attack_script << OP_TUCK << OP_CHECKSIGVERIFY;
        } else if (i < max_sigs - 1) {
            // For all other but the last sig check, dup both the sig and the pubkey.
            attack_script << OP_2DUP << OP_CHECKSIGVERIFY;
        } else {
            // For the last check consume the last sig,pk pair.
            attack_script << OP_CHECKSIGVERIFY;
        }
    }

    // Pad the leaf script to make sure we have enough budget for our sig checks. Inefficient and approximate but will do.
    const auto target_script_size{MAX_STANDARD_TX_WEIGHT - (8 + 1 + 41 + 1 + 8 + 6) * WITNESS_SCALE_FACTOR - 65 * (MAX_STACK_SIZE - 2) - 44 - 2};
    while (true) {
        const std::vector<uint8_t> ser{attack_script.begin(), attack_script.end()};
        if (ser.size() + 2 > target_script_size) break;
        attack_script << OP_1 << OP_DROP;
    }
    attack_script << OP_1 << OP_NOP10;

    // Create a Taproot with a dummy internal key.
    XOnlyPubKey nums{ParseHex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")};
    TaprootBuilder builder;
    builder.Add(0, attack_script, TAPROOT_LEAF_TAPSCRIPT);
    builder.Finalize(nums);

    // Mine the preparation output.
    auto block{PrepareBlock(test_setup->m_node, {})};
    auto coinbase_tx{(CMutableTransaction*)block->vtx[0].get()};
    coinbase_tx->vout.clear();
    const auto spk{GetScriptForDestination(builder.GetOutput())};
    coinbase_tx->vout.emplace_back(50 * COIN, spk);
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    assert(!MineBlock(test_setup->m_node, block).IsNull());

    // Get it to mature.
    for (int i{0}; i < 99; ++i) Assert(!MineBlock(test_setup->m_node, {}).IsNull());

    // Craft the attack tx. We use the smallest standard output possible. We use a custom Schnorr signing
    // utility to make sure signatures differ (through the aux data) to evade the valid sig cache.
    const auto prev_txid{block->vtx[0]->GetHash()};
    const auto spend_data{builder.GetSpendData()};
    const auto control_blocks{spend_data.scripts.begin()->second};
    const auto& cb{*control_blocks.begin()};
    const std::vector<uint8_t> leaf_script{attack_script.begin(), attack_script.end()};
    const uint256 leaf_hash{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf_script)};
    CMutableTransaction attack_tx;
    attack_tx.vin.emplace_back(COutPoint(prev_txid, 0));
    attack_tx.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<uint8_t>(3));
    PrecomputedTransactionData tx_data;
    tx_data.Init(attack_tx, {coinbase_tx->vout[0]}, /* force = */true);
    arith_uint256 aux_data{0};
    std::vector<std::vector<unsigned char>> witness_stack;
    for (int i{0}; i < MAX_STACK_SIZE - 2; ++i) {
        std::vector<uint8_t> sig;
        CreateTapSig(attack_tx, tx_data, 0, key, sig, pubkey, leaf_hash, ArithToUint256(aux_data++));
        witness_stack.emplace_back(std::move(sig));
    }
    witness_stack.emplace_back(attack_script.begin(), attack_script.end());
    witness_stack.emplace_back(cb.begin(), cb.end());
    attack_tx.vin[0].scriptWitness = CScriptWitness{witness_stack};

    // Measure how long it takes to process the transaction.
    const auto tx{MakeTransactionRef(attack_tx)};
    std::cout << "Weight: " << GetTransactionWeight(*tx) << std::endl;
    const auto checker{GenericTransactionSignatureChecker(&attack_tx, 0, 50 * COIN, tx_data, MissingDataBehavior::ASSERT_FAIL)};
    bench.run([&] {
        // Comment this line and uncomment below to benchmark VerifyScript in isolation.
        const auto result{test_setup->m_node.chainman->ProcessTransaction(tx)};
        Assert(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);

        // (void)VerifyScript(tx->vin[0].scriptSig, spk, &tx->vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS, checker);
    });
}

/**
 * Benchmark the attack transaction from ANT-2026-767XCFSV. It spends 114 p2wsh outputs, each with 7 multisigs. In each
 * multisig the signer's key is checked last, so the signature fails 19 times before it matches. The last check of the
 * last input is broken, so the transaction is rejected at the end of its script.
 */
static void ProcessTxANT(benchmark::Bench& bench)
{
    auto test_setup{MakeNoLogFileContext<TestingSetup>()};

    const auto signer{GenerateRandomKey()};
    const auto signer_pubkey{signer.GetPubKey()};
    const auto other_pubkey{GenerateRandomKey().GetPubKey()};

    // Each 20-of-20 multisig pushes the signer's key first, so it is the last key checked. The other key is pushed
    // once, then copied with OP_DUP, OP_2DUP and OP_3DUP to get 19 copies.
    auto witness_script{CScript()};
    for (int i{0}; i < 7; ++i) {
        witness_script << 1 << signer_pubkey << other_pubkey << OP_DUP << OP_2DUP;
        for (int j{0}; j < 5; ++j) witness_script << OP_3DUP;
        witness_script << 20 << OP_CHECKMULTISIGVERIFY;
    }
    witness_script << 1;
    const CScript spk{GetScriptForDestination(WitnessV0ScriptHash(witness_script))};

    // 114 inputs: 114 * 7 * 20 = 15,960 sigops, under MAX_STANDARD_TX_SIGOPS_COST.
    const size_t input_count{114};
    const CAmount coin_value{50 * COIN / static_cast<CAmount>(input_count)};
    const CAmount fee{10'000};

    // Mine enough output to cover the number of inputs in the attack tx.
    auto block{PrepareBlock(test_setup->m_node, {})};
    auto coinbase_tx{(CMutableTransaction*)block->vtx[0].get()};
    coinbase_tx->vout.clear();
    coinbase_tx->vout.resize(input_count, CTxOut(coin_value, spk));
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    assert(!MineBlock(test_setup->m_node, block).IsNull());

    // Make the outputs mature.
    for (int i{0}; i < 99; ++i) Assert(!MineBlock(test_setup->m_node, {}).IsNull());

    // One output back to the script, and the inputs linked to the created outputs.
    CMutableTransaction attack_tx;
    attack_tx.vout.emplace_back(coin_value * static_cast<CAmount>(input_count) - fee, spk);
    const auto prev_txid{block->vtx[0]->GetHash()};
    for (uint32_t i{0}; i < input_count; ++i) {
        attack_tx.vin.emplace_back(COutPoint(prev_txid, i));
    }

    // Sign each input with the signer's key. The witness has 7 copies of <""> <sig>, and the last multisig pops the
    // bottom pair. On the last input that signature is from an unrelated key, which breaks the last check.
    for (uint32_t i{0}; i < input_count; ++i) {
        const auto hash{SignatureHash(witness_script, attack_tx, i, SIGHASH_ALL, coin_value, SigVersion::WITNESS_V0)};
        std::vector<uint8_t> sig;
        Assert(signer.Sign(hash, sig));
        sig.push_back((unsigned char)SIGHASH_ALL);

        std::vector<std::vector<unsigned char>> witness_stack;
        for (int j{0}; j < 7; ++j) {
            witness_stack.push_back({});
            witness_stack.push_back(sig);
        }
        witness_stack.push_back(ToByteVector(witness_script));
        if (i == input_count - 1) {
            std::vector<uint8_t> broken_sig;
            Assert(GenerateRandomKey().Sign(hash, broken_sig));
            broken_sig.push_back((unsigned char)SIGHASH_ALL);
            witness_stack[1] = broken_sig;
        }
        attack_tx.vin[i].scriptWitness = CScriptWitness{witness_stack};
    }

    // Measure how long it takes to process the transaction.
    const auto tx{MakeTransactionRef(attack_tx)};
    std::cout << "In " << tx->vin.size() << " out " << tx->vout.size() << " Weight " << GetTransactionWeight(*tx) << std::endl;
    bench.run([&] {
        const auto result{test_setup->m_node.chainman->ProcessTransaction(tx)};
        Assert(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    });
}

/**
 * Benchmark a transaction spending p2wsh outputs whose multisigs check signatures that fail. Failed signature checks are
 * not cached, so each of them costs a sighash over the whole witness script and a failed ECDSA verification.
 */
static void ProcessTxP2WSHCMS(benchmark::Bench& bench)
{
    auto test_setup{MakeNoLogFileContext<TestingSetup>()};

    // We can only sign with this key. The other keys are copies of an unrelated one, so the signature fails against them.
    const auto key{GenerateRandomKey()};
    const auto pubkey{key.GetPubKey()};
    const auto other_pubkey{GenerateRandomKey().GetPubKey()};

    // Each 20-of-20 CMS pops its dummy and its single signature from below the keys. OP_2DUP copies the <<> <sig>> base
    // for it, so the base is still there for the next round. The signer's key is pushed right above the signature count,
    // so it is the last key checked: the signature fails against the 19 other keys before matching. Those keys are pushed
    // 3 at a time and then copied with OP_3DUP. That costs one opcode per 3 keys instead of a 34-byte push per key.
    auto witness_script{CScript()};
    for (int i{0}; i < 6; ++i) {
        witness_script << OP_2DUP << 1 << pubkey;
        for (int j{0}; j < 3; ++j) witness_script << other_pubkey;
        for (int j{0}; j < 5; ++j) witness_script << OP_3DUP;
        witness_script << other_pubkey << 20 << OP_CHECKMULTISIGVERIFY;
    }
    // The opcodes left over, after the rounds and the padding below, go to one more 9-of-9. Its keys are pushed.
    witness_script << OP_2DUP << 1 << pubkey;
    for (int j{0}; j < 8; ++j) witness_script << other_pubkey;
    witness_script << 9 << OP_CHECKMULTISIGVERIFY;
    // The last 20-of-20 consumes the base itself.
    witness_script << 1 << pubkey;
    for (int j{0}; j < 3; ++j) witness_script << other_pubkey;
    for (int j{0}; j < 5; ++j) witness_script << OP_3DUP;
    witness_script << other_pubkey << 20 << OP_CHECKMULTISIGVERIFY;

    // Pad the script to its maximum size with data in a branch that is never executed. Each push is at most 520 bytes,
    // and keep 2 bytes for the OP_ENDIF and OP_1 at the end. The remaining room is then filled with at most two pushes.
    witness_script << OP_0 << OP_IF;
    while (MAX_STANDARD_P2WSH_SCRIPT_SIZE - ToByteVector(witness_script).size() - 2 >= 523 + 259) {
        witness_script << std::vector<uint8_t>(520, 1);
    }
    auto room{MAX_STANDARD_P2WSH_SCRIPT_SIZE - ToByteVector(witness_script).size() - 2};
    if (room > 522) {
        witness_script << std::vector<uint8_t>(256, 1);
        room -= 259;
    }
    witness_script << std::vector<uint8_t>(room - 3, 1) << OP_ENDIF << OP_1;
    Assert(ToByteVector(witness_script).size() == MAX_STANDARD_P2WSH_SCRIPT_SIZE);
    const CScript spk{GetScriptForDestination(WitnessV0ScriptHash(witness_script))};

    // Construct a dummy witness which satisfies the above script. This is used for size calculations.
    std::vector<uint8_t> dummy_sig(71);
    std::vector<std::vector<unsigned char>> witness_stack;
    witness_stack.push_back({});
    witness_stack.push_back(dummy_sig);
    witness_stack.push_back(ToByteVector(witness_script));
    CScriptWitness witness{witness_stack};

    // Create the attack transaction with the smallest output and with as many inputs as is standard.
    CMutableTransaction attack_tx;
    attack_tx.vout.emplace_back(0, CScript() << OP_RETURN);
    while (true) {
        attack_tx.vin.emplace_back();
        attack_tx.vin.back().scriptWitness = witness;
        if (GetTransactionWeight(CTransaction(attack_tx)) > MAX_STANDARD_TX_WEIGHT) {
            attack_tx.vin.pop_back();
            break;
        }
    }
    const auto input_count{attack_tx.vin.size()};

    // Mine enough output to cover the number of inputs in the attack tx.
    auto block{PrepareBlock(test_setup->m_node, {})};
    auto coinbase_tx{(CMutableTransaction*)block->vtx[0].get()};
    const auto coin_value{50 * COIN / input_count};
    coinbase_tx->vout.clear();
    coinbase_tx->vout.resize(input_count, CTxOut(coin_value, spk));
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    assert(!MineBlock(test_setup->m_node, block).IsNull());

    // Make the outputs mature.
    for (int i{0}; i < 99; ++i) Assert(!MineBlock(test_setup->m_node, {}).IsNull());

    // Link the inputs of the attack transaction to the created outputs.
    const auto prev_txid{block->vtx[0]->GetHash()};
    for (uint32_t i{0}; i < input_count; ++i) {
        attack_tx.vin[i].prevout = COutPoint(prev_txid, i);
    }

    // Rewrite the witness for each input with a valid signature by the signer's key.
    std::vector<uint8_t> sig;
    for (uint32_t i{0}; i < input_count; ++i) {
        // Create a signature for this input.
        const auto hash{SignatureHash(witness_script, attack_tx, i, SIGHASH_ALL, coin_value, SigVersion::WITNESS_V0)};
        Assert(key.Sign(hash, sig));
        sig.push_back((unsigned char)SIGHASH_ALL);

        // Re-create the witness with the correct signature. If this is the last input
        // of the transaction make it fail with a CLEANSTACK error.
        std::vector<std::vector<unsigned char>> witness_stack;
        if (i == input_count - 1) {
            witness_stack.push_back({});
        }
        witness_stack.push_back({});
        witness_stack.push_back(sig);
        witness_stack.push_back(ToByteVector(witness_script));
        attack_tx.vin[i].scriptWitness = CScriptWitness{witness_stack};
    }

    // Measure how long it takes to process the transaction.
    const auto tx{MakeTransactionRef(attack_tx)};
    std::cout << "In " << tx->vin.size() << " out " << tx->vout.size() << " Weight " << GetTransactionWeight(*tx) << std::endl;
    bench.run([&] {
        const auto result{test_setup->m_node.chainman->ProcessTransaction(tx)};
        Assert(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    });
}

/**
 * Benchmark the time it takes to ProcessTransaction() a standard tx spending legacy P2SH inputs whose multisigs check
 * signatures that fail. Failed signature checks are not cached, so each one costs an ECDSA verification.
 */
static void ProcessTxLegacyP2SHCMS(benchmark::Bench& bench)
{
    auto test_setup{MakeNoLogFileContext<TestingSetup>()};
    secp256k1_ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);

    // The signer's key is pushed right above the signature count, so it is the last key checked: the signature fails
    // against the 14 other keys before it matches.
    const auto signer{GenerateRandomKey()};
    const auto signer_pubkey{signer.GetPubKey()};
    const auto other_pubkey{GenerateRandomKey().GetPubKey()};

    // The redeem script of a P2SH input can have at most MAX_P2SH_SIGOPS sigops, so it is a single 15-of-15 multisig.
    // Its 14 other keys are copied from one push with OP_DUP, OP_2DUP and OP_3DUP, which keeps the script under 520 bytes.
    const auto redeem_script{CScript()
        << OP_1 << signer_pubkey << other_pubkey
        << OP_DUP << OP_2DUP << OP_3DUP << OP_3DUP << OP_3DUP << OP_DUP
        << OP_15 << OP_CHECKMULTISIGVERIFY << OP_1};
    const CScript spk{GetScriptForDestination(ScriptHash(redeem_script))};

    // The last input has an extra OP_1 in its redeem script, which fails with a CLEANSTACK error.
    auto unclean_redeem_script{redeem_script};
    unclean_redeem_script << OP_1;
    const CScript unclean_spk{GetScriptForDestination(ScriptHash(unclean_redeem_script))};

    // BIP54 limits the legacy sigops of a transaction to MAX_TX_LEGACY_SIGOPS, and each input has MAX_P2SH_SIGOPS.
    const unsigned input_count{MAX_TX_LEGACY_SIGOPS / MAX_P2SH_SIGOPS};

    // Mine enough output to cover the number of inputs in the attack tx.
    auto block{PrepareBlock(test_setup->m_node, {})};
    auto coinbase_tx{(CMutableTransaction*)block->vtx[0].get()};
    coinbase_tx->vout.clear();
    coinbase_tx->vout.resize(input_count, CTxOut(50 * COIN / input_count, spk));
    coinbase_tx->vout[coinbase_tx->vout.size() - 1].scriptPubKey = unclean_spk;
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    assert(!MineBlock(test_setup->m_node, block).IsNull());

    // Make the outputs mature.
    for (int i{0}; i < 99; ++i) Assert(!MineBlock(test_setup->m_node, {}).IsNull());

    // Create the script to use in all outputs of the attack transaction. A dummy p2wpkh.
    std::vector<unsigned char> dummy_hash(WITNESS_V0_KEYHASH_SIZE, 0);
    const auto dummy_p2wpkh{CScript() << OP_0 << dummy_hash};
    const CTxOut dummy_txo{294, dummy_p2wpkh};

    // Before creating the attack transaction estimate how many outputs we can fit: every legacy sighash hashes them.
    std::vector<unsigned char> dummy_sig(CPubKey::SIGNATURE_SIZE, 0);
    const std::vector<unsigned char> redeem_script_ser{redeem_script.begin(), redeem_script.end()};
    CTxIn dummy_txin;
    dummy_txin.scriptSig << EMPTY << dummy_sig << redeem_script_ser;
    CMutableTransaction dummy_tx;
    dummy_tx.vin.resize(input_count, dummy_txin);
    dummy_tx.vout.push_back(dummy_txo);
    // The unclean redeem script is one byte longer.
    const auto available_weight{MAX_STANDARD_TX_WEIGHT - GetTransactionWeight(CTransaction(dummy_tx)) - 1 * WITNESS_SCALE_FACTOR};
    const auto out_count{available_weight / (GetSerializeSize(dummy_txo) * WITNESS_SCALE_FACTOR)};

    // Create the attack transaction.
    const auto prev_txid{block->vtx[0]->GetHash()};
    CMutableTransaction attack_tx;
    attack_tx.vin.reserve(input_count);
    for (unsigned i{0}; i < input_count; ++i) {
        attack_tx.vin.push_back(CTxIn(COutPoint(prev_txid, i)));
    }
    attack_tx.vout.resize(out_count, dummy_txo);

    // Create a signature per input, by the signer's key, and the scriptSig with the redeem script.
    std::vector<unsigned char> sig;
    for (unsigned i{0}; i < input_count; ++i) {
        const auto& script_code{[&] {
            if (i < input_count - 1) return redeem_script;
            return unclean_redeem_script;
        }()};
        std::vector<uint8_t> ser_script{script_code.begin(), script_code.end()};
        const auto hash{SignatureHash(script_code, attack_tx, i, SIGHASH_ALL, /*dummy*/0, SigVersion::BASE)};
        Assert(signer.Sign(hash, sig));
        sig.push_back((unsigned char)SIGHASH_ALL);
        attack_tx.vin[i].scriptSig << EMPTY << sig << ser_script;
    }

    // Measure how long it takes to process the transaction.
    const auto tx{MakeTransactionRef(attack_tx)};
    std::cout << "In " << tx->vin.size() << " out " << tx->vout.size() << " Weight " << GetTransactionWeight(*tx) << std::endl;
    bench.run([&] {
        const auto result{test_setup->m_node.chainman->ProcessTransaction(tx)};
        Assert(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    });
}

// About 100ms on my machine.
BENCHMARK(ProcessTxLegacy);
// About 1s on my machine.
BENCHMARK(ProcessTxLegacySameSig);
// About 100ms on my machine.
BENCHMARK(ProcessTxLegacyCached);
// About 33ms on my machine.
BENCHMARK(ProcessTxP2WSH);
// About 330ms on my machine.
BENCHMARK(ProcessTxTaprootRipemd160);
BENCHMARK(ProcessTxTaprootHash256);
// About 200ms on my machine.
BENCHMARK(ProcessTxTaprootRoll);
BENCHMARK(ProcessTxTaprootCastToBool);
// About 20ms on my machine. (With high variance with 15 and 25).
BENCHMARK(ProcessTxTaprootSig);
BENCHMARK(ProcessTxANT);
BENCHMARK(ProcessTxP2WSHCMS);
BENCHMARK(ProcessTxLegacyP2SHCMS);
